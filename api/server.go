// Package api implements the bbkr HTTP surface: routing, auth, idempotency,
// audit and the /health + /rzovr/v1 verbs (DESIGN §3, §4).
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bind_broker/audit"
	"bind_broker/bindexec"
	"bind_broker/config"
	"bind_broker/registry"
	"bind_broker/token"
)

const (
	apiPrefix      = "/rzovr/v1/"
	maxBodyBytes   = 2 << 20
	idemCapEntries = 1024
)

// Server holds all shared state; one instance per host.
type Server struct {
	cfg      atomic.Pointer[config.Config]
	cfgPath  string
	tokens   *token.Store
	auditLog *audit.Log
	reg      *registry.Registry
	rndc     *bindexec.Rndc
	res      *bindexec.Resolver
	log      *slog.Logger
	version  string
	started  time.Time

	zoneMu    sync.Mutex
	zoneLocks map[string]*sync.Mutex

	idemMu    sync.Mutex
	idem      map[string]*idemEntry
	idemOrder []string

	boMu    sync.Mutex
	backoff map[string]*backoffState

	logbus *LogBus // live log fan-out for the SSE stream (may be nil)
}

type idemEntry struct {
	payloadHash string
	status      int
	body        []byte
}

type backoffState struct {
	fails       int
	delay       time.Duration
	lockedUntil time.Time
}

// Deps bundles constructor inputs.
type Deps struct {
	CfgPath  string
	Cfg      *config.Config
	Tokens   *token.Store
	Audit    *audit.Log
	Registry *registry.Registry
	Log      *slog.Logger
	LogBus   *LogBus
	Version  string
}

func New(d Deps) *Server {
	s := &Server{
		cfgPath:   d.CfgPath,
		tokens:    d.Tokens,
		auditLog:  d.Audit,
		reg:       d.Registry,
		log:       d.Log,
		logbus:    d.LogBus,
		version:   d.Version,
		started:   time.Now(),
		zoneLocks: map[string]*sync.Mutex{},
		idem:      map[string]*idemEntry{},
		backoff:   map[string]*backoffState{},
	}
	s.cfg.Store(d.Cfg)
	s.applyRuntime(d.Cfg)
	return s
}

// applyRuntime derives rndc/resolver clients from a config snapshot.
func (s *Server) applyRuntime(cfg *config.Config) {
	s.rndc = &bindexec.Rndc{
		Path:    cfg.Rndc.Path,
		Timeout: time.Duration(cfg.Rndc.TimeoutS) * time.Second,
	}
	s.res = &bindexec.Resolver{
		Addr:    cfg.DnsAddr,
		Timeout: time.Duration(cfg.Rndc.TimeoutS) * time.Second,
	}
}

// Cfg returns the current config snapshot (SIGHUP-safe).
func (s *Server) Cfg() *config.Config { return s.cfg.Load() }

// Reload re-reads config + tokens (SIGHUP handler).
func (s *Server) Reload() error {
	cfg, err := config.Load(s.cfgPath)
	if err != nil {
		return err
	}
	if err := s.tokens.Reload(); err != nil {
		return err
	}
	s.cfg.Store(cfg)
	s.applyRuntime(cfg)
	s.log.Info("configuration reloaded")
	return nil
}

func (s *Server) lockZone(zone string) *sync.Mutex {
	s.zoneMu.Lock()
	defer s.zoneMu.Unlock()
	m, ok := s.zoneLocks[zone]
	if !ok {
		m = &sync.Mutex{}
		s.zoneLocks[zone] = m
	}
	return m
}

// ---------------------------------------------------------------------------
// HTTP plumbing

// Handler builds the route table.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc(apiPrefix, s.handleAPI)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, newRequestID(), http.StatusNotFound, "not_found", "no such endpoint")
	})
	return mux
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

type errBody struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	Error     string `json:"error,omitempty"` // stable machine-readable code on failure
	Ts        string `json:"ts"`
	RequestID string `json:"request_id"`
	Data      any    `json:"data,omitempty"`
}

func nowTS() string { return time.Now().UTC().Format(time.RFC3339) }

type apiError struct {
	status int
	code   string
	msg    string
	tail   string
}

func (e *apiError) Error() string { return fmt.Sprintf("%s: %s", e.code, e.msg) }

func ae(status int, code, msg string) *apiError {
	return &apiError{status: status, code: code, msg: msg}
}

func writeErr(w http.ResponseWriter, rid string, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errBody{
		Code:      status,
		Message:   msg,
		Error:     code,
		Ts:        nowTS(),
		RequestID: rid,
	})
}

func writeErrAE(w http.ResponseWriter, rid string, e *apiError) {
	writeErr(w, rid, e.status, e.code, e.msg)
}

// writeJSON wraps data in the unified envelope: {code:0, message:"ok", ts,
// request_id, data} (DESIGN §3.1).
func writeJSON(w http.ResponseWriter, status int, rid string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errBody{
		Code:      0,
		Message:   "ok",
		Ts:        nowTS(),
		RequestID: rid,
		Data:      data,
	})
}

// captureWriter records status+body so idempotent replays can be served.
type captureWriter struct {
	http.ResponseWriter
	status  int
	body    []byte
	capture bool
}

func (c *captureWriter) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

func (c *captureWriter) Write(b []byte) (int, error) {
	if c.capture {
		c.body = append(c.body, b...)
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real ResponseWriter for Flush
// and SetWriteDeadline (needed by the long-lived SSE log stream).
func (c *captureWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// handler context passed to every authenticated verb.
type hctx struct {
	w    http.ResponseWriter
	r    *http.Request
	rid  string
	tok  *token.Token
	body []byte
	zone string // normalized FQDN when the route carries one
}

// resInfo feeds the audit writer after a handler returns.
type resInfo struct {
	status  int
	code    string // error code, "" on success
	changed bool
	tail    string // rndc output tail for failures
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, newRequestID(), map[string]any{
		"status":   "ok",
		"version":  s.version,
		"uptime_s": int64(time.Since(s.started).Seconds()),
	})
}

// handleAPI is the single entry for /rzovr/v1/*: auth, backoff, idempotency,
// routing, panic recovery and audit all live here.
func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	rid := newRequestID()
	start := time.Now()

	defer func() {
		if p := recover(); p != nil {
			s.log.Error("panic in handler", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			writeErr(w, rid, http.StatusInternalServerError, "internal_error", "internal server error")
		}
	}()

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeErr(w, rid, http.StatusBadRequest, "bad_request", "cannot read request body")
		return
	}

	// --- auth (DESIGN §4.2) with per-source-IP backoff ---
	ip := clientIP(r)
	if retryAfter, locked := s.checkBackoff(ip); locked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		s.writeAudit(rid, nil, r.Method+" "+r.URL.Path, "", "", false,
			"error:auth_backoff", "", start)
		writeErr(w, rid, http.StatusTooManyRequests, "auth_backoff",
			"too many authentication failures, slow down")
		return
	}
	tok := s.authenticate(r)
	if tok == nil {
		s.noteAuthFail(ip)
		s.writeAudit(rid, nil, r.Method+" "+r.URL.Path, "", "", false,
			"error:invalid_token", "", start)
		writeErr(w, rid, http.StatusUnauthorized, "invalid_token",
			"missing or invalid bearer token")
		return
	}
	s.noteAuthOK(ip)

	// --- role check ---
	mutating := r.Method != http.MethodGet
	if mutating && !tok.IsAdmin() {
		s.writeAudit(rid, tok, r.Method+" "+r.URL.Path, "", "", false,
			"error:forbidden", "", start)
		writeErr(w, rid, http.StatusForbidden, "forbidden",
			"token role is not allowed to perform mutations")
		return
	}

	// --- routing ---
	route, zone, action, ok := parseRoute(strings.TrimPrefix(r.URL.Path, apiPrefix))
	if !ok {
		writeErr(w, rid, http.StatusNotFound, "not_found", "no such endpoint")
		return
	}
	if zone != "" && !tok.AllowsZone(zone) {
		s.writeAudit(rid, tok, route, zone, "", false, "error:forbidden_zone", "", start)
		writeErr(w, rid, http.StatusForbidden, "forbidden_zone", "zone is not in token scope")
		return
	}
	verb := r.Method + " " + route

	h := s.routeHandler(r.Method, route, action)
	if h == nil {
		writeErr(w, rid, http.StatusMethodNotAllowed, "method_not_allowed",
			"method not allowed on this endpoint")
		return
	}

	// --- idempotency for mutating verbs (DESIGN §3.1) ---
	idemKey := r.Header.Get("Idempotency-Key")
	cw := &captureWriter{ResponseWriter: w, status: http.StatusOK, capture: mutating && idemKey != ""}
	var outW http.ResponseWriter = cw
	replay := false
	if mutating && idemKey != "" {
		hash := sha256.Sum256(body)
		key := tok.ID + "|" + idemKey
		if entry, dup := s.idemLookup(key); dup {
			if entry.payloadHash != hex.EncodeToString(hash[:]) {
				s.writeAudit(rid, tok, verb, zone, "", false, "error:idempotency_conflict", "", start)
				writeErr(w, rid, http.StatusConflict, "idempotency_conflict",
					"idempotency key was already used with a different payload")
				return
			}
			replay = true
			cw.Header().Set("Content-Type", "application/json")
			cw.Header().Set("X-Idempotent-Replay", "true")
			cw.WriteHeader(entry.status)
			cw.Write(entry.body)
		}
	}

	ctx := &hctx{w: outW, r: r, rid: rid, tok: tok, body: body, zone: zone}
	info := resInfo{status: cw.status}
	if !replay {
		info = h(ctx)
		if mutating && idemKey != "" && cw.status < 500 {
			s.idemStore(tok.ID+"|"+idemKey, sha256.Sum256(body), cw.status, cw.body)
		}
	}

	result := "ok"
	if info.code != "" {
		result = "error:" + info.code
	} else if replay {
		result = "idempotent_replay"
	}
	payloadHash := ""
	if mutating && len(body) > 0 {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}
	if mutating {
		s.writeAudit(rid, tok, verb, zone, payloadHash, info.changed, result, info.tail, start)
	}
	// Full-fidelity breadcrumb for the SSE debug stream (Debug level: reaches the
	// stream when a client is connected, and stderr only if logging.level=debug).
	s.log.Debug("api request",
		"request_id", rid, "method", r.Method, "path", r.URL.Path,
		"status", info.status, "result", result, "zone", zone,
		"token_id", tok.ID, "changed", info.changed,
		"duration_ms", time.Since(start).Milliseconds())
}

type handler func(*hctx) resInfo

func (s *Server) routeHandler(method, route, action string) handler {
	switch route {
	case "/rzovr/v1/status":
		if method == http.MethodGet {
			return s.hStatus
		}
	case "/rzovr/v1/logs/stream":
		if method == http.MethodGet {
			return s.hLogStream
		}
	case "/rzovr/v1/zones":
		switch method {
		case http.MethodGet:
			return s.hZonesList
		case http.MethodPost:
			return s.hZoneCreate
		}
	case "/rzovr/v1/zones/{zone}":
		switch {
		case method == http.MethodGet && action == "":
			return s.hZoneGet
		case method == http.MethodDelete && action == "":
			return s.hZoneDelete
		case method == http.MethodPost && action == "reload":
			return s.hZoneReload
		case method == http.MethodPost && action == "adopt":
			return s.hZoneAdopt
		}
	case "/rzovr/v1/zones/{zone}/records":
		switch {
		case method == http.MethodGet && action == "":
			return s.hRecordsGet
		case method == http.MethodPost && action == "apply":
			return s.hRecordsApply
		case method == http.MethodPut && action == "":
			return s.hRecordsPut
		}
	case "/rzovr/v1/zones/{zone}/dnssec":
		switch {
		case method == http.MethodGet && action == "":
			return s.hDNSSECGet
		case method == http.MethodPost && action == "":
			return s.hDNSSECSet
		case method == http.MethodPost && action == "checkds":
			return s.hDNSSECCheckDS
		}
	}
	return nil
}

// parseRoute splits the API-relative path into a canonical route template,
// the zone (normalized FQDN, "" when absent) and a ":action" suffix.
func parseRoute(p string) (route, zone, action string, ok bool) {
	p = strings.TrimSuffix(p, "/")
	segs := strings.Split(p, "/")
	switch {
	case p == "status":
		return "/rzovr/v1/status", "", "", true
	case p == "zones":
		return "/rzovr/v1/zones", "", "", true
	case p == "logs/stream":
		return "/rzovr/v1/logs/stream", "", "", true
	}
	if segs[0] != "zones" || len(segs) < 2 {
		return "", "", "", false
	}
	zoneSeg := segs[1]
	if i := strings.Index(zoneSeg, ":"); i >= 0 {
		action = zoneSeg[i+1:]
		zoneSeg = zoneSeg[:i]
	}
	if zoneSeg == "" {
		return "", "", "", false
	}
	zone = bindexec.NormalizeZone(zoneSeg)
	switch len(segs) {
	case 2:
		if action != "" && action != "reload" && action != "adopt" {
			return "", "", "", false
		}
		return "/rzovr/v1/zones/{zone}", zone, action, true
	case 3:
		if action != "" {
			return "", "", "", false
		}
		switch segs[2] {
		case "dnssec":
			return "/rzovr/v1/zones/{zone}/dnssec", zone, "", true
		case "records":
			return "/rzovr/v1/zones/{zone}/records", zone, "", true
		}
		if strings.HasPrefix(segs[2], "records:") {
			return "/rzovr/v1/zones/{zone}/records", zone, strings.TrimPrefix(segs[2], "records:"), true
		}
		if strings.HasPrefix(segs[2], "dnssec:") {
			return "/rzovr/v1/zones/{zone}/dnssec", zone, strings.TrimPrefix(segs[2], "dnssec:"), true
		}
	}
	return "", "", "", false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// --- backoff (DESIGN §4.2: 5 failures trigger 1s -> 60s exponential) ---

func (s *Server) checkBackoff(ip string) (time.Duration, bool) {
	s.boMu.Lock()
	defer s.boMu.Unlock()
	st, ok := s.backoff[ip]
	if !ok {
		return 0, false
	}
	if now := time.Now(); now.Before(st.lockedUntil) {
		return st.lockedUntil.Sub(now), true
	}
	return 0, false
}

func (s *Server) noteAuthFail(ip string) {
	s.boMu.Lock()
	defer s.boMu.Unlock()
	st, ok := s.backoff[ip]
	if !ok {
		st = &backoffState{}
		s.backoff[ip] = st
	}
	st.fails++
	if st.fails >= 5 {
		if st.delay == 0 {
			st.delay = time.Second
		} else {
			st.delay *= 2
			if st.delay > time.Minute {
				st.delay = time.Minute
			}
		}
		st.lockedUntil = time.Now().Add(st.delay)
		st.fails = 0
	}
}

func (s *Server) noteAuthOK(ip string) {
	s.boMu.Lock()
	defer s.boMu.Unlock()
	delete(s.backoff, ip)
}

func (s *Server) authenticate(r *http.Request) *token.Token {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return nil
	}
	return s.tokens.Authenticate(strings.TrimSpace(h[len(prefix):]))
}

// --- idempotency store (memory, process lifetime; DESIGN §3.1) ---

func (s *Server) idemLookup(key string) (*idemEntry, bool) {
	s.idemMu.Lock()
	defer s.idemMu.Unlock()
	e, ok := s.idem[key]
	return e, ok
}

func (s *Server) idemStore(key string, hash [32]byte, status int, body []byte) {
	s.idemMu.Lock()
	defer s.idemMu.Unlock()
	if _, ok := s.idem[key]; !ok {
		s.idemOrder = append(s.idemOrder, key)
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	s.idem[key] = &idemEntry{payloadHash: hex.EncodeToString(hash[:]), status: status, body: cp}
	for len(s.idemOrder) > idemCapEntries {
		oldest := s.idemOrder[0]
		s.idemOrder = s.idemOrder[1:]
		delete(s.idem, oldest)
	}
}

// --- audit ---

func (s *Server) writeAudit(rid string, tok *token.Token, verb, zone, payloadHash string, changed bool, result, tail string, start time.Time) {
	e := audit.Entry{
		RequestID:     rid,
		Verb:          verb,
		Zone:          zone,
		PayloadSHA256: payloadHash,
		Changed:       changed,
		Result:        result,
		DurationMS:    time.Since(start).Milliseconds(),
		RndcTail:      tail,
	}
	if tok != nil {
		e.TokenID = tok.ID
		e.TokenSHA8 = tok.SHA8()
	}
	if s.auditLog != nil {
		if err := s.auditLog.Write(e); err != nil {
			s.log.Error("audit write failed", "error", err)
		}
	}
}
