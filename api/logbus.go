package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// LogBus fans out live log records to subscribed SSE clients (DESIGN §8).
// It is safe for concurrent use. When nobody is subscribed, Publish and the
// bus side of Handle are effectively free, so the hot logging path is
// unaffected in normal operation.
type LogBus struct {
	mu   sync.RWMutex
	subs map[chan []byte]struct{}
}

// logSubBuffer is each subscriber's channel capacity. A client that falls
// behind by more than this drops events rather than stalling the daemon.
const logSubBuffer = 256

// NewLogBus creates an empty bus.
func NewLogBus() *LogBus { return &LogBus{subs: make(map[chan []byte]struct{})} }

// Subscribe registers a client and returns its receive-only feed.
func (b *LogBus) Subscribe() chan []byte {
	ch := make(chan []byte, logSubBuffer)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

// Unsubscribe removes a client and closes its channel. Safe to call once.
func (b *LogBus) Unsubscribe(ch chan []byte) {
	b.mu.Lock()
	if _, ok := b.subs[ch]; ok {
		delete(b.subs, ch)
		close(ch)
	}
	b.mu.Unlock()
}

// HasSubs reports whether any client is listening, so Handle can skip the
// per-record JSON marshal when the stream is idle.
func (b *LogBus) HasSubs() bool {
	b.mu.RLock()
	n := len(b.subs)
	b.mu.RUnlock()
	return n > 0
}

// Publish broadcasts one encoded log line to every subscriber. Slow consumers
// lose events (non-blocking send) instead of blocking the logging path.
func (b *LogBus) Publish(data []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subs {
		select {
		case ch <- data:
		default: // subscriber too slow: drop this event for it only
		}
	}
}

// busHandler wraps an slog.Handler: records go to the inner handler (the
// normal stderr JSON log) and, when clients are connected, are mirrored to a
// LogBus as compact JSON. It implements slog.Handler so it composes with
// WithAttrs/WithGroup.
type busHandler struct {
	inner slog.Handler
	bus   *LogBus
	pre   []slog.Attr // attrs bound via WithAttrs, echoed into every bus event
}

// NewBusHandler mirrors inner's records onto bus.
func NewBusHandler(inner slog.Handler, bus *LogBus) slog.Handler {
	return &busHandler{inner: inner, bus: bus}
}

func (h *busHandler) Enabled(ctx context.Context, level slog.Level) bool {
	// Configured-level+ records always pass (they go to stderr). Below that
	// (e.g. debug while logging.level=info) pass too whenever a stream client is
	// connected, so the debug stream carries ALL logs regardless of the stderr
	// threshold. With no subscriber, sub-threshold records are dropped cheaply.
	if h.inner.Enabled(ctx, level) {
		return true
	}
	return h.bus != nil && h.bus.HasSubs()
}

func (h *busHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.pre)+len(attrs))
	merged = append(merged, h.pre...)
	merged = append(merged, attrs...)
	return &busHandler{inner: h.inner.WithAttrs(attrs), bus: h.bus, pre: merged}
}

func (h *busHandler) WithGroup(name string) slog.Handler {
	return &busHandler{inner: h.inner.WithGroup(name), bus: h.bus, pre: h.pre}
}

func (h *busHandler) Handle(ctx context.Context, r slog.Record) error {
	// Publish every level to subscribers first: the stream is a full debug tail.
	// Publishing is non-blocking (slow consumers drop events), so it never stalls
	// the daemon's own logging path.
	if h.bus != nil && h.bus.HasSubs() {
		m := make(map[string]any, 4+len(h.pre))
		m["time"] = r.Time.UTC().Format(time.RFC3339Nano)
		m["level"] = r.Level.String()
		m["msg"] = r.Message
		for _, a := range h.pre {
			m[a.Key] = a.Value.Any()
		}
		r.Attrs(func(a slog.Attr) bool {
			m[a.Key] = a.Value.Any()
			return true
		})
		if b, e := json.Marshal(m); e == nil {
			h.bus.Publish(b)
		}
	}
	// stderr only at/above the configured level.
	if h.inner.Enabled(ctx, r.Level) {
		return h.inner.Handle(ctx, r)
	}
	return nil
}

// hLogStream serves GET /rzovr/v1/logs/stream: a Server-Sent Events feed of
// the daemon's live slog output, for real-time remote debugging. Admin only.
// It blocks until the client disconnects. Reverse proxies must not buffer it
// (X-Accel-Buffering: no is set; see docs/reverse-proxy.md).
func (s *Server) hLogStream(ctx *hctx) resInfo {
	if s.logbus == nil {
		return fail(ctx, ae(http.StatusInternalServerError, "internal_error", "log stream unavailable"))
	}
	if !ctx.tok.IsAdmin() {
		return fail(ctx, ae(http.StatusForbidden, "forbidden", "log stream requires an admin token"))
	}

	// The server sets WriteTimeout for ordinary requests; an SSE stream is
	// long-lived, so clear this request's write deadline (Go 1.20+).
	rc := http.NewResponseController(ctx.w)
	_ = rc.SetWriteDeadline(time.Time{})

	w := ctx.w
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch := s.logbus.Subscribe()
	defer s.logbus.Unsubscribe(ch)

	// SSE handshake: a retry hint and a comment frame so proxies/clients see
	// an immediate flush and establish the stream.
	io.WriteString(w, "retry: 5000\n")
	io.WriteString(w, ": bbkr log stream connected (live tail; no history replay)\n\n")
	if err := rc.Flush(); err != nil {
		return resInfo{status: http.StatusOK}
	}

	// Heartbeat keeps idle streams alive through reverse proxies (whose
	// read timeout would otherwise cut a silent connection) and surfaces dead
	// peers promptly. 15s is comfortably under common 60s proxy timeouts.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()

	for {
		select {
		case data, ok := <-ch:
			if !ok {
				return resInfo{status: http.StatusOK}
			}
			io.WriteString(w, "data: ")
			w.Write(data)
			io.WriteString(w, "\n\n")
			if err := rc.Flush(); err != nil {
				return resInfo{status: http.StatusOK} // client went away
			}
		case <-tick.C:
			io.WriteString(w, ": ping\n\n") // SSE comment = keep-alive
			if err := rc.Flush(); err != nil {
				return resInfo{status: http.StatusOK}
			}
		case <-ctx.r.Context().Done():
			return resInfo{status: http.StatusOK}
		}
	}
}
