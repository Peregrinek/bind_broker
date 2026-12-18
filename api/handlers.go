package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"bind_broker/bindexec"
	"bind_broker/registry"
)

// ---------------------------------------------------------------------------
// helpers

func decode(ctx *hctx, v any) *apiError {
	if len(ctx.body) == 0 {
		return ae(http.StatusBadRequest, "bad_request", "request body must not be empty")
	}
	dec := json.NewDecoder(strings.NewReader(string(ctx.body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ae(http.StatusBadRequest, "bad_request", "invalid JSON: "+err.Error())
	}
	return nil
}

func ok(ctx *hctx, status int, v any) resInfo {
	writeJSON(ctx.w, status, ctx.rid, v)
	return resInfo{status: status}
}

func fail(ctx *hctx, e *apiError) resInfo {
	writeErrAE(ctx.w, ctx.rid, e)
	return resInfo{status: e.status, code: e.code, tail: e.tail}
}

func failTail(ctx *hctx, status int, code, msg, tail string) resInfo {
	writeErrAE(ctx.w, ctx.rid, &apiError{status: status, code: code, msg: msg, tail: tail})
	return resInfo{status: status, code: code, tail: tail}
}

func (s *Server) updateRegistrySerial(zone string, serial uint64) {
	z, found := s.reg.Get(zone)
	if !found {
		z = registry.Zone{Name: zone}
	}
	z.LastSerial = serial
	s.reg.Add(z)
}

// mutateZone is the transactional pipeline of DESIGN §3.3/§5.3:
// parse -> in-memory ops -> bump serial -> atomic write -> reload -> verify
// served serial; any failure rolls the file back and reloads again.
func (s *Server) mutateZone(zone string, mutate func(*bindexec.ZoneFile) (bool, error)) (bool, uint64, string, *apiError) {
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	if !s.reg.IsManaged(zone) {
		return false, 0, "", ae(http.StatusForbidden, "not_managed",
			fmt.Sprintf("zone %q is not managed by this broker", zone))
	}
	signed := false
	if z, found := s.reg.Get(zone); found {
		signed = z.DNSSEC
	}
	cfg := s.Cfg()
	path := cfg.ZoneFilePath(zone)
	zf, err := bindexec.ReadZoneModel(path, zone)
	if err != nil {
		return false, 0, "", ae(http.StatusInternalServerError, "internal_error",
			"zone file unreadable: "+err.Error())
	}
	changed, err := mutate(zf)
	if err != nil {
		return false, 0, "", ae(http.StatusBadRequest, "invalid_record", err.Error())
	}
	if !changed {
		return false, zf.SOA.Serial, "", nil
	}
	// the mutated zone must still be loadable by named (NS/glue rules, §5.2);
	// refuse BEFORE writing anything to disk
	if err := bindexec.CheckLoadable(zf); err != nil {
		return false, 0, "", ae(http.StatusBadRequest, "invalid_zone", err.Error())
	}
	serial := bindexec.NextSerial(s.serialFloor(zone, zf.SOA.Serial), time.Now())
	zf.SOA.Serial = serial
	rendered := bindexec.Render(zf)
	if err := s.precheckZoneFile(zone, rendered); err != nil {
		return false, 0, bindexec.Tail(err.Error()), ae(http.StatusBadRequest, "invalid_zone",
			"named-checkzone rejected the rendered zone: "+err.Error())
	}
	if err := bindexec.WriteZoneFile(path, rendered); err != nil {
		return false, 0, "", ae(http.StatusInternalServerError, "write_failed", err.Error())
	}
	out, err := s.rndc.Reload(zone)
	if err != nil {
		tail := bindexec.Tail(out)
		s.rollback(path, zone, 0)
		return false, 0, tail, &apiError{status: http.StatusBadGateway, code: "rndc_failed",
			msg: "reload failed, previous generation restored", tail: tail}
	}
	if err := s.waitSerial(zone, uint32(serial), signed); err != nil {
		// named may coalesce back-to-back reloads for the same zone (observed
		// on 9.20 when two reloads land in the same second, e.g. right after
		// adopt): retry once before rolling back
		if _, err2 := s.rndc.Reload(zone); err2 == nil {
			err = s.waitSerial(zone, uint32(serial), signed)
		}
		if err != nil {
			// diagnose BEFORE rolling back: zonestatus still shows the failed
			// generation's raw/signed serials
			hint := s.signerStallHint(zone)
			s.rollback(path, zone, serial)
			msg := err.Error() + "; previous generation restored"
			if hint != "" {
				msg += "; " + hint
			}
			return false, 0, "", &apiError{status: http.StatusBadGateway, code: "drift_after_reload",
				msg: msg}
		}
	}
	s.updateRegistrySerial(zone, serial)
	return true, serial, "", nil
}

// waitSerial verifies the served serial after a reload. Inline-signed zones
// get ">=" semantics: named maintains the signed-version serial ahead of the
// unsigned file serial (DESIGN §5.5).
// dnssecSettleTimeout bounds how long we wait for named to bring up or tear
// down inline signing. First-time key generation + signing + a full reload on a
// cold host measurably exceeds the few seconds an unsigned change takes (5s was
// too tight and caused false 502s in production), so give it room.
const dnssecSettleTimeout = 30 * time.Second

func (s *Server) waitSerial(zone string, serial uint32, signed bool) error {
	if signed {
		// signed zones need longer: named must generate keys and sign before the
		// served serial settles (see dnssecSettleTimeout).
		return s.res.WaitForSerialAtLeast(zone, serial, dnssecSettleTimeout)
	}
	return s.res.WaitForSerial(zone, serial, 5*time.Second)
}

// signerStallHint diagnoses the most common drift cause on inline-signed
// zones: named loaded the new raw version but the signer never produced a
// matching signed version (served serial stays on the old signed lineage —
// stale .signed/.signed.jnl state after an incident). Without this hint the
// failure is indistinguishable from a generic reload problem; with it the
// operator knows the one-call reset (toggle dnssec off/on).
func (s *Server) signerStallHint(zone string) string {
	st, err := s.rndc.ZoneStatus(zone)
	if err != nil {
		return ""
	}
	raw, rawOK := zonestatusSerial(st, "serial:")
	signed, signedOK := zonestatusSerial(st, "signed serial:")
	if !rawOK || !signedOK || signed >= raw {
		return "" // not the stalled-signer shape; leave the generic error as-is
	}
	return fmt.Sprintf("named loaded raw serial %d but still serves signed serial %d: "+
		"the inline signer appears stalled; reset it with POST dnssec {\"enabled\":false} "+
		"then {\"enabled\":true} on this zone", raw, signed)
}

// zonestatusSerial extracts a "<field> <N>" line from rndc zonestatus output.
func zonestatusSerial(out, field string) (uint64, bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, field) {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

// precheckZoneFile optionally validates a rendered master file with
// named-checkzone BEFORE it touches disk (validation.named_checkzone,
// default off). Missing binary = warn + skip, never block the write path.
func (s *Server) precheckZoneFile(zone string, data []byte) error {
	cfg := s.Cfg()
	if !cfg.Validation.NamedCheckzone {
		return nil
	}
	bin := bindexec.FindNamedCheckzone(cfg.Rndc.Path)
	if bin == "" {
		s.log.Warn("validation.named_checkzone enabled but named-checkzone not found; skipping",
			"zone", zone, "rndc_path", cfg.Rndc.Path)
		return nil
	}
	return bindexec.CheckZoneFile(bin, zone, data)
}

// serialFloor returns the SOA serial a new generation must be derived from:
// the file serial, or the serial named currently SERVES when that is ahead.
// Inline-signed zones maintain their signed serial independently and it can
// run ahead of the file (DESIGN §5.5); a "new" file whose serial is not newer
// than the served one is ignored as stale on reload and never re-signed —
// every subsequent update then silently fails to reach clients (observed in
// production: served frozen while the broker reported changed:true because the
// stale served serial still satisfied the >= check).
func (s *Server) serialFloor(zone string, fileSerial uint64) uint64 {
	served, err := s.res.QuerySOASerial(zone)
	if err != nil || uint64(served) <= fileSerial {
		return fileSerial
	}
	s.log.Warn("served serial ahead of file serial; raising the next serial floor",
		"zone", zone, "file_serial", fileSerial, "served_serial", served)
	return uint64(served)
}

// rollback restores the previous generation. aboveSerial is the serial named
// may already hold in memory (the failed generation): the restored file must
// stay NEWER than that, otherwise named skips the rollback reload as stale
// and disk/memory diverge (observed in production). aboveSerial == 0 means
// named never loaded the failed generation — restore as-is.
func (s *Server) rollback(path, zone string, aboveSerial uint64) {
	if err := bindexec.RollbackZoneFile(path); err != nil {
		s.log.Error("rollback failed", "zone", zone, "error", err)
		return
	}
	if aboveSerial > 0 {
		if zf, err := bindexec.ReadZoneModel(path, zone); err != nil {
			s.log.Error("rollback re-read failed", "zone", zone, "error", err)
		} else if zf.SOA.Serial <= aboveSerial {
			zf.SOA.Serial = bindexec.NextSerial(aboveSerial, time.Now())
			if err := bindexec.WriteZoneFile(path, bindexec.Render(zf)); err != nil {
				s.log.Error("rollback serial bump failed", "zone", zone, "error", err)
			}
		}
	}
	if _, err := s.rndc.Reload(zone); err != nil {
		s.log.Error("reload after rollback failed", "zone", zone, "error", err)
	}
}

// ---------------------------------------------------------------------------
// GET /rzovr/v1/status

func (s *Server) hStatus(ctx *hctx) resInfo {
	resp := map[string]any{
		"broker_version": s.version,
		"uptime_s":       int64(time.Since(s.started).Seconds()),
	}
	statusOut, err := s.rndc.Status()
	if err != nil {
		resp["named_reachable"] = false
		resp["degraded"] = true
	} else {
		resp["named_reachable"] = true
		resp["degraded"] = false
		resp["named_version"] = bindexec.NamedVersion(statusOut)
		resp["rndc_status_tail"] = bindexec.Tail(statusOut)
	}
	zones := s.reg.List()
	resp["zones_managed"] = len(zones)
	signed := 0
	var drift []string
	for _, z := range zones {
		if z.DNSSEC {
			signed++
		}
		served, err := s.res.QuerySOASerial(z.Name)
		if err == nil {
			if z.DNSSEC {
				if uint64(served) < z.LastSerial {
					drift = append(drift, z.Name)
				}
			} else if uint64(served) != z.LastSerial {
				drift = append(drift, z.Name)
			}
		}
	}
	resp["zones_signed"] = signed
	resp["drift"] = drift
	return ok(ctx, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// zones collection

func (s *Server) hZonesList(ctx *hctx) resInfo {
	out := make([]map[string]any, 0)
	for _, z := range s.reg.List() {
		entry := map[string]any{
			"name":       z.Name,
			"managed":    true,
			"dnssec":     z.DNSSEC,
			"created_at": z.CreatedAt,
			"serial":     z.LastSerial,
		}
		served, err := s.res.QuerySOASerial(z.Name)
		switch {
		case err != nil:
			entry["status"] = "not_served"
		case uint64(served) == z.LastSerial, z.DNSSEC && uint64(served) >= z.LastSerial:
			entry["status"] = "ok"
			entry["served_serial"] = served
		default:
			entry["status"] = "drift"
			entry["served_serial"] = served
		}
		out = append(out, entry)
	}
	return ok(ctx, http.StatusOK, map[string]any{"zones": out})
}

type createZoneBody struct {
	Name       string            `json:"name"`
	SOA        *bindexec.SOA     `json:"soa"`
	NS         []string          `json:"ns"`
	DefaultTTL uint32            `json:"default_ttl"`
	DNSSEC     bool              `json:"dnssec"`
	Records    []bindexec.Record `json:"records"`
}

func (s *Server) hZoneCreate(ctx *hctx) resInfo {
	var body createZoneBody
	if e := decode(ctx, &body); e != nil {
		return fail(ctx, e)
	}
	zone := bindexec.NormalizeZone(strings.TrimSpace(body.Name))
	if err := bindexec.ValidateZoneName(zone); err != nil {
		return fail(ctx, ae(http.StatusBadRequest, "invalid_zone", err.Error()))
	}
	if !ctx.tok.AllowsZone(zone) {
		return fail(ctx, ae(http.StatusForbidden, "forbidden_zone", "zone is not in token scope"))
	}
	cfg := s.Cfg()
	if err := bindexec.CheckZoneGuard(zone, cfg.ZoneGuard.AllowedSuffixes); err != nil {
		return fail(ctx, ae(http.StatusBadRequest, "invalid_zone", err.Error()))
	}
	if body.SOA != nil {
		for _, n := range []string{body.SOA.Mname, body.SOA.Rname} {
			if n != "" {
				if err := bindexec.ValidateDomainName(n); err != nil {
					return fail(ctx, ae(http.StatusBadRequest, "invalid_zone", "soa: "+err.Error()))
				}
			}
		}
	}

	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	if s.reg.IsManaged(zone) {
		return fail(ctx, ae(http.StatusConflict, "zone_exists", fmt.Sprintf("zone %q is already managed", zone)))
	}
	if _, err := s.rndc.ShowZone(zone); err == nil {
		return fail(ctx, ae(http.StatusConflict, "zone_exists", fmt.Sprintf("zone %q already exists in named", zone)))
	}
	path := cfg.ZoneFilePath(zone)
	if _, err := os.Stat(path); err == nil {
		return fail(ctx, ae(http.StatusConflict, "zone_exists", "master file already exists on disk"))
	}

	serial := bindexec.NextSerial(0, time.Now())
	zf := bindexec.NewZoneFile(zone, body.SOA, body.NS, body.DefaultTTL, serial)
	if len(body.Records) > 0 {
		ops := make([]bindexec.Op, 0, len(body.Records))
		for _, r := range body.Records {
			ops = append(ops, bindexec.Op{Action: "add", Name: r.Name, Type: r.Type,
				TTL: r.TTL, Rdata: r.Rdata, Priority: r.Priority})
		}
		if _, err := bindexec.ApplyOps(zf, ops); err != nil {
			return fail(ctx, ae(http.StatusBadRequest, "invalid_record", err.Error()))
		}
	}
	if err := bindexec.CheckLoadable(zf); err != nil {
		return fail(ctx, ae(http.StatusBadRequest, "invalid_zone", err.Error()))
	}
	// addzone requires the master file to exist first (DESIGN §0.1)
	rendered := bindexec.Render(zf)
	if err := s.precheckZoneFile(zone, rendered); err != nil {
		return fail(ctx, ae(http.StatusBadRequest, "invalid_zone",
			"named-checkzone rejected the rendered zone: "+err.Error()))
	}
	if err := bindexec.WriteZoneFile(path, rendered); err != nil {
		return fail(ctx, ae(http.StatusInternalServerError, "write_failed", err.Error()))
	}
	policy := ""
	if body.DNSSEC {
		policy = cfg.DNSSEC.Policy
	}
	stanza := bindexec.BuildStanza(zone, path, cfg.MgmtCIDR, cfg.DnsHost(), policy, body.DNSSEC)
	out, err := s.rndc.AddZone(stanza)
	if err != nil {
		os.Remove(path)
		return failTail(ctx, http.StatusBadGateway, "rndc_failed", "addzone failed: "+err.Error(), bindexec.Tail(out))
	}
	if err := s.waitSerial(zone, uint32(serial), body.DNSSEC); err != nil {
		// zone did not come up: best-effort cleanup
		s.rndc.DelZone(zone)
		os.Remove(path)
		return fail(ctx, ae(http.StatusBadGateway, "zone_load_failed", err.Error()))
	}
	if body.DNSSEC {
		// waitSerial only proves the serial is served — an unsigned zone can
		// satisfy it too. Confirm named actually flipped the zone secure, else
		// the inline-signing artifacts could not be written (on Ubuntu named is
		// AppArmor-confined to read-only under /etc; use a zones_dir under
		// /var/lib/bind). Fail loudly instead of reporting a false success.
		if _, done := s.waitZoneStatus(zone, func(st string) bool {
			return bindexec.ZoneStatusSecure(st)
		}, dnssecSettleTimeout); !done {
			s.rndc.DelZone(zone)
			os.Remove(path)
			return fail(ctx, ae(http.StatusBadGateway, "zone_load_failed",
				"zone did not become secure after addzone (inline-signing inactive); "+
					"check that named can write zones_dir — Ubuntu AppArmor makes /etc/bind read-only for named, use /var/lib/bind/zones"))
		}
	}
	s.reg.Add(registry.Zone{Name: zone, LastSerial: serial, DNSSEC: body.DNSSEC})
	writeJSON(ctx.w, http.StatusCreated, ctx.rid, map[string]any{
		"zone": zone, "created": true, "serial": serial, "dnssec": body.DNSSEC,
	})
	return resInfo{status: http.StatusCreated, changed: true}
}

// ---------------------------------------------------------------------------
// single zone

func (s *Server) hZoneGet(ctx *hctx) resInfo {
	zone := ctx.zone
	resp := map[string]any{"name": zone}
	if z, managed := s.reg.Get(zone); managed {
		resp["managed"] = true
		resp["dnssec"] = z.DNSSEC
		resp["created_at"] = z.CreatedAt
		resp["serial"] = z.LastSerial
		cfg := s.Cfg()
		path := cfg.ZoneFilePath(zone)
		if mt, sha, err := bindexec.FileMeta(path); err == nil {
			resp["file_mtime"] = mt.UTC().Format(time.RFC3339)
			resp["file_sha256"] = sha
		}
		if st, err := s.rndc.ZoneStatus(zone); err == nil {
			resp["zonestatus"] = bindexec.Tail(st)
		}
	} else {
		out, err := s.rndc.ShowZone(zone)
		if err != nil {
			return fail(ctx, ae(http.StatusNotFound, "zone_not_found",
				fmt.Sprintf("zone %q is not served by this named", zone)))
		}
		resp["managed"] = false
		resp["dnssec"] = bindexec.StanzaHasDNSSEC(out)
	}
	if served, err := s.res.QuerySOASerial(zone); err == nil {
		resp["served_serial"] = served
	}
	return ok(ctx, http.StatusOK, resp)
}

func (s *Server) hZoneDelete(ctx *hctx) resInfo {
	zone := ctx.zone
	keepFile := ParseKeepFile(ctx.r)
	cfg := s.Cfg()
	path := cfg.ZoneFilePath(zone)
	managed := s.reg.IsManaged(zone)
	_, statErr := os.Stat(path)
	leftover := statErr == nil
	// Refuse only when there is nothing of ours to remove. A prior
	// `?keep_file=true` delete keeps the master file but drops the registry
	// entry; without this branch the zone could neither be re-created (409 file
	// exists) nor deleted (403 not_managed). A follow-up DELETE must purge the
	// leftover file (idempotent, DESIGN §3.2).
	if !managed && !leftover {
		return fail(ctx, ae(http.StatusForbidden, "not_managed",
			fmt.Sprintf("zone %q is not managed by this broker", zone)))
	}
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	out, err := s.rndc.DelZone(zone)
	if err != nil {
		low := strings.ToLower(out + " " + err.Error())
		alreadyGone := strings.Contains(low, "not found") || strings.Contains(low, "no matching zone")
		// A managed zone hitting a hard rndc error is fatal (502). For an
		// unmanaged leftover-file cleanup, named is not expected to serve the
		// zone, so any delzone outcome is best-effort and we still purge files.
		if !alreadyGone && managed {
			return failTail(ctx, http.StatusBadGateway, "rndc_failed", "delzone failed: "+err.Error(), bindexec.Tail(out))
		}
		// already gone from named — still purge files + registry (idempotent delete)
	}
	if err := bindexec.RemoveZoneFiles(path, keepFile); err != nil {
		s.log.Error("remove zone files failed", "zone", zone, "error", err)
	}
	s.reg.Remove(zone)
	writeJSON(ctx.w, http.StatusOK, ctx.rid, map[string]any{"zone": zone, "deleted": true, "keep_file": keepFile})
	return resInfo{status: http.StatusOK, changed: true}
}

func (s *Server) hZoneReload(ctx *hctx) resInfo {
	zone := ctx.zone
	if !s.reg.IsManaged(zone) {
		return fail(ctx, ae(http.StatusForbidden, "not_managed",
			fmt.Sprintf("zone %q is not managed by this broker", zone)))
	}
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	cfg := s.Cfg()
	zf, err := bindexec.ReadZoneModel(cfg.ZoneFilePath(zone), zone)
	if err != nil {
		return fail(ctx, ae(http.StatusInternalServerError, "internal_error", err.Error()))
	}
	out, err := s.rndc.Reload(zone)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "rndc_failed", "reload failed: "+err.Error(), bindexec.Tail(out))
	}
	zreg, _ := s.reg.Get(zone)
	if err := s.waitSerial(zone, uint32(zf.SOA.Serial), zreg.DNSSEC); err != nil {
		if _, err2 := s.rndc.Reload(zone); err2 == nil {
			err = s.waitSerial(zone, uint32(zf.SOA.Serial), zreg.DNSSEC)
		}
		if err != nil {
			return fail(ctx, ae(http.StatusBadGateway, "drift_after_reload", err.Error()))
		}
	}
	writeJSON(ctx.w, http.StatusOK, ctx.rid, map[string]any{"zone": zone, "reloaded": true, "serial": zf.SOA.Serial})
	return resInfo{status: http.StatusOK}
}

// ---------------------------------------------------------------------------
// records

func (s *Server) hRecordsGet(ctx *hctx) resInfo {
	zone := ctx.zone
	signed := ctx.r.URL.Query().Get("signed") == "true"
	// A zone that is neither managed nor served by named is "not found" (404),
	// not an AXFR failure (502) — mirrors hZoneGet/hDNSSECGet. Foreign zones
	// (served by named but unmanaged) stay readable via AXFR (§5.4).
	if !s.reg.IsManaged(zone) {
		if _, err := s.rndc.ShowZone(zone); err != nil {
			return fail(ctx, ae(http.StatusNotFound, "zone_not_found",
				fmt.Sprintf("zone %q is not served by this named", zone)))
		}
	}
	dump, err := s.res.AXFR(zone, signed)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "axfr_failed", err.Error(), "")
	}
	recs := make([]bindexec.Record, 0, len(dump.Model.Records)+len(dump.DNSSecRRs))
	for _, r := range dump.Model.Records {
		r.Name = bindexec.AbsoluteName(r.Name, zone)
		recs = append(recs, r)
	}
	for _, r := range dump.DNSSecRRs {
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		if recs[i].Type != recs[j].Type {
			return recs[i].Type < recs[j].Type
		}
		return recs[i].Rdata < recs[j].Rdata
	})
	return ok(ctx, http.StatusOK, map[string]any{
		"zone":        zone,
		"soa_serial":  dump.Model.SOA.Serial,
		"signed_view": signed,
		"records":     recs,
	})
}

type applyBody struct {
	Ops []bindexec.Op `json:"ops"`
}

func (s *Server) hRecordsApply(ctx *hctx) resInfo {
	var body applyBody
	if e := decode(ctx, &body); e != nil {
		return fail(ctx, e)
	}
	if len(body.Ops) == 0 {
		return fail(ctx, ae(http.StatusBadRequest, "bad_request", "ops must not be empty"))
	}
	zone := ctx.zone
	changed, serial, tail, e := s.mutateZone(zone, func(zf *bindexec.ZoneFile) (bool, error) {
		return bindexec.ApplyOps(zf, body.Ops)
	})
	if e != nil {
		return failTail(ctx, e.status, e.code, e.msg, tail)
	}
	writeJSON(ctx.w, http.StatusOK, ctx.rid, map[string]any{"zone": zone, "changed": changed, "serial": serial})
	return resInfo{status: http.StatusOK, changed: changed}
}

type putRecordsBody struct {
	Records []bindexec.Record `json:"records"`
}

func (s *Server) hRecordsPut(ctx *hctx) resInfo {
	var body putRecordsBody
	if e := decode(ctx, &body); e != nil {
		return fail(ctx, e)
	}
	zone := ctx.zone
	changed, serial, tail, e := s.mutateZone(zone, func(zf *bindexec.ZoneFile) (bool, error) {
		return bindexec.ApplyDesired(zf, body.Records)
	})
	if e != nil {
		return failTail(ctx, e.status, e.code, e.msg, tail)
	}
	writeJSON(ctx.w, http.StatusOK, ctx.rid, map[string]any{"zone": zone, "changed": changed, "serial": serial})
	return resInfo{status: http.StatusOK, changed: changed}
}

// ---------------------------------------------------------------------------
// adopt

func (s *Server) hZoneAdopt(ctx *hctx) resInfo {
	zone := ctx.zone
	if s.reg.IsManaged(zone) {
		return fail(ctx, ae(http.StatusConflict, "zone_exists", fmt.Sprintf("zone %q is already managed", zone)))
	}
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	dump, err := s.res.AXFR(zone, false)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "axfr_failed", err.Error(), "")
	}
	cfg := s.Cfg()
	path := cfg.ZoneFilePath(zone)
	if _, err := os.Stat(path); err == nil {
		return fail(ctx, ae(http.StatusConflict, "zone_exists", "master file already exists on disk"))
	}
	zf := dump.Model
	zf.Origin = zone
	adoptRendered := bindexec.Render(zf)
	if err := s.precheckZoneFile(zone, adoptRendered); err != nil {
		return fail(ctx, ae(http.StatusBadRequest, "invalid_zone",
			"named-checkzone rejected the adopted zone content: "+err.Error()))
	}
	if err := bindexec.WriteZoneFile(path, adoptRendered); err != nil {
		return fail(ctx, ae(http.StatusInternalServerError, "write_failed", err.Error()))
	}

	dnssec := false
	showOut, showErr := s.rndc.ShowZone(zone)
	if showErr == nil {
		dnssec = bindexec.StanzaHasDNSSEC(showOut)
		if cur := bindexec.StanzaFile(showOut); cur != "" && cur != path {
			// point named at our copy of the file. modzone alone only updates
			// the config text: the live zone keeps reading the OLD file until a
			// FULL rndc reload (BIND 9.20 measured; zone-scoped reload reports
			// "up-to-date" against the old path and skips).
			policy := ""
			if dnssec {
				policy = cfg.DNSSEC.Policy
			}
			stanza := bindexec.BuildStanza(zone, path, cfg.MgmtCIDR, cfg.DnsHost(), policy, dnssec)
			out, err := s.rndc.ModZone(stanza)
			if err != nil {
				os.Remove(path)
				if isUnsupported(err.Error()) || isUnsupported(out) {
					return failTail(ctx, http.StatusNotImplemented, "unsupported_verb",
						"named does not support modzone; cannot migrate this zone's master file", bindexec.Tail(out))
				}
				return failTail(ctx, http.StatusBadGateway, "rndc_failed", "modzone failed: "+err.Error(), bindexec.Tail(out))
			}
			if _, err := s.rndc.ReloadAll(); err != nil {
				s.revertStanza(showOut)
				os.Remove(path)
				return failTail(ctx, http.StatusBadGateway, "rndc_failed",
					"full reload after modzone failed: "+err.Error(), bindexec.Tail(out))
			}
			if _, done := s.waitZoneStatus(zone, func(st string) bool {
				return bindexec.ZoneStatusFile(st) == path
			}, 5*time.Second); !done {
				s.revertStanza(showOut)
				os.Remove(path)
				return fail(ctx, ae(http.StatusBadGateway, "zone_load_failed",
					"named did not switch to the adopted master file"))
			}
		}
	} else {
		// zone unknown to named: bring it up under management
		stanza := bindexec.BuildStanza(zone, path, cfg.MgmtCIDR, cfg.DnsHost(), "", false)
		out, err := s.rndc.AddZone(stanza)
		if err != nil {
			os.Remove(path)
			return failTail(ctx, http.StatusBadGateway, "rndc_failed", "addzone failed: "+err.Error(), bindexec.Tail(out))
		}
		if err := s.res.WaitForSerial(zone, uint32(zf.SOA.Serial), 5*time.Second); err != nil {
			s.rndc.DelZone(zone)
			os.Remove(path)
			return fail(ctx, ae(http.StatusBadGateway, "zone_load_failed", err.Error()))
		}
	}
	s.reg.Add(registry.Zone{Name: zone, LastSerial: zf.SOA.Serial, DNSSEC: dnssec})
	writeJSON(ctx.w, http.StatusOK, ctx.rid, map[string]any{"zone": zone, "adopted": true, "serial": zf.SOA.Serial, "dnssec": dnssec})
	return resInfo{status: http.StatusOK, changed: true}
}

func isUnsupported(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "unrecognized") || strings.Contains(l, "not implemented") ||
		strings.Contains(l, "unknown command")
}

// waitZoneStatus polls `rndc zonestatus` until want(out) holds or timeout.
func (s *Server) waitZoneStatus(zone string, want func(string) bool, timeout time.Duration) (string, bool) {
	deadline := time.Now().Add(timeout)
	var out string
	for time.Now().Before(deadline) {
		var err error
		out, err = s.rndc.ZoneStatus(zone)
		if err == nil && want(out) {
			return out, true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return out, false
}

// revertStanza restores the previous zone config after a failed migration
// (best effort): `rndc showzone` output is itself a valid zone clause.
func (s *Server) revertStanza(showOut string) {
	stanza := strings.TrimSpace(showOut)
	if stanza == "" {
		return
	}
	if _, err := s.rndc.ModZone(stanza); err == nil {
		s.rndc.ReloadAll()
	}
}

// ---------------------------------------------------------------------------
// dnssec

var (
	policyRe = regexp.MustCompile(`(?i)dnssec-policy\s+"?([A-Za-z0-9_.-]+)"?`)
	// `rndc dnssec -status` format (9.20): "key: 33542 (ECDSAP256SHA256), CSK"
	keyRe = regexp.MustCompile(`(?im)^key:\s*(\d+)\s*\(([^)]+)\),\s*(\w+)`)
)

// delegationRecords extracts the DNSSEC delegation records (DS/CDS/CDNSKEY/
// DNSKEY) from a signed AXFR for the /dnssec responses.
func delegationRecords(dump *bindexec.AXFRResult) []map[string]any {
	recs := []map[string]any{}
	for _, r := range dump.DNSSecRRs {
		switch r.Type {
		case "DS", "CDS", "CDNSKEY", "DNSKEY":
			recs = append(recs, map[string]any{"name": r.Name, "type": r.Type, "ttl": r.TTL, "rdata": r.Rdata})
		}
	}
	return recs
}

// attachDelegation best-effort adds the parent-delegation material (ds +
// delegation_records + signed_serial) to resp from a signed AXFR. named may lag
// a moment after enabling, so a missing/empty ds is not fatal: the controller
// re-GETs /dnssec once signing settles.
func (s *Server) attachDelegation(zone string, resp map[string]any) {
	if dump, err := s.res.AXFR(zone, true); err == nil {
		resp["delegation_records"] = delegationRecords(dump)
		resp["ds"] = bindexec.DelegationDS(dump.DNSSecRRs)
		resp["signed_serial"] = dump.Model.SOA.Serial
	}
}

func (s *Server) hDNSSECGet(ctx *hctx) resInfo {
	zone := ctx.zone
	showOut, err := s.rndc.ShowZone(zone)
	if err != nil && !s.reg.IsManaged(zone) {
		return fail(ctx, ae(http.StatusNotFound, "zone_not_found",
			fmt.Sprintf("zone %q is not served by this named", zone)))
	}
	enabled := bindexec.StanzaHasDNSSEC(showOut)
	resp := map[string]any{"zone": zone, "enabled": enabled}
	if !enabled {
		return ok(ctx, http.StatusOK, resp)
	}
	if m := policyRe.FindStringSubmatch(showOut); m != nil {
		resp["policy"] = m[1]
	}
	if st, err := s.rndc.DNSSECStatus(zone); err == nil {
		keys := []map[string]string{}
		for _, m := range keyRe.FindAllStringSubmatch(st, -1) {
			keys = append(keys, map[string]string{
				"keytag": m[1], "algorithm": m[2], "role": strings.ToUpper(m[3]),
			})
		}
		resp["keys"] = keys
		resp["dnssec_status"] = bindexec.Tail(st)
	}
	s.attachDelegation(zone, resp)
	if served, err := s.res.QuerySOASerial(zone); err == nil {
		resp["served_serial"] = served
	}
	return ok(ctx, http.StatusOK, resp)
}

type dnssecSetBody struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) hDNSSECSet(ctx *hctx) resInfo {
	var body dnssecSetBody
	if e := decode(ctx, &body); e != nil {
		return fail(ctx, e)
	}
	zone := ctx.zone
	z, managed := s.reg.Get(zone)
	if !managed {
		return fail(ctx, ae(http.StatusForbidden, "not_managed",
			fmt.Sprintf("zone %q is not managed by this broker", zone)))
	}
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	showOut, err := s.rndc.ShowZone(zone)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "rndc_failed", "showzone failed: "+err.Error(), bindexec.Tail(showOut))
	}
	current := bindexec.StanzaHasDNSSEC(showOut)
	if current == body.Enabled {
		if z.DNSSEC != current {
			// named's runtime state disagrees with the registry (a failed
			// toggle elsewhere or manual rndc work); heal the registry so
			// serial verification picks the right semantics.
			s.log.Warn("registry dnssec flag out of sync with named; healing",
				"zone", zone, "registry", z.DNSSEC, "named", current)
			z.DNSSEC = current
			s.reg.Add(z)
		}
		resp := map[string]any{"zone": zone, "enabled": current, "changed": false}
		if body.Enabled {
			s.attachDelegation(zone, resp)
		}
		writeJSON(ctx.w, http.StatusOK, ctx.rid, resp)
		return resInfo{status: http.StatusOK}
	}
	cfg := s.Cfg()
	policy := ""
	if body.Enabled {
		policy = cfg.DNSSEC.Policy
	}
	stanza := bindexec.BuildStanza(zone, cfg.ZoneFilePath(zone), cfg.MgmtCIDR, cfg.DnsHost(), policy, body.Enabled)
	out, err := s.rndc.ModZone(stanza)
	if err != nil {
		if isUnsupported(err.Error()) || isUnsupported(out) {
			return failTail(ctx, http.StatusNotImplemented, "unsupported_verb",
				"named does not support modzone; cannot toggle DNSSEC in place", bindexec.Tail(out))
		}
		return failTail(ctx, http.StatusBadGateway, "rndc_failed", "modzone failed: "+err.Error(), bindexec.Tail(out))
	}
	// modzone only updates config text; a FULL reload makes it live (9.20 measured)
	if _, err := s.rndc.ReloadAll(); err != nil {
		s.revertStanza(showOut)
		return failTail(ctx, http.StatusBadGateway, "rndc_failed",
			"full reload after modzone failed: "+err.Error(), bindexec.Tail(out))
	}
	// runtime-level verification: the secure flag flips right after the reload
	if _, done := s.waitZoneStatus(zone, func(st string) bool {
		return bindexec.ZoneStatusSecure(st) == body.Enabled
	}, dnssecSettleTimeout); !done {
		s.revertStanza(showOut)
		return fail(ctx, ae(http.StatusBadGateway, "rndc_failed",
			"DNSSEC toggle did not take effect after full reload"))
	}
	z.DNSSEC = body.Enabled
	s.reg.Add(z)
	resp := map[string]any{"zone": zone, "enabled": body.Enabled, "changed": true}
	if body.Enabled {
		// Surface the DS the controller must publish at the parent.
		s.attachDelegation(zone, resp)
	}
	writeJSON(ctx.w, http.StatusOK, ctx.rid, resp)
	return resInfo{status: http.StatusOK, changed: true}
}

type dnssecCheckDSBody struct {
	State string `json:"state"` // "published" (default) | "withdrawn"
}

// hDNSSECCheckDS verifies the DS the parent actually publishes for a signed
// zone and, only if it matches the zone's own DS, tells named via
// `rndc dnssec -checkds <state>`. This closes the loop after the controller
// publishes the DS at the parent, without trusting an unverified claim.
func (s *Server) hDNSSECCheckDS(ctx *hctx) resInfo {
	zone := ctx.zone
	z, managed := s.reg.Get(zone)
	if !managed {
		return fail(ctx, ae(http.StatusForbidden, "not_managed",
			fmt.Sprintf("zone %q is not managed by this broker", zone)))
	}
	state := "published"
	if len(ctx.body) > 0 {
		var body dnssecCheckDSBody
		if e := decode(ctx, &body); e != nil {
			return fail(ctx, e)
		}
		if body.State != "" {
			state = body.State
		}
	}
	if state != "published" && state != "withdrawn" {
		return fail(ctx, ae(http.StatusBadRequest, "bad_request", "state must be 'published' or 'withdrawn'"))
	}
	if !z.DNSSEC {
		return fail(ctx, ae(http.StatusConflict, "dnssec_not_enabled",
			"zone is not signed; enable DNSSEC before checking the DS"))
	}
	mu := s.lockZone(zone)
	mu.Lock()
	defer mu.Unlock()

	dump, err := s.res.AXFR(zone, true)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "axfr_failed", err.Error(), "")
	}
	expected := bindexec.DelegationDS(dump.DNSSecRRs)
	cfg := s.Cfg()
	resolver, err := bindexec.ResolveResolverAddr(cfg.Resolver)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "ds_lookup_failed", "resolver: "+err.Error(), "")
	}
	observed, err := bindexec.QueryParentDS(zone, resolver, time.Duration(cfg.Rndc.TimeoutS)*time.Second)
	if err != nil {
		return failTail(ctx, http.StatusBadGateway, "ds_lookup_failed", err.Error(), "")
	}
	matched := dsMatches(expected, observed)
	resp := map[string]any{
		"zone": zone, "state": state, "matched": matched, "published": false,
		"resolver": resolver, "expected_ds": expected, "observed_ds": observed,
	}
	if matched {
		out, err := s.rndc.CheckDS(zone, state)
		if err != nil {
			return failTail(ctx, http.StatusBadGateway, "rndc_failed",
				"rndc dnssec -checkds failed: "+err.Error(), bindexec.Tail(out))
		}
		resp["published"] = state == "published"
		resp["checkds"] = bindexec.Tail(out)
	}
	writeJSON(ctx.w, http.StatusOK, ctx.rid, resp)
	return resInfo{status: http.StatusOK, changed: matched}
}

// dsMatches reports whether every DS the broker expects is present in the set
// the parent publishes (the parent may carry extra digest types; we only require
// ours to be there).
func dsMatches(expected, observed []bindexec.DS) bool {
	if len(expected) == 0 {
		return false
	}
	for _, e := range expected {
		found := false
		for _, o := range observed {
			if e.KeyTag == o.KeyTag && e.Algorithm == o.Algorithm &&
				e.DigestType == o.DigestType && strings.EqualFold(e.Digest, o.Digest) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// helpers used by cmd (kept here to avoid import cycles)

// ParseKeepFile reads ?keep_file= as a boolean.
func ParseKeepFile(r *http.Request) bool {
	v, _ := strconv.ParseBool(r.URL.Query().Get("keep_file"))
	return v
}
