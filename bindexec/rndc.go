package bindexec

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// MaxRndcTail is the audit-safe truncation of rndc output (DESIGN: <= 4KB).
const MaxRndcTail = 4096

// Rndc wraps rndc execution with a hard timeout and output truncation.
type Rndc struct {
	Path    string
	Timeout time.Duration
}

// Run executes rndc with the given arguments. On failure the returned error
// carries the truncated combined output (the audit "rndc_tail").
func (r *Rndc) Run(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Path, args...)
	out, err := cmd.CombinedOutput()
	s := string(out)
	if ctx.Err() == context.DeadlineExceeded {
		return Tail(s), fmt.Errorf("rndc %s timed out after %s: %s",
			strings.Join(args, " "), r.Timeout, Tail(s))
	}
	if err != nil {
		return Tail(s), fmt.Errorf("rndc %s failed: %w: %s",
			strings.Join(args, " "), err, Tail(s))
	}
	return s, nil
}

// Tail truncates to the last MaxRndcTail bytes.
func Tail(s string) string {
	if len(s) <= MaxRndcTail {
		return strings.TrimRight(s, "\n")
	}
	return strings.TrimRight(s[len(s)-MaxRndcTail:], "\n")
}

func (r *Rndc) Status() (string, error)                  { return r.Run("status") }
func (r *Rndc) Reload(zone string) (string, error)       { return r.Run("reload", zone) }
func (r *Rndc) ReloadAll() (string, error)               { return r.Run("reload") }
func (r *Rndc) AddZone(stanza string) (string, error)    { return r.Run("addzone", stanza) }
func (r *Rndc) DelZone(zone string) (string, error)      { return r.Run("delzone", zone) }
func (r *Rndc) ModZone(stanza string) (string, error)    { return r.Run("modzone", stanza) }
func (r *Rndc) ShowZone(zone string) (string, error)     { return r.Run("showzone", zone) }
func (r *Rndc) ZoneStatus(zone string) (string, error)   { return r.Run("zonestatus", zone) }
func (r *Rndc) DNSSECStatus(zone string) (string, error) { return r.Run("dnssec", "-status", zone) }

// CheckDS marks the DS for the zone's current KSK/CSK as published (or
// withdrawn) in named's dnssec-policy state machine: `rndc dnssec -checkds
// <state> <zone>`. Requires the zone to have a dnssec-policy attached.
func (r *Rndc) CheckDS(zone, state string) (string, error) {
	return r.Run("dnssec", "-checkds", state, zone)
}

var (
	// rndc showzone prints the clause on ONE line: zone "x" { type master; file "..."; ... };
	fileRe    = regexp.MustCompile(`file\s+"([^"]+)"`)
	versionRe = regexp.MustCompile(`version:\s*([^\s]+(?:\s+[^\s]+)*)`)
	// rndc zonestatus prints runtime state, one field per line
	zsFileRe   = regexp.MustCompile(`(?m)^files?:\s*(\S+)`)
	zsSecureRe = regexp.MustCompile(`(?m)^secure:\s*(\w+)`)
)

// StanzaFile extracts the master file path from `rndc showzone` output.
func StanzaFile(showzoneOut string) string {
	if m := fileRe.FindStringSubmatch(showzoneOut); m != nil {
		return m[1]
	}
	return ""
}

// ZoneStatusFile extracts the RUNTIME master file path from `rndc zonestatus`.
// Unlike showzone (config text), this reflects what the loaded zone actually
// reads — modzone alone does not re-point it (BIND 9.20 measured).
func ZoneStatusFile(zonestatusOut string) string {
	if m := zsFileRe.FindStringSubmatch(zonestatusOut); m != nil {
		return m[1]
	}
	return ""
}

// ZoneStatusSecure reports the runtime "secure:" flag from `rndc zonestatus`.
func ZoneStatusSecure(zonestatusOut string) bool {
	if m := zsSecureRe.FindStringSubmatch(zonestatusOut); m != nil {
		return m[1] == "yes"
	}
	return false
}

// StanzaHasDNSSEC reports whether a showzone stanza enables inline signing.
func StanzaHasDNSSEC(showzoneOut string) bool {
	s := strings.ToLower(showzoneOut)
	return strings.Contains(s, "dnssec-policy") && strings.Contains(s, "inline-signing")
}

// NamedVersion parses the running named version out of `rndc status`.
func NamedVersion(statusOut string) string {
	for _, line := range strings.Split(statusOut, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "version:") {
			if m := versionRe.FindStringSubmatch(line); m != nil {
				return strings.TrimSpace(m[1])
			}
		}
	}
	return ""
}

// BuildStanza renders the zone clause used by addzone/modzone (DESIGN §5.2).
// check-integrity is disabled: BIND 9.20 treats in-bailiwick NS records
// without address records as a fatal load error, which would reject freshly
// created zones before the controller has added glue. The broker validates
// records independently (§3.4).
// allow-transfer permits loopback, the dns_addr host (where bbkr's AXFR
// queries come from) and the management CIDR.
func BuildStanza(zoneFQDN, filePath, mgmtCIDR, dnsHost, dnssecPolicy string, dnssec bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s { type master; file %q; check-integrity no;", zoneFQDN, filePath)
	b.WriteString(" allow-transfer { 127.0.0.1;")
	if dnsHost != "" && dnsHost != "127.0.0.1" && !strings.HasPrefix(dnsHost, "127.") {
		fmt.Fprintf(&b, " %s;", dnsHost)
	}
	if mgmtCIDR != "" {
		fmt.Fprintf(&b, " %s;", mgmtCIDR)
	}
	b.WriteString(" };")
	if dnssec && dnssecPolicy != "" {
		fmt.Fprintf(&b, " dnssec-policy %q; inline-signing yes;", dnssecPolicy)
	}
	b.WriteString(" };")
	return b.String()
}
