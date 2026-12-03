// Package bindexec owns everything that touches BIND: zone file rendering,
// atomic writes with rollback, rndc execution, AXFR dumps and record
// validation (DESIGN §3.4, §5).
package bindexec

import (
	"fmt"
	"strings"
)

// Record is the normalized API record model.
// Name is stored relative to the zone origin ("@", "www", "*.sub");
// API output renders it as an absolute FQDN with trailing dot.
type Record struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	TTL      uint32  `json:"ttl"`
	Rdata    string  `json:"rdata"`
	Priority *uint16 `json:"priority,omitempty"`
}

// SOA is the zone's SOA content (serial managed exclusively by the broker).
type SOA struct {
	Mname   string `json:"mname"`
	Rname   string `json:"rname"`
	Serial  uint64 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	Minimum uint32 `json:"minimum"`
}

// ZoneFile is the in-memory model of one master file.
type ZoneFile struct {
	Origin     string // FQDN with trailing dot
	DefaultTTL uint32
	SOA        SOA
	Records    []Record // NS records included, SOA excluded
}

// Allowed record types (DESIGN §3.4).
var AllowedTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true,
	"NS": true, "TXT": true, "SRV": true, "CAA": true,
}

// DNSSecTypes are filtered from dumps unless signed=true (DESIGN §5.6).
var DNSSecTypes = map[string]bool{
	"RRSIG": true, "NSEC": true, "NSEC3": true, "NSEC3PARAM": true,
	"DNSKEY": true, "CDNSKEY": true, "CDS": true, "DS": true,
}

// NormalizeZone lowercases and ensures a trailing dot.
func NormalizeZone(zone string) string {
	z := strings.ToLower(strings.TrimSpace(zone))
	if z != "" && !strings.HasSuffix(z, ".") {
		z += "."
	}
	return z
}

// RelativeName converts an API record name to zone-relative form.
// Accepted: "@", relative labels ("www", "sub.www"), or the FQDN of a name
// inside the zone ("www.example.com" / "www.example.com."). Suffix stripping
// only happens on label boundaries.
func RelativeName(name, origin string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return "", fmt.Errorf("name must not be empty")
	}
	if n == "@" {
		return "@", nil
	}
	cand := n
	if !strings.HasSuffix(cand, ".") {
		cand += "."
	}
	if strings.HasSuffix(cand, origin) {
		rel := strings.TrimSuffix(cand, origin)
		// label boundary: rel must be empty or end with '.'
		if rel == "" {
			return "@", nil
		}
		if rel[len(rel)-1] == '.' {
			return strings.TrimSuffix(rel, "."), nil
		}
		// false suffix match ("fooexample.com" vs "example.com."): fall
		// through and treat the input as relative
	} else if strings.HasSuffix(n, ".") {
		return "", fmt.Errorf("name %q is outside zone %q", name, origin)
	}
	return n, nil
}

// AbsoluteName renders a relative record name as an FQDN.
func AbsoluteName(rel, origin string) string {
	if rel == "@" || rel == "" {
		return origin
	}
	return rel + "." + origin
}

// Key identifies a record for diff/apply semantics.
func (r Record) Key() string {
	p := ""
	if r.Priority != nil {
		p = fmt.Sprintf("%d", *r.Priority)
	}
	return strings.Join([]string{r.Name, r.Type, p, r.Rdata}, "\x00")
}

// KeyWithTTL identifies a record including TTL (desired-set identity).
func (r Record) KeyWithTTL() string {
	return fmt.Sprintf("%d\x00%s", r.TTL, r.Key())
}

// MatchTarget reports whether rec is deleted by a del op (name+type; rdata
// optional). nsupdate semantics: without rdata delete all of name+type.
func (r Record) MatchTarget(name, rtype, rdata string, priority *uint16) bool {
	if r.Name != name || r.Type != rtype {
		return false
	}
	if rdata == "" {
		return true
	}
	if r.Rdata != rdata {
		return false
	}
	return prioEqual(r.Priority, priority)
}

func prioEqual(a, b *uint16) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
