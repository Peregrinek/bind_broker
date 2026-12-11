package bindexec

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ValidateZoneName checks an API-supplied zone name (DESIGN §3.4):
// RFC1035 labels, '_' allowed, wildcard rejected, total length <= 253.
func ValidateZoneName(zone string) error {
	z := strings.TrimSuffix(strings.ToLower(zone), ".")
	if z == "" {
		return fmt.Errorf("zone name must not be empty")
	}
	if len(z) > 253 {
		return fmt.Errorf("zone name exceeds 253 characters")
	}
	for _, label := range strings.Split(z, ".") {
		if strings.Contains(label, "*") {
			return fmt.Errorf("zone name %q: wildcard '*' is not allowed in a zone name", zone)
		}
		if err := validateLabel(label, false); err != nil {
			return fmt.Errorf("zone name %q: %w", zone, err)
		}
	}
	return nil
}

// ValidateRecordName checks a (relative) record owner name: RFC1035 labels,
// '_' prefix allowed, '*' only as the leftmost whole label, total <= 253.
func ValidateRecordName(rel, origin string) error {
	if rel == "@" {
		return nil
	}
	abs := AbsoluteName(rel, origin)
	if len(strings.TrimSuffix(abs, ".")) > 253 {
		return fmt.Errorf("record name exceeds 253 characters")
	}
	labels := strings.Split(rel, ".")
	for i, label := range labels {
		if err := validateLabel(label, i == 0); err != nil {
			return fmt.Errorf("record name %q: %w", rel, err)
		}
	}
	return nil
}

func validateLabel(label string, leftmost bool) error {
	if label == "" {
		return fmt.Errorf("empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("label %q exceeds 63 characters", label)
	}
	if label == "*" {
		if leftmost {
			return nil
		}
		return fmt.Errorf("wildcard label '*' only allowed as leftmost label")
	}
	if strings.Contains(label, "*") {
		return fmt.Errorf("label %q contains '*' outside a whole-label wildcard", label)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '-':
		default:
			return fmt.Errorf("label %q contains invalid character %q", label, string(c))
		}
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q must not start or end with a hyphen", label)
	}
	return nil
}

// ValidateRecord validates one API record against the type whitelist and
// per-type rdata rules (DESIGN §3.4). Name must already be relative+lowercase.
func ValidateRecord(rec *Record) error {
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if !AllowedTypes[rec.Type] {
		return fmt.Errorf("record type %q not allowed", rec.Type)
	}
	rec.Rdata = strings.TrimSpace(rec.Rdata)
	switch rec.Type {
	case "A":
		ip := net.ParseIP(rec.Rdata)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("A rdata must be an IPv4 address, got %q", rec.Rdata)
		}
		rec.Rdata = ip.To4().String()
	case "AAAA":
		ip := net.ParseIP(rec.Rdata)
		if ip == nil || !strings.Contains(rec.Rdata, ":") {
			return fmt.Errorf("AAAA rdata must be an IPv6 address, got %q", rec.Rdata)
		}
		rec.Rdata = ip.String()
	case "CNAME", "NS":
		if err := validateTargetName(rec.Rdata); err != nil {
			return fmt.Errorf("%s rdata: %w", rec.Type, err)
		}
		rec.Rdata = ensureDot(rec.Rdata)
	case "MX":
		if rec.Priority == nil {
			return fmt.Errorf("MX requires priority")
		}
		if err := validateTargetName(rec.Rdata); err != nil {
			return fmt.Errorf("MX rdata: %w", err)
		}
		rec.Rdata = ensureDot(rec.Rdata)
	case "SRV":
		if rec.Priority == nil {
			return fmt.Errorf("SRV requires priority")
		}
		// rdata = "weight port target"
		fields := strings.Fields(rec.Rdata)
		if len(fields) != 3 {
			return fmt.Errorf("SRV rdata must be \"weight port target\", got %q", rec.Rdata)
		}
		if _, err := parseUint16(fields[0]); err != nil {
			return fmt.Errorf("SRV weight: %w", err)
		}
		if _, err := parseUint16(fields[1]); err != nil {
			return fmt.Errorf("SRV port: %w", err)
		}
		if err := validateTargetName(fields[2]); err != nil {
			return fmt.Errorf("SRV target: %w", err)
		}
		rec.Rdata = fields[0] + " " + fields[1] + " " + ensureDot(fields[2])
	case "CAA":
		// rdata = `flags tag value`
		fields := splitCAA(rec.Rdata)
		if len(fields) != 3 {
			return fmt.Errorf("CAA rdata must be \"flags tag value\", got %q", rec.Rdata)
		}
		flags, err := strconv.ParseUint(fields[0], 10, 8)
		if err != nil {
			return fmt.Errorf("CAA flags must be 0-255: %w", err)
		}
		tag := strings.ToLower(fields[1])
		if tag != "issue" && tag != "issuewild" && tag != "iodef" {
			return fmt.Errorf("CAA tag must be issue|issuewild|iodef, got %q", fields[1])
		}
		value := strings.Trim(fields[2], "\"")
		if value == "" {
			return fmt.Errorf("CAA value must not be empty")
		}
		rec.Rdata = fmt.Sprintf("%d %s %q", flags, tag, value)
	case "TXT":
		if rec.Rdata == "" {
			return fmt.Errorf("TXT rdata must not be empty")
		}
		if len(rec.Rdata) > 65535 {
			return fmt.Errorf("TXT rdata too long: %d bytes (max 65535)", len(rec.Rdata))
		}
	}
	if rec.TTL == 0 {
		// caller fills default TTL before validation; guard anyway
		return fmt.Errorf("ttl must be > 0")
	}
	if rec.TTL > 2147483647 {
		return fmt.Errorf("ttl too large")
	}
	return nil
}

func parseUint16(s string) (uint16, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	return uint16(v), err
}

func splitCAA(rdata string) []string {
	// value may be quoted and contain spaces
	if i := strings.IndexByte(rdata, '"'); i >= 0 {
		head := strings.Fields(rdata[:i])
		rest := strings.Trim(rdata[i:], "\"")
		if len(head) == 2 {
			return []string{head[0], head[1], rest}
		}
	}
	return strings.Fields(rdata)
}

func validateTargetName(name string) error {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if n == "" {
		return fmt.Errorf("target must not be empty")
	}
	if len(n) > 253 {
		return fmt.Errorf("target exceeds 253 characters")
	}
	if strings.Contains(n, "*") {
		return fmt.Errorf("target must not contain wildcards")
	}
	for _, label := range strings.Split(n, ".") {
		// targets may legitimately carry '_' (DKIM etc.) but not other oddities
		if err := validateLabel(label, false); err != nil {
			return err
		}
	}
	return nil
}

func ensureDot(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		return name + "."
	}
	return name
}

// ValidateDomainName checks a plain domain name target (FQDN or relative).
func ValidateDomainName(name string) error { return validateTargetName(name) }

// CheckLoadable enforces what BIND >= 9.20 requires before it will load a
// master file (measured): at least one apex NS record, and every in-bailiwick
// NS target must have A/AAAA glue in the same file — otherwise addzone fails
// with "not loaded due to errors" even with check-integrity no.
func CheckLoadable(zf *ZoneFile) error {
	nsCount := 0
	for _, r := range zf.Records {
		if r.Type == "NS" && r.Name == "@" {
			nsCount++
		}
	}
	if nsCount == 0 {
		return fmt.Errorf("zone requires at least one NS record at the apex; " +
			"pass ns/records at creation (BIND refuses to load zones without NS)")
	}
	origin := NormalizeZone(zf.Origin)
	for _, r := range zf.Records {
		if r.Type != "NS" {
			continue
		}
		target := NormalizeZone(r.Rdata)
		// label-boundary aware in-bailiwick test: a bare HasSuffix would
		// misread "edge.ns.example.com." as inside "s.example.com."
		// (the suffix crosses a label boundary), then demand glue for an
		// out-of-zone NS and reject a perfectly loadable zone.
		if target != origin && !strings.HasSuffix(target, "."+origin) {
			continue // out-of-bailiwick NS needs no glue
		}
		rel, err := RelativeName(target, origin)
		if err != nil {
			continue
		}
		hasGlue := false
		for _, g := range zf.Records {
			if g.Name == rel && (g.Type == "A" || g.Type == "AAAA") {
				hasGlue = true
				break
			}
		}
		if !hasGlue {
			return fmt.Errorf("in-bailiwick NS %q has no A/AAAA glue in the initial "+
				"record set; BIND >= 9.20 refuses to load such zones — provide glue "+
				"via records or use out-of-zone NS names", r.Rdata)
		}
	}
	return nil
}

// CheckZoneGuard enforces zone_guard.allowed_suffixes (empty = unrestricted).
func CheckZoneGuard(zone string, allowedSuffixes []string) error {
	if len(allowedSuffixes) == 0 {
		return nil
	}
	z := NormalizeZone(zone)
	for _, suffix := range allowedSuffixes {
		s := NormalizeZone(suffix)
		if z == s || strings.HasSuffix(z, "."+s) {
			return nil
		}
	}
	return fmt.Errorf("zone %q is outside the allowed suffix list", zone)
}
