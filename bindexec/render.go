package bindexec

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Render serializes a ZoneFile to master-file format. Output is
// deterministic: sorted by (name, type, priority, rdata).
func Render(zf *ZoneFile) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "; %s - managed by bbkr, do not edit by hand\n", zf.Origin)
	fmt.Fprintf(&b, "$TTL %d\n", zf.DefaultTTL)
	fmt.Fprintf(&b, "$ORIGIN %s\n", zf.Origin)
	fmt.Fprintf(&b, "@ %d IN SOA %s %s (\n", zf.DefaultTTL, zf.SOA.Mname, zf.SOA.Rname)
	fmt.Fprintf(&b, "\t%d ; serial\n", zf.SOA.Serial)
	fmt.Fprintf(&b, "\t%d ; refresh\n", zf.SOA.Refresh)
	fmt.Fprintf(&b, "\t%d ; retry\n", zf.SOA.Retry)
	fmt.Fprintf(&b, "\t%d ; expire\n", zf.SOA.Expire)
	fmt.Fprintf(&b, "\t%d ; minimum\n", zf.SOA.Minimum)
	b.WriteString("\t)\n")

	recs := make([]Record, len(zf.Records))
	copy(recs, zf.Records)
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		if recs[i].Type != recs[j].Type {
			return recs[i].Type < recs[j].Type
		}
		pi, pj := uint16(0), uint16(0)
		if recs[i].Priority != nil {
			pi = *recs[i].Priority
		}
		if recs[j].Priority != nil {
			pj = *recs[j].Priority
		}
		if pi != pj {
			return pi < pj
		}
		return recs[i].Rdata < recs[j].Rdata
	})
	for _, r := range recs {
		fmt.Fprintf(&b, "%s %d IN %s %s\n", r.Name, r.TTL, r.Type, renderRdata(&r))
	}
	return b.Bytes()
}

func renderRdata(r *Record) string {
	switch r.Type {
	case "MX":
		p := uint16(0)
		if r.Priority != nil {
			p = *r.Priority
		}
		return fmt.Sprintf("%d %s", p, r.Rdata)
	case "SRV":
		p := uint16(0)
		if r.Priority != nil {
			p = *r.Priority
		}
		return fmt.Sprintf("%d %s", p, r.Rdata)
	case "TXT":
		return quoteTXT(r.Rdata)
	default:
		return r.Rdata
	}
}

// quoteTXT escapes raw text into one or more quoted TXT strings. RFC 1035
// caps each character-string at 255 octets and BIND rejects longer quoted
// strings with a syntax error that fails the WHOLE zone file load (observed
// in production with a 2048-bit DKIM p= value: the reload never applied and
// the broker rolled back with drift_after_reload). Long values are therefore
// split into <=255-octet chunks at rune boundaries; resolvers concatenate a
// TXT record's strings and the parse side joins them back without separator,
// so the round trip is byte-exact.
func quoteTXT(s string) string {
	const maxChunk = 255
	if s == "" {
		return `""`
	}
	var b strings.Builder
	for len(s) > 0 {
		n := 0
		for n < len(s) {
			_, size := utf8.DecodeRuneInString(s[n:])
			if n+size > maxChunk {
				break
			}
			n += size
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		writeQuotedTXTString(&b, s[:n])
		s = s[n:]
	}
	return b.String()
}

func writeQuotedTXTString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
}

// NewZoneFile builds the initial model for zone creation (DESIGN §3.2).
func NewZoneFile(zone string, soa *SOA, ns []string, defaultTTL uint32, nowSerial uint64) *ZoneFile {
	origin := NormalizeZone(zone)
	if defaultTTL == 0 {
		defaultTTL = 3600
	}
	s := SOA{
		Mname:   "ns1." + origin,
		Rname:   "hostmaster." + origin,
		Refresh: 3600,
		Retry:   900,
		Expire:  1209600,
		Minimum: 300,
		Serial:  nowSerial,
	}
	if soa != nil {
		if soa.Mname != "" {
			s.Mname = ensureDot(strings.ToLower(soa.Mname))
		}
		if soa.Rname != "" {
			s.Rname = ensureDot(strings.ToLower(soa.Rname))
		}
		if soa.Refresh > 0 {
			s.Refresh = soa.Refresh
		}
		if soa.Retry > 0 {
			s.Retry = soa.Retry
		}
		if soa.Expire > 0 {
			s.Expire = soa.Expire
		}
		if soa.Minimum > 0 {
			s.Minimum = soa.Minimum
		}
	}
	zf := &ZoneFile{Origin: origin, DefaultTTL: defaultTTL, SOA: s}
	if len(ns) == 0 {
		ns = []string{"ns1." + origin, "ns2." + origin}
	}
	for _, n := range ns {
		zf.Records = append(zf.Records, Record{
			Name:  "@",
			Type:  "NS",
			TTL:   defaultTTL,
			Rdata: ensureDot(strings.ToLower(n)),
		})
	}
	return zf
}
