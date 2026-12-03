package bindexec

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// ParseZoneFile parses a master file (broker-rendered or adopted) into the
// in-memory model. DNSSEC records never appear in these files (inline
// signing keeps them inside named), but are skipped defensively.
func ParseZoneFile(data []byte, origin string) (*ZoneFile, error) {
	origin = NormalizeZone(origin)
	zf := &ZoneFile{Origin: origin}
	zp := dns.NewZoneParser(bytes.NewReader(data), origin, "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		hdr := rr.Header()
		if DNSSecTypes[dns.TypeToString[hdr.Rrtype]] {
			continue
		}
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			zf.SOA = SOA{
				Mname:   soa.Ns,
				Rname:   soa.Mbox,
				Serial:  uint64(soa.Serial),
				Refresh: soa.Refresh,
				Retry:   soa.Retry,
				Expire:  soa.Expire,
				Minimum: soa.Minttl,
			}
			if zf.DefaultTTL == 0 {
				zf.DefaultTTL = hdr.Ttl
			}
			continue
		}
		rec, err := rrToRecord(rr, origin)
		if err != nil {
			return nil, err
		}
		zf.Records = append(zf.Records, *rec)
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("parse zone file: %w", err)
	}
	if zf.SOA.Mname == "" {
		return nil, fmt.Errorf("parse zone file: no SOA record found")
	}
	if zf.DefaultTTL == 0 {
		zf.DefaultTTL = zf.SOA.Minimum
	}
	return zf, nil
}

// rrToRecord converts one RR into the normalized model (relative name,
// priority split out for MX/SRV, TXT as raw unquoted text).
func rrToRecord(rr dns.RR, origin string) (*Record, error) {
	hdr := rr.Header()
	rtype := dns.TypeToString[hdr.Rrtype]
	name := strings.ToLower(hdr.Name)
	rel := "@"
	if name != origin {
		rel = strings.TrimSuffix(strings.TrimSuffix(name, origin), ".")
	}
	rec := &Record{Name: rel, Type: rtype, TTL: hdr.Ttl}
	switch v := rr.(type) {
	case *dns.A:
		rec.Rdata = v.A.String()
	case *dns.AAAA:
		rec.Rdata = v.AAAA.String()
	case *dns.CNAME:
		rec.Rdata = strings.ToLower(v.Target)
	case *dns.NS:
		rec.Rdata = strings.ToLower(v.Ns)
	case *dns.MX:
		p := v.Preference
		rec.Priority = &p
		rec.Rdata = strings.ToLower(v.Mx)
	case *dns.SRV:
		p := v.Priority
		rec.Priority = &p
		rec.Rdata = fmt.Sprintf("%d %d %s", v.Weight, v.Port, strings.ToLower(v.Target))
	case *dns.CAA:
		rec.Rdata = fmt.Sprintf("%d %s %q", v.Flag, strings.ToLower(v.Tag), v.Value)
	case *dns.TXT:
		// Broker-rendered TXT is always a single string; multi-string TXT
		// (rare, foreign) is joined with spaces. The zone parser keeps
		// backslash escapes, so undo our quoting escapes here.
		rec.Rdata = unescapeTXT(strings.Join(v.Txt, " "))
	default:
		return nil, fmt.Errorf("unsupported record type %q in zone file", rtype)
	}
	return rec, nil
}

// unescapeTXT reverses quoteTXT's escaping (\" -> ", \\ -> \).
func unescapeTXT(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// rdataFromRRString extracts the rdata portion of a rendered RR line
// ("name ttl IN TYPE rdata...") — used for DNSSEC record dumps.
func rdataFromRRString(s string) string {
	parts := strings.SplitN(s, "\t", 5)
	if len(parts) == 5 {
		return strings.TrimSpace(parts[4])
	}
	fields := strings.Fields(s)
	if len(fields) >= 5 {
		return strings.Join(fields[4:], " ")
	}
	return s
}
