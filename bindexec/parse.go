package bindexec

import (
	"bytes"
	"fmt"
	"strconv"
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
		// Broker-rendered TXT is chunked into <=255-octet strings (quoteTXT);
		// join WITHOUT separator so the round trip is byte-exact. This also
		// matches how SPF/DKIM consumers read multi-string TXT (RFC 7208
		// mandates concatenation without spaces). The zone parser keeps
		// backslash escapes, so undo our quoting escapes here.
		rec.Rdata = unescapeTXT(strings.Join(v.Txt, ""))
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

// DS is a DS record ready to publish in the parent zone to secure a delegation.
type DS struct {
	Name       string `json:"name"`
	KeyTag     uint16 `json:"keytag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

// DelegationDS derives the DS record(s) a controller must publish at the parent
// from a signed zone's DNSSEC records (as returned by a signed AXFR). It prefers
// any CDS the zone publishes (RFC 8078: CDS is exactly the DS the child wants in
// the parent); otherwise it computes the DS from each SEP-flagged (KSK/CSK)
// DNSKEY using SHA-256 (digest type 2), matching `dnssec-dsfromkey`'s default.
// No manual key generation is involved: this works with the keys named
// auto-generates under a dnssec-policy (DESIGN §5.6).
func DelegationDS(rrs []Record) []DS {
	out := []DS{}
	seen := map[string]bool{}
	add := func(d DS) {
		k := fmt.Sprintf("%d/%d/%d/%s", d.KeyTag, d.Algorithm, d.DigestType, d.Digest)
		if !seen[k] {
			seen[k] = true
			out = append(out, d)
		}
	}
	// 1) prefer a published CDS (already the desired DS)
	for _, r := range rrs {
		if r.Type != "CDS" {
			continue
		}
		f := strings.Fields(r.Rdata)
		if len(f) < 4 {
			continue
		}
		kt, e1 := strconv.ParseUint(f[0], 10, 16)
		al, e2 := strconv.ParseUint(f[1], 10, 8)
		dt, e3 := strconv.ParseUint(f[2], 10, 8)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		add(DS{Name: r.Name, KeyTag: uint16(kt), Algorithm: uint8(al), DigestType: uint8(dt),
			Digest: strings.ToUpper(strings.Join(f[3:], ""))})
	}
	if len(out) > 0 {
		return out
	}
	// 2) otherwise derive from SEP-flagged (KSK/CSK) DNSKEYs; ZSKs get no DS
	for _, r := range rrs {
		if r.Type != "DNSKEY" {
			continue
		}
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN DNSKEY %s", r.Name, r.TTL, r.Rdata))
		if err != nil {
			continue
		}
		k, ok := rr.(*dns.DNSKEY)
		if !ok || k.Flags&0x1 == 0 { // 0x1 = SEP flag (KSK/CSK)
			continue
		}
		if ds := k.ToDS(dns.SHA256); ds != nil {
			add(DS{Name: r.Name, KeyTag: ds.KeyTag, Algorithm: ds.Algorithm,
				DigestType: ds.DigestType, Digest: strings.ToUpper(ds.Digest)})
		}
	}
	return out
}
