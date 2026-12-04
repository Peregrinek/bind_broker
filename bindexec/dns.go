package bindexec

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Resolver talks to the local named (default 127.0.0.1:53) for SOA checks
// and AXFR dumps.
type Resolver struct {
	Addr    string
	Timeout time.Duration
}

// QuerySOASerial returns the serial currently served for a zone.
func (r *Resolver) QuerySOASerial(zone string) (uint32, error) {
	zone = NormalizeZone(zone)
	m := new(dns.Msg)
	m.SetQuestion(zone, dns.TypeSOA)
	m.RecursionDesired = false
	c := &dns.Client{Timeout: r.Timeout, Net: "udp"}
	resp, _, err := c.Exchange(m, r.Addr)
	if err != nil {
		return 0, fmt.Errorf("query SOA for %s: %w", zone, err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return 0, fmt.Errorf("query SOA for %s: rcode %s", zone, dns.RcodeToString[resp.Rcode])
	}
	for _, rr := range resp.Answer {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Serial, nil
		}
	}
	return 0, fmt.Errorf("query SOA for %s: no SOA in answer", zone)
}

// WaitForSerial polls until the served SOA serial equals want (used after
// reload to confirm intent, DESIGN §7 drift_after_reload).
func (r *Resolver) WaitForSerial(zone string, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last uint32
	var err error
	for time.Now().Before(deadline) {
		last, err = r.QuerySOASerial(zone)
		if err == nil && last == want {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("served serial check failed: %w", err)
	}
	return fmt.Errorf("served serial %d != intended %d after reload", last, want)
}

// WaitForSerialAtLeast polls until the served SOA serial is >= min. Required
// for inline-signed zones: named maintains the signed-version serial
// independently and it runs ahead of the unsigned file serial (DESIGN §5.5).
func (r *Resolver) WaitForSerialAtLeast(zone string, min uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last uint32
	var err error
	for time.Now().Before(deadline) {
		last, err = r.QuerySOASerial(zone)
		if err == nil && last >= min {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("served serial check failed: %w", err)
	}
	return fmt.Errorf("served serial %d < intended %d after reload", last, min)
}

// AXFRResult carries one AXFR dump.
type AXFRResult struct {
	Model     *ZoneFile // unsigned view (SOA + normalized records)
	DNSSecRRs []Record  // DNSSEC-type records, only when signed=true
}

// AXFR transfers a zone from the local named and normalizes it. When signed
// is false, DNSSEC records are filtered out (DESIGN §5.6 dump semantics).
func (r *Resolver) AXFR(zone string, signed bool) (*AXFRResult, error) {
	zone = NormalizeZone(zone)
	m := new(dns.Msg)
	m.SetAxfr(zone)
	t := &dns.Transfer{DialTimeout: r.Timeout}
	env, err := t.In(m, r.Addr)
	if err != nil {
		return nil, fmt.Errorf("AXFR %s: %w", zone, err)
	}
	res := &AXFRResult{Model: &ZoneFile{Origin: zone}}
	gotSOA := false
	for e := range env {
		if e.Error != nil {
			return nil, fmt.Errorf("AXFR %s: %w", zone, e.Error)
		}
		for _, rr := range e.RR {
			rtype := dns.TypeToString[rr.Header().Rrtype]
			if DNSSecTypes[rtype] {
				if signed {
					res.DNSSecRRs = append(res.DNSSecRRs, Record{
						Name:  strings.ToLower(rr.Header().Name),
						Type:  rtype,
						TTL:   rr.Header().Ttl,
						Rdata: rdataFromRRString(rr.String()),
					})
				}
				continue
			}
			if soa, ok := rr.(*dns.SOA); ok {
				if gotSOA {
					continue // trailing SOA of the transfer
				}
				gotSOA = true
				res.Model.SOA = SOA{
					Mname: soa.Ns, Rname: soa.Mbox,
					Serial: uint64(soa.Serial), Refresh: soa.Refresh,
					Retry: soa.Retry, Expire: soa.Expire, Minimum: soa.Minttl,
				}
				res.Model.DefaultTTL = soa.Header().Ttl
				continue
			}
			rec, err := rrToRecord(rr, zone)
			if err != nil {
				// Skip record types the broker does not model instead of failing
				// the whole transfer: inline-signed zones carry reserved/BIND-
				// internal RRs (observed: TYPE65534) and foreign zones may carry
				// exotic types. Managed data only ever uses modeled types, so
				// skipping is safe for dumps, dnssec reads and adopt.
				continue
			}
			res.Model.Records = append(res.Model.Records, *rec)
		}
	}
	if !gotSOA {
		return nil, fmt.Errorf("AXFR %s: transfer contained no SOA", zone)
	}
	return res, nil
}

// ResolveResolverAddr turns the configured resolver spec into a concrete
// host:port for outbound DNS queries. "system" (or empty) uses the first
// nameserver from /etc/resolv.conf; anything else is an explicit server (a bare
// host defaults to :53). Shared by dnssec:checkds and future resolver-backed
// checks (e.g. verifying a zone's delegation points at this server).
func ResolveResolverAddr(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "system" {
		cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil {
			return "", fmt.Errorf("read system resolver: %w", err)
		}
		if len(cc.Servers) == 0 {
			return "", fmt.Errorf("no nameserver in /etc/resolv.conf")
		}
		port := cc.Port
		if port == "" {
			port = "53"
		}
		return net.JoinHostPort(cc.Servers[0], port), nil
	}
	if _, _, err := net.SplitHostPort(spec); err != nil {
		spec = net.JoinHostPort(spec, "53")
	}
	return spec, nil
}

// QueryParentDS asks an upstream (recursive) resolver for the DS records the
// parent currently publishes for zone. An empty result means no DS is published
// yet. Used by the checkds endpoint to confirm the parent before telling named
// the DS is live. resolver is a host:port like "1.1.1.1:53".
func QueryParentDS(zone, resolver string, timeout time.Duration) ([]DS, error) {
	zone = NormalizeZone(zone)
	m := new(dns.Msg)
	m.SetQuestion(zone, dns.TypeDS)
	m.RecursionDesired = true
	c := &dns.Client{Timeout: timeout, Net: "udp"}
	resp, _, err := c.Exchange(m, resolver)
	if err != nil {
		return nil, fmt.Errorf("query DS for %s at %s: %w", zone, resolver, err)
	}
	out := []DS{}
	if resp.Rcode == dns.RcodeSuccess {
		for _, rr := range resp.Answer {
			if ds, ok := rr.(*dns.DS); ok {
				out = append(out, DS{
					Name: zone, KeyTag: ds.KeyTag, Algorithm: ds.Algorithm,
					DigestType: ds.DigestType, Digest: strings.ToUpper(ds.Digest),
				})
			}
		}
	}
	return out, nil
}
