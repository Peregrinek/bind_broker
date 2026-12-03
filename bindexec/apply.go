package bindexec

import "fmt"

// Op is one records:apply operation (DESIGN §3.3).
type Op struct {
	Action   string  `json:"op"` // add | del
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	TTL      uint32  `json:"ttl"`
	Rdata    string  `json:"rdata"`
	Priority *uint16 `json:"priority,omitempty"`
}

// ApplyOps mutates the model in memory following nsupdate semantics:
//   - del without rdata removes all records of name+type; with rdata only
//     exact matches (priority included when given); missing = no-op.
//   - add of an identical record (incl. TTL) = no-op.
//
// Validation happens per op before any mutation is visible to the caller —
// the caller only writes when changed == true.
func ApplyOps(zf *ZoneFile, ops []Op) (bool, error) {
	changed := false
	for i := range ops {
		op := &ops[i]
		switch op.Action {
		case "add":
			rel, err := RelativeName(op.Name, zf.Origin)
			if err != nil {
				return false, err
			}
			rec := Record{Name: rel, Type: op.Type, Rdata: op.Rdata, Priority: op.Priority}
			if rec.Type == "" {
				return false, fmt.Errorf("op %d: type must not be empty", i)
			}
			rec.TTL = op.TTL
			if rec.TTL == 0 {
				rec.TTL = zf.DefaultTTL
			}
			if err := ValidateRecordName(rec.Name, zf.Origin); err != nil {
				return false, err
			}
			if err := ValidateRecord(&rec); err != nil {
				return false, fmt.Errorf("op %d: %w", i, err)
			}
			if findExact(zf, rec.KeyWithTTL()) >= 0 {
				continue // identical record exists: no-op
			}
			if err := checkCNAMECoexistence(zf, &rec); err != nil {
				return false, fmt.Errorf("op %d: %w", i, err)
			}
			zf.Records = append(zf.Records, rec)
			changed = true
		case "del":
			rel, err := RelativeName(op.Name, zf.Origin)
			if err != nil {
				return false, err
			}
			rtype := toUpper(op.Type)
			if !AllowedTypes[rtype] {
				return false, fmt.Errorf("op %d: record type %q not allowed", i, op.Type)
			}
			rdata := op.Rdata
			if rdata != "" {
				probe := Record{Name: rel, Type: rtype, Rdata: rdata, Priority: op.Priority, TTL: 1}
				if err := ValidateRecord(&probe); err != nil {
					return false, fmt.Errorf("op %d: %w", i, err)
				}
				rdata = probe.Rdata
			}
			out := zf.Records[:0]
			removed := false
			for _, r := range zf.Records {
				if r.MatchTarget(rel, rtype, rdata, op.Priority) {
					removed = true
					continue
				}
				out = append(out, r)
			}
			zf.Records = out
			if removed {
				changed = true
			}
			// del of a non-existent record = no-op, not an error (nsupdate)
		default:
			return false, fmt.Errorf("op %d: op must be \"add\" or \"del\", got %q", i, op.Action)
		}
	}
	return changed, nil
}

// DiffSets computes the desired-set sync delta (PUT records): records present
// in current but not desired are deleted, records in desired but not current
// are added. Identity includes TTL.
func DiffSets(current, desired []Record) (toAdd, toDel []Record) {
	curKeys := map[string]Record{}
	for _, r := range current {
		curKeys[r.KeyWithTTL()] = r
	}
	desKeys := map[string]Record{}
	for _, r := range desired {
		desKeys[r.KeyWithTTL()] = r
	}
	for k, r := range desKeys {
		if _, ok := curKeys[k]; !ok {
			toAdd = append(toAdd, r)
		}
	}
	for k, r := range curKeys {
		if _, ok := desKeys[k]; !ok {
			toDel = append(toDel, r)
		}
	}
	return toAdd, toDel
}

// ApplyDesired replaces the non-SOA record set with the desired set,
// validating every record first.
func ApplyDesired(zf *ZoneFile, desired []Record) (bool, error) {
	seen := map[string]bool{}
	for i := range desired {
		rec := &desired[i]
		rel, err := RelativeName(rec.Name, zf.Origin)
		if err != nil {
			return false, err
		}
		rec.Name = rel
		if rec.TTL == 0 {
			rec.TTL = zf.DefaultTTL
		}
		if err := ValidateRecordName(rec.Name, zf.Origin); err != nil {
			return false, err
		}
		if err := ValidateRecord(rec); err != nil {
			return false, fmt.Errorf("record %d: %w", i, err)
		}
		if seen[rec.KeyWithTTL()] {
			return false, fmt.Errorf("record %d: duplicate entry in desired set", i)
		}
		seen[rec.KeyWithTTL()] = true
	}
	toAdd, toDel := DiffSets(zf.Records, desired)
	if len(toAdd) == 0 && len(toDel) == 0 {
		return false, nil
	}
	delKeys := map[string]bool{}
	for _, r := range toDel {
		delKeys[r.KeyWithTTL()] = true
	}
	out := zf.Records[:0]
	for _, r := range zf.Records {
		if !delKeys[r.KeyWithTTL()] {
			out = append(out, r)
		}
	}
	zf.Records = append(out, toAdd...)
	return true, nil
}

func findExact(zf *ZoneFile, keyWithTTL string) int {
	for i := range zf.Records {
		if zf.Records[i].KeyWithTTL() == keyWithTTL {
			return i
		}
	}
	return -1
}

// checkCNAMECoexistence enforces the classic rule: a CNAME must not share
// its owner name with any other record (and vice versa). '@' is exempt only
// insofar as SOA/NS live there — adding a CNAME at '@' is rejected.
func checkCNAMECoexistence(zf *ZoneFile, rec *Record) error {
	if rec.Type == "CNAME" {
		for _, r := range zf.Records {
			if r.Name == rec.Name {
				return fmt.Errorf("CNAME at %q coexists with %s record", rec.Name, r.Type)
			}
		}
		return nil
	}
	for _, r := range zf.Records {
		if r.Name == rec.Name && r.Type == "CNAME" {
			return fmt.Errorf("%s at %q coexists with existing CNAME", rec.Type, rec.Name)
		}
	}
	return nil
}

func toUpper(s string) string {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}
