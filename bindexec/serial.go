package bindexec

import "time"

// SerialDay returns the YYYYMMDD00 base serial for a date.
func SerialDay(t time.Time) uint64 {
	y, m, d := t.Date()
	return uint64(y*10000+int(m)*100+d) * 100
}

// NextSerial implements YYYYMMDDNN: first change of a day resets NN to 00,
// later changes on the same day increment (NN may carry past 99; the value
// stays monotonically increasing which is all SOA serials require).
func NextSerial(cur uint64, now time.Time) uint64 {
	base := SerialDay(now)
	if cur < base {
		return base
	}
	return cur + 1
}
