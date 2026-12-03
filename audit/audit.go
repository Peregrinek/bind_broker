// Package audit writes the append-only JSONL audit log with built-in daily
// rotation (audit-YYYYMMDD.jsonl.tar.gz, nginx-style) — DESIGN §4.3.
package audit

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Entry is one audit line. Field order follows DESIGN §4.3.
type Entry struct {
	Ts            string `json:"ts"`
	RequestID     string `json:"request_id"`
	TokenID       string `json:"token_id,omitempty"`
	TokenSHA8     string `json:"token_sha8,omitempty"`
	Verb          string `json:"verb"`
	Zone          string `json:"zone,omitempty"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
	Changed       bool   `json:"changed"`
	Result        string `json:"result"`
	DurationMS    int64  `json:"duration_ms"`
	RndcTail      string `json:"rndc_tail,omitempty"`
}

// Log owns log_dir/audit.jsonl and rotates it daily at local midnight.
type Log struct {
	dir      string
	keepDays int

	mu      sync.Mutex
	f       *os.File
	curDate string // YYYYMMDD of the open file
	stop    chan struct{}
	stopped chan struct{}
	logErr  func(error)
}

var archiveRe = regexp.MustCompile(`^audit-(\d{8})\.jsonl\.tar\.gz$`)

// New opens (creating if needed) the audit log and starts the rotation ticker.
// Rotation failures are reported via logErr and never block audit writes.
func New(dir string, keepDays int, logErr func(error)) (*Log, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("audit dir: %w", err)
	}
	l := &Log{
		dir:      dir,
		keepDays: keepDays,
		stop:     make(chan struct{}),
		stopped:  make(chan struct{}),
		logErr:   logErr,
	}
	if err := l.openLocked(time.Now()); err != nil {
		return nil, err
	}
	go l.ticker()
	return l, nil
}

func (l *Log) path() string { return filepath.Join(l.dir, "audit.jsonl") }

// openLocked (re)opens audit.jsonl for the current day. If the existing file
// belongs to an earlier day it is rotated first. Caller holds l.mu.
func (l *Log) openLocked(now time.Time) error {
	today := now.Format("20060102")
	if l.f != nil {
		if l.curDate == today {
			return nil
		}
		l.f.Close()
		l.f = nil
		if err := l.rotateLocked(); err != nil {
			l.report(err)
		}
	} else {
		// First open: rotate a stale file left from a previous day.
		if st, err := os.Stat(l.path()); err == nil && st.ModTime().Format("20060102") != today {
			l.curDate = st.ModTime().Format("20060102")
			if err := l.rotateLocked(); err != nil {
				l.report(err)
			}
		}
	}
	f, err := os.OpenFile(l.path(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	l.f = f
	l.curDate = today
	return nil
}

// rotateLocked renames audit.jsonl -> audit-<curDate>.jsonl and schedules
// compression. Caller holds l.mu and l.f is closed/nil.
func (l *Log) rotateLocked() error {
	if l.curDate == "" {
		return nil
	}
	dst := filepath.Join(l.dir, fmt.Sprintf("audit-%s.jsonl", l.curDate))
	if err := os.Rename(l.path(), dst); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("rotate audit log: %w", err)
	}
	l.curDate = ""
	go func() {
		if err := compress(dst); err != nil {
			l.report(err)
			return
		}
		l.prune()
	}()
	return nil
}

func compress(jsonlPath string) error {
	base := filepath.Base(jsonlPath) // audit-YYYYMMDD.jsonl
	out, err := os.OpenFile(jsonlPath+".tar.gz.tmp", os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		return fmt.Errorf("create archive: %w", err)
	}
	tmpName := out.Name()
	defer os.Remove(tmpName)
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	src, err := os.Open(jsonlPath)
	if err != nil {
		out.Close()
		return fmt.Errorf("open rotated audit: %w", err)
	}
	st, err := src.Stat()
	if err != nil {
		src.Close()
		out.Close()
		return err
	}
	hdr := &tar.Header{Name: base, Size: st.Size(), Mode: 0640, ModTime: st.ModTime()}
	if err := tw.WriteHeader(hdr); err != nil {
		src.Close()
		out.Close()
		return err
	}
	if _, err := io.Copy(tw, src); err != nil {
		src.Close()
		out.Close()
		return fmt.Errorf("write archive: %w", err)
	}
	src.Close()
	if err := tw.Close(); err != nil {
		out.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	final := jsonlPath + ".tar.gz"
	if err := os.Rename(tmpName, final); err != nil {
		return err
	}
	return os.Remove(jsonlPath)
}

// prune deletes archives older than keepDays (0 = keep forever).
func (l *Log) prune() {
	if l.keepDays <= 0 {
		return
	}
	now := time.Now()
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local).AddDate(0, 0, -l.keepDays)
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		l.report(err)
		return
	}
	for _, e := range entries {
		m := archiveRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		day, err := time.ParseInLocation("20060102", m[1], time.Local)
		if err != nil {
			continue
		}
		if day.Before(cutoff) {
			if rmErr := os.Remove(filepath.Join(l.dir, e.Name())); rmErr != nil {
				l.report(rmErr)
			}
		}
	}
}

func (l *Log) report(err error) {
	if l.logErr != nil && err != nil {
		l.logErr(err)
	}
}

func (l *Log) ticker() {
	defer close(l.stopped)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case now := <-t.C:
			l.mu.Lock()
			if l.curDate != now.Format("20060102") {
				if l.f != nil {
					l.f.Close()
					l.f = nil
				}
				if err := l.rotateLocked(); err != nil {
					l.report(err)
				}
				if err := l.openLocked(now); err != nil {
					l.report(err)
				}
			}
			l.mu.Unlock()
		}
	}
}

// Write appends one entry. It rotates first when the day changed, and never
// blocks on compression errors.
func (l *Log) Write(e Entry) error {
	if e.Ts == "" {
		e.Ts = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.curDate != now.Format("20060102") {
		if err := l.openLocked(now); err != nil {
			return err
		}
	}
	if l.f == nil {
		return fmt.Errorf("audit log is closed")
	}
	_, err = l.f.Write(data)
	return err
}

// Close stops the rotation ticker and closes the file.
func (l *Log) Close() error {
	close(l.stop)
	<-l.stopped
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		err := l.f.Close()
		l.f = nil
		return err
	}
	return nil
}
