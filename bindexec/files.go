package bindexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// FindNamedCheckzone locates the named-checkzone binary: prefer the directory
// of the configured rndc (same BIND package), then $PATH. "" when absent.
func FindNamedCheckzone(rndcPath string) string {
	if rndcPath != "" {
		cand := filepath.Join(filepath.Dir(rndcPath), "named-checkzone")
		if st, err := os.Stat(cand); err == nil && st.Mode()&0111 != 0 {
			return cand
		}
	}
	if p, err := exec.LookPath("named-checkzone"); err == nil {
		return p
	}
	return ""
}

// CheckZoneFile runs `named-checkzone <zone> <file>` on rendered master-file
// data (opt-in pre-write guard, validation.named_checkzone). Content-only:
// no DNS queries, no delegation state involved.
func CheckZoneFile(bin, zone string, data []byte) error {
	tmp, err := os.CreateTemp("", "bbkr-checkzone-*.db")
	if err != nil {
		return fmt.Errorf("checkzone temp: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("checkzone temp write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("checkzone temp close: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, zone, tmp.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, Tail(string(out)))
	}
	return nil
}

// WriteZoneFile writes a master file atomically (temp + fsync + rename in the
// same directory) and keeps the previous generation as <file>.prev for
// rollback (DESIGN §5.3).
func WriteZoneFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0775); err != nil {
		return fmt.Errorf("zones dir: %w", err)
	}
	// Preserve previous generation (best effort; a missing file is fine for
	// newly created zones).
	if _, err := os.Stat(path); err == nil {
		if cpErr := copyFile(path, path+".prev"); cpErr != nil {
			return fmt.Errorf("backup previous zone file: %w", cpErr)
		}
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(tmpName, 0664); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename into place: %w", err)
	}
	return nil
}

// RollbackZoneFile restores <file>.prev over <file> (DESIGN §5.3).
func RollbackZoneFile(path string) error {
	prev := path + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("no previous generation to roll back to")
	}
	return os.Rename(prev, path)
}

// RemoveZoneFiles deletes the master file, its .prev and any journal.
// keepFile leaves the master file (and .prev) in place (DELETE ?keep_file).
func RemoveZoneFiles(path string, keepFile bool) error {
	if !keepFile {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(path + ".prev"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(path + ".jnl"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0664)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// FileMeta returns mtime and hex SHA-256 of a file (GET zone detail).
func FileMeta(path string) (time.Time, string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}, "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, "", err
	}
	sum := sha256.Sum256(data)
	return st.ModTime(), hex.EncodeToString(sum[:]), nil
}

// ReadZoneModel loads and parses a master file.
func ReadZoneModel(path, origin string) (*ZoneFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read zone file: %w", err)
	}
	return ParseZoneFile(data, origin)
}
