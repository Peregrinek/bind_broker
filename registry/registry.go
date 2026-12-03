// Package registry tracks broker-managed zones in state.json (atomic writes).
package registry

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Zone is one managed-zone record.
type Zone struct {
	Name       string `json:"name"` // FQDN with trailing dot
	CreatedAt  string `json:"created_at"`
	LastSerial uint64 `json:"last_serial"`
	DNSSEC     bool   `json:"dnssec"`
}

type file struct {
	Zones []Zone `json:"zones"`
}

// Registry is the managed-zone set, persisted atomically to state.json.
type Registry struct {
	path  string
	zones map[string]Zone
}

func Load(path string) (*Registry, error) {
	r := &Registry{path: path, zones: map[string]Zone{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, fmt.Errorf("read state: %w", err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	for _, z := range f.Zones {
		r.zones[z.Name] = z
	}
	return r, nil
}

func (r *Registry) save() error {
	f := file{Zones: r.List()}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(r.path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		return err
	}
	return os.Rename(tmpName, r.path)
}

// Add registers (or updates) a managed zone.
func (r *Registry) Add(z Zone) error {
	if z.CreatedAt == "" {
		z.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	r.zones[z.Name] = z
	return r.save()
}

// Remove deletes a managed zone record.
func (r *Registry) Remove(name string) error {
	delete(r.zones, name)
	return r.save()
}

func (r *Registry) Get(name string) (Zone, bool) {
	z, ok := r.zones[name]
	return z, ok
}

func (r *Registry) IsManaged(name string) bool {
	_, ok := r.zones[name]
	return ok
}

// List returns zones sorted by name.
func (r *Registry) List() []Zone {
	out := make([]Zone, 0, len(r.zones))
	for _, z := range r.zones {
		out = append(out, z)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
