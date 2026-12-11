// Package token manages the bbkr token store (tokens.json, SHA-256 at rest).
package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Token is one entry of tokens.json. Plaintext never touches disk or logs.
type Token struct {
	ID        string   `json:"id"`
	SHA256    string   `json:"sha256"`
	Role      string   `json:"role"`
	Zones     []string `json:"zones"`
	CreatedAt string   `json:"created_at"`
}

type file struct {
	Tokens []Token `json:"tokens"`
}

// Store is an in-memory view of tokens.json with atomic persistence.
type Store struct {
	path   string
	tokens []Token
}

func Load(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Reload() error {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.tokens = nil
			return nil
		}
		return fmt.Errorf("read token store: %w", err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parse token store: %w", err)
	}
	for i := range f.Tokens {
		if _, err := hex.DecodeString(f.Tokens[i].SHA256); err != nil || len(f.Tokens[i].SHA256) != 64 {
			return fmt.Errorf("token %q: invalid sha256", f.Tokens[i].ID)
		}
	}
	s.tokens = f.Tokens
	return nil
}

func (s *Store) save() error {
	f := file{Tokens: s.tokens}
	if f.Tokens == nil {
		f.Tokens = []Token{}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWrite(s.path, data, 0600)
}

func atomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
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
	// Keep the store file's existing owner: running the offline token
	// subcommands as root must not flip tokens.json to root:root and lock the
	// bbkr daemon (User=bbkr) out of its own store on the next start/reload.
	if err := preserveOwner(tmpName, path); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Create generates a new token. The plaintext is returned exactly once.
func (s *Store) Create(id, role string, zones []string) (string, error) {
	if id == "" {
		return "", fmt.Errorf("token id must not be empty")
	}
	if role != "admin" && role != "reader" {
		return "", fmt.Errorf("role must be admin or reader")
	}
	for i := range s.tokens {
		if s.tokens[i].ID == id {
			return "", fmt.Errorf("token id %q already exists", id)
		}
	}
	if len(zones) == 0 {
		zones = []string{"*"}
	}
	plain, err := Generate()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(plain))
	tok := Token{
		ID:        id,
		SHA256:    hex.EncodeToString(sum[:]),
		Role:      role,
		Zones:     zones,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.tokens = append(s.tokens, tok)
	if err := s.save(); err != nil {
		return "", err
	}
	return plain, nil
}

// Revoke removes a token by id.
func (s *Store) Revoke(id string) error {
	out := s.tokens[:0]
	found := false
	for _, t := range s.tokens {
		if t.ID == id {
			found = true
			continue
		}
		out = append(out, t)
	}
	if !found {
		return fmt.Errorf("token %q not found", id)
	}
	s.tokens = out
	return s.save()
}

// List returns tokens sorted by id (metadata only, no way to recover plaintext).
func (s *Store) List() []Token {
	out := make([]Token, len(s.tokens))
	copy(out, s.tokens)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Authenticate resolves a plaintext bearer token in constant time with
// respect to the stored hashes (linear scan + hmac.Equal).
func (s *Store) Authenticate(plaintext string) *Token {
	if plaintext == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(plaintext))
	got := hex.EncodeToString(sum[:])
	var match *Token
	for i := range s.tokens {
		if hmac.Equal([]byte(got), []byte(s.tokens[i].SHA256)) {
			t := s.tokens[i]
			match = &t
		}
	}
	return match
}

// SHA8 returns the first 8 hex chars of the token hash (audit-safe identifier).
func (t *Token) SHA8() string {
	if len(t.SHA256) >= 8 {
		return t.SHA256[:8]
	}
	return t.SHA256
}

func (t *Token) IsAdmin() bool { return t.Role == "admin" }

// AllowsZone reports whether zone (FQDN, trailing dot optional) is inside the
// token's glob whitelist.
func (t *Token) AllowsZone(zone string) bool {
	zone = normalizeZone(zone)
	for _, pattern := range t.Zones {
		if globMatch(normalizeZone(pattern), zone) {
			return true
		}
	}
	return false
}

func normalizeZone(z string) string {
	z = strings.ToLower(z)
	if z != "" && z[len(z)-1] != '.' {
		z += "."
	}
	return z
}

// globMatch implements '*' wildcard matching over FQDNs ('*' spans dots).
func globMatch(pattern, name string) bool {
	if pattern == "*" || pattern == "*." {
		return true
	}
	return deepMatch([]byte(pattern), []byte(name))
}

func deepMatch(p, s []byte) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			// collapse runs of '*'
			for len(p) > 0 && p[0] == '*' {
				p = p[1:]
			}
			if len(p) == 0 {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if deepMatch(p, s[i:]) {
					return true
				}
			}
			return false
		default:
			if len(s) == 0 || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return len(s) == 0
}

// Generate returns "bb_" + base64url(32 random bytes).
func Generate() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return "bb_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Hash returns the hex SHA-256 of a plaintext token.
func Hash(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
