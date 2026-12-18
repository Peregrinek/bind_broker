// Package config loads and validates the bbkr YAML configuration.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config mirrors /etc/bbkr/config.yaml (DESIGN §6).
type Config struct {
	Listen    string  `yaml:"listen"`
	DnsAddr   string  `yaml:"dns_addr"`
	Resolver  string  `yaml:"resolver"`
	StoreDir  string  `yaml:"store_dir"`
	LogDir    string  `yaml:"log_dir"`
	ZonesDir  string  `yaml:"zones_dir"`
	MgmtCIDR  string  `yaml:"mgmt_cidr"`
	Rndc      Rndc    `yaml:"rndc"`
	ZoneGuard Guard   `yaml:"zone_guard"`
	DNSSEC    DNSSEC  `yaml:"dnssec"`
	Logging   Logging `yaml:"logging"`
	// Validation holds opt-in write-path hardening. Kept OFF by default: the
	// broker stays permissive so deployments are never blocked by extra
	// local checks (see validation.named_checkzone).
	Validation Validation `yaml:"validation"`
}

type Rndc struct {
	Path     string `yaml:"path"`
	TimeoutS int    `yaml:"timeout_s"`
}

type Guard struct {
	AllowedSuffixes []string `yaml:"allowed_suffixes"`
}

type DNSSEC struct {
	Policy       string `yaml:"policy"`
	KeyDirectory string `yaml:"key_directory"`
}

type Logging struct {
	Level         string `yaml:"level"`
	AuditKeepDays int    `yaml:"audit_keep_days"`
}

// Validation configures optional pre-write checks. All are opt-in (default
// false) on purpose: they are a safety net against renderer defects, not a
// gatekeepers — the broker must keep working on hosts where zones are not
// delegated yet or serve purely internal views.
type Validation struct {
	// NamedCheckzone runs `named-checkzone <zone> <file>` on every rendered
	// master file BEFORE it is written (create / records:apply / desired-set /
	// adopt). Failures return 400 invalid_zone with the checker output and
	// never touch disk. Content-only validation: no DNS queries, no opinion
	// about delegation. Requires the named-checkzone binary (auto-detected
	// next to rndc.path, else $PATH; missing binary = warn + skip).
	NamedCheckzone bool `yaml:"named_checkzone"`
}

func Defaults() *Config {
	return &Config{
		Listen:   "127.0.0.1:9477",
		DnsAddr:  "127.0.0.1:53",
		Resolver: "system",
		StoreDir: "/var/lib/bbkr",
		LogDir:   "/var/log/bbkr",
		ZonesDir: "/var/lib/bind/zones",
		MgmtCIDR: "",
		Rndc:     Rndc{Path: "/usr/sbin/rndc", TimeoutS: 10},
		DNSSEC:   DNSSEC{Policy: "default", KeyDirectory: "/var/lib/bind/keys"},
		Logging:  Logging{Level: "info", AuditKeepDays: 30},
		// Validation zero value = all checks off (opt-in by design)
	}
}

// Load reads the YAML file (optional; missing file = defaults) and applies
// BB_* environment overrides.
func Load(path string) (*Config, error) {
	cfg := Defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err == nil {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse config: %w", err)
			}
		}
	}
	applyEnv(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	str := func(env string, dst *string) {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
	intg := func(env string, dst *int) {
		if v := os.Getenv(env); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			}
		}
	}
	str("BB_LISTEN", &cfg.Listen)
	str("BB_DNS_ADDR", &cfg.DnsAddr)
	str("BB_RESOLVER", &cfg.Resolver)
	str("BB_STORE_DIR", &cfg.StoreDir)
	str("BB_LOG_DIR", &cfg.LogDir)
	str("BB_ZONES_DIR", &cfg.ZonesDir)
	str("BB_MGMT_CIDR", &cfg.MgmtCIDR)
	str("BB_RNDC_PATH", &cfg.Rndc.Path)
	intg("BB_RNDC_TIMEOUT_S", &cfg.Rndc.TimeoutS)
	str("BB_DNSSEC_POLICY", &cfg.DNSSEC.Policy)
	str("BB_DNSSEC_KEY_DIRECTORY", &cfg.DNSSEC.KeyDirectory)
	str("BB_LOGGING_LEVEL", &cfg.Logging.Level)
	intg("BB_LOGGING_AUDIT_KEEP_DAYS", &cfg.Logging.AuditKeepDays)
}

func (c *Config) Validate() error {
	if _, _, err := splitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, _, err := splitHostPort(c.DnsAddr); err != nil {
		return fmt.Errorf("dns_addr: %w", err)
	}
	for name, dir := range map[string]string{
		"store_dir": c.StoreDir,
		"log_dir":   c.LogDir,
		"zones_dir": c.ZonesDir,
	} {
		// target platform is Linux; also accept POSIX-absolute paths when
		// running tests on Windows
		if !filepath.IsAbs(dir) && !strings.HasPrefix(dir, "/") {
			return fmt.Errorf("%s must be an absolute path, got %q", name, dir)
		}
	}
	if c.Rndc.TimeoutS <= 0 {
		return fmt.Errorf("rndc.timeout_s must be > 0")
	}
	switch strings.ToLower(c.Logging.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be one of debug|info|warn|error")
	}
	if c.Logging.AuditKeepDays < 0 {
		return fmt.Errorf("logging.audit_keep_days must be >= 0")
	}
	return nil
}

func splitHostPort(listen string) (string, string, error) {
	i := strings.LastIndex(listen, ":")
	if i <= 0 || i == len(listen)-1 {
		return "", "", fmt.Errorf("expected host:port, got %q", listen)
	}
	return listen[:i], listen[i+1:], nil
}

// ListenHost returns the host part of Listen.
func (c *Config) ListenHost() string {
	h, _, _ := splitHostPort(c.Listen)
	return h
}

// DnsHost returns the host part of DnsAddr: the local named address bbkr
// queries for SOA checks and AXFR (also allow-listed in generated stanzas).
func (c *Config) DnsHost() string {
	h, _, _ := splitHostPort(c.DnsAddr)
	return h
}

// Store paths: fixed file names inside store_dir / log_dir (DESIGN §4.4/§6).
func (c *Config) CertFile() string   { return filepath.Join(c.StoreDir, "broker.crt") }
func (c *Config) KeyFile() string    { return filepath.Join(c.StoreDir, "broker.key") }
func (c *Config) TokensFile() string { return filepath.Join(c.StoreDir, "tokens.json") }
func (c *Config) StateFile() string  { return filepath.Join(c.StoreDir, "state.json") }
func (c *Config) PidFile() string    { return filepath.Join(c.StoreDir, "bbkr.pid") }
func (c *Config) AuditFile() string  { return filepath.Join(c.LogDir, "audit.jsonl") }

// ZoneFilePath is the master file path for a zone (FQDN with trailing dot
// stripped by the caller convention: stored as "example.com." -> example.com.db).
func (c *Config) ZoneFilePath(zoneFQDN string) string {
	return filepath.Join(c.ZonesDir, strings.TrimSuffix(zoneFQDN, ".")+".db")
}
