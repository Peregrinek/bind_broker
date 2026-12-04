// bbkr — the BIND zone-management broker daemon and its offline admin
// subcommands (token, fingerprint). See DESIGN/DESIGN.md.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"bind_broker/api"
	"bind_broker/audit"
	"bind_broker/config"
	"bind_broker/registry"
	"bind_broker/token"
)

// Version is stamped via -ldflags at release time.
var Version = "0.1.1-dev"

const defaultConfigPath = "/etc/bbkr/config.yaml"

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "token":
		err = cmdToken(args)
	case "fingerprint":
		err = cmdFingerprint(args)
	case "version":
		fmt.Println(Version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: bbkr [command] [flags]

commands:
  serve                    run the broker daemon (default)
  token create|revoke|list manage API tokens (offline, operates on tokens.json)
  fingerprint              print the SHA-256 fingerprint of the TLS certificate
  version                  print version`)
}

// ---------------------------------------------------------------------------
// serve

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	logger := newLogger(cfg.Logging.Level)
	// Mirror live logs onto an in-process bus so the SSE debug stream
	// (GET /rzovr/v1/logs/stream) can tail them in real time.
	logBus := api.NewLogBus()
	logger = slog.New(api.NewBusHandler(logger.Handler(), logBus))

	if err := os.MkdirAll(cfg.StoreDir, 0700); err != nil {
		return fmt.Errorf("store_dir: %w", err)
	}
	if err := os.MkdirAll(cfg.LogDir, 0750); err != nil {
		return fmt.Errorf("log_dir: %w", err)
	}
	if err := ensureCert(cfg, logger); err != nil {
		return err
	}

	tokens, err := token.Load(cfg.TokensFile())
	if err != nil {
		return err
	}
	reg, err := registry.Load(cfg.StateFile())
	if err != nil {
		return err
	}
	auditLog, err := audit.New(cfg.LogDir, cfg.Logging.AuditKeepDays, func(err error) {
		logger.Error("audit rotation problem", "error", err)
	})
	if err != nil {
		return err
	}
	defer auditLog.Close()

	srv := api.New(api.Deps{
		CfgPath:  *cfgPath,
		Cfg:      cfg,
		Tokens:   tokens,
		Audit:    auditLog,
		Registry: reg,
		Log:      logger,
		LogBus:   logBus,
		Version:  Version,
	})

	if err := writePidFile(cfg.PidFile()); err != nil {
		logger.Warn("cannot write pidfile", "error", err)
	}
	defer os.Remove(cfg.PidFile())

	printFingerprint(cfg, logger)

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      120 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	errCh := make(chan error, 1)
	go func() {
		logger.Info("bbkr serving", "listen", cfg.Listen, "version", Version)
		if err := httpSrv.ListenAndServeTLS(cfg.CertFile(), cfg.KeyFile()); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	for {
		select {
		case err := <-errCh:
			return err
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				if err := srv.Reload(); err != nil {
					logger.Error("reload failed, keeping previous config", "error", err)
				}
				continue
			default:
				logger.Info("shutting down", "signal", sig.String())
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				httpSrv.Shutdown(ctx)
				cancel()
				return nil
			}
		}
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	// AddSource intentionally disabled: keeps build-machine paths out of logs.
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func writePidFile(path string) error {
	return os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644)
}

// signalDaemon sends SIGHUP to a running daemon (best effort) after offline
// token changes.
func signalDaemon(pidPath string) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); err != nil || pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		p.Signal(syscall.SIGHUP)
	}
}

// ---------------------------------------------------------------------------
// TLS bootstrap

// ensureCert generates a 10-year self-signed certificate on first start.
func ensureCert(cfg *config.Config, logger *slog.Logger) error {
	if _, err := os.Stat(cfg.CertFile()); err == nil {
		if _, err := os.Stat(cfg.KeyFile()); err == nil {
			return nil
		}
	}
	logger.Info("generating self-signed TLS certificate")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "bbkr", Organization: []string{"bbkr"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost", "bbkr"},
	}
	if ip := net.ParseIP(cfg.ListenHost()); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	} else if cfg.ListenHost() != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, cfg.ListenHost())
	}
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := atomicWriteFile(cfg.KeyFile(), pem.EncodeToMemory(&pem.Block{
		Type: "EC PRIVATE KEY", Bytes: keyDER,
	}), 0600); err != nil {
		return err
	}
	return atomicWriteFile(cfg.CertFile(), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}), 0644)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func certFingerprint(cfg *config.Config) (string, error) {
	data, err := os.ReadFile(cfg.CertFile())
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("certificate is not valid PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func printFingerprint(cfg *config.Config, logger *slog.Logger) {
	fp, err := certFingerprint(cfg)
	if err != nil {
		logger.Warn("cannot read certificate fingerprint", "error", err)
		return
	}
	logger.Info("TLS certificate fingerprint (sha256)", "fingerprint", fp)
}

// ---------------------------------------------------------------------------
// token subcommand

func cmdToken(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bbkr token create|revoke|list [flags]")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("token "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.yaml")
	id := fs.String("id", "", "token id")
	role := fs.String("role", "reader", "admin|reader")
	zones := fs.String("zones", "*", "comma-separated zone globs")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StoreDir, 0700); err != nil {
		return err
	}
	store, err := token.Load(cfg.TokensFile())
	if err != nil {
		return err
	}
	switch sub {
	case "create":
		if *id == "" {
			return fmt.Errorf("--id is required")
		}
		var globs []string
		for _, z := range strings.Split(*zones, ",") {
			if z = strings.TrimSpace(z); z != "" {
				globs = append(globs, z)
			}
		}
		plain, err := store.Create(*id, *role, globs)
		if err != nil {
			return err
		}
		signalDaemon(cfg.PidFile())
		// The ONLY place the plaintext token is ever printed.
		fmt.Printf("token created: id=%s role=%s zones=%v\n", *id, *role, globs)
		fmt.Println(plain)
		fmt.Println("warning: this plaintext is shown exactly once; store it now")
		return nil
	case "revoke":
		if *id == "" {
			return fmt.Errorf("--id is required")
		}
		if err := store.Revoke(*id); err != nil {
			return err
		}
		signalDaemon(cfg.PidFile())
		fmt.Printf("token revoked: id=%s\n", *id)
		return nil
	case "list":
		list := store.List()
		if len(list) == 0 {
			fmt.Println("no tokens")
			return nil
		}
		for _, t := range list {
			fmt.Printf("%-24s %-6s sha8=%s zones=%v created=%s\n",
				t.ID, t.Role, t.SHA8(), strings.Join(t.Zones, ","), t.CreatedAt)
		}
		return nil
	default:
		return fmt.Errorf("unknown token subcommand %q", sub)
	}
}

// ---------------------------------------------------------------------------
// fingerprint subcommand

func cmdFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	fp, err := certFingerprint(cfg)
	if err != nil {
		return err
	}
	fmt.Println(fp)
	return nil
}
