# bbkr

`bbkr` (bind broker) is a single-purpose, token-authenticated HTTPS daemon that runs
**on each BIND host** and exposes everything a controller needs to manage that BIND
instance: zone lifecycle (`addzone`/`delzone`/reload), transactional record mutations
(nsupdate-equivalent atomicity), AXFR dumps, per-zone DNSSEC (native `dnssec-policy` +
inline signing), host status, and an append-only audit trail.

- Design & threat model: [`DESIGN/DESIGN.md`](DESIGN/DESIGN.md)
- Full API contract: [`docs/api-reference.md`](docs/api-reference.md)
- Configuration sample: [`example.config.yaml`](example.config.yaml)
- 中文部署教程: [`docs/i18n/README-zh-cn.md`](docs/i18n/README-zh-cn.md)

## Requirements

- Linux host with **BIND ≥ 9.18** (verified against 9.20), systemd
- Debian/Ubuntu for the bundled deployment scripts (`scripts/`); other distros work
  with manual setup (RHEL packaging is on the roadmap)
- `bbkr` binary (from a release tarball or built from source, Go ≥ 1.26)

## Deploy

### One-liner

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
```

`install.sh` downloads the latest release for your arch (sha256-verified), runs the
host initialization described below, installs `/usr/local/bin/bbkr` + `bbkr.service`,
starts it, creates the first admin token if none exists (plaintext printed once) and
prints the TLS fingerprint to pin. It is idempotent and upgrade-safe. Useful env
overrides (set them on the `sudo` command):

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh \
  | sudo VERSION=v0.0.1 MGMT_CIDR=100.64.0.0/12 bash
# from a checkout with a locally built binary:
sudo BBKR_BIN=./bin/bbkr bash scripts/install.sh
```

The manual equivalent of everything the script does:

### 1. Initialize the BIND host

`scripts/init-named.sh` is idempotent and safe to re-run. As root:

```bash
sudo bash scripts/init-named.sh
# or without a checkout:
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/init-named.sh \
  -o /tmp/init-named.sh && sudo bash /tmp/init-named.sh
```

It installs bind9 if missing, then:

- disables the systemd-resolved stub if it squats port 53, and points the host's
  `resolv.conf` at upstream resolvers (never at the local BIND — it is authoritative-only)
- ensures `named.conf.options` has `allow-new-zones yes;`, `recursion no;`,
  `key-directory`, and a loopback-only rndc `controls` channel (+ `rndc.key`)
- creates `zones_dir` (`/etc/bind/zones`, `root:bind` 2775), the system user `bbkr`
  (member of `bind`), `/etc/bbkr`, `/var/lib/bbkr` (0700) and `/var/log/bbkr` (0750)
- generates `/etc/bbkr/config.yaml` with the detected `rndc` path — **an existing
  config is never overwritten**
- optional firewall rules when `MGMT_CIDR` is set and ufw is active
  (53 open, 9477 management network only, 953 denied externally)
- verifies with `named-checkconf`, `rndc status` and a local `dig`

Useful overrides: `MGMT_CIDR=100.64.0.0/12 LISTEN=100.64.0.1:9477 sudo -E bash init-named.sh`.

### 2. Install the binary and the systemd unit

```bash
sudo install -m 0755 bbkr /usr/local/bin/bbkr
sudo tee /etc/systemd/system/bbkr.service >/dev/null <<'EOF'
[Unit]
Description=bbkr - BIND zone management broker
After=network-online.target bind9.service named.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/bbkr serve
ExecReload=/bin/kill -HUP $MAINPID
User=bbkr
Group=bbkr
Restart=on-failure
RestartSec=2

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=/etc/bind/zones /var/lib/bbkr /var/log/bbkr

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now bbkr.service
```

Notes:

- `ReadWritePaths` must match your `zones_dir` / `store_dir` / `log_dir` if you
  changed them in `config.yaml`.
- The unit relies on `bbkr` being in the `bind` group (done by the init script) to read
  `/etc/bind/rndc.key` and write into `zones_dir`.
- The first start auto-generates the self-signed TLS certificate in `store_dir` and logs
  its SHA-256 fingerprint.

### 3. Bootstrap an admin token

Run the offline subcommands **as the `bbkr` user** so `tokens.json` stays correctly owned:

```bash
sudo -u bbkr bbkr token create --id admin --role admin --zones '*'
# token created: id=admin role=admin zones=[*]
# bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx   <- shown exactly ONCE
# warning: this plaintext is shown exactly once; store it now
```

The daemon picks the new token up automatically (the subcommand sends `SIGHUP`;
`systemctl reload bbkr` also re-reads config + tokens).

### 4. Pin the certificate fingerprint (clients)

```bash
sudo -u bbkr bbkr fingerprint
# 88c417ac…  (SHA-256 of the DER certificate)
```

Hand this value to clients out-of-band and pin it; do not ship trust-on-first-use.

### 5. Verify

```bash
curl -sk https://127.0.0.1:9477/health
# {"code":0,"message":"ok","ts":"…","request_id":"…","data":{"status":"ok",…}}

curl -sk https://127.0.0.1:9477/rzovr/v1/status -H "Authorization: Bearer $TOKEN"
```

A full end-to-end check against the live host (zone lifecycle, record transactions,
DNSSEC, adopt, RBAC, idempotency, audit) is available as `tools/e2e.sh`:

```bash
sudo TOKEN=bb_xxx DNS=127.0.0.1 bash tools/e2e.sh   # non-zero exit = red
```

## First zone

```bash
curl -sk -X POST https://127.0.0.1:9477/rzovr/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"example.com","dnssec":true,
       "records":[{"name":"ns1","type":"A","ttl":3600,"rdata":"203.0.113.1"},
                  {"name":"ns2","type":"A","ttl":3600,"rdata":"203.0.113.2"}]}'
```

BIND ≥ 9.20 refuses to load a zone whose in-zone NS records have no A/AAAA glue, so
either include glue `records` at creation (as above) or pass out-of-zone `ns` names.
Records can then be mutated atomically via `records:apply` / `records` (see the
[API reference](docs/api-reference.md)).

## Operations

| Task | How |
|---|---|
| Structured logs | journald (`journalctl -u bbkr`), JSON via slog |
| Audit trail | `/var/log/bbkr/audit.jsonl`; rotated daily into `audit-YYYYMMDD.jsonl.tar.gz`, retention = `logging.audit_keep_days` |
| Reload config/tokens | `systemctl reload bbkr` (SIGHUP) |
| Rotate token | `bbkr token create` new → distribute → `bbkr token revoke --id old` |
| Replace certificate | put new `broker.crt`/`broker.key` into `store_dir`, `systemctl restart bbkr`, re-pin clients |
| Upgrade | `sudo bash scripts/update.sh` (binary swap + restart, auto-rollback; config/tokens/zones untouched) — or re-run `install.sh` to also refresh the unit |
| Rollback of a bad change | automatic: every failed mutation restores `<zone>.db.prev` and reloads |

## Build from source

```bash
go vet ./... && gofmt -l .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.Version=$(git describe --tags --always)" \
  -o bin/bbkr ./bbkr
```

Always build with `-trimpath` so no build-machine paths can leak into runtime panics.
CI (`.github/workflows/ci.yml`) enforces gofmt/vet/build and scans the binary for
Windows paths. Releases are fully automatic: a push to `main` is versioned by
`auto-tag.yml` from conventional commits (`feat` → minor, `fix`/`chore`/… → patch,
`!`/`BREAKING CHANGE` → major; docs-only or non-conventional commits do not release),
which then calls `release.yml` directly (tags pushed with the workflow token cannot
trigger `on: push` — GitHub anti-recursion rule) to publish tarballs
(linux amd64/arm64 + `init-named.sh` + `install.sh` + `update.sh` + checksums). Manual `v*` tags
still work, and `release.yml` can also be dispatched by hand to (re)publish any tag.

## License

Private. All rights reserved.
