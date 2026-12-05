# Installing bbkr

The one-command installer does everything on a Debian/Ubuntu BIND host. This page also
spells out each step it performs, for manual setups and other distros. Day-2 tasks
(upgrade, token rotation, logs, build) live in [`operations.md`](operations.md).

## One-liner

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
```

Behind an HTTP/SOCKS proxy? `sudo` strips the caller's proxy environment, so pass
the proxy explicitly — it is then used for the GitHub downloads **and** apt
(init-named.sh), while local health checks always bypass it:

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh \
  | sudo PROXY=http://127.0.0.1:8080 bash -s -- --with-proxy
# or inline: ... | sudo bash -s -- --with-proxy=socks5h://127.0.0.1:8080
```

URL resolution: `--with-proxy=URL` argument, else `$PROXY`, else an already
exported `https_proxy`/`all_proxy`. `update.sh` accepts the same flag.

`install.sh` downloads the latest release for your arch (sha256-verified), runs the
host initialization below, installs `/usr/local/bin/bbkr` + `bbkr.service`, starts it,
creates the first admin token if none exists (plaintext printed once, inside the
`deployment complete` box) and prints the TLS fingerprint to pin. It is idempotent and
upgrade-safe. Useful env overrides (set them on the `sudo` command):

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh \
  | sudo VERSION=v0.0.2 MGMT_CIDR=100.64.0.0/12 bash
# from a checkout with a locally built binary:
sudo BBKR_BIN=./bin/bbkr bash scripts/install.sh
```

The manual equivalent of everything the script does:

## 1. Initialize the BIND host

`scripts/init-named.sh` is idempotent and safe to re-run. As root:

```bash
sudo bash scripts/init-named.sh
# or without a checkout:
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/init-named.sh \
  -o /tmp/init-named.sh && sudo bash /tmp/init-named.sh
```

It installs bind9 if missing, then:

- pre-checks the bind9 host state: if the dpkg state is broken (half-configured,
  or `/etc/bind/named.conf` missing), it repairs via purge + reinstall, first
  moving the old `/etc/bind` aside to `/etc/bind.bak.<utc-ts>`. Control with
  `BIND_REPAIR=auto|backup|discard|abort` — `auto` (default) backs up and repairs
  a broken package, but refuses to touch a leftover `/etc/bind` that belongs to
  *no* bind9 package (it may be a source-built BIND's home); a healthy host's
  existing named configuration is never touched
- disables the systemd-resolved stub if it squats port 53, and points the host's
  `resolv.conf` at upstream resolvers (never at the local BIND — it is authoritative-only)
- ensures `named.conf.options` has `allow-new-zones yes;`, `recursion no;`,
  `key-directory`, and a loopback-only rndc `controls` channel (+ `rndc.key`)
- creates `zones_dir` (`/var/lib/bind/zones`, `root:bind` 2775), the system user `bbkr`
  (member of `bind`), `/etc/bbkr`, `/var/lib/bbkr` (0700) and `/var/log/bbkr` (0750)
- generates `/etc/bbkr/config.yaml` with the detected `rndc` path — **an existing
  config is never overwritten**
- optional firewall rules when `MGMT_CIDR` is set and ufw is active
  (53 open, 9477 management network only, 953 denied externally)
- verifies with `named-checkconf`, `rndc status` and a local `dig`

Useful overrides: `MGMT_CIDR=100.64.0.0/12 LISTEN=100.64.0.1:9477 sudo -E bash init-named.sh`
(or `sudo BIND_REPAIR=discard bash init-named.sh` when repairing a broken bind9 host).

## 2. Install the binary and the systemd unit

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
ReadWritePaths=/var/lib/bind/zones /var/lib/bbkr /var/log/bbkr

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

## 3. Bootstrap an admin token

Run the offline subcommands **as the `bbkr` user** so `tokens.json` stays correctly owned:

```bash
sudo -u bbkr bbkr token create --id admin --role admin --zones '*'
# token created: id=admin role=admin zones=[*]
# bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx   <- shown exactly ONCE
# warning: this plaintext is shown exactly once; store it now
```

The daemon picks the new token up automatically (the subcommand sends `SIGHUP`;
`systemctl reload bbkr` also re-reads config + tokens).

## 4. Pin the certificate fingerprint (clients)

```bash
sudo -u bbkr bbkr fingerprint
# 88c417ac…  (SHA-256 of the DER certificate)
```

Hand this value to clients out-of-band and pin it; do not ship trust-on-first-use.
(Behind a reverse proxy with a CA cert, clients trust the proxy's CA instead — see
[`reverse-proxy.md`](reverse-proxy.md).)

## 5. Verify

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
[API reference](api-reference.md)).
