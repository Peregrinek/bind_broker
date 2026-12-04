# Operating bbkr

Day-2 tasks for a running broker. Installation is covered in [`install.md`](install.md);
the HTTP contract in [`api-reference.md`](api-reference.md).

## Operations

| Task | How |
|---|---|
| Structured logs | journald (`journalctl -u bbkr`), JSON via slog |
| Live log stream (remote debug) | `curl -N -H "Authorization: Bearer $TOKEN" https://<host>/rzovr/v1/logs/stream` — SSE tail of the daemon's slog output (all levels), admin only (see [api-reference §6.15](api-reference.md)) |
| Audit trail | `/var/log/bbkr/audit.jsonl`; rotated daily into `audit-YYYYMMDD.jsonl.tar.gz`, retention = `logging.audit_keep_days` |
| Reload config/tokens | `systemctl reload bbkr` (SIGHUP) |
| Rotate token | `bbkr token create` new → distribute → `bbkr token revoke --id old` |
| Replace certificate | put new `broker.crt`/`broker.key` into `store_dir`, `systemctl restart bbkr`, re-pin clients |
| Rollback of a bad change | automatic: every failed mutation restores `<zone>.db.prev` and reloads |

## DNSSEC

Signing is per-zone and driven entirely through the API:

1. **Enable** — `POST /rzovr/v1/zones/<zone>/dnssec {"enabled":true}`. The response (and
   `GET …/dnssec`) carries `ds[]`: the DS record to publish at the parent.
2. **Publish the DS at the parent** — add a DS record for the child in the parent zone
   (registrar / Cloudflare / etc.) using the four fields from `ds[]`
   (`keytag`, `algorithm`, `digest_type`, `digest`).
3. **Verify + activate** — `POST /rzovr/v1/zones/<zone>/dnssec:checkds {}`. The broker queries
   the configured `resolver` (default `system`) for the DS the parent actually publishes and,
   **only if it matches**, runs `rndc dnssec -checkds published` to advance named's policy state
   (`ds: hidden → published`). `matched:false` means the DS isn't at the parent yet (or
   differs) — named is left untouched; retry after propagation.

```bash
TOKEN=bb_xxx; H=https://<host>
curl -sk -X POST $H/rzovr/v1/zones/example.com/dnssec \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"enabled":true}'
# ...publish the returned ds[] at the parent, wait for propagation, then:
curl -sk -X POST $H/rzovr/v1/zones/example.com/dnssec:checkds \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

> **zones_dir must be writable by named.** DNSSEC inline-signing makes named write
> `.signed.jnl` / `.jbk` next to the master file. Ubuntu's AppArmor profile for named
> (`/etc/bind/** r,` read-only, `/var/lib/bind/** rw,`) means a `zones_dir` under `/etc/bind`
> silently fails to sign (`journalctl -u named` shows `permission denied`; `journalctl -k`
> shows `apparmor="DENIED" … profile="named"`). The default is now `/var/lib/bind/zones`.
> Migrate an older install:
>
> ```bash
> sudo systemctl stop bbkr
> sudo install -d -m 2775 -o root -g bind /var/lib/bind/zones
> sudo mv /etc/bind/zones/*.db* /var/lib/bind/zones/ 2>/dev/null || true
> sudo sed -i 's#^zones_dir:.*#zones_dir: "/var/lib/bind/zones"#' /etc/bbkr/config.yaml
> # set bbkr.service ReadWritePaths to /var/lib/bind/zones, then:
> sudo systemctl daemon-reload && sudo systemctl restart named bbkr
> ```
>
> Or keep `/etc/bind/zones` and grant named write access via an AppArmor local override:
> `echo '/etc/bind/zones/** rwk,' | sudo tee -a /etc/apparmor.d/local/usr.sbin.named && sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.named`.

## Upgrade

`scripts/update.sh` swaps `/usr/local/bin/bbkr` and restarts the service, preserving
`store_dir` (cert/key, tokens, zone registry), `config.yaml` and all zone files. It
verifies sha256, keeps the previous binary at `/usr/local/bin/bbkr.prev`, and rolls
back automatically if the new version fails to come up.

```bash
# latest release:
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/update.sh | sudo bash
# pin a version, or use a local binary:
sudo VERSION=v0.1.0 bash update.sh
sudo BBKR_BIN=./bin/bbkr bash update.sh
```

Notes:

- Re-installing the **same** version is a no-op unless `FORCE=1` is set (relevant when a
  tag is re-cut with the same version string).
- A restart clears the in-memory idempotency table, so a client retrying a pre-upgrade
  `Idempotency-Key` will re-execute rather than replay.
- For systemd-unit or config-schema changes, re-run `install.sh` instead (it rewrites the
  unit); `update.sh` deliberately touches only the binary.

## Uninstall

`scripts/uninstall.sh` reverses the install. By default it removes **only** the bbkr
daemon (service, binary, `bbkr` user) and leaves BIND, your zones, config and data
untouched, so the host keeps serving DNS:

```bash
sudo bash scripts/uninstall.sh --dry-run   # preview
sudo bash scripts/uninstall.sh             # remove the daemon only
```

Flags for a deeper teardown:

| Flag | Effect |
|---|---|
| `--with-zones` | `rndc delzone` + delete broker-managed zone files in `zones_dir` (and their `.prev`/`.jnl`/`.jbk`/`.signed` siblings) + the zones' DNSSEC keys (`K<zone>.+*`) under `key_directory` — after removing a signed+delegated zone, remove its DS at the parent too |
| `--with-named` | undo init-named.sh host changes (systemd-resolved stub drop-in, bbkr's `bind`-group membership); **prints** the `named.conf.options` lines it added for manual review — named.conf is never auto-edited. Does **not** remove the bind9 package or any zone data |
| `--purge` | also delete `/etc/bbkr`, `store_dir` (cert/key/tokens/state) and `log_dir` (audit) |
| `--keep-user` | keep the `bbkr` system user |
| `-y` / `--dry-run` | skip confirmation / preview only |

Full removal:

```bash
sudo bash scripts/uninstall.sh --with-zones --with-named --purge -y
```
