# Operating bbkr

Day-2 tasks for a running broker. Installation is covered in [`install.md`](install.md);
the HTTP contract in [`api-reference.md`](api-reference.md).

## Operations

| Task | How |
|---|---|
| Structured logs | journald (`journalctl -u bbkr`), JSON via slog |
| Live log stream (remote debug) | `curl -N -H "Authorization: Bearer $TOKEN" https://<host>/rzovr/v1/logs/stream` — SSE tail of the daemon's slog output, admin only (see [api-reference §6.14](api-reference.md)) |
| Audit trail | `/var/log/bbkr/audit.jsonl`; rotated daily into `audit-YYYYMMDD.jsonl.tar.gz`, retention = `logging.audit_keep_days` |
| Reload config/tokens | `systemctl reload bbkr` (SIGHUP) |
| Rotate token | `bbkr token create` new → distribute → `bbkr token revoke --id old` |
| Replace certificate | put new `broker.crt`/`broker.key` into `store_dir`, `systemctl restart bbkr`, re-pin clients |
| Rollback of a bad change | automatic: every failed mutation restores `<zone>.db.prev` and reloads |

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
