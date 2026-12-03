#!/usr/bin/env bash
# update.sh — in-place bbkr binary upgrade (config / tokens / zones preserved).
#
# Unlike install.sh (full provisioning: init-named, user, config, firewall,
# first token), this ONLY swaps /usr/local/bin/bbkr and restarts the service.
# store_dir (cert/key, tokens.json, state.json), /etc/bbkr/config.yaml and
# zones_dir are left untouched. If the new binary fails to come up, the
# previous binary is restored automatically and the service is restarted.
#
# Internet one-liner:
#   curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/update.sh | sudo bash
# Pin a version / use a local binary:
#   sudo VERSION=v0.0.2 bash update.sh
#   sudo BBKR_BIN=./bin/bbkr bash update.sh
#
# Env:
#   BBKR_BIN   path to a local linux bbkr binary (skips the release download)
#   VERSION    release tag to install, e.g. v0.0.2 (default: latest release)
#   FORCE      set to 1 to reinstall even when the version is unchanged
#
# Note: for systemd-unit or config-schema changes, re-run install.sh instead —
# update.sh deliberately does not touch the unit or config.
set -euo pipefail

REPO="Peregrinek/bind_broker"
BIN_PATH=/usr/local/bin/bbkr
PREV_PATH=/usr/local/bin/bbkr.prev
CONFIG=/etc/bbkr/config.yaml

log() { echo "[bbkr-update] $*"; }
die() { echo "[bbkr-update] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "must run as root"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
[ -x "$BIN_PATH" ] || die "bbkr not installed at $BIN_PATH — run install.sh first"
systemctl cat bbkr >/dev/null 2>&1 || die "bbkr.service not found — run install.sh first"

case "$(uname -m)" in
	x86_64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported architecture: $(uname -m)" ;;
esac

OLD_VER="$("$BIN_PATH" version 2>/dev/null || echo '<unknown>')"
log "installed version: ${OLD_VER}"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ------------------------------------------------------------ resolve binary
if [ -n "${BBKR_BIN:-}" ]; then
	[ -f "$BBKR_BIN" ] || die "BBKR_BIN not found: $BBKR_BIN"
	cp "$BBKR_BIN" "$TMP/bbkr"
	log "using local binary: $BBKR_BIN"
else
	VER="${VERSION:-}"
	if [ -z "$VER" ]; then
		log "resolving latest release tag"
		VER=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" |
			sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
		[ -n "$VER" ] || die "cannot resolve latest release (set VERSION=vX.Y.Z or BBKR_BIN=...)"
	fi
	BASE="bbkr-${VER}-linux-${ARCH}"
	URL="https://github.com/${REPO}/releases/download/${VER}/${BASE}.tar.gz"
	log "downloading $URL"
	curl -fsSL "$URL" -o "$TMP/${BASE}.tar.gz" || die "download failed: $URL"
	if curl -fsSL "https://github.com/${REPO}/releases/download/${VER}/checksums.txt" \
		-o "$TMP/checksums.txt" 2>/dev/null; then
		(cd "$TMP" && grep " ${BASE}.tar.gz\$" checksums.txt | sha256sum -c -) \
			|| die "sha256 verification failed for ${BASE}.tar.gz"
		log "sha256 verified"
	else
		log "WARNING: checksums.txt unavailable, skipped verification"
	fi
	tar -C "$TMP" -xzf "$TMP/${BASE}.tar.gz"
	found=$(find "$TMP" -type f -name bbkr ! -name "*.tar.gz" | head -1)
	[ -n "$found" ] || die "bbkr binary not found inside ${BASE}.tar.gz"
	cp "$found" "$TMP/bbkr"
fi
chmod 0755 "$TMP/bbkr"
"$TMP/bbkr" version >/dev/null 2>&1 || die "new binary does not run on this host (wrong arch/libc?)"
NEW_VER="$("$TMP/bbkr" version 2>/dev/null || echo '<unknown>')"
log "new version: ${NEW_VER}"

if [ "$OLD_VER" = "$NEW_VER" ] && [ "${FORCE:-0}" != "1" ]; then
	log "already up to date (${NEW_VER}); set FORCE=1 to reinstall anyway"
	exit 0
fi

# ------------------------------------------------- swap binary + restart
rollback() {
	log "rolling back to previous binary (${OLD_VER})"
	[ -f "$PREV_PATH" ] && install -m 0755 "$PREV_PATH" "$BIN_PATH"
	systemctl restart bbkr >/dev/null 2>&1 || true
	journalctl -u bbkr -n 30 --no-pager || true
}

log "stopping bbkr"
systemctl stop bbkr
cp -f "$BIN_PATH" "$PREV_PATH" 2>/dev/null || true
install -m 0755 "$TMP/bbkr" "$BIN_PATH"
systemctl daemon-reload
log "starting bbkr"
systemctl restart bbkr >/dev/null 2>&1 || true
sleep 1
if ! systemctl is-active --quiet bbkr; then
	rollback
	die "update failed; previous binary restored (${OLD_VER})"
fi

# ------------------------------------------------------------- health check
LISTEN_ADDR=$(sed -n 's/^listen:[[:space:]]*"\(.*\)".*/\1/p' "$CONFIG" 2>/dev/null | head -1)
LISTEN_ADDR=${LISTEN_ADDR:-127.0.0.1:9477}
HEALTH=$(curl -sk --max-time 5 "https://${LISTEN_ADDR}/health" || true)

echo
log "============================================================"
log " update complete"
log "   version : ${OLD_VER} -> ${NEW_VER}"
log "   listen  : https://${LISTEN_ADDR}"
log "   health  : ${HEALTH:-<no response — check journalctl -u bbkr>}"
log "   backup  : ${PREV_PATH} (previous binary; rm once satisfied)"
log "   config / tokens / zones: untouched"
log "   note    : restart clears the in-memory idempotency table; a client"
log "             retrying a pre-update Idempotency-Key re-executes (no replay)"
log "============================================================"
