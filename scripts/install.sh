#!/usr/bin/env bash
# install.sh — one-shot bbkr deployment for a BIND host.
#
# Internet one-liner:
#   curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
# From a checkout / with a prebuilt binary:
#   sudo BBKR_BIN=./bin/bbkr bash scripts/install.sh
#
# Steps: fetch binary (GitHub release or $BBKR_BIN) -> run init-named.sh ->
# install /usr/local/bin/bbkr + bbkr.service -> start -> bootstrap first admin
# token (if none) -> print TLS fingerprint -> health check. Idempotent /
# upgrade-safe.
#
# Env:
#   BBKR_BIN    path to a local linux bbkr binary (skips the release download)
#   VERSION     release tag to download, e.g. v0.0.1 (default: latest release)
#   REF         git ref for raw.githubusercontent fetches (default: main)
#   LISTEN / MGMT_CIDR / DNS_ADDR / ZONES_DIR / STORE_DIR / LOG_DIR / UPSTREAM_DNS /
#   BIND_REPAIR   forwarded to init-named.sh (set them before sudo, e.g.
#               `sudo MGMT_CIDR=100.64.0.0/12 bash install.sh`). BIND_REPAIR
#               (auto|backup|discard|abort) controls recovery when the host's
#               bind9 dpkg state is broken; see init-named.sh header.
#
# Options:
#   --with-proxy[=URL]
#               route the GitHub downloads (API / release tarball / raw fetches)
#               through an HTTP or SOCKS proxy — `sudo` strips the caller's
#               proxy env, so one-liner installs behind a proxy need this:
#                 curl -fsSL <install.sh> | sudo PROXY=http://127.0.0.1:8080 bash -s -- --with-proxy
#               URL resolution: `=URL` argument, else $PROXY, else an already
#               set https_proxy/all_proxy. apt (init-named.sh) inherits the
#               exported proxy env as well. Local health-check curls always
#               bypass the proxy (no_proxy).
#   -h, --help  show this help
set -euo pipefail

usage() {
	sed -n '2,40p' "${BASH_SOURCE[0]:-$0}" | grep '^#' | cut -c3-
}

WITH_PROXY=0
PROXY_URL="${PROXY:-}"
while [ $# -gt 0 ]; do
	case "$1" in
		--with-proxy) WITH_PROXY=1 ;;
		--with-proxy=*) WITH_PROXY=1; PROXY_URL="${1#--with-proxy=}" ;;
		-h | --help) usage; exit 0 ;;
		*) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
	esac
	shift
done
if [ "$WITH_PROXY" = 1 ]; then
	[ -n "$PROXY_URL" ] || PROXY_URL="${https_proxy:-${HTTPS_PROXY:-${all_proxy:-${ALL_PROXY:-}}}}"
	if [ -z "$PROXY_URL" ]; then
		echo "[bbkr-install] ERROR: --with-proxy given but no proxy URL found;" >&2
		echo "[bbkr-install]        use --with-proxy=http://HOST:PORT (or socks5h://HOST:PORT), or set PROXY=..." >&2
		exit 2
	fi
	case "$PROXY_URL" in
		*@*) echo "[bbkr-install] downloads via proxy: <URL contains credentials, hidden>" ;;
		*) echo "[bbkr-install] downloads via proxy: $PROXY_URL" ;;
	esac
	export http_proxy="$PROXY_URL" https_proxy="$PROXY_URL" all_proxy="$PROXY_URL"
	export HTTP_PROXY="$PROXY_URL" HTTPS_PROXY="$PROXY_URL" ALL_PROXY="$PROXY_URL"
	no_proxy="127.0.0.1,localhost,::1${no_proxy:+,$no_proxy}"
	export no_proxy NO_PROXY="$no_proxy"
fi

REPO="Peregrinek/bind_broker"
REF="${REF:-main}"
RAW="https://raw.githubusercontent.com/${REPO}/${REF}"
BIN_PATH=/usr/local/bin/bbkr
UNIT_PATH=/etc/systemd/system/bbkr.service
CONFIG=/etc/bbkr/config.yaml

log() { echo "[bbkr-install] $*"; }
die() { echo "[bbkr-install] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "must run as root"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

case "$(uname -m)" in
	x86_64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported architecture: $(uname -m)" ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ------------------------------------------------------------ 1. init script
# prefer the sibling copy (repo checkout / release tarball), else fetch from raw
SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
HERE=""
[ -f "$SCRIPT_PATH" ] && HERE=$(cd "$(dirname "$SCRIPT_PATH")" && pwd)
INIT="${HERE:+$HERE/init-named.sh}"
if [ -z "$INIT" ] || [ ! -f "$INIT" ]; then
	log "fetching init-named.sh from ${RAW}/scripts/init-named.sh"
	curl -fsSL --connect-timeout 10 --max-time 60 "${RAW}/scripts/init-named.sh" -o "$TMP/init-named.sh" \
		|| die "cannot fetch init-named.sh (set REF or run from a checkout)"
	INIT="$TMP/init-named.sh"
fi

# ---------------------------------------------------------------- 2. binary
if [ -n "${BBKR_BIN:-}" ]; then
	[ -f "$BBKR_BIN" ] || die "BBKR_BIN not found: $BBKR_BIN"
	cp "$BBKR_BIN" "$TMP/bbkr"
	log "using local binary: $BBKR_BIN"
else
	VER="${VERSION:-}"
	if [ -z "$VER" ]; then
		log "resolving latest release tag"
		VER=$(curl -fsSL --connect-timeout 10 --max-time 30 "https://api.github.com/repos/${REPO}/releases/latest" |
			sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || true)
		[ -n "$VER" ] || die "cannot resolve latest release (set VERSION=vX.Y.Z or BBKR_BIN=...)"
	fi
	BASE="bbkr-${VER}-linux-${ARCH}"
	URL="https://github.com/${REPO}/releases/download/${VER}/${BASE}.tar.gz"
	log "downloading $URL"
	curl -fsSL --connect-timeout 10 --max-time 600 "$URL" -o "$TMP/${BASE}.tar.gz" || die "download failed: $URL"
	if curl -fsSL --connect-timeout 10 --max-time 60 "https://github.com/${REPO}/releases/download/${VER}/checksums.txt" \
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
"$TMP/bbkr" version >/dev/null 2>&1 || die "binary does not run on this host (wrong arch/libc?)"
log "binary ok: $("$TMP/bbkr" version)"

# ------------------------------------------------------- 3. init BIND host
log "initializing BIND host (idempotent)"
bash "$INIT"

# ------------------------------------------------- 4. binary + unit + start
if systemctl is-active --quiet bbkr 2>/dev/null; then
	log "stopping running bbkr for upgrade"
	systemctl stop bbkr
fi
install -m 0755 "$TMP/bbkr" "$BIN_PATH"

cat > "$UNIT_PATH" <<'EOF'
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

# keep ReadWritePaths in sync with a customized config.yaml
if [ -f "$CONFIG" ]; then
	zdir=$(sed -n 's/^zones_dir:[[:space:]]*"\(.*\)".*/\1/p' "$CONFIG" | head -1)
	sdir=$(sed -n 's/^store_dir:[[:space:]]*"\(.*\)".*/\1/p' "$CONFIG" | head -1)
	ldir=$(sed -n 's/^log_dir:[[:space:]]*"\(.*\)".*/\1/p' "$CONFIG" | head -1)
	if [ -n "$zdir" ] && [ -n "$sdir" ] && [ -n "$ldir" ]; then
		sed -i "s|^ReadWritePaths=.*|ReadWritePaths=${zdir} ${sdir} ${ldir}|" "$UNIT_PATH"
	fi
fi

systemctl daemon-reload
systemctl enable bbkr >/dev/null 2>&1
systemctl restart bbkr
sleep 1
systemctl is-active --quiet bbkr || { journalctl -u bbkr -n 20 --no-pager; die "bbkr failed to start"; }
log "bbkr service active"

# ------------------------------------------------------ 5. bootstrap token
# Capture the create output (the plaintext is printed here and ONLY here) so it
# can be repeated inside the "deployment complete" summary below, where it is
# far easier to spot and copy than buried mid-install.
TOKEN_CREATED=""
if su -s /bin/bash bbkr -c "$BIN_PATH token list" 2>/dev/null | grep -q "^no tokens"; then
	log "no tokens yet — creating initial admin token (plaintext shown ONCE, repeated in the summary below)"
	TOKEN_CREATED=$(su -s /bin/bash bbkr -c "$BIN_PATH token create --id admin --role admin" 2>&1) \
		|| die "token create failed: ${TOKEN_CREATED}"
else
	log "token store already populated, leaving it untouched"
fi

# ------------------------------------------- 6. fingerprint + health check
FP=$(su -s /bin/bash bbkr -c "$BIN_PATH fingerprint" 2>/dev/null || echo "<unavailable>")
LISTEN_ADDR=$(sed -n 's/^listen:[[:space:]]*"\(.*\)".*/\1/p' "$CONFIG" 2>/dev/null | head -1)
LISTEN_ADDR=${LISTEN_ADDR:-127.0.0.1:9477}
HEALTH=$(curl -sk --noproxy '*' --max-time 5 "https://${LISTEN_ADDR}/health" || true)

echo
log "============================================================"
log " deployment complete"
log "   listen      : https://${LISTEN_ADDR}"
log "   tls sha256  : ${FP}   (pin this on clients, out of band)"
log "   health      : ${HEALTH:-<no response from this host — check firewall/listen>}"
log "   config      : ${CONFIG}"
log "   logs        : journalctl -u bbkr | ${LOG_DIR:-/var/log/bbkr}/audit.jsonl"
if [ -n "$TOKEN_CREATED" ]; then
	log " ------------------------------------------------------------"
	log " initial admin token (plaintext shown ONCE — copy it now):"
	while IFS= read -r _tok_line; do
		log "   ${_tok_line}"
	done <<< "$TOKEN_CREATED"
	log " ------------------------------------------------------------"
else
	log " admin token : store already populated (plaintext not re-shown)"
fi
log " verify e2e    : sudo TOKEN=bb_xxx DNS=127.0.0.1 bash tools/e2e.sh"
log "============================================================"
