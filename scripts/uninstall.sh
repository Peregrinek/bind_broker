#!/usr/bin/env bash
# uninstall.sh — remove bbkr from a BIND host (reverses install.sh / init-named.sh).
#
# By DEFAULT this removes only the bbkr daemon (service, binary, system user) and
# leaves BIND, your zones, config and data untouched — the host keeps serving DNS
# and you can reinstall cleanly. Use the flags below to tear down more.
#
# Usage:
#   sudo bash uninstall.sh [options]
#   curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/uninstall.sh | sudo bash -s -- --purge
#
# Options:
#   --with-zones   rndc delzone + delete broker-managed zone files under zones_dir
#                  (also removes their .prev/.jnl/.jbk/.signed siblings) AND the
#                  zone's DNSSEC keys (K<zone>.+*) under key_directory — after
#                  removing a signed+delegated zone, its DS at the parent must be
#                  removed too, or a later re-create with a fresh key goes BOGUS
#   --with-named   undo the host changes init-named.sh made that are safe to
#                  reverse: the systemd-resolved stub drop-in and bbkr's 'bind'
#                  group membership. It does NOT remove the bind9 package or any
#                  zone data. It also PRINTS the named.conf.options lines
#                  init-named added so you can revert them by hand — this script
#                  never auto-edits named.conf.
#   --purge        also delete /etc/bbkr (config), store_dir (cert/key/tokens/
#                  state) and log_dir (audit)
#   --keep-user    keep the 'bbkr' system user (default: remove it)
#   --dry-run      print every action, change nothing
#   -y, --yes      skip the confirmation prompt
#   -h, --help     show this help
#
# Env:
#   CONFIG   path to config.yaml (default /etc/bbkr/config.yaml)
set -euo pipefail

CONFIG="${CONFIG:-/etc/bbkr/config.yaml}"
BIN_PATH=/usr/local/bin/bbkr
UNIT_PATH=/etc/systemd/system/bbkr.service
RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/10-bbkr.conf

WITH_ZONES=0
WITH_NAMED=0
PURGE=0
KEEP_USER=0
DRY=0
YES=0

usage() {
	cat <<'EOF'
usage: sudo bash uninstall.sh [options]

  --with-zones   rndc delzone + delete broker-managed zone files in zones_dir
                 + the zones' DNSSEC keys in key_directory (remove their DS at
                 the parent too)
  --with-named   undo init-named.sh host changes (resolved stub drop-in, bbkr's
                 bind-group membership); prints named.conf bits for manual
                 review; does NOT remove the bind9 package or zone data
  --purge        also delete /etc/bbkr, store_dir and log_dir
  --keep-user    keep the 'bbkr' system user (default: remove it)
  --dry-run      print actions, change nothing
  -y, --yes      skip confirmation
  -h, --help     this help

Env: CONFIG=/etc/bbkr/config.yaml
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
		--with-zones | --with-zone) WITH_ZONES=1 ;;
		--with-named) WITH_NAMED=1 ;;
		--purge) PURGE=1 ;;
		--keep-user) KEEP_USER=1 ;;
		--dry-run) DRY=1 ;;
		-y | --yes) YES=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			echo "unknown option: $1" >&2
			usage >&2
			exit 2
			;;
	esac
	shift
done

log() { echo "[bbkr-uninstall] $*"; }
# run <cmd...>: execute, or just print under --dry-run
run() {
	if [ "$DRY" = 1 ]; then
		echo "[dry-run] $*"
	else
		"$@"
	fi
}

if [ "$(id -u)" != 0 ]; then
	echo "[bbkr-uninstall] ERROR: must run as root" >&2
	exit 1
fi

# read paths from config.yaml (fall back to defaults when absent/unparsable)
cfg() { sed -n "s/^[[:space:]]*$1:[[:space:]]*\"\(.*\)\".*/\1/p" "$CONFIG" 2>/dev/null | head -1; }
ZONES_DIR="$(cfg zones_dir)"
ZONES_DIR="${ZONES_DIR:-/var/lib/bind/zones}"
KEY_DIR="$(cfg key_directory)"
KEY_DIR="${KEY_DIR:-/var/lib/bind/keys}"
STORE_DIR="$(cfg store_dir)"
STORE_DIR="${STORE_DIR:-/var/lib/bbkr}"
LOG_DIR="$(cfg log_dir)"
LOG_DIR="${LOG_DIR:-/var/log/bbkr}"
RNDC="$(command -v rndc 2>/dev/null || echo /usr/sbin/rndc)"

# ------------------------------------------------------------- confirmation
if [ "$DRY" != 1 ] && [ "$YES" != 1 ]; then
	echo "This will uninstall bbkr:"
	echo "  - stop + disable bbkr.service, remove $UNIT_PATH"
	echo "  - remove $BIN_PATH (+ ${BIN_PATH}.prev)"
	[ "$KEEP_USER" = 1 ] || echo "  - remove the 'bbkr' system user"
	[ "$WITH_ZONES" = 1 ] && echo "  - WITH-ZONES: rndc delzone + delete zone files under $ZONES_DIR + DNSSEC keys under $KEY_DIR (DS at parent must be removed too)"
	[ "$WITH_NAMED" = 1 ] && echo "  - WITH-NAMED: remove resolved drop-in + bbkr's bind-group membership"
	[ "$PURGE" = 1 ] && echo "  - PURGE: delete /etc/bbkr, $STORE_DIR, $LOG_DIR"
	printf "Continue? [y/N] "
	read -r ans
	case "$ans" in
		y | Y | yes | YES) ;;
		*)
			echo "aborted"
			exit 1
			;;
	esac
fi

# ---------------------------------------------------------------- 1. service
if systemctl list-unit-files bbkr.service >/dev/null 2>&1; then
	run systemctl stop bbkr || true
	run systemctl disable bbkr || true
fi
if [ -f "$UNIT_PATH" ]; then
	run rm -f "$UNIT_PATH"
fi
run systemctl daemon-reload || true

# ----------------------------------------------------------------- 2. binary
if [ -e "$BIN_PATH" ]; then
	run rm -f "$BIN_PATH"
fi
if [ -e "${BIN_PATH}.prev" ]; then
	run rm -f "${BIN_PATH}.prev"
fi

# ------------------------------------------------------- 3. zones (optional)
if [ "$WITH_ZONES" = 1 ] && [ -d "$ZONES_DIR" ]; then
	shopt -s nullglob
	for f in "$ZONES_DIR"/*.db; do
		z=$(basename "$f" .db)
		log "delzone $z (best effort)"
		run "$RNDC" delzone "$z" || true
		run rm -f "$f" "$f.prev" "$f.jnl" "$f.jbk" "$f.signed" "$f.signed.jnl"
		if [ -d "$KEY_DIR" ]; then
			log "removing DNSSEC keys for $z in $KEY_DIR"
			run find "$KEY_DIR" -maxdepth 1 -name "K${z}.+*" -exec rm -f {} +
		fi
	done
	shopt -u nullglob
fi

# ------------------------------------------- 4. named host bits (optional)
if [ "$WITH_NAMED" = 1 ]; then
	if [ -f "$RESOLVED_DROPIN" ]; then
		run rm -f "$RESOLVED_DROPIN"
		run systemctl restart systemd-resolved || true
	fi
	if id bbkr >/dev/null 2>&1; then
		run gpasswd -d bbkr bind || true
	fi
	log "NOTE: init-named.sh also added these to /etc/bind/named.conf.options —"
	log "      review/remove them by hand (named.conf is never auto-edited here):"
	log "        allow-new-zones yes;   recursion no;   key-directory \"...\";"
	log "        include \"/etc/bind/rndc.key\";   controls { inet 127.0.0.1 port 953 ...; };"
	log "      It also created /etc/bind/rndc.key; named's control channel still needs it,"
	log "      so it is left in place."
fi

# ------------------------------------------------------------------ 5. user
if [ "$KEEP_USER" != 1 ] && id bbkr >/dev/null 2>&1; then
	run userdel bbkr || true
	run groupdel bbkr 2>/dev/null || true
fi

# ------------------------------------------------------- 6. purge (optional)
if [ "$PURGE" = 1 ]; then
	run rm -rf /etc/bbkr
	run rm -rf "$STORE_DIR"
	run rm -rf "$LOG_DIR"
fi

log "done. BIND and zone data left intact unless a flag said otherwise."
