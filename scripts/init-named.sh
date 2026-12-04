#!/usr/bin/env bash
# init-named.sh — idempotently provision a BIND host for bbkr (DESIGN §5.7).
#
# Targets Debian/Ubuntu (apt). Safe to re-run. Never overwrites an existing
# /etc/bbkr/config.yaml (reports drift instead).
#
# Environment overrides:
#   ZONES_DIR     default /var/lib/bind/zones
#   STORE_DIR     default /var/lib/bbkr
#   LOG_DIR       default /var/log/bbkr
#   LISTEN        default 127.0.0.1:9477
#   MGMT_CIDR     default empty; when set, also used for optional ufw rules
#   UPSTREAM_DNS  default "1.1.1.1 9.9.9.9" (host resolv.conf, never local BIND)
#   BIND_REPAIR   what to do with a leftover /etc/bind when the bind9 dpkg state
#                 is broken (half-configured / conffiles missing): auto (default,
#                 back up then purge+reinstall; refuse if /etc/bind exists with no
#                 bind9 package at all), backup, discard, abort
set -euo pipefail

ZONES_DIR="${ZONES_DIR:-/var/lib/bind/zones}"
STORE_DIR="${STORE_DIR:-/var/lib/bbkr}"
LOG_DIR="${LOG_DIR:-/var/log/bbkr}"
LISTEN="${LISTEN:-127.0.0.1:9477}"
MGMT_CIDR="${MGMT_CIDR:-}"
DNS_ADDR="${DNS_ADDR:-127.0.0.1:53}"   # local named query address for bbkr (SOA checks + AXFR)
UPSTREAM_DNS="${UPSTREAM_DNS:-1.1.1.1 9.9.9.9}"
KEY_DIR="/var/lib/bind/keys"
BBKR_CONF="/etc/bbkr/config.yaml"

log() { echo "[init-named] $*"; }
die() { echo "[init-named] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "must run as root"

# ------------------------------------------------- 0. bind9 state pre-check
# Broken leftovers silently kill `apt-get install bind9`: with a half-configured
# dpkg state the postinst fails on missing conffiles (and `--reinstall` never
# re-unpacks them — it only re-runs configure), while a leftover /etc/bind with
# no bind9 package makes dpkg keep stale modified conffiles on a fresh install.
# Detect both and repair via purge + reinstall, backing up or discarding the old
# /etc/bind first (BIND_REPAIR, see header). A healthy host's existing named
# configuration is never touched.
BIND_REPAIR="${BIND_REPAIR:-auto}"
case "$BIND_REPAIR" in
	auto | backup | discard | abort) ;;
	*) die "invalid BIND_REPAIR=$BIND_REPAIR (want: auto|backup|discard|abort)" ;;
esac

bind9_state=$(dpkg-query -W -f='${Status}' bind9 2>/dev/null | awk '{print $NF}') || bind9_state=""
etc_bind_leftover=0
if [ -d /etc/bind ] && [ -n "$(ls -A /etc/bind 2>/dev/null)" ]; then etc_bind_leftover=1; fi

repair_needed=0
case "$bind9_state" in
	installed)
		if [ ! -f /etc/bind/named.conf ]; then
			log "bind9 is marked installed but /etc/bind/named.conf is missing (broken host state)"
			repair_needed=1
		fi
		;;
	"" | config-files)
		if [ "$etc_bind_leftover" = 1 ]; then
			if [ "$BIND_REPAIR" = auto ]; then
				die "/etc/bind has content but bind9 is not installed (dpkg state: '${bind9_state:-none}'); it may belong to a source-built BIND. Re-run with BIND_REPAIR=backup (keep a copy under /etc/bind.bak.<ts>) or BIND_REPAIR=discard to let this script take over."
			fi
			log "leftover /etc/bind without an installed bind9 package (state: '${bind9_state:-none}')"
			repair_needed=1
		fi
		;;
	*) # unpacked / half-installed / half-configured / triggers-* ...
		log "bind9 dpkg state is '$bind9_state' (broken)"
		repair_needed=1
		;;
esac

if [ "$repair_needed" = 1 ]; then
	if [ "$BIND_REPAIR" = abort ]; then
		die "BIND_REPAIR=abort: refusing to repair broken bind9 state (dpkg: '${bind9_state:-none}'). Manual fix: apt-get purge -y bind9 && apt-get install -y bind9"
	fi
	repair_mode="$BIND_REPAIR"
	[ "$repair_mode" = auto ] && repair_mode=backup
	if [ "$etc_bind_leftover" = 1 ]; then
		if [ "$repair_mode" = discard ]; then
			log "discarding /etc/bind (BIND_REPAIR=discard)"
			rm -rf /etc/bind
		else
			BIND_BAK="/etc/bind.bak.$(date -u +%Y%m%dT%H%M%SZ)"
			log "backing up /etc/bind -> $BIND_BAK"
			mv /etc/bind "$BIND_BAK"
		fi
	fi
	log "purging broken bind9 package state (will reinstall)"
	apt-get purge -y -qq bind9 >/dev/null 2>&1 || dpkg --purge --force-all bind9 >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------- 1. install
if ! command -v named >/dev/null 2>&1; then
	command -v apt-get >/dev/null 2>&1 || die "bind9 not installed and no apt-get (RHEL support is v0.1)"
	log "installing bind9"
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq bind9 bind9utils dnsutils \
		|| die "apt-get install bind9 failed (see dpkg output above)"
else
	log "bind9 already installed: $(command -v named)"
fi
[ -f /etc/bind/named.conf ] \
	|| die "/etc/bind/named.conf missing after install — broken host state; check 'dpkg -s bind9' and 'ls -la /etc/bind'"

NAMED_BIN="$(command -v named)"
RNDC_BIN="$(command -v rndc)"

# unit name differs across images — never hardcode
UNIT=""
for u in bind9.service named.service; do
	if systemctl list-unit-files "$u" >/dev/null 2>&1 && systemctl list-unit-files "$u" | grep -q "^$u"; then
		UNIT="$u"; break
	fi
done
[ -n "$UNIT" ] || die "cannot find bind unit (bind9.service/named.service)"
log "bind unit: $UNIT"

# ------------------------------------------------- 2. systemd-resolved stub
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
	if ! grep -rqs "DNSStubListener=no" /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/ 2>/dev/null; then
		log "disabling systemd-resolved stub listener (port 53 conflict)"
		mkdir -p /etc/systemd/resolved.conf.d
		printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/10-bbkr.conf
		systemctl restart systemd-resolved || true
	fi
	# host resolv.conf must never point at the local authoritative BIND
	if [ -L /etc/resolv.conf ] || grep -qs "127.0.0.53" /etc/resolv.conf; then
		log "pointing /etc/resolv.conf at upstream resolvers: $UPSTREAM_DNS"
		rm -f /etc/resolv.conf
		: > /etc/resolv.conf
		for ns in $UPSTREAM_DNS; do echo "nameserver $ns" >> /etc/resolv.conf; done
	fi
else
	log "systemd-resolved not active, skipping stub handling"
	if [ -L /etc/resolv.conf ] && grep -qs "127.0.0.53" /etc/resolv.conf 2>/dev/null; then
		log "WARNING: resolv.conf points at 127.0.0.53 but resolved is inactive"
	fi
fi

# --------------------------------------------------- 3. named.conf.options
OPTS=/etc/bind/named.conf.options
[ -f "$OPTS" ] || die "$OPTS missing (bind9 package broken?)"

ensure_option() { # $1 = directive text, $2 = grep pattern
	if ! grep -qsE "$2" "$OPTS"; then
		log "adding '$1' to named.conf.options"
		awk -v line="\t$1" 'BEGIN{done=0} /^options \{/ && !done {print; print line; done=1; next} {print}' \
			"$OPTS" > "$OPTS.tmp" && mv "$OPTS.tmp" "$OPTS"
	fi
}
ensure_option "allow-new-zones yes;"        "^[[:space:]]*allow-new-zones[[:space:]]+yes;"
ensure_option "recursion no;"              "^[[:space:]]*recursion[[:space:]]+no;"
ensure_option "key-directory \"$KEY_DIR\";" "^[[:space:]]*key-directory"

# rndc key + controls channel (loopback only)
if [ ! -f /etc/bind/rndc.key ]; then
	log "generating /etc/bind/rndc.key"
	"$RNDC_BIN"-confgen -a -c /etc/bind/rndc.key 2>/dev/null || rndc-confgen -a -c /etc/bind/rndc.key
	chown bind:bind /etc/bind/rndc.key
	chmod 0640 /etc/bind/rndc.key
fi
if ! grep -qs "controls" "$OPTS" /etc/bind/named.conf /etc/bind/named.conf.local 2>/dev/null; then
	log "adding rndc controls channel (127.0.0.1:953 only)"
	cat >> "$OPTS" <<'EOF'

include "/etc/bind/rndc.key";

controls {
	inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };
};
EOF
fi

# ------------------------------------------------------- 4. dirs and user
if ! getent group bind >/dev/null; then die "bind group missing"; fi
if ! id bbkr >/dev/null 2>&1; then
	log "creating system user bbkr"
	useradd --system --home-dir "$STORE_DIR" --no-create-home --shell /usr/sbin/nologin bbkr
fi
usermod -aG bind bbkr 2>/dev/null || true

install -d -m 2775 -o root -g bind "$ZONES_DIR"
install -d -m 0770 -o bind -g bind "$KEY_DIR"
install -d -m 0755 -o root -g root /etc/bbkr
install -d -m 0700 -o bbkr -g bbkr "$STORE_DIR"
install -d -m 0750 -o bbkr -g bbkr "$LOG_DIR"

# ------------------------------------------------------------- 5. firewall
if [ -n "$MGMT_CIDR" ] && command -v ufw >/dev/null 2>&1 && ufw status | grep -qi active; then
	log "applying ufw rules (53 any, ${LISTEN##*:} from $MGMT_CIDR, 953 denied externally)"
	ufw allow 53 >/dev/null
	ufw allow from "$MGMT_CIDR" to any port "${LISTEN##*:}" proto tcp >/dev/null
	ufw deny 953/proto tcp >/dev/null
else
	log "ufw inactive or MGMT_CIDR unset, skipping firewall (ensure 953/9477 are firewalled)"
fi

# ------------------------------------------------------ 6. generate config
if [ -f "$BBKR_CONF" ]; then
	log "$BBKR_CONF exists, leaving it untouched"
else
	log "generating $BBKR_CONF (rndc=$RNDC_BIN)"
	cat > "$BBKR_CONF" <<EOF
listen: "$LISTEN"
dns_addr: "$DNS_ADDR"
resolver: "system"
store_dir: "$STORE_DIR"
log_dir: "$LOG_DIR"
zones_dir: "$ZONES_DIR"
mgmt_cidr: "$MGMT_CIDR"
rndc:
  path: "$RNDC_BIN"
  timeout_s: 10
zone_guard:
  allowed_suffixes: []
dnssec:
  policy: "default"
  key_directory: "$KEY_DIR"
logging:
  level: "info"
  audit_keep_days: 30
EOF
	chmod 0600 "$BBKR_CONF"
	chown bbkr:bbkr "$BBKR_CONF"
fi

# ------------------------------------------------------------- 7. verify
named-checkconf /etc/bind/named.conf || die "named-checkconf failed"
systemctl enable "$UNIT" >/dev/null 2>&1 || true
if systemctl is-active --quiet "$UNIT"; then
	systemctl restart "$UNIT"
else
	systemctl start "$UNIT"
fi
sleep 1
systemctl is-active --quiet "$UNIT" || die "$UNIT is not running"
rndc status >/dev/null 2>&1 || die "rndc status failed (controls/key problem)"
dig +norec +tries=1 +time=2 @"${DNS_ADDR%%:*}" version.bind txt chaos >/dev/null 2>&1 \
	|| die "named is not answering queries on ${DNS_ADDR} (check listen-on / WSL mirrored-mode DNS interception)"

log "done. named=$("$NAMED_BIN" -V | head -1 | awk '{print $2}') unit=$UNIT"
log "zones_dir=$ZONES_DIR store_dir=$STORE_DIR log_dir=$LOG_DIR config=$BBKR_CONF"
log "next: install the bbkr binary + bbkr.service, then: bbkr token create --id admin --role admin"
