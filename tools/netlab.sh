#!/usr/bin/env bash
# netlab.sh — disposable DNS laboratory in WSL/Linux network namespaces.
#
# Topology (all inside private netns; host named/bind is left untouched):
#
#   default netns  br-lab 10.99.0.1/24          <- observation point (dig/curl)
#     ├─ ns-parent   10.99.0.10  BIND: shadow.mask (signed in stage 2)
#     │                         bbkr :9477      ≈ falaise.top / registry role
#     ├─ ns-child    10.99.0.11  BIND: s.shadow.mask (+ bbkr-managed subzones)
#     │                         bbkr :9477      ≈ genesis / s.falaise.top role
#     └─ ns-resolver 10.99.0.2   unbound stub resolver for shadow.mask
#
# Why netns: the WSL mirrored-mode loopback DNS interception and the
# all-or-nothing interface binding gotchas (AGENTS.md) do not exist inside a
# private netns — named binds 127.0.0.1:53 and its veth address normally, and
# each ns gets its own rndc at 127.0.0.1:953.
#
# Usage:
#   sudo bash tools/netlab.sh up        # build everything (idempotent: down+up)
#   sudo bash tools/netlab.sh test      # dig/curl assertion matrix
#   sudo bash tools/netlab.sh status    # processes, addresses, ports
#   sudo bash tools/netlab.sh logs parent|child|resolver [n]
#   sudo bash tools/netlab.sh token child|parent
#   sudo bash tools/netlab.sh down      # tear down (configs/logs kept)
#
# Env:
#   DOMAIN     default shadow.mask
#   NET        default 10.99.0        (.1 host, .2 resolver, .10 parent, .11 child)
#   BBKR_BIN   default <repo>/bin/bbkr-amd64 when present (else bbkr on PATH)
#   DNSSEC     default 1: sign both static zones (inline-signing, dnssec-policy
#              "default"), anchor unbound at shadow.mask's DS, publish DS for
#              s.shadow.mask, and run the full BOGUS/secure/insecure matrix.
#              DNSSEC=0 gives the stage-1 unsigned lab.
#   NO_UNBOUND=1 / NO_BBKR=1   skip those components
#
# Point the existing suites at the lab:
#   BASE=https://10.99.0.11:9477 TOKEN=$(sudo cat /run/lab/child.token) \
#     DNS=10.99.0.11 ZONES_DIR=/var/lib/lab/zones/child bash tools/harsh-e2e.sh
#   (e2e.sh mostly works too, but its `su bbkr -c 'bbkr token ...'` steps use
#    the HOST default config — those subtests are not lab-aware yet.)
set -uo pipefail

DOMAIN="${DOMAIN:-shadow.mask}"
NET="${NET:-10.99.0}"
HOST_IP="$NET.1"; RESOLVER_IP="$NET.2"; PARENT_IP="$NET.10"; CHILD_IP="$NET.11"
ETC=/etc/lab; LIB=/var/lib/lab; LOG=/var/log/lab; RUN=/run/lab
STATIC="$LIB/static"
DNSSEC="${DNSSEC:-1}"
NO_UNBOUND="${NO_UNBOUND:-0}"; NO_BBKR="${NO_BBKR:-0}"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "ok   - $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL - $1"; }
log() { echo "[netlab] $*"; }
die() { echo "[netlab] ERROR: $*" >&2; exit 1; }

repo_dir() { cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd; }

# ---------------------------------------------------- dnssec controller bits
# The broker API deliberately cannot write DS records (publishing DS is the
# controller's job), so netlab plays controller: derive DS from the zone's
# keys, edit the parent's raw file, bump the serial ABOVE what named serves
# (the lesson from the frozen-signed-serial incident: a file serial at or
# below the served one is ignored as stale on reload), then zone-level reload.
soa_serial() { dig +short +tries=2 +time=3 @"$1" "$2" SOA 2>/dev/null | awk '{print $3}'; }
file_serial() { awk '/IN[[:space:]]+SOA/ {for(i=1;i<=NF;i++) if ($i=="(") {print $(i+1); exit}}' "$1"; }
bump_reload() { # ns file zone server_ip
	local srv cur new
	srv=$(soa_serial "$4" "$3"); cur=$(file_serial "$2"); new=$((cur + 1))
	[ "${srv:-0}" -ge "$new" ] && new=$((srv + 1))
	sed -i -E "s/(\([[:space:]]*)[0-9]+/\1$new/" "$2"
	ip netns exec "ns-$1" "/usr/local/bin/lab-rndc-$1" reload "$3" >/dev/null 2>&1 || true
}
ds_from_keys() { # keydir zone -> "<zone>. IN DS ..." line
	local kf
	kf=$(ls "$1"/K"$2".+*.key "$LIB"/zones/parent/K"$2".+*.key "$LIB"/zones/child/K"$2".+*.key 2>/dev/null | head -1)
	[ -n "$kf" ] || return 1
	dnssec-dsfromkey -2 "$kf" 2>/dev/null | grep "IN DS" | head -1
}
drop_ds() { # file dszone
	awk -v z="$2." 'index($0, z) == 1 && $0 ~ /IN[ \t]+DS/ {next} {print}' "$1" > "$1.tmp" && mv "$1.tmp" "$1"
}
publish_ds() { # ns file zone server_ip keydir dszone
	local dsline
	dsline=$(ds_from_keys "$5" "$6") || { bad "no signing keys found for $6 in $5"; return 1; }
	drop_ds "$2" "$6"
	echo "$dsline" >> "$2"
	bump_reload "$1" "$2" "$3" "$4"
}
withdraw_ds() { # ns file zone server_ip dszone
	drop_ds "$2" "$5"
	bump_reload "$1" "$2" "$3" "$4"
}
wait_secure() { # ns zone — inline signing settled?
	local i st
	for i in $(seq 1 30); do
		st=$(ip netns exec "$1" "/usr/local/bin/lab-rndc-${1#ns-}" zonestatus "$2" 2>/dev/null)
		grep -q "secure: yes" <<<"$st" && return 0
		sleep 1
	done
	return 1
}
restart_unbound() { # drop the resolver cache after controller-side changes
	[ -f "$RUN/unbound.pid" ] || return 0
	local pid; pid=$(cat "$RUN/unbound.pid" 2>/dev/null)
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	sleep 1
	ip netns exec ns-resolver unbound -c "$ETC/resolver/unbound.conf"
	sleep 1
}

find_bbkr() {
	if [ -n "${BBKR_BIN:-}" ]; then echo "$BBKR_BIN"; return; fi
	local cand
	for cand in "$(repo_dir)/bin/bbkr-amd64" /usr/local/bin/bbkr; do
		[ -x "$cand" ] && { echo "$cand"; return; }
	done
	echo ""
}

# --------------------------------------------------------------------- down
kill_pidfile() { # file, then verify
	local f=$1 pid
	[ -f "$f" ] || return 0
	pid=$(cat "$f" 2>/dev/null)
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	rm -f "$f"
}
do_down() {
	log "tearing down"
	kill_pidfile "$RUN/parent-bbkr.pid"; kill_pidfile "$RUN/child-bbkr.pid"
	kill_pidfile "$RUN/parent.pid"; kill_pidfile "$RUN/child.pid"; kill_pidfile "$RUN/unbound.pid"
	pkill -f "$ETC/parent/named.conf" 2>/dev/null
	pkill -f "$ETC/child/named.conf" 2>/dev/null
	pkill -f "$ETC/resolver/unbound.conf" 2>/dev/null
	pkill -f "bbkr serve -config $ETC/" 2>/dev/null
	sleep 1
	for ns in ns-parent ns-child ns-resolver; do ip netns del "$ns" 2>/dev/null; done
	for v in lab-p lab-c lab-r; do ip link del "$v" 2>/dev/null; done
	ip link del br-lab 2>/dev/null
	rm -f /usr/local/bin/lab-rndc-parent /usr/local/bin/lab-rndc-child
	log "down (configs in $ETC, logs in $LOG kept)"
}

# ----------------------------------------------------------------------- up
write_named_conf() { # ns_name ip static_dir
	local ns=$1 ip=$2 sdir=$3 zone zonefile dz=""
	if [ "$ns" = parent ]; then zone="$DOMAIN"; zonefile="$sdir/shadow.mask.db"
	else zone="s.$DOMAIN"; zonefile="$sdir/s.$DOMAIN.db"; fi
	[ "$DNSSEC" = 1 ] && dz=" dnssec-policy \"default\"; key-directory \"$LIB/keys/$ns\";"
	cat > "$ETC/$ns/named.conf" <<EOF
options {
	directory "$LIB/zones/$ns";
	pid-file "$RUN/$ns-named.pid";
	listen-on { 127.0.0.1; $ip; };
	listen-on-v6 { none; };
	recursion no;
	dnssec-validation no;
	allow-query { any; };
	allow-new-zones yes;
	key-directory "$LIB/keys/$ns";
	allow-transfer { 127.0.0.1; $NET.0/24; };
};
include "$ETC/rndc.key";
controls {
	inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };
};
logging {
	channel lab { file "$LOG/$ns-named.log" versions 2 size 5m; severity info; print-time yes; };
	category default { lab; };
	category dnssec { lab; };
	category database { lab; };
};
zone "$zone" { type primary; file "$zonefile";$dz };
EOF
}

do_up() {
	[ "$(id -u)" = 0 ] || die "must run as root (wsl -u root)"
	command -v named >/dev/null || die "named not found (apt-get install bind9)"
	do_down

	log "directories (full reset of $LIB)"
	rm -rf "$LIB"
	mkdir -p "$ETC"/{parent,child,resolver} "$LIB"/{zones/parent,zones/child,store/parent,store/child,keys/parent,keys/child} "$STATIC"/{parent,child} "$LOG" "$RUN"
	chmod 0777 "$RUN" "$LOG"
	install -d -m 2775 -o root -g bind "$LIB/zones/parent" "$LIB/zones/child"
	install -d -m 2775 -o root -g bind "$STATIC/parent" "$STATIC/child"
	install -d -m 0770 -o bind -g bind "$LIB/keys/parent" "$LIB/keys/child"

	log "shared rndc key (one key; each ns has its own 127.0.0.1:953)"
	rndc-confgen -a -c "$ETC/rndc.key" >/dev/null 2>&1
	chown root:bind "$ETC/rndc.key"; chmod 0640 "$ETC/rndc.key"
	for ns in parent child; do
		cat > "$ETC/$ns/rndc.conf" <<EOF
include "$ETC/rndc.key";
options { default-key "rndc-key"; default-server 127.0.0.1; default-port 953; };
EOF
		cat > "/usr/local/bin/lab-rndc-$ns" <<EOF
#!/bin/sh
exec /usr/sbin/rndc -c "$ETC/$ns/rndc.conf" "\$@"
EOF
		chmod 0755 "/usr/local/bin/lab-rndc-$ns"
	done

	log "network: br-lab $HOST_IP/24 + 3 namespaces"
	# bridged frames must not traverse iptables/conntrack (WSL + docker leave
	# FORWARD policy DROP and br_netfilter loaded — random UDP loss otherwise)
	[ -f /proc/sys/net/bridge/bridge-nf-call-iptables ] && sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null
	ip link add br-lab type bridge
	ip addr add "$HOST_IP/24" dev br-lab
	ip link set br-lab up
	local ns veth ip mac
	for entry in "ns-parent:lab-p:$PARENT_IP" "ns-child:lab-c:$CHILD_IP" "ns-resolver:lab-r:$RESOLVER_IP"; do
		ns=${entry%%:*}; rest=${entry#*:}; veth=${rest%%:*}; ip=${rest##*:}
		# WSL mirrored networking hands every fresh netdev the SAME MAC —
		# on a bridge that collapses the FDB and kills inter-ns traffic.
		# Deterministic unique locally-administered MACs derived from the IP.
		mac=$(printf '02:1a:b0:00:00:%02x' "${ip##*.}")
		ip netns add "$ns"
		# NOTE: peer is named labeth0, never eth0 — WSL mirrored networking has
		# a real eth0 in the default netns and a name clash would hijack it.
		ip link add "$veth" type veth peer name labeth0
		ip link set labeth0 netns "$ns"
		ip netns exec "$ns" ip link set labeth0 address "$mac"
		ip link set "$veth" master br-lab up
		ip netns exec "$ns" ip link set lo up
		ip netns exec "$ns" ip addr add "$ip/24" dev labeth0
		ip netns exec "$ns" ip link set labeth0 up
	done
	# warm up ARP / bridge FDB: first contact to a fresh netns IP otherwise
	# likes to time out (observed on WSL bridges)
	for ip in "$PARENT_IP" "$CHILD_IP" "$RESOLVER_IP"; do
		ping -c1 -W2 "$ip" >/dev/null 2>&1 || true
	done

	log "zone files (static, controller-owned; DNSSEC=$DNSSEC)"
	cat > "$STATIC/parent/shadow.mask.db" <<EOF
\$TTL 300
\$ORIGIN $DOMAIN.
@   3600 IN SOA ns1.$DOMAIN. hostmaster.$DOMAIN. ( 2026120501 3600 900 1209600 300 )
@   3600 IN NS  ns1.$DOMAIN.
ns1 3600 IN A   $PARENT_IP
; delegation of s.$DOMAIN to the child ns, with in-bailiwick glue
s     3600 IN NS  ns1.s.$DOMAIN.
ns1.s 3600 IN A   $CHILD_IP
EOF
	cat > "$STATIC/child/s.$DOMAIN.db" <<EOF
\$TTL 300
\$ORIGIN s.$DOMAIN.
@       3600 IN SOA ns1.s.$DOMAIN. hostmaster.$DOMAIN. ( 2026120501 3600 900 1209600 300 )
@       3600 IN NS  ns1.s.$DOMAIN.
ns1     3600 IN A   $CHILD_IP
genesis 3600 IN A   $CHILD_IP
www      300 IN A   $NET.99
EOF
	chgrp bind "$STATIC"/parent/shadow.mask.db "$STATIC"/child/s.$DOMAIN.db

	log "named configs + start"
	write_named_conf parent "$PARENT_IP" "$STATIC/parent"
	write_named_conf child  "$CHILD_IP"  "$STATIC/child"
	ip netns exec ns-parent named -c "$ETC/parent/named.conf" -u bind || die "parent named failed to start (see $LOG/parent-named.log)"
	ip netns exec ns-child  named -c "$ETC/child/named.conf"  -u bind || die "child named failed to start (see $LOG/child-named.log)"
	sleep 1
	ip netns exec ns-parent /usr/local/bin/lab-rndc-parent status >/dev/null || die "parent rndc not responding"
	ip netns exec ns-child  /usr/local/bin/lab-rndc-child  status >/dev/null || die "child rndc not responding"
	log "named up in both namespaces"

	if [ "$DNSSEC" = 1 ]; then
		if ! command -v dnssec-dsfromkey >/dev/null; then
			apt-get install -y -qq bind9-utils >/dev/null 2>&1 || true
		fi
		command -v dnssec-dsfromkey >/dev/null || die "dnssec-dsfromkey missing (apt-get install bind9-utils)"
		log "DNSSEC: waiting for inline signing on both static zones"
		wait_secure ns-parent "$DOMAIN" || die "parent zone did not become secure ($LOG/parent-named.log)"
		wait_secure ns-child "s.$DOMAIN" || die "child zone did not become secure ($LOG/child-named.log)"
		ds_from_keys "$LIB/keys/parent" "$DOMAIN" > "$ETC/resolver/anchor.ds" \
			|| die "cannot derive the trust anchor DS from parent keys"
		log "DNSSEC: trust anchor = $(cut -d' ' -f1-4 "$ETC/resolver/anchor.ds") ..."
		log "DNSSEC: publishing DS for s.$DOMAIN at parent (controller role)"
		publish_ds parent "$STATIC/parent/shadow.mask.db" "$DOMAIN" "$PARENT_IP" "$LIB/keys/child" "s.$DOMAIN"
		for _i in $(seq 1 10); do
			[ -n "$(dig +tries=1 +time=2 @$PARENT_IP "s.$DOMAIN" DS +noall +answer 2>/dev/null)" ] && break
			sleep 1
		done
		dig +tries=1 +time=2 @$PARENT_IP "s.$DOMAIN" DS +noall +answer 2>/dev/null | grep -q "DS" \
			&& log "DNSSEC: DS for s.$DOMAIN served at parent" \
			|| die "DS for s.$DOMAIN not served after publish"
	fi

	if [ "$NO_UNBOUND" != 1 ]; then
		if ! command -v unbound >/dev/null; then
			log "installing unbound (validating resolver for stage 2)"
			apt-get install -y -qq unbound >/dev/null || log "WARN: unbound install failed; continuing without resolver"
		fi
		if command -v unbound >/dev/null; then
			local anchor_cfg="domain-insecure: \"$DOMAIN\""
			[ "$DNSSEC" = 1 ] && anchor_cfg="trust-anchor-file: \"$ETC/resolver/anchor.ds\""
			cat > "$ETC/resolver/unbound.conf" <<EOF
server:
	interface: $RESOLVER_IP
	interface: 127.0.0.1
	access-control: $NET.0/24 allow
	access-control: 127.0.0.0/8 allow
	do-ip6: no
	use-syslog: no
	chroot: ""
	pidfile: "$RUN/unbound.pid"
	logfile: "$LOG/unbound.log"
	# DNSSEC=1: validate against the lab anchor; DNSSEC=0: no validation
	$anchor_cfg
stub-zone:
	name: "$DOMAIN"
	stub-addr: $PARENT_IP
EOF
			ip netns exec ns-resolver unbound -c "$ETC/resolver/unbound.conf" \
				&& log "unbound resolver up at $RESOLVER_IP" \
				|| log "WARN: unbound failed to start (see $LOG/unbound.log)"
		fi
	fi

	local bbkr; bbkr=$(find_bbkr)
	if [ "$NO_BBKR" != 1 ] && [ -n "$bbkr" ]; then
		# run from a copy on the Linux fs: executing a /mnt/... (drvfs) binary
		# right after Windows-side rebuilds can segfault on stale 9p page cache
		install -m 0755 "$bbkr" "$RUN/bbkr" || die "cannot stage bbkr binary to $RUN/bbkr"
		bbkr="$RUN/bbkr"
		log "bbkr instances ($bbkr)"
		local ns ip
		for entry in "parent:$PARENT_IP" "child:$CHILD_IP"; do
			ns=${entry%%:*}; ip=${entry##*:}
			cat > "$ETC/$ns/bbkr.yaml" <<EOF
listen: "$ip:9477"
dns_addr: "127.0.0.1:53"
resolver: "$RESOLVER_IP:53"
store_dir: "$LIB/store/$ns"
log_dir: "$LOG/$ns-bbkr"
zones_dir: "$LIB/zones/$ns"
mgmt_cidr: "$NET.0/24"
rndc:
  path: "/usr/local/bin/lab-rndc-$ns"
  timeout_s: 10
zone_guard:
  allowed_suffixes: []
dnssec:
  policy: "default"
  key_directory: "$LIB/keys/$ns"
logging:
  level: "info"
  audit_keep_days: 30
EOF
			mkdir -p "$LOG/$ns-bbkr"
			ip netns exec "ns-$ns" nohup "$bbkr" serve -config "$ETC/$ns/bbkr.yaml" \
				>> "$LOG/$ns-bbkr.log" 2>&1 &
			echo $! > "$RUN/$ns-bbkr.pid"
		done
		sleep 2
		for ns in parent child; do
			ip=$( [ "$ns" = parent ] && echo "$PARENT_IP" || echo "$CHILD_IP" )
			healthy=0
			for _try in 1 2 3; do
				curl -sk --noproxy '*' -m 5 "https://$ip:9477/health" >/dev/null && { healthy=1; break; }
				sleep 1
			done
			[ "$healthy" = 1 ] && log "bbkr-$ns healthy" || log "WARN: bbkr-$ns not healthy yet ($LOG/$ns-bbkr.log)"
			# revoke-then-create: `up` replays, and a duplicate --id would make
			# create fail and leave an empty token file behind
			ip netns exec "ns-$ns" "$bbkr" token revoke -config "$ETC/$ns/bbkr.yaml" --id lab-admin >/dev/null 2>&1
			ip netns exec "ns-$ns" "$bbkr" token create -config "$ETC/$ns/bbkr.yaml" \
				--id lab-admin --role admin 2>/dev/null | sed -n 2p > "$RUN/$ns.token"
			chmod 0600 "$RUN/$ns.token"
			[ -s "$RUN/$ns.token" ] && log "bbkr-$ns admin token stored" || log "WARN: bbkr-$ns token create produced nothing"
		done
		log "admin tokens: $RUN/parent.token, $RUN/child.token"
	else
		log "bbkr skipped (NO_BBKR=1 or no binary found)"
	fi
}

# ------------------------------------------------------------------- status
do_status() {
	echo "== namespaces =="; ip netns list
	echo "== br-lab =="; ip -br addr show br-lab 2>/dev/null
	local ns
	for ns in ns-parent ns-child ns-resolver; do
		echo "== $ns =="
		ip netns exec "$ns" ip -br addr 2>/dev/null | grep -v "^lo DOWN"
		ip netns exec "$ns" ss -lunp 2>/dev/null | grep -E ":53 |:953 |:9477 " | head -5
	done
	echo "== pids =="; ls -la "$RUN"/*.pid 2>/dev/null
	echo "== tokens =="; ls -la "$RUN"/*.token 2>/dev/null
}

# --------------------------------------------------------------------- logs
do_logs() {
	local who=${1:-child} n=${2:-40}
	case "$who" in
	parent)   tail -n "$n" "$LOG/parent-named.log" "$LOG/parent-bbkr.log" 2>/dev/null ;;
	child)    tail -n "$n" "$LOG/child-named.log" "$LOG/child-bbkr.log" 2>/dev/null ;;
	resolver) tail -n "$n" "$LOG/unbound.log" 2>/dev/null ;;
	audit)    tail -n "$n" "$LOG/child-bbkr/audit.jsonl" 2>/dev/null ;;
	*) die "logs: parent|child|resolver|audit" ;;
	esac
}

# --------------------------------------------------------------------- test
dig_at() { # server name type -> answer section only, empty on failure
	dig +norec +tries=2 +time=3 @"$1" "$2" "$3" +noall +answer 2>/dev/null
}
do_test() {
	echo "== netlab test matrix (domain=$DOMAIN) =="
	# warm-up: first UDP query to a fresh netns server likes to vanish (WSL
	# bridge quirk); prime each one before asserting
	local wip
	for wip in "$PARENT_IP" "$CHILD_IP" "$RESOLVER_IP"; do
		dig +tries=1 +time=2 @"$wip" version.bind txt chaos >/dev/null 2>&1 || true
	done

	# 1. parent authoritative for the apex
	out=$(dig_at "$PARENT_IP" "$DOMAIN" SOA)
	grep -q "SOA" <<<"$out" && ok "parent serves $DOMAIN SOA" || bad "parent SOA: $out"

	# 2. parent hands out the delegation WITH glue (the BIND 9.20 lesson)
	out=$(dig +norec +tries=2 +time=3 @"$PARENT_IP" "s.$DOMAIN" NS +noall +authority +additional 2>/dev/null)
	grep -q "ns1.s.$DOMAIN." <<<"$out" && ok "delegation NS present at parent" || bad "no delegation NS: $out"
	grep -q "$CHILD_IP" <<<"$out" && ok "glue A for ns1.s present" || bad "no glue in referral"

	# 3. child authoritative for the delegated zone
	out=$(dig_at "$CHILD_IP" "s.$DOMAIN" SOA)
	grep -q "SOA" <<<"$out" && ok "child serves s.$DOMAIN SOA" || bad "child SOA: $out"
	out=$(dig_at "$CHILD_IP" "genesis.s.$DOMAIN" A)
	grep -q "$CHILD_IP" <<<"$out" && ok "child serves genesis.s A record" || bad "genesis A: $out"

	# 4. loopback inside a netns is clean (WSL mirrored-mode gotcha does not apply)
	out=$(ip netns exec ns-child dig +norec +tries=2 +time=3 @127.0.0.1 "s.$DOMAIN" SOA +noall +answer 2>/dev/null)
	grep -q "SOA" <<<"$out" && ok "child named answers on its own 127.0.0.1:53" || bad "loopback query failed inside ns-child"

	# 5. rndc control channels (per-ns loopback:953)
	ip netns exec ns-parent /usr/local/bin/lab-rndc-parent status >/dev/null 2>&1 \
		&& ok "rndc works in ns-parent" || bad "rndc broken in ns-parent"
	ip netns exec ns-child /usr/local/bin/lab-rndc-child status >/dev/null 2>&1 \
		&& ok "rndc works in ns-child" || bad "rndc broken in ns-child"

	# 6. resolver chases the delegation chain (stub -> parent -> referral -> glue -> child)
	# NOTE: no +norec here — recursive resolvers REFUSE RD=0 queries
	if ip netns list | grep -q ns-resolver && [ -f "$RUN/unbound.pid" ]; then
		out=$(dig +tries=2 +time=3 @"$RESOLVER_IP" "genesis.s.$DOMAIN" A +noall +answer 2>/dev/null)
		grep -q "$CHILD_IP" <<<"$out" \
			&& ok "unbound resolves genesis.s.$DOMAIN through the full chain" \
			|| bad "resolver chain failed: '$out' (logs: netlab.sh logs resolver)"
	else
		echo "     (resolver skipped)"
	fi

	# 7. bbkr health + authenticated status + token sanity
	local ns ip tok
	for entry in "parent:$PARENT_IP" "child:$CHILD_IP"; do
		ns=${entry%%:*}; ip=${entry##*:}
		[ -s "$RUN/$ns.token" ] || { bad "bbkr-$ns token file missing/empty"; continue; }
		tok=$(cat "$RUN/$ns.token")
		code=$(curl -sk --noproxy '*' -m 8 -o /dev/null -w '%{http_code}' "https://$ip:9477/health")
		[ "$code" = 200 ] && ok "bbkr-$ns /health 200" || bad "bbkr-$ns /health $code"
		code=$(curl -sk --noproxy '*' -m 8 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" "https://$ip:9477/rzovr/v1/status")
		[ "$code" = 200 ] && ok "bbkr-$ns /status 200 with lab token" || bad "bbkr-$ns /status $code"
		code=$(curl -sk --noproxy '*' -m 8 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer bb_bogus" "https://$ip:9477/rzovr/v1/status")
		[ "$code" = 401 ] && ok "bbkr-$ns rejects bogus token" || bad "bbkr-$ns bogus token got $code"
	done

	# 8. bbkr round-trip: create a subzone through the API, serve it, delete it
	if [ -s "$RUN/child.token" ]; then
		tok=$(cat "$RUN/child.token")
		resp=$(curl -sk --noproxy '*' -m 15 -X POST "https://$CHILD_IP:9477/rzovr/v1/zones" \
			-H "Authorization: Bearer $tok" -H "Content-Type: application/json" \
			-d "{\"name\":\"probe.s.$DOMAIN\",\"ns\":[\"genesis.s.$DOMAIN.\"],\"default_ttl\":300,\"records\":[{\"name\":\"www\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"$NET.77\"}]}")
		grep -q '"code":0' <<<"$resp" && ok "bbkr-child creates probe.s.$DOMAIN" || bad "create failed: $resp"
		sleep 1
		out=$(dig_at "$CHILD_IP" "www.probe.s.$DOMAIN" A)
		grep -q "$NET.77" <<<"$out" && ok "named serves the bbkr-created zone" || bad "probe zone not served: '$out'"
		resp=$(curl -sk --noproxy '*' -m 15 "https://$CHILD_IP:9477/rzovr/v1/zones/probe.s.$DOMAIN/records" -H "Authorization: Bearer $tok")
		grep -q "www.probe" <<<"$resp" && ok "AXFR dump through bbkr contains records" || bad "dump failed: $(head -c 200 <<<"$resp")"
		resp=$(curl -sk --noproxy '*' -m 15 -X DELETE "https://$CHILD_IP:9477/rzovr/v1/zones/probe.s.$DOMAIN" -H "Authorization: Bearer $tok")
		grep -q '"code":0' <<<"$resp" && ok "bbkr-child deletes probe zone" || bad "delete failed: $resp"
		sleep 1
		out=$(dig_at "$CHILD_IP" "www.probe.s.$DOMAIN" A)
		[ -z "$out" ] && ok "deleted zone no longer served" || bad "probe zone still served: '$out'"
	fi

	# ------------------------------------------ 9. dnssec chain (stage 2)
	if [ "$DNSSEC" = 1 ] && [ -f "$RUN/unbound.pid" ] && [ -s "$RUN/child.token" ]; then
		echo "== dnssec chain =="
		tok=$(cat "$RUN/child.token")
		api() { # method path [json] — long timeout: signed create/toggle wait for named
			local m=$1 p=$2 d=${3:-}
			local a=(-sk --noproxy '*' -m 90 -X "$m" "https://$CHILD_IP:9477$p" -H "Authorization: Bearer $tok")
			[ -n "$d" ] && a+=(-H "Content-Type: application/json" -d "$d")
			curl "${a[@]}"
		}
		res() { dig +tries=2 +time=4 @"$RESOLVER_IP" "$1" "$2" 2>/dev/null; }
		RES_OUT=""
		wait_ad() { # name type -> poll until AD flag
			local i
			for i in $(seq 1 15); do
				RES_OUT=$(res "$1" "$2")
				grep -q "flags:.* ad;" <<<"$RES_OUT" && return 0
				sleep 1
			done
			return 1
		}

		# 9. parent apex is signed and validates at the resolver
		out=$(dig_at "$PARENT_IP" "$DOMAIN" DNSKEY)
		grep -q "DNSKEY" <<<"$out" && ok "parent serves DNSKEY" || bad "no DNSKEY at parent: '$out'"
		wait_ad "$DOMAIN" SOA && ok "resolver validates parent apex (AD)" || bad "parent apex not validated: $(head -c 160 <<<"$RES_OUT")"

		# 10. child validates through its published DS
		wait_ad "genesis.s.$DOMAIN" A && ok "resolver validates s.$DOMAIN via DS (AD)" || bad "s.$DOMAIN not validated: $(head -c 160 <<<"$RES_OUT")"

		CF="cloudflare.s.$DOMAIN"
		# 11. BOGUS repro (the production incident): signed subzone, no delegation,
		#     no DS — resolver must reject the wrong-key RRSIGs with SERVFAIL
		resp=$(api POST /rzovr/v1/zones "{\"name\":\"$CF\",\"ns\":[\"genesis.s.$DOMAIN.\"],\"default_ttl\":300,\"dnssec\":true,\"records\":[{\"name\":\"www\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"$NET.77\"}]}")
		grep -q '"code":0' <<<"$resp" && ok "bbkr creates signed zone $CF" || bad "signed create failed: $resp"
		out=$(res "www.$CF" A)
		grep -q "status: SERVFAIL" <<<"$out" \
			&& ok "BOGUS reproduced: signed child w/o delegation+DS -> SERVFAIL" \
			|| bad "expected SERVFAIL (BOGUS), got: $(head -c 160 <<<"$out")"

		# 12. delegation without DS -> insecure but resolvable (no AD)
		echo "cloudflare 3600 IN NS genesis.s.$DOMAIN." >> "$STATIC/child/s.$DOMAIN.db"
		bump_reload child "$STATIC/child/s.$DOMAIN.db" "s.$DOMAIN" "$CHILD_IP"
		restart_unbound # cached NSEC/SERVFAIL would outlive the polling loop
		for i in $(seq 1 10); do out=$(res "www.$CF" A); grep -q "$NET.77" <<<"$out" && break; sleep 1; done
		if grep -q "$NET.77" <<<"$out" && ! grep -q "flags:.* ad;" <<<"$out"; then
			ok "delegation w/o DS resolves insecure (no AD)"
		else
			bad "insecure delegation wrong: $(head -c 160 <<<"$out")"
		fi

		# 13. publish DS at s.$DOMAIN -> full chain, AD appears
		publish_ds child "$STATIC/child/s.$DOMAIN.db" "s.$DOMAIN" "$CHILD_IP" "$LIB/keys/child" "$CF"
		restart_unbound
		wait_ad "www.$CF" A && ok "DS published -> resolver validates (AD)" || bad "no AD after DS publish: $(head -c 160 <<<"$RES_OUT")"

		# 14. broker checkds closes the loop (verifies + marks published)
		resp=$(api POST "/rzovr/v1/zones/$CF/dnssec:checkds" '{}')
		grep -q '"matched":true' <<<"$resp" && ok "dnssec:checkds matched parent DS" || bad "checkds did not match: $(head -c 300 <<<"$resp")"

		# 15. safe downgrade order: withdraw DS FIRST, then unsign via the API
		withdraw_ds child "$STATIC/child/s.$DOMAIN.db" "s.$DOMAIN" "$CHILD_IP" "$CF"
		restart_unbound
		resp=$(api POST "/rzovr/v1/zones/$CF/dnssec" '{"enabled":false}')
		grep -q '"code":0' <<<"$resp" && ok "dnssec toggle off via API" || bad "dnssec off failed: $resp"
		for i in $(seq 1 20); do
			out=$(res "www.$CF" A)
			grep -q "$NET.77" <<<"$out" && ! grep -q "flags:.* ad;" <<<"$out" && break
			sleep 1
		done
		if grep -q "$NET.77" <<<"$out" && ! grep -q "flags:.* ad;" <<<"$out"; then
			ok "clean downgrade: resolves insecure, no BOGUS window"
		else
			bad "downgrade wrong: $(head -c 160 <<<"$out")"
		fi

		# 16. decommission in the right order: withdraw the delegation AND
		#     delete the zone. Deleting the zone while the delegation remains
		#     yields a LAME referral loop (SERVFAIL), not a clean NXDOMAIN —
		#     the NSEC proof of non-existence only exists once the NS line is
		#     gone from the signed parent zone.
		resp=$(api DELETE "/rzovr/v1/zones/$CF")
		grep -q '"code":0' <<<"$resp" && ok "delete $CF via API" || bad "delete failed: $resp"
		sed -i "/^cloudflare[[:space:]].*IN[[:space:]]*NS/d" "$STATIC/child/s.$DOMAIN.db"
		bump_reload child "$STATIC/child/s.$DOMAIN.db" "s.$DOMAIN" "$CHILD_IP"
		restart_unbound # the A record from step 15 would otherwise ride out its TTL
		for i in $(seq 1 10); do out=$(res "www.$CF" A); grep -q "status: NXDOMAIN" <<<"$out" && break; sleep 1; done
		grep -q "status: NXDOMAIN" <<<"$out" && ok "deleted zone -> NXDOMAIN at resolver" || bad "no NXDOMAIN: $(head -c 160 <<<"$out")"
	fi

	echo
	echo "netlab: pass=$PASS fail=$FAIL"
	[ "$FAIL" = 0 ] || exit 1
}

# --------------------------------------------------------------------- main
case "${1:-}" in
	up)     do_up; do_status >/dev/null; do_test ;;
	down)   do_down ;;
	status) do_status ;;
	test)   do_test ;;
	logs)   shift; do_logs "$@" ;;
	token)  cat "$RUN/${2:?token parent|child}.token" ;;
	*)      sed -n '2,40p' "${BASH_SOURCE[0]:-$0}"; exit 2 ;;
esac
