#!/usr/bin/env bash
# harsh-e2e.sh — adversarial robustness soak for bbkr (companion to e2e.sh).
#
# !! NEVER run this against a production host !!
# It creates/deletes a fuzz zone, floods the idempotency table, spams invalid
# requests and deliberately triggers auth backoff (which is GLOBAL per source
# IP until it expires — see docs/reverse-proxy.md §2).
#
# Phases:
#   0 setup          deps, fuzz zone, baseline RSS/fd/threads
#   1 protocol abuse invalid JSON/methods/paths/names/bodies -> all must be
#                    clean 4xx envelopes, service stays healthy
#   2 idempotency    replay / conflict / FIFO eviction of the dedup table
#   3 random churn   seeded random record ops + desired-set PUTs; serials must
#                    strictly increase and match what named serves
#   4 concurrency    parallel mixed traffic; no 5xx, no deadlock
#   5 invariants     audit JSONL sane + no plaintext tokens, zone file parses,
#                    final content == last desired set
#   6 memory/GC      RSS/fd/threads after idle vs baseline (warn on growth)
#   7 auth abuse     bogus-token burst -> 429 + recovery (runs LAST: backoff
#                    is global and would poison earlier phases)
#   8 cleanup        delete the fuzz zone
#
# Env:
#   BASE        default https://127.0.0.1:9477
#   TOKEN       admin token plaintext (required)
#   DNS         local named query address for dig checks (default 172.17.0.1)
#   HARSH_ZONE  fuzz zone name (default harsh.example.com)
#   ROUNDS      random churn rounds (default 40)
#   SEED        PRNG seed for reproducible runs (default: random)
#   PARALLEL    concurrency for phase 4 (default 8)
#   STORM       total requests in phase 4 (default 160)
#   IDLE_SECS   idle window before GC re-sample (default 45)
#   FLOOD       idempotency-table flood size (default 1100, table cap is 1024)
#
# Exit code: non-zero if any hard check failed.
set -uo pipefail
# WSL/CI runners may inject Windows proxy env vars that swallow lab/loopback IPs
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY 2>/dev/null || true

BASE="${BASE:-https://127.0.0.1:9477}"
DNS="${DNS:-172.17.0.1}"
HARSH_ZONE="${HARSH_ZONE:-harsh.example.com}"
ROUNDS="${ROUNDS:-40}"
SEED="${SEED:-$RANDOM}"
PARALLEL="${PARALLEL:-8}"
STORM="${STORM:-160}"
IDLE_SECS="${IDLE_SECS:-45}"
FLOOD="${FLOOD:-1100}"
: "${TOKEN:?set TOKEN to an admin token}"
RANDOM="$SEED"

PASS=0 FAIL=0 WARN=0
ok()   { PASS=$((PASS+1)); echo "ok   - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL - $1"; }
warn() { WARN=$((WARN+1)); echo "warn - $1"; }

req() { # method path token [data] [header...] -> RESP_CODE / RESP_BODY / RESP_HDRS
	local m=$1 p=$2 t=${3:-} d=${4:-}; shift 4 2>/dev/null || shift $#
	local args=(-sk --noproxy '*' -X "$m" "$BASE$p" -D /tmp/harsh-hdrs.$$ -w '\n%{http_code}')
	[ -n "$t" ] && args+=(-H "Authorization: Bearer $t")
	[ -n "$d" ] && args+=(-H "Content-Type: application/json" -d "$d")
	while [ $# -gt 0 ]; do args+=(-H "$1"); shift; done
	local out; out=$(curl "${args[@]}" 2>/dev/null)
	RESP_CODE=${out##*$'\n'}
	RESP_BODY=${out%$'\n'*}
	RESP_HDRS=$(cat /tmp/harsh-hdrs.$$ 2>/dev/null); rm -f /tmp/harsh-hdrs.$$
}

jget() { python3 -c "import json,sys
try:
    d=json.load(sys.stdin)
    for k in sys.argv[1].split('.'):
        d=d[int(k)] if k.isdigit() else d.get(k,{})
    print(d if not isinstance(d,(dict,list)) else json.dumps(d))
except Exception:
    pass" "$1" <<<"$RESP_BODY"; }

expect() { # desc want_code [want_error]
	local d=$1 w=$2 e=${3:-}
	if [ "$RESP_CODE" != "$w" ]; then
		bad "$d (want $w, got $RESP_CODE: $(head -c 200 <<<"$RESP_BODY"))"; return 1
	fi
	if [ -n "$e" ] && [ "$(jget error)" != "$e" ]; then
		bad "$d (want error=$e, got $(jget error))"; return 1
	fi
	ok "$d"
}

expect_4xx() { # desc — any 4xx + valid envelope + code field matches HTTP status
	local d=$1
	if ! [[ "$RESP_CODE" =~ ^4[0-9][0-9]$ ]]; then
		bad "$d (want 4xx, got $RESP_CODE: $(head -c 200 <<<"$RESP_BODY"))"; return 1
	fi
	if [ "$(jget code)" != "$RESP_CODE" ]; then
		bad "$d (envelope code $(jget code) != HTTP $RESP_CODE)"; return 1
	fi
	ok "$d"
}

digq() { dig +norec +tries=1 +time=3 @"$DNS" "$@" 2>/dev/null; }
served_serial() { digq "$HARSH_ZONE" SOA +short | awk '{print $3}'; }

health() {
	req GET /health ""
	[ "$RESP_CODE" = 200 ] && [ "$(jget code)" = 0 ]
}

# ------------------------------------------------------------- 0. setup
echo "== setup (seed=$SEED zone=$HARSH_ZONE) =="
for c in curl dig python3 awk; do command -v "$c" >/dev/null || { echo "missing: $c"; exit 2; }; done

BBKR_PID="${BBKR_PID:-}"
if [ -z "$BBKR_PID" ]; then
	BBKR_PID=$(systemctl show -p MainPID --value bbkr 2>/dev/null)
	[ -n "${BBKR_PID:-}" ] && [ "$BBKR_PID" != 0 ] || BBKR_PID=$(pgrep -f "bbkr serve" | head -1)
fi
metrics() { # -> RSS_KB FD_THREADS as "rss fd threads" (empty when PID unknown)
	[ -n "${BBKR_PID:-}" ] || return 0
	local rss fd thr
	rss=$(ps -o rss= -p "$BBKR_PID" 2>/dev/null | tr -d ' ')
	fd=$(ls "/proc/$BBKR_PID/fd" 2>/dev/null | wc -l)
	thr=$(ls "/proc/$BBKR_PID/task" 2>/dev/null | wc -l)
	echo "${rss:-0} ${fd:-0} ${thr:-0}"
}

health || { echo "bbkr not healthy at $BASE — aborting"; exit 2; }
req GET /rzovr/v1/status "$TOKEN"; expect "status with admin token" 200 || exit 2

# default NS (ns1/ns2.<zone>) is in-bailiwick -> every desired set needs glue,
# or CheckLoadable rejects it (BIND >= 9.20 refuses NS targets without A/AAAA)
GLUE=',{"name":"ns1","type":"A","ttl":300,"rdata":"203.0.113.10"},{"name":"ns2","type":"A","ttl":300,"rdata":"203.0.113.11"}'
NSPAIR='{"name":"@","type":"NS","ttl":3600,"rdata":"ns1.'"$HARSH_ZONE"'."},{"name":"@","type":"NS","ttl":3600,"rdata":"ns2.'"$HARSH_ZONE"'."}'

req DELETE "/rzovr/v1/zones/$HARSH_ZONE" "$TOKEN" >/dev/null 2>&1 # stale fuzz zone
req POST /rzovr/v1/zones "$TOKEN" \
	"{\"name\":\"$HARSH_ZONE\",\"default_ttl\":300,\"records\":[{\"name\":\"seed\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"203.0.113.1\"}$GLUE]}"
expect "create fuzz zone" 201 || exit 2
echo "fuzz zone created, serial $(jget data.serial)"
BASE_METRICS=$(metrics)
echo "baseline metrics (rss_kB fd threads): $BASE_METRICS"

# ------------------------------------------------------- 1. protocol abuse
echo "== protocol abuse =="
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" '{"ops":[{';                     expect_4xx "truncated JSON body"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" 'not json at all';                expect_4xx "non-JSON body"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" '[]';                             expect_4xx "wrong JSON shape (array)"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" '{"ops":[]}';                     expect_4xx "empty ops"
req GET  "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN"
# NOTE: the router resolves GET /zones/{z}/records:apply to the records dump
# (action suffix ignored for GET) -> 200. Harmless, but arguably should be 405.
case "$RESP_CODE" in
	5*) bad "GET on :apply action -> 5xx ($RESP_CODE)" ;;
	*)  ok "GET on :apply action tolerated ($RESP_CODE, non-5xx; router ignores action on GET)" ;;
esac
req PUT  "/rzovr/v1/zones/$HARSH_ZONE:reload" "$TOKEN" '{}';                                    expect_4xx "wrong method on :reload"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" '{"ops":"nope"}';                 expect_4xx "ops not an array"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"upsert","name":"x","type":"A","rdata":"203.0.113.9"}]}';                    expect_4xx "unknown op verb"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"SSHFP","rdata":"x"}]}';                             expect_4xx "type outside whitelist"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"A","rdata":"2001:db8::1"}]}';                       expect_4xx "A rdata is IPv6"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"A","ttl":-5,"rdata":"203.0.113.9"}]}';              expect_4xx "negative TTL"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"A","ttl":4294967296,"rdata":"203.0.113.9"}]}';      expect_4xx "TTL overflows uint32"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"MX","rdata":"mx.example.com."}]}';                  expect_4xx "MX without priority"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"MX","priority":70000,"rdata":"mx.example.com."}]}'; expect_4xx "MX priority > 65535"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"del","name":"seed","type":"A"},{"op":"add","name":"@","type":"A","rdata":"203.0.113.77"}]}'; \
	expect "del all A + re-add apex is valid" 200
req POST /rzovr/v1/zones "$TOKEN" '{"name":"..","default_ttl":300}';                            expect_4xx "zone name '..'"
req POST /rzovr/v1/zones "$TOKEN" "{\"name\":\"$(python3 -c 'print("a"*300)')\",\"default_ttl\":300}"; expect_4xx "300-char zone label"
req POST /rzovr/v1/zones "$TOKEN" '{"name":"ünïcode.example.com","default_ttl":300}';           expect_4xx "non-ASCII zone name"
req POST /rzovr/v1/zones "$TOKEN" '{"name":"-lead.example.com","default_ttl":300}';             expect_4xx "label starts with hyphen"
req GET  "/rzovr/v1/zones/..%2F..%2Fetc" "$TOKEN";                                              expect_4xx "path traversal in zone"
req GET  "/rzovr/v1/zones/$(python3 -c 'print("x"*400)')" "$TOKEN";                             expect_4xx "oversized zone path"
req GET  "/rzovr/v1/nope" "$TOKEN";                                                             expect_4xx "unknown endpoint"
BIG=$(python3 -c "print('{\"records\":[{\"name\":\"b\",\"type\":\"TXT\",\"ttl\":300,\"rdata\":\"'+'A'*(3*1024*1024)+'\"}]}')")
req PUT "/rzovr/v1/zones/$HARSH_ZONE/records" "$TOKEN" "$BIG"
# Go's MaxBytesReader often resets the connection mid-upload instead of
# answering 400/413 (curl then yields an empty code); behind nginx the reset
# surfaces as 502. All three outcomes prove the cap held without a 5xx from bbkr.
case "$RESP_CODE" in
	4* | 502 | "") ok "3 MiB body rejected (HTTP ${RESP_CODE:-connection reset} — body cap held)" ;;
	*) bad "3 MiB body got $RESP_CODE: $(head -c 160 <<<"$RESP_BODY")" ;;
esac
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"cn","type":"CNAME","ttl":300,"rdata":"t.example.com."},{"op":"add","name":"cn","type":"A","ttl":300,"rdata":"203.0.113.5"}]}'; \
	expect_4xx "CNAME collides with A in same tx"
health && ok "health survives abuse phase" || bad "health broken after abuse phase"

# --------------------------------------------------------- 2. idempotency
echo "== idempotency =="
IK="harsh-ik-$$-$SEED"
BODY='{"ops":[{"op":"add","name":"idem","type":"TXT","ttl":300,"rdata":"v1"}]}'
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" "$BODY" "Idempotency-Key: $IK"
expect "first submit with key" 200
FIRST_SERIAL=$(jget data.serial)
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" "$BODY" "Idempotency-Key: $IK"
if [ "$RESP_CODE" = 200 ] && grep -qi "X-Idempotent-Replay: true" <<<"$RESP_HDRS"; then
	ok "same key + same payload replays"
else
	bad "replay missing X-Idempotent-Replay (got $RESP_CODE)"
fi
[ "$(jget data.serial)" = "$FIRST_SERIAL" ] && ok "replay returns identical serial" \
	|| bad "replay serial changed ($FIRST_SERIAL -> $(jget data.serial))"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"idem","type":"TXT","ttl":300,"rdata":"v2"}]}' "Idempotency-Key: $IK"
expect "same key + different payload" 409 idempotency_conflict
echo "flooding dedup table ($FLOOD distinct keys, cap 1024)..."
for i in $(seq 1 "$FLOOD"); do
	req PUT "/rzovr/v1/zones/$HARSH_ZONE/records" "$TOKEN" \
		"{\"records\":[$NSPAIR$GLUE,{\"name\":\"flood\",\"type\":\"TXT\",\"ttl\":300,\"rdata\":\"flood\"}]}" \
		"Idempotency-Key: harsh-flood-$i" >/dev/null
	[ "$RESP_CODE" = 200 ] || { bad "flood request $i got $RESP_CODE"; break; }
done
ok "flood of $FLOOD distinct keys all 200"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" "$BODY" "Idempotency-Key: $IK"
if grep -qi "X-Idempotent-Replay: true" <<<"$RESP_HDRS"; then
	bad "evicted key still replayed (FIFO cap not enforced?)"
else
	expect "oldest key evicted -> re-executed (no-op del/add ok)" 200
fi
health && ok "health survives idempotency flood" || bad "health broken after flood"

# --------------------------------------------------------- 3. random churn
echo "== random churn (rounds=$ROUNDS) =="
rand_ip() { echo "203.0.113.$((RANDOM % 254 + 1))"; }
rand_name() { echo "r$((RANDOM % 50))"; }
LAST_SERIAL=$(served_serial)
[ -n "$LAST_SERIAL" ] || { echo "cannot read served serial via dig @$DNS"; exit 2; }
for round in $(seq 1 "$ROUNDS"); do
	n=$((RANDOM % 4 + 1))
	ops=""
	for _ in $(seq 1 "$n"); do
		nm=$(rand_name)
		case $((RANDOM % 4)) in
		0) op="{\"op\":\"add\",\"name\":\"$nm\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"$(rand_ip)\"}" ;;
		1) op="{\"op\":\"add\",\"name\":\"$nm\",\"type\":\"AAAA\",\"ttl\":300,\"rdata\":\"2001:db8::$((RANDOM % 9999))\"}" ;;
		2) op="{\"op\":\"del\",\"name\":\"$nm\",\"type\":\"A\"}" ;;
		3) op="{\"op\":\"add\",\"name\":\"$nm\",\"type\":\"TXT\",\"ttl\":300,\"rdata\":\"v=$RANDOM\"}" ;;
		esac
		ops="${ops:+$ops,}$op"
	done
	req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" "{\"ops\":[$ops]}"
	if [ "$RESP_CODE" != 200 ]; then
		bad "churn round $round got $RESP_CODE: $(head -c 160 <<<"$RESP_BODY")"; continue
	fi
	NEW=$(jget data.serial)
	CHG=$(jget data.changed)
	if [ "$CHG" = "True" ]; then
		if [ "$NEW" -le "$LAST_SERIAL" ] 2>/dev/null; then
			bad "churn round $round: serial not advanced ($LAST_SERIAL -> $NEW)"
		fi
		LAST_SERIAL=$NEW
	elif [ "$NEW" -lt "$LAST_SERIAL" ] 2>/dev/null; then
		bad "churn round $round: no-op serial went backwards ($LAST_SERIAL -> $NEW)"
	fi
	if [ $((round % 10)) = 0 ]; then
		SRV=$(served_serial)
		if [ "$SRV" = "$NEW" ]; then ok "round $round: served serial $SRV matches"
		else bad "round $round: served $SRV != returned $NEW"; fi
		health || bad "health broke at round $round"
	fi
done
ok "churn finished at serial $LAST_SERIAL"

# --------------------------------------------------------- 4. concurrency
echo "== concurrency storm (requests=$STORM parallel=$PARALLEL) =="
STORM_FILE=$(mktemp)
for i in $(seq 1 "$STORM"); do
	case $((i % 4)) in
	0) echo "GET /rzovr/v1/zones/$HARSH_ZONE/records" ;;
	1) echo "GET /health" ;;
	2) echo "POST /rzovr/v1/zones/$HARSH_ZONE/records:apply {\"ops\":[{\"op\":\"add\",\"name\":\"p$((i % 7))\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"203.0.113.$((i % 254 + 1))\"}]}" ;;
	3) echo "POST /rzovr/v1/zones/$HARSH_ZONE/records:apply {\"ops\":[{\"op\":\"bogus\"}]}" ;;
	esac
done > "$STORM_FILE"
storm_one() {
	local line=$1 m p d out code
	m=${line%% *}; line=${line#* }
	p=${line%% *}; d=${line#* }
	[ "$p" = "$d" ] && d=""
	out=$(curl -sk --noproxy '*' -X "$m" "$BASE$p" ${d:+-H "Content-Type: application/json" -d "$d"} \
		-H "Authorization: Bearer $TOKEN" -w '\n%{http_code}')
	code=${out##*$'\n'}
	case "$code" in
		2*|4*) ;;                       # expected: valid 2xx or clean 4xx
		*) echo "storm: $m $p -> $code" ;; # any 5xx is a hard failure
	esac
}
export -f storm_one; export BASE TOKEN
STORM_ERRS=$(xargs -a "$STORM_FILE" -d '\n' -P "$PARALLEL" -I{} bash -c 'storm_one "$@"' _ {} | sort | uniq -c)
rm -f "$STORM_FILE"
if [ -n "$STORM_ERRS" ]; then bad "storm produced 5xx: $STORM_ERRS"; else ok "storm: no 5xx under concurrency"; fi
health && ok "health after storm" || bad "health broken after storm (deadlock?)"
req POST "/rzovr/v1/zones/$HARSH_ZONE/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"post-storm","type":"A","ttl":300,"rdata":"203.0.113.250"}]}'
expect "API responsive after storm" 200

# --------------------------------------------------------- 5. invariants
echo "== invariants =="
DESIRED="{\"records\":[$NSPAIR$GLUE,{\"name\":\"final\",\"type\":\"A\",\"ttl\":300,\"rdata\":\"203.0.113.254\"}]}"
req PUT "/rzovr/v1/zones/$HARSH_ZONE/records" "$TOKEN" "$DESIRED"
expect "final desired-set PUT" 200
FINAL_SERIAL=$(jget data.serial)
sleep 1
[ "$(served_serial)" = "$FINAL_SERIAL" ] && ok "served serial == final PUT serial" \
	|| bad "served $(served_serial) != final $FINAL_SERIAL"
req GET "/rzovr/v1/zones/$HARSH_ZONE/records" "$TOKEN"
CNT=$(python3 -c "import json,sys; print(len(json.loads(sys.argv[1])['data']['records']))" "$RESP_BODY" 2>/dev/null)
[ "${CNT:-0}" -ge 5 ] && ok "final dump has $CNT records" \
	|| bad "final dump suspicious: ${CNT:-?} records"
if python3 -c "import json,sys
d=json.loads(sys.argv[1])
assert any(r['name'].startswith('final.') and r['type']=='A' and r['rdata']=='203.0.113.254' for r in d['data']['records'])" "$RESP_BODY" 2>/dev/null; then
	ok "dump contains the 'final' A record"
else
	bad "'final' A record missing from dump"
fi
if command -v named-checkzone >/dev/null 2>&1 && [ -n "${ZONES_DIR:-}" ] && [ -f "$ZONES_DIR/$HARSH_ZONE.db" ]; then
	named-checkzone "$HARSH_ZONE" "$ZONES_DIR/$HARSH_ZONE.db" >/dev/null \
		&& ok "zone file passes named-checkzone" || bad "zone file fails named-checkzone"
else
	echo "     (named-checkzone skipped: set ZONES_DIR and run on the BIND host)"
fi
AUD=/var/log/bbkr/audit.jsonl
if [ -r "$AUD" ]; then
	python3 - "$AUD" <<'PYEOF' && ok "audit JSONL valid with required fields" || bad "audit validation failed"
import json,sys
required={"ts","request_id","verb","result","duration_ms"}
for line in open(sys.argv[1]):
    e=json.loads(line)
    assert required<=set(e), f"missing fields in {line[:80]}"
PYEOF
	if grep -q "$TOKEN" "$AUD" 2>/dev/null; then bad "PLAINTEXT TOKEN LEAKED INTO AUDIT LOG"
	else ok "audit contains no plaintext token"; fi
else
	echo "     (audit check skipped: $AUD not readable here)"
fi

# ---------------------------------------------------------- 6. memory/GC
echo "== memory / GC observation =="
# Go returns memory to the OS lazily (scavenger); RSS right after a soak is
# NOT expected to be back at baseline. We hard-fail only on fd/thread leaks
# and warn on RSS growth. For gctrace detail, restart bbkr with
# GODEBUG=gctrace=1 (systemd unit Environment=) and watch journald.
sleep "$IDLE_SECS"
AFTER_METRICS=$(metrics)
read -r RSS0 FD0 THR0 <<<"$BASE_METRICS"
read -r RSS1 FD1 THR1 <<<"$AFTER_METRICS"
if [ -n "${RSS1:-}" ] && [ "${RSS1:-0}" != 0 ]; then
	echo "rss_kB: baseline=$RSS0 after_idle=$RSS1 (delta $((RSS1-RSS0)))"
	echo "fds:    baseline=$FD0 after_idle=$FD1 (delta $((FD1-FD0)))"
	echo "threads: baseline=$THR0 after_idle=$THR1 (delta $((THR1-THR0)))"
	[ "$((RSS1 - RSS0))" -gt 65536 ] && warn "RSS grew >64 MiB over baseline — check for leaks (gctrace)" || ok "RSS growth within 64 MiB"
	[ "$((FD1 - FD0))" -gt 16 ] && bad "fd leak suspected (+$((FD1-FD0)) after ${IDLE_SECS}s idle)" || ok "fd count back near baseline"
	[ "$((THR1 - THR0))" -gt 16 ] && warn "thread growth +$((THR1-THR0))" || ok "thread count stable"
else
	echo "     (metrics skipped: bbkr PID not found — set via systemd or pgrep)"
fi

# -------------------------------------------------------- 7. auth abuse
echo "== auth abuse (global backoff — runs last) =="
for i in 1 2 3 4 5 6 7; do
	req GET /rzovr/v1/status "bb_totallybogus$i"
done
if [ "$RESP_CODE" = 429 ]; then
	ok "backoff engaged (429 after bogus burst)"
	RA=$(grep -i '^Retry-After:' <<<"$RESP_HDRS" | tr -dc '0-9'); RA=${RA:-5}
	echo "     sleeping ${RA}s (Retry-After) to let backoff expire"
	sleep $((RA + 2))
	req GET /rzovr/v1/status "$TOKEN"
	expect "API usable again after backoff expiry" 200
else
	warn "no 429 after 7 bogus tokens (got $RESP_CODE) — backoff threshold changed?"
fi

# ------------------------------------------------------------ 8. cleanup
echo "== cleanup =="
req DELETE "/rzovr/v1/zones/$HARSH_ZONE" "$TOKEN"
expect "delete fuzz zone" 200
digq "$HARSH_ZONE" SOA | grep -qE "status: (REFUSED|SERVFAIL|NXDOMAIN)" \
	&& ok "fuzz zone no longer served" || bad "fuzz zone still served after delete"
health && ok "final health" || bad "final health broken"

echo
echo "harsh-e2e: pass=$PASS fail=$FAIL warn=$WARN (seed=$SEED — rerun with SEED=$SEED to reproduce)"
[ "$FAIL" = 0 ] || exit 1
