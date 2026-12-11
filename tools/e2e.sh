#!/usr/bin/env bash
# e2e.sh — full API verification against a running bbkr + real BIND (DESIGN §9).
#
# Prereqs: init-named.sh applied, bbkr serve running, an admin token.
# Env:
#   BASE      default https://127.0.0.1:9477
#   TOKEN     admin token plaintext (required)
#   DNS       local named query address for dig checks (default 172.17.0.1)
#   ZONES_DIR default /var/lib/bind/zones
set -uo pipefail

BASE="${BASE:-https://127.0.0.1:9477}"
DNS="${DNS:-172.17.0.1}"
ZONES_DIR="${ZONES_DIR:-/var/lib/bind/zones}"
: "${TOKEN:?set TOKEN to an admin token}"

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); echo "ok   - $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL - $1"; }

req() { # method path token [data] -> sets RESP_CODE / RESP_BODY
	local m=$1 p=$2 t=$3 d=${4:-}
	local args=(-sk -X "$m" "$BASE$p" -H "Content-Type: application/json" -D /tmp/e2e-hdrs.$$)
	[ -n "$t" ] && args+=(-H "Authorization: Bearer $t")
	[ -n "$d" ] && args+=(-d "$d")
	RESP_BODY=$(curl "${args[@]}" -w '\n%{http_code}')
	RESP_CODE=${RESP_BODY##*$'\n'}
	RESP_BODY=${RESP_BODY%$'\n'*}
	RESP_HDRS=$(cat /tmp/e2e-hdrs.$$ 2>/dev/null); rm -f /tmp/e2e-hdrs.$$
}

jget() { # dot-path into RESP_BODY (envelope: data.* / error / code)
	echo "$RESP_BODY" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split('.'):
    if isinstance(d,list): d=d[int(k)]
    else: d=d.get(k,'')
print(d if d is not None else '')
" "$1" 2>/dev/null
}

expect() { # name want_code [want_error_code]
	local name=$1 want=$2 wantErr=${3:-}
	if [ "$RESP_CODE" != "$want" ]; then
		bad "$name: HTTP $RESP_CODE (want $want) body=$RESP_BODY"; return 1
	fi
	if [ -n "$wantErr" ]; then
		local got; got=$(jget error)
		if [ "$got" != "$wantErr" ]; then bad "$name: error=$got (want $wantErr)"; return 1; fi
	fi
	ok "$name"; return 0
}

digq() { dig +tries=2 +time=2 @"$DNS" "$@" 2>/dev/null; }

# best-effort cleanup so the script is re-runnable after a mid-run crash
for z in e2e.example.com sec.example.com foreign.example.com; do
	curl -sk -X DELETE "$BASE/rzovr/v1/zones/$z" -H "Authorization: Bearer $TOKEN" -o /dev/null
done
su -s /bin/bash bbkr -c '/usr/local/bin/bbkr token revoke --id e2e-reader' >/dev/null 2>&1
su -s /bin/bash bbkr -c '/usr/local/bin/bbkr token revoke --id e2e-limited' >/dev/null 2>&1
sleep 1

echo "== basics =="
req GET /health ""; expect "health unauthenticated" 200
req GET /rzovr/v1/status ""; expect "status without token" 401 invalid_token
req GET /rzovr/v1/status "bb_bogus"; expect "status with bogus token" 401 invalid_token
req GET /rzovr/v1/status "$TOKEN"; expect "status with admin token" 200
[ "$(jget data.named_reachable)" = "True" ] && ok "named reachable" || bad "named not reachable: $RESP_BODY"
[ -n "$(jget data.named_version)" ] && ok "named_version=$(jget data.named_version)" || bad "named_version empty"
req GET /rzovr/v1/zones/ghost.example.com "$TOKEN"; expect "unknown zone" 404 zone_not_found

echo "== zone lifecycle =="
GLUE='{"name":"ns1","type":"A","ttl":300,"rdata":"10.0.0.1"},{"name":"ns2","type":"A","ttl":300,"rdata":"10.0.0.2"}'
req POST /rzovr/v1/zones "$TOKEN" '{"name":"noglu.example.com"}'
expect "create without NS glue rejected" 400 invalid_zone
req POST /rzovr/v1/zones "$TOKEN" "{\"name\":\"e2e.example.com\",\"default_ttl\":300,\"records\":[$GLUE]}"
expect "create zone" 201
SERIAL=$(jget data.serial)
if [ -z "$SERIAL" ]; then bad "create response has no serial: $RESP_BODY"
elif digq e2e.example.com SOA | grep -q " $SERIAL "; then ok "served serial $SERIAL matches"; else bad "served serial mismatch ($SERIAL)"; fi
req POST /rzovr/v1/zones "$TOKEN" '{"name":"e2e.example.com"}'
expect "duplicate create" 409 zone_exists
req POST /rzovr/v1/zones "$TOKEN" '{"name":"*.bad.example.com"}'
expect "wildcard zone create" 400 invalid_zone
# regression: an out-of-bailiwick NS whose FQDN string-ends with the zone name
# ("edge.ns.example.com." ends in "s.example.com." across a label boundary)
# must not be misread as in-bailiwick and rejected for missing glue
req POST /rzovr/v1/zones "$TOKEN" '{"name":"s.example.com","default_ttl":300,"ns":["edge.ns.example.com."]}'
expect "false-suffix out-of-bailiwick NS accepted" 201
req GET /rzovr/v1/zones/e2e.example.com "$TOKEN"; expect "zone detail" 200
[ -n "$(jget data.file_sha256)" ] && ok "zone file sha256 present" || bad "no file_sha256"

echo "== record transactions =="
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"www","type":"A","ttl":300,"rdata":"1.2.3.4"}]}'
expect "apply add A" 200
[ "$(jget data.changed)" = "True" ] && ok "apply changed=true" || bad "apply changed != true"
digq www.e2e.example.com A | grep -q "1.2.3.4" && ok "www resolves to 1.2.3.4" || bad "www A missing in DNS"
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"www","type":"A","ttl":300,"rdata":"1.2.3.4"}]}'
expect "apply identical add" 200
[ "$(jget data.changed)" = "False" ] && ok "identical add changed=false" || bad "identical add changed != false"
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"del","name":"ghost","type":"A"}]}'
expect "del missing is no-op" 200
[ "$(jget data.changed)" = "False" ] && ok "del missing changed=false" || bad "del missing changed != false"
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"bad","type":"A","ttl":300,"rdata":"not-an-ip"}]}'
expect "invalid rdata" 400 invalid_record
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"www","type":"CNAME","ttl":300,"rdata":"target.example.com."}]}'
expect "CNAME coexistence" 400 invalid_record
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"mail","type":"MX","ttl":300,"rdata":"mx.e2e.example.com.","priority":10},
	          {"op":"add","name":"txt","type":"TXT","ttl":300,"rdata":"hello world"},
	          {"op":"add","name":"_sip._tcp","type":"SRV","ttl":300,"rdata":"5 5060 sip.e2e.example.com.","priority":10},
	          {"op":"add","name":"@","type":"CAA","ttl":300,"rdata":"0 issue \"letsencrypt.org\""},
	          {"op":"add","name":"v6","type":"AAAA","ttl":300,"rdata":"2001:db8::1"}]}'
expect "apply mixed types" 200
digq mail.e2e.example.com MX | grep -q "10 mx.e2e.example.com." && ok "MX served" || bad "MX missing"
digq v6.e2e.example.com AAAA | grep -qi "2001:db8::1" && ok "AAAA served" || bad "AAAA missing"

# regression: TXT longer than one 255-octet character-string (DKIM p= values
# are ~400 chars). Render must chunk it; a single >255 quoted string makes
# BIND reject the WHOLE zone file (production symptom: reload never applies,
# broker rolls back with drift_after_reload). Re-applying the identical op
# must report changed:false, proving the chunked round trip is byte-exact.
DKIM_P=$(python3 -c "print('A'*392)")
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	"{\"ops\":[{\"op\":\"add\",\"name\":\"dkim._domainkey\",\"type\":\"TXT\",\"ttl\":300,\"rdata\":\"v=DKIM1; k=rsa; p=$DKIM_P\"}]}"
expect "apply oversized TXT (DKIM-shaped)" 200
digq "dkim._domainkey.e2e.example.com" TXT | grep -q "v=DKIM1" && ok "long TXT served (chunked render loaded)" || bad "long TXT not served"
req POST "/rzovr/v1/zones/e2e.example.com/records:apply" "$TOKEN" \
	"{\"ops\":[{\"op\":\"add\",\"name\":\"dkim._domainkey\",\"type\":\"TXT\",\"ttl\":300,\"rdata\":\"v=DKIM1; k=rsa; p=$DKIM_P\"}]}"
expect "re-apply identical long TXT" 200
[ "$(jget data.changed)" = "False" ] && ok "long TXT round-trip idempotent" || bad "long TXT round-trip changed=true (parse/render mismatch)"

echo "== dump / desired-set =="
req GET "/rzovr/v1/zones/e2e.example.com/records" "$TOKEN"; expect "dump records" 200
NREC=$(echo "$RESP_BODY" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["data"]["records"]))' 2>/dev/null)
[ "${NREC:-0}" -ge 8 ] 2>/dev/null && ok "dump has $NREC records" || bad "dump too small: ${NREC:-?}"
echo "$RESP_BODY" | grep -q RRSIG && bad "unsigned dump leaked RRSIG" || ok "no DNSSEC types in unsigned dump"
PUTSET='{"records":[{"name":"@","type":"NS","ttl":300,"rdata":"ns1.e2e.example.com."},
              {"name":"@","type":"NS","ttl":300,"rdata":"ns2.e2e.example.com."},
              {"name":"ns1","type":"A","ttl":300,"rdata":"10.0.0.1"},
              {"name":"ns2","type":"A","ttl":300,"rdata":"10.0.0.2"},
              {"name":"www","type":"A","ttl":600,"rdata":"5.6.7.8"}]}'
req PUT "/rzovr/v1/zones/e2e.example.com/records" "$TOKEN" "$PUTSET"
expect "desired-set sync" 200
[ "$(jget data.changed)" = "True" ] && ok "PUT changed=true" || bad "PUT changed != true"
digq www.e2e.example.com A | grep -q "5.6.7.8" && ok "www now 5.6.7.8" || bad "desired-set not served"
digq www.e2e.example.com A | grep -q "1.2.3.4" && bad "old record still served" || ok "old record removed"
req PUT "/rzovr/v1/zones/e2e.example.com/records" "$TOKEN" "$PUTSET"
expect "desired-set idempotent" 200
[ "$(jget data.changed)" = "False" ] && ok "second PUT changed=false" || bad "second PUT changed != false"
req PUT "/rzovr/v1/zones/e2e.example.com/records" "$TOKEN" \
	'{"records":[{"name":"@","type":"NS","ttl":300,"rdata":"ns1.e2e.example.com."},
	              {"name":"www","type":"A","ttl":600,"rdata":"5.6.7.8"}]}'
expect "desired-set dropping NS glue" 400 invalid_zone

echo "== reload =="
req POST "/rzovr/v1/zones/e2e.example.com:reload" "$TOKEN" '{}'; expect "reload zone" 200

echo "== idempotency =="
KEY="e2e-key-$$"
curl -sk -X POST "$BASE/rzovr/v1/zones/e2e.example.com/records:apply" \
	-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
	-H "Idempotency-Key: $KEY" \
	-d '{"ops":[{"op":"add","name":"idem2","type":"A","ttl":300,"rdata":"9.9.9.10"}]}' \
	-D /tmp/e2e-i1 -o /tmp/e2e-b1 -w '%{http_code}' > /tmp/e2e-c1
C1=$(cat /tmp/e2e-c1)
curl -sk -X POST "$BASE/rzovr/v1/zones/e2e.example.com/records:apply" \
	-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
	-H "Idempotency-Key: $KEY" \
	-d '{"ops":[{"op":"add","name":"idem2","type":"A","ttl":300,"rdata":"9.9.9.10"}]}' \
	-D /tmp/e2e-i2 -o /tmp/e2e-b2 -w '%{http_code}' > /tmp/e2e-c2
C2=$(cat /tmp/e2e-c2)
[ "$C1" = "200" ] && [ "$C2" = "200" ] && ok "idempotent pair both 200" || bad "idempotent calls: $C1/$C2"
grep -qi "X-Idempotent-Replay: true" /tmp/e2e-i2 && ok "replay flagged" || bad "replay header missing"
diff -q /tmp/e2e-b1 /tmp/e2e-b2 >/dev/null && ok "replay body identical" || bad "replay body differs"
[ "$(digq idem2.e2e.example.com A | grep -c '9.9.9.10')" = "1" ] && ok "applied exactly once" || bad "idem2 not applied once"
curl -sk -X POST "$BASE/rzovr/v1/zones/e2e.example.com/records:apply" \
	-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
	-H "Idempotency-Key: $KEY" -d '{"ops":[]}' -o /tmp/e2e-b3 -w '%{http_code}' > /tmp/e2e-c3
[ "$(cat /tmp/e2e-c3)" = "409" ] && grep -q idempotency_conflict /tmp/e2e-b3 && ok "key reuse with new payload 409" || bad "expected idempotency_conflict, got $(cat /tmp/e2e-c3)"
rm -f /tmp/e2e-i1 /tmp/e2e-i2 /tmp/e2e-b1 /tmp/e2e-b2 /tmp/e2e-b3 /tmp/e2e-c1 /tmp/e2e-c2 /tmp/e2e-c3

echo "== dnssec =="
req POST /rzovr/v1/zones "$TOKEN" "{\"name\":\"sec.example.com\",\"dnssec\":true,\"records\":[$GLUE]}"
expect "create signed zone" 201
sleep 3
req GET /rzovr/v1/zones/sec.example.com/dnssec "$TOKEN"; expect "dnssec status" 200
[ "$(jget data.enabled)" = "True" ] && ok "dnssec enabled" || bad "dnssec not enabled: $RESP_BODY"
digq sec.example.com DNSKEY | grep -qE "^sec\.example\.com\..*DNSKEY" && ok "DNSKEY served" || bad "no DNSKEY"
digq sec.example.com SOA +dnssec | grep -qE "\bRRSIG\b" && ok "signed answers carry RRSIG" || bad "no RRSIG on SOA"
req POST /rzovr/v1/zones/sec.example.com/dnssec "$TOKEN" '{"enabled":false}'
expect "disable dnssec (modzone)" 200
[ "$(jget data.changed)" = "True" ] && ok "toggle changed=true" || bad "toggle changed != true"
sleep 1
rndc dnssec -status sec.example.com 2>&1 | grep -qi "does not have dnssec-policy" \
	&& ok "runtime unsigned after disable" || bad "policy still attached after disable"
req POST /rzovr/v1/zones/sec.example.com/dnssec "$TOKEN" '{"enabled":true}'
expect "re-enable dnssec" 200
rndc dnssec -status sec.example.com 2>&1 | grep -q "dnssec-policy:" \
	&& ok "runtime signed after re-enable" || bad "policy missing after re-enable"

echo "== adopt =="
FDIR=/var/lib/bind
cat > "$FDIR/foreign.example.com.db" <<'EOF'
$TTL 300
@ IN SOA ns1.foreign.example.com. hostmaster.foreign.example.com. ( 2024010101 3600 900 1209600 300 )
@ IN NS ns1.foreign.example.com.
ns1.foreign.example.com. IN A 44.44.44.45
www IN A 44.44.44.44
EOF
chown bind:bind "$FDIR/foreign.example.com.db"
rndc addzone 'foreign.example.com { type master; file "/var/lib/bind/foreign.example.com.db"; check-integrity no; allow-transfer { any; }; };'
sleep 1
req POST "/rzovr/v1/zones/foreign.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"A","ttl":300,"rdata":"1.1.1.1"}]}'
expect "mutate foreign zone" 403 not_managed
req POST "/rzovr/v1/zones/foreign.example.com:adopt" "$TOKEN" '{}'
expect "adopt foreign zone" 200
[ -f "$ZONES_DIR/foreign.example.com.db" ] && ok "adopted file rendered into zones_dir" || bad "adopted file missing"
req POST "/rzovr/v1/zones/foreign.example.com/records:apply" "$TOKEN" \
	'{"ops":[{"op":"add","name":"x","type":"A","ttl":300,"rdata":"1.1.1.1"}]}'
expect "mutate after adopt" 200
digq x.foreign.example.com A | grep -q "1.1.1.1" && ok "adopted zone mutation served" || bad "adopted mutation not served"
req POST "/rzovr/v1/zones/foreign.example.com:adopt" "$TOKEN" '{}'
expect "adopt twice" 409 zone_exists
rm -f "$FDIR/foreign.example.com.db"

echo "== rbac / glob =="
RTOK_LINE=$(su -s /bin/bash bbkr -c '/usr/local/bin/bbkr token create --id e2e-reader --role reader' | sed -n 2p)
LTOK_LINE=$(su -s /bin/bash bbkr -c "/usr/local/bin/bbkr token create --id e2e-limited --role admin --zones '*.other.example'" | sed -n 2p)
sleep 1 # SIGHUP reload is async
req GET /rzovr/v1/zones "$RTOK_LINE"; expect "reader can list" 200
req POST "/rzovr/v1/zones/e2e.example.com:reload" "$RTOK_LINE" '{}'; expect "reader cannot mutate" 403 forbidden
req GET "/rzovr/v1/zones/e2e.example.com/records" "$LTOK_LINE"; expect "outside glob read" 403 forbidden_zone
req POST "/rzovr/v1/zones/e2e.example.com:reload" "$LTOK_LINE" '{}'; expect "outside glob write" 403 forbidden_zone
su -s /bin/bash bbkr -c '/usr/local/bin/bbkr token revoke --id e2e-reader' >/dev/null
sleep 1
req GET /rzovr/v1/zones "$RTOK_LINE"; expect "revoked token rejected" 401 invalid_token

echo "== delete =="
req DELETE "/rzovr/v1/zones/sec.example.com" "$TOKEN"; expect "delete signed zone" 200
digq sec.example.com SOA | grep -qE "status: (REFUSED|SERVFAIL|NXDOMAIN)" && ok "deleted zone no longer served" || bad "deleted zone still served"
[ ! -f "$ZONES_DIR/sec.example.com.db" ] && ok "zone file removed" || bad "zone file left behind"
req DELETE "/rzovr/v1/zones/foreign.example.com?keep_file=true" "$TOKEN"; expect "delete keep_file" 200
[ -f "$ZONES_DIR/foreign.example.com.db" ] && ok "keep_file kept the file" || bad "keep_file removed the file"
rm -f "$ZONES_DIR/foreign.example.com.db"*
req DELETE "/rzovr/v1/zones/s.example.com" "$TOKEN"; expect "delete false-suffix zone" 200
req DELETE "/rzovr/v1/zones/e2e.example.com" "$TOKEN"; expect "delete e2e zone" 200

echo "== audit =="
AUD=/var/log/bbkr/audit.jsonl
[ -s "$AUD" ] && ok "audit log non-empty ($(wc -l < "$AUD") lines)" || bad "audit log empty"
python3 - "$AUD" <<'PYEOF' && ok "audit lines are valid JSONL with required fields" || bad "audit validation failed"
import json,sys
required={"ts","request_id","verb","result","duration_ms"}
for line in open(sys.argv[1]):
    e=json.loads(line)
    assert required<=set(e), f"missing fields in {e}"
PYEOF
grep -q "$TOKEN" "$AUD" && bad "PLAINTEXT TOKEN LEAKED INTO AUDIT" || ok "no plaintext token in audit"
grep -q '"token_sha8"' "$AUD" && ok "audit carries token_sha8" || bad "no token_sha8 in audit"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
