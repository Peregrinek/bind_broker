#!/usr/bin/env bash
# dns_bbkr.sh — acme.sh DNS-01 plugin for the bbkr BIND broker.
#
# Creates/removes the _acme-challenge TXT record through the bbkr HTTP API
# (records:apply), so certificates can be issued for zones this broker manages.
#
# Install:
#   cp dns_bbkr.sh ~/.acme.sh/dnsapi/
#
# Usage:
#   export BBKR_SERVER="https://ns.yourserver.net"   # broker base URL, no trailing slash
#   export BBKR_TOKEN="bb_xxxxxxxxxxxxxxxx"          # admin or zone-scoped token
#   # The broker's own listener uses a self-signed cert; pick ONE of:
#   export BBKR_CA_BUNDLE="/path/to/broker.crt"      # pin it (preferred), or
#   export BBKR_INSECURE=1                           # skip TLS verify (last resort:
#                                                    # the token travels this channel)
#   # Behind an nginx/Caddy front with a public cert (docs/reverse-proxy.md),
#   # neither is needed — system trust works out of the box.
#
#   acme.sh --issue --dns dns_bbkr -d example.com -d '*.example.com'
#
# How the zone is found: acme.sh only passes the full TXT name
# (_acme-challenge.sub.example.com). The plugin probes the broker from the
# longest candidate zone downward (sub.example.com -> example.com) and uses
# the first MANAGED zone; the record name is the remaining prefix. TXT adds
# are deduplicated by the broker (identical re-apply = changed:false), and
# removals delete only the exact value, so parallel challenges for the same
# name (SAN wildcard + apex) are safe.
#
# Env summary: BBKR_SERVER, BBKR_TOKEN (required); BBKR_CA_BUNDLE or
# BBKR_INSECURE=1 (self-signed backends); BBKR_TTL (default 60).
#
# Persistence: on the first successful run both values are saved PLAINTEXT
# into ~/.acme.sh/account.conf (mode 600) and re-applied automatically on
# later runs. Note that account.conf is sourced by acme.sh and therefore
# SHADOWS env exports — after rotating the token, update account.conf too
# (or remove the two BBKR_* lines there and run once with fresh exports).

# --- standalone-test shims (acme.sh provides these when sourced normally) ---
if ! command -v _err >/dev/null 2>&1; then
	_err() { echo "[dns_bbkr][err] $*" >&2; }
	_info() { echo "[dns_bbkr] $*"; }
	_debug() { :; }
	_debug2() { :; }
	_saveaccountconf() { :; }
fi

_BBKR_HTTP=""
_BBKR_BODY=""

# _bbkr_rest <METHOD> <path> [json-body] -> sets _BBKR_HTTP / _BBKR_BODY
_bbkr_rest() {
	local m=$1 p=$2 d=${3:-}
	local args=(-sS --noproxy '*' --connect-timeout 10 --max-time 120 \
		-X "$m" "${BBKR_SERVER}${p}" -H "Authorization: Bearer ${BBKR_TOKEN}")
	if [ -n "${BBKR_CA_BUNDLE:-}" ]; then
		args+=(--cacert "$BBKR_CA_BUNDLE")
	elif [ "${BBKR_INSECURE:-0}" = "1" ]; then
		args+=(-k)
	fi
	if [ -n "$d" ]; then
		args+=(-H "Content-Type: application/json" -d "$d")
	fi
	local out
	out=$(curl "${args[@]}" -w '\n%{http_code}' 2>/dev/null)
	_BBKR_HTTP="${out##*$'\n'}"
	_BBKR_BODY="${out%$'\n'*}"
	if [ -z "$_BBKR_HTTP" ] || [ "$_BBKR_HTTP" = "000" ]; then
		_err "cannot reach ${BBKR_SERVER}${p} — check BBKR_SERVER (must include https://); for self-signed backends set BBKR_CA_BUNDLE=/path/broker.crt or BBKR_INSECURE=1"
		return 1
	fi
	return 0
}

# _bbkr_code -> top-level envelope "code" of the last response ("" if unparsable)
_bbkr_code() {
	printf '%s' "$_BBKR_BODY" | sed -n 's/.*"code":[[:space:]]*\([0-9]*\).*/\1/p' | head -1
}

# _bbkr_find_zone <fulldomain> -> sets _BBKR_ZONE / _BBKR_REL
# Probes longest candidate zone first; a zone counts when GET /zones/{z}
# returns envelope code 0 (managed). ONLY 404 means "not here, walk up" —
# every other non-zero code aborts loudly: silently treating 401/5xx as
# "zone missing" hides misconfigured tokens/servers behind a misleading
# "no broker-managed zone found" (learned the hard way in the field).
_BBKR_ZONE=""
_BBKR_REL=""
_bbkr_find_zone() {
	local fd=$1 rel rest code
	rel="${fd%%.*}"
	rest="${fd#*.}"
	while [ -n "$rest" ] && [ "$rest" != "${rest#*.}" ]; do
		_bbkr_rest GET "/rzovr/v1/zones/${rest}" || return 1
		code=$(_bbkr_code)
		_debug "dns_bbkr: probe zone '${rest}' -> HTTP ${_BBKR_HTTP} envelope code='${code}'"
		case "$code" in
			0)
				# code 0 alone is NOT enough: zone detail also answers for zones
				# that are merely SERVED by named (managed:false) — writing to
				# those returns 403 not_managed. Only broker-managed zones count.
				if grep -q '"managed":true' <<<"$_BBKR_BODY"; then
					_BBKR_ZONE="$rest"
					_BBKR_REL="$rel"
					return 0
				fi
				_debug "dns_bbkr: zone '${rest}' is served but not broker-managed; walking up"
				;;
			404) ;; # not managed on this broker; walk up one label
			401)
				_err "broker rejected the token (401): BBKR_TOKEN is invalid/revoked, or was created on a DIFFERENT broker than BBKR_SERVER (${BBKR_SERVER})"
				return 1
				;;
			403)
				_err "zone ${rest} exists but the token does not cover it (403): $_BBKR_BODY"
				_err "re-issue it: bbkr token create --id <id> --role admin --zones '<zone>,*.<zone>'"
				return 1
				;;
			*)
				_err "unexpected response probing zone ${rest}: HTTP ${_BBKR_HTTP} body: $(printf '%s' "$_BBKR_BODY" | head -c 300)"
				return 1
				;;
		esac
		rel="${rel}.${rest%%.*}"
		rest="${rest#*.}"
	done
	_err "no broker-managed zone found for ${fd} (every candidate returned 404 down to two-label zones — is BBKR_SERVER the broker that manages it?)"
	return 1
}

_bbkr_creds() {
	if [ -z "${BBKR_SERVER:-}" ] || [ -z "${BBKR_TOKEN:-}" ]; then
		_err "set BBKR_SERVER (e.g. https://ns.yourserver.net) and BBKR_TOKEN (bb_...)"
		return 1
	fi
	# Guard against a stale entry saved by an older plugin version: acme.sh
	# SOURCES account.conf at startup, so a stored BBKR_TOKEN overrides the
	# exported env — if that stored value is an encoded wrapper (or an old
	# token), the broker answers 401 and no export can win. Fix = edit
	# ~/.acme.sh/account.conf.
	case "${BBKR_TOKEN}" in
		__ACME_BASE64__*)
			_err "BBKR_TOKEN is a stale __ACME_BASE64__ wrapper from an older plugin version."
			_err "Remove the BBKR_TOKEN/BBKR_SERVER lines from ~/.acme.sh/account.conf, then re-run with the plaintext token exported."
			return 1
			;;
	esac
	# normalize: no trailing slash
	BBKR_SERVER="${BBKR_SERVER%/}"
	# Persist PLAINTEXT (no base64 wrapper): account.conf is chmod 600 and is
	# sourced on the next acme.sh run, so the values come back as-is and the
	# plugin works without re-exporting. Caveat: the stored values then SHADOW
	# later env exports — after rotating the token, also update account.conf
	# (or delete the two lines and run once with fresh exports).
	_saveaccountconf BBKR_SERVER "$BBKR_SERVER"
	_saveaccountconf BBKR_TOKEN "$BBKR_TOKEN"
	return 0
}

########  Public interface (acme.sh calls these)  #############################

# dns_bbkr_add <fulldomain> <txtvalue>
dns_bbkr_add() {
	local fulldomain=$1
	local txtvalue=$2
	_bbkr_creds || return 1

	_bbkr_find_zone "$fulldomain" || return 1
	_info "resolved ${fulldomain} -> zone ${_BBKR_ZONE} name ${_BBKR_REL}"

	local ttl=${BBKR_TTL:-60}
	local body="{\"ops\":[{\"op\":\"add\",\"name\":\"${_BBKR_REL}\",\"type\":\"TXT\",\"ttl\":${ttl},\"rdata\":\"${txtvalue}\"}]}"
	_bbkr_rest POST "/rzovr/v1/zones/${_BBKR_ZONE}/records:apply" "$body" || return 1
	if [ "$_BBKR_HTTP" = "200" ] && [ "$(_bbkr_code)" = "0" ]; then
		_info "TXT record added (zone ${_BBKR_ZONE}, changed=$(_bbkr_field changed), serial=$(_bbkr_field serial))"
		return 0
	fi
	_err "add failed: HTTP $_BBKR_HTTP $_BBKR_BODY"
	return 1
}

# dns_bbkr_rm <fulldomain> <txtvalue>
dns_bbkr_rm() {
	local fulldomain=$1
	local txtvalue=$2
	_bbkr_creds || return 1

	if ! _bbkr_find_zone "$fulldomain"; then
		# Zone gone (uninstalled?) — nothing to clean; do not fail the renewal.
		_info "zone for ${fulldomain} not managed anymore; nothing to remove"
		return 0
	fi
	# del with rdata removes only the matching value; deleting a missing
	# record is a no-op on the broker side, so re-runs are safe.
	local body="{\"ops\":[{\"op\":\"del\",\"name\":\"${_BBKR_REL}\",\"type\":\"TXT\",\"rdata\":\"${txtvalue}\"}]}"
	_bbkr_rest POST "/rzovr/v1/zones/${_BBKR_ZONE}/records:apply" "$body" || return 1
	if [ "$_BBKR_HTTP" = "200" ] && [ "$(_bbkr_code)" = "0" ]; then
		_info "TXT record removed (zone ${_BBKR_ZONE})"
		return 0
	fi
	_err "remove failed: HTTP $_BBKR_HTTP $_BBKR_BODY"
	return 1
}

# _bbkr_field <key> -> value of data.<key> in the last envelope (best effort)
_bbkr_field() {
	printf '%s' "$_BBKR_BODY" | sed -n "s/.*\"$1\":[[:space:]]*\\([^,}]*\\).*/\\1/p" | head -1
}
