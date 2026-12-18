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
		_err "cannot reach ${BBKR_SERVER}${p} — TLS trust? set BBKR_CA_BUNDLE=/path/broker.crt or BBKR_INSECURE=1 for self-signed backends"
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
# returns envelope code 0 (managed). 403 (token scope) is reported loudly —
# silently falling through would hide a mis-scoped token.
_BBKR_ZONE=""
_BBKR_REL=""
_bbkr_find_zone() {
	local fd=$1 rel rest code
	rel="${fd%%.*}"
	rest="${fd#*.}"
	while [ -n "$rest" ] && [ "$rest" != "${rest#*.}" ]; do
		_bbkr_rest GET "/rzovr/v1/zones/${rest}" || return 1
		code=$(_bbkr_code)
		if [ "$code" = "0" ]; then
			_BBKR_ZONE="$rest"
			_BBKR_REL="$rel"
			return 0
		fi
		if [ "$code" = "403" ]; then
			_err "zone ${rest} exists but the token may not cover it (403): $_BBKR_BODY"
		fi
		rel="${rel}.${rest%%.*}"
		rest="${rest#*.}"
	done
	_err "no broker-managed zone found for ${fd} (probed down to two-label zones)"
	return 1
}

_bbkr_creds() {
	if [ -z "${BBKR_SERVER:-}" ] || [ -z "${BBKR_TOKEN:-}" ]; then
		_err "set BBKR_SERVER (e.g. https://ns.yourserver.net) and BBKR_TOKEN (bb_...)"
		return 1
	fi
	# normalize: no trailing slash
	BBKR_SERVER="${BBKR_SERVER%/}"
	_saveaccountconf BBKR_SERVER "$BBKR_SERVER"
	_saveaccountconf BBKR_TOKEN "$BBKR_TOKEN" base64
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
