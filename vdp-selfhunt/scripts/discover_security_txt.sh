#!/usr/bin/env bash
# discover_security_txt.sh — Check whether a target publishes a disclosure
# program, by probing the well-known security.txt locations and common policy
# pages. Polite: short timeouts, honest User-Agent, follows redirects.
#
# Recon/discovery use only. It only fetches public, published files.
#
# Usage:
#   discover_security_txt.sh example.com
#   discover_security_txt.sh --from-ct example.com     # pivot via crt.sh, then check each
#   discover_security_txt.sh --from-ct "Example Inc"   # best-effort org-name seed
#
# Exit: 0 if a security.txt was found, 1 if only a policy page, 2 if nothing.
set -u

UA="vdp-selfhunt-recon (authorized disclosure research)"
TIMEOUT=15
WELL_KNOWN=("/.well-known/security.txt" "/security.txt")
POLICY_PATHS=("/security" "/security-policy" "/responsible-disclosure" \
  "/.well-known/security" "/vdp" "/report-a-vulnerability" "/bug-bounty" \
  "/security/disclosure" "/legal/responsible-disclosure")

say() { printf '%s\n' "$*" >&2; }

fetch_code() {  # url -> prints "HTTPCODE" ; 000 on failure
  curl -sS -L -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" \
    -A "$UA" "$1" 2>/dev/null || echo 000
}

fetch_body() { curl -sS -L --max-time "$TIMEOUT" -A "$UA" "$1" 2>/dev/null; }

check_domain() {  # domain -> prints findings, returns 0/1/2
  local domain="$1" found_txt=0 found_policy=0 url code body
  domain="${domain#http://}"; domain="${domain#https://}"; domain="${domain%%/*}"
  [ -z "$domain" ] && return 2
  say "[*] checking $domain"

  for path in "${WELL_KNOWN[@]}"; do
    url="https://${domain}${path}"
    code=$(fetch_code "$url")
    if [ "$code" = "200" ]; then
      body=$(fetch_body "$url")
      if printf '%s' "$body" | grep -qiE '^\s*(contact|policy)\s*:'; then
        echo "SECURITY_TXT ${domain} ${url}"
        found_txt=1
        break
      fi
    fi
  done

  if [ "$found_txt" -eq 0 ]; then
    for path in "${POLICY_PATHS[@]}"; do
      url="https://${domain}${path}"
      code=$(fetch_code "$url")
      if [ "$code" = "200" ]; then
        body=$(fetch_body "$url" | tr 'A-Z' 'a-z')
        if printf '%s' "$body" | grep -qE \
           'responsible disclosure|vulnerability disclosure|report a vulnerab|bug bounty|security policy'; then
          echo "POLICY_PAGE ${domain} ${url}"
          found_policy=1
          break
        fi
      fi
    done
  fi

  if [ "$found_txt" -eq 1 ]; then return 0; fi
  if [ "$found_policy" -eq 1 ]; then return 1; fi
  echo "NONE ${domain}"
  return 2
}

ct_seed() {  # arg -> prints candidate domains from crt.sh
  local arg="$1" q
  if printf '%s' "$arg" | grep -qE '^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'; then
    q="%25.$(printf '%s' "$arg" | sed 's/^\*\.//')"   # %.<domain>
  else
    q=$(printf '%s' "$arg" | sed 's/ /+/g')            # org-name, best effort
  fi
  say "[*] crt.sh seed query: $q"
  fetch_body "https://crt.sh/?q=${q}&output=json" \
    | jq -r '.[].name_value' 2>/dev/null \
    | sed 's/\*\.//g' | tr 'A-Z' 'a-z' | sort -u \
    | sed -E 's/^.*\.([a-z0-9-]+\.[a-z]{2,})$/\1/' | sort -u    # reduce to apex-ish
}

main() {
  if ! command -v curl >/dev/null 2>&1; then
    say "[!] curl is required."; exit 2
  fi
  if [ "${1:-}" = "--from-ct" ]; then
    shift
    [ -z "${1:-}" ] && { say "usage: $0 --from-ct <domain|\"Org Name\">"; exit 2; }
    if ! command -v jq >/dev/null 2>&1; then
      say "[!] --from-ct needs jq."; exit 2
    fi
    local any_txt=1
    while IFS= read -r d; do
      [ -z "$d" ] && continue
      check_domain "$d" && any_txt=0
    done < <(ct_seed "$1")
    exit "$any_txt"
  fi

  [ -z "${1:-}" ] && { say "usage: $0 <domain> | --from-ct <domain|\"Org\">"; exit 2; }
  check_domain "$1"
}

main "$@"
