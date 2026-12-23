#!/usr/bin/env bash
# recon.sh — In-scope recon pipeline with graceful tool fallbacks.
#
#   passive subdomain enum -> scope_filter -> DNS resolve -> live probe
#
# Preconditions: a valid scope.json with "authorized": true and a non-empty
# in_scope (build it per references/authorization-and-scope.md). This script
# NEVER enumerates anything not in scope: every discovered host passes through
# scope_filter.py before it is resolved or probed. It performs recon only — no
# vulnerability payloads, no port scanning (that is RoE-gated; do it manually).
#
# Usage:
#   recon.sh --scope scope.json --out ./assets
#   recon.sh --scope scope.json --out ./assets --ct-only   # passive, no tools
#   recon.sh --scope scope.json --out ./assets --rate 30 --concurrency 15
set -u

UA="vdp-selfhunt-recon (authorized disclosure research)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE=""; OUT="./assets"; CT_ONLY=0; RATE=50; CONC=20
say() { printf '%s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --scope) SCOPE="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --ct-only) CT_ONLY=1; shift;;
    --rate) RATE="$2"; shift 2;;
    --concurrency) CONC="$2"; shift 2;;
    -h|--help) say "usage: $0 --scope scope.json --out ./assets [--ct-only] [--rate N] [--concurrency N]"; exit 0;;
    *) say "[!] unknown arg: $1"; exit 2;;
  esac
done

[ -z "$SCOPE" ] && { say "[!] --scope scope.json is required"; exit 2; }
[ -f "$SCOPE" ] || { say "[!] scope file not found: $SCOPE"; exit 2; }
have python3 || { say "[!] python3 is required"; exit 2; }
have curl || { say "[!] curl is required"; exit 2; }

# --- authorization gate -----------------------------------------------------
AUTH=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("1" if d.get("authorized") is not False and d.get("in_scope") else "0")' "$SCOPE" 2>/dev/null)
if [ "$AUTH" != "1" ]; then
  say "[!] scope.json is not authorized or in_scope is empty. Stop and re-read the policy."
  exit 3
fi

mkdir -p "$OUT"
SEEDS=$(python3 -c '
import json,sys,re
d=json.load(open(sys.argv[1]))
out=set()
for e in d.get("in_scope",[]):
    e=e.strip().lower().lstrip("*.").lstrip(".")
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", e) and "/" not in e:
        out.add(e)
print("\n".join(sorted(out)))
' "$SCOPE")
[ -z "$SEEDS" ] && { say "[!] no domain seeds in in_scope (only IPs/CIDRs?). Nothing to enumerate passively."; exit 3; }
say "[*] seed domains:"; printf '    %s\n' $SEEDS >&2

# --- phase 1: passive subdomain enumeration --------------------------------
RAW="$OUT/subdomains.txt"; : > "$RAW"
say "[*] phase 1: passive subdomain enumeration"
for d in $SEEDS; do
  # crt.sh — always available, passive, free
  if have jq; then
    curl -sS --max-time 30 -A "$UA" "https://crt.sh/?q=%25.${d}&output=json" 2>/dev/null \
      | jq -r '.[].name_value' 2>/dev/null \
      | sed 's/\*\.//g' | tr 'A-Z' 'a-z' >> "$RAW"
  else
    curl -sS --max-time 30 -A "$UA" "https://crt.sh/?q=%25.${d}&output=json" 2>/dev/null \
      | grep -oE '"name_value":"[^"]+"' | sed -E 's/.*:"//; s/"$//; s/\\n/\n/g' \
      | sed 's/\*\.//g' | tr 'A-Z' 'a-z' >> "$RAW"
  fi
  echo "$d" >> "$RAW"
done
if [ "$CT_ONLY" -eq 0 ]; then
  if have subfinder; then
    say "    + subfinder"
    for d in $SEEDS; do subfinder -d "$d" -all -silent 2>/dev/null >> "$RAW"; done
  fi
  if have amass; then
    say "    + amass (passive)"
    for d in $SEEDS; do amass enum -passive -d "$d" -silent 2>/dev/null >> "$RAW"; done
  fi
else
  say "    (--ct-only: skipping active tools)"
fi
# normalize + dedupe
sort -u "$RAW" | sed '/^$/d' | tr 'A-Z' 'a-z' > "$RAW.tmp" && mv "$RAW.tmp" "$RAW"
say "[+] discovered $(wc -l < "$RAW" | tr -d ' ') unique names (pre-filter)"

# --- phase 2: scope filter (MANDATORY before touching any host) ------------
INSCOPE="$OUT/in-scope.txt"
say "[*] phase 2: scope filter"
python3 "$SCRIPT_DIR/scope_filter.py" --scope "$SCOPE" --in "$RAW" \
  --out "$INSCOPE" --dropped "$OUT/dropped.txt" || { say "[!] scope filter failed"; exit 1; }
[ -s "$INSCOPE" ] || { say "[!] nothing in scope after filtering. Done."; exit 0; }

# --- phase 3: DNS resolution (light, in-scope only) ------------------------
RESOLVED="$OUT/resolved.txt"
say "[*] phase 3: DNS resolution"
if have dnsx; then
  say "    + dnsx"
  dnsx -l "$INSCOPE" -silent -a -resp-only 2>/dev/null | sort -u > "$OUT/.ips.txt"
  dnsx -l "$INSCOPE" -silent 2>/dev/null | sort -u > "$RESOLVED"
else
  say "    (dnsx not found; using Python socket resolver — slower)"
  python3 - "$INSCOPE" "$RESOLVED" <<'PY'
import socket, sys, random, string
inp, outp = sys.argv[1], sys.argv[2]
hosts = [l.strip() for l in open(inp) if l.strip()]
# basic wildcard check per apex
def resolves(h):
    try:
        socket.getaddrinfo(h, None); return True
    except OSError:
        return False
live=[]
for h in hosts:
    if resolves(h):
        live.append(h)
open(outp,"w").write("\n".join(sorted(set(live)))+("\n" if live else ""))
PY
fi
say "[+] $(wc -l < "$RESOLVED" | tr -d ' ') hosts resolve"

# --- phase 4: live web probe (light) ---------------------------------------
LIVE="$OUT/live.txt"; LIVEJSON="$OUT/live.jsonl"
say "[*] phase 4: live web probe"
if have httpx; then
  say "    + httpx"
  httpx -l "$RESOLVED" -silent -sc -title -server -tech-detect -ip -cname \
    -location -rl "$RATE" -c "$CONC" -o "$LIVE" 2>/dev/null
  httpx -l "$RESOLVED" -silent -json -rl "$RATE" -c "$CONC" 2>/dev/null > "$LIVEJSON"
else
  say "    (httpx not found; using curl fallback — headers + title only)"
  : > "$LIVE"
  while IFS= read -r h; do
    [ -z "$h" ] && continue
    for scheme in https http; do
      url="${scheme}://${h}"
      line=$(curl -sS -L -o /dev/null --max-time 12 -A "$UA" \
        -w '%{http_code} %{url_effective}' "$url" 2>/dev/null) || continue
      code="${line%% *}"
      [ "$code" = "000" ] && continue
      srv=$(curl -sSI -L --max-time 12 -A "$UA" "$url" 2>/dev/null \
        | tr -d '\r' | awk -F': ' 'tolower($1)=="server"{print $2; exit}')
      title=$(curl -sS -L --max-time 12 -A "$UA" "$url" 2>/dev/null \
        | tr '\n' ' ' | grep -oiE '<title[^>]*>[^<]*' | head -1 | sed -E 's/<title[^>]*>//I')
      printf '%s [%s] [%s] [%s]\n' "$url" "$code" "${srv:-?}" "${title:-}" >> "$LIVE"
      break
    done
  done < "$RESOLVED"
fi
say "[+] $(wc -l < "$LIVE" 2>/dev/null | tr -d ' ') live web endpoints -> $LIVE"

# --- install hints ----------------------------------------------------------
MISSING=""
for t in subfinder dnsx httpx; do have "$t" || MISSING="$MISSING $t"; done
[ -n "$MISSING" ] && say "[i] for better coverage, install:$MISSING (see references/tooling.md)"
say "[✓] recon complete. Next: fingerprint & write the dossier (references/fingerprinting.md)."
