# Recon — Enumerating the Authorized Attack Surface

Goal: turn a confirmed, scoped program into a list of **live, in-scope** hosts,
using the lightest methods that work and never straying outside scope.

Precondition: `scope.json` exists and `"authorized": true`. If not, go back to
`authorization-and-scope.md`.

## Table of contents
1. Ordering: passive before active
2. Subdomain enumeration
3. Scope filtering (do this before you resolve or probe)
4. DNS resolution
5. Service discovery (optional, RoE-gated)
6. Politeness & rate limiting

---

## 1. Ordering: passive before active

```
passive subdomain sources ─► scope_filter ─► DNS resolve ─► httpx probe ─► fingerprint
         (no target packets)      (local)        (light)       (light)       (next ref)
```

Most of the surface is discoverable without sending the target a single packet.
Only resolve and probe hosts that survive the scope filter. This keeps you inside
scope *and* polite, and it means an aborted run never touched anything it
shouldn't have.

`scripts/recon.sh` runs this chain end-to-end with tool-presence checks and
fallbacks:
```bash
bash scripts/recon.sh --scope scope.json --out ./assets
```

---

## 2. Subdomain enumeration

**Passive first (preferred).** Certificate transparency + passive DBs reveal most
subdomains with zero target contact.

- **Certificate transparency (no tools needed):**
  ```bash
  curl -sS "https://crt.sh/?q=%25.example.com&output=json" \
    | jq -r '.[].name_value' | sed 's/\*\.//g' | tr 'A-Z' 'a-z' | sort -u
  ```
- **subfinder** (aggregates many passive sources; add API keys for depth):
  ```bash
  subfinder -d example.com -all -silent
  ```
- **amass passive** (no brute force, stays passive):
  ```bash
  amass enum -passive -d example.com -silent
  ```
- **tlsx / CT pivoting** on resolved IPs can reveal SANs for more hosts.

Merge and dedupe everything into `assets/subdomains.txt`:
```bash
cat crtsh.txt subfinder.txt amass.txt | tr 'A-Z' 'a-z' | sort -u > assets/subdomains.txt
```

**Active brute force — only if RoE allow automated enumeration.** A resolver
list + a reasonable wordlist via `dnsx`/`puredns`. If the policy bans automated
scanning, skip this entirely and rely on passive + manual.

---

## 3. Scope filtering (before you resolve or probe)

This is the single most important safety step in recon. Filter the merged list
against `scope.json` so that no out-of-scope or unscoped host is ever resolved or
probed:
```bash
python3 scripts/scope_filter.py \
  --scope scope.json \
  --in assets/subdomains.txt \
  --out assets/in-scope.txt \
  --dropped assets/dropped.txt
```
Review `assets/dropped.txt` once to sanity-check the rules (did a legit host get
dropped? is an out-of-scope host leaking through?). From here on, work only from
`in-scope.txt`.

---

## 4. DNS resolution

Resolve in-scope names to find what actually exists. This is light, in-scope
traffic (to resolvers, not usually the target).

- **dnsx** (fast, handles wildcards):
  ```bash
  dnsx -l assets/in-scope.txt -silent -a -resp-only > assets/resolved.txt
  # keep name->IP mapping too:
  dnsx -l assets/in-scope.txt -silent -a -json > assets/resolved.jsonl
  ```
- **Fallback with no dnsx/dig** (pure Python, in `recon.sh`): resolve each name
  via Python's `socket.getaddrinfo`. Slower but dependency-free.

Detect and collapse wildcard DNS (a domain that resolves `*.example.com` to one
IP) so you don't chase hundreds of phantom hosts — `dnsx` does this; the Python
fallback in `recon.sh` does a basic random-label check.

---

## 5. Service discovery (optional, RoE-gated)

Port scanning is where recon most often violates a policy. **Only do this if the
RoE clearly permit scanning**, and even then keep it minimal.

- If permitted: `naabu` or `nmap` against **top ports only**, low rate:
  ```bash
  naabu -l assets/resolved.txt -top-ports 100 -rate 200 -silent
  ```
- If the policy is silent on scanning: default to web ports implied by `httpx`
  (80/443 and common alt-web ports) and nothing more.
- If the policy forbids scanning: skip entirely; rely on `httpx` against 80/443.

Never run full-range (`-p-`) or aggressive-timing scans against a bug-bounty
target unless the program explicitly invites it.

---

## 6. Politeness & rate limiting

You are a guest on infrastructure you don't own. Defaults that keep you welcome:

- **Concurrency** low (e.g. `httpx -c 20` or less; `dnsx` default is fine).
- **Rate** capped (e.g. `-rl 50` requests/sec max unless RoE says otherwise;
  go lower for small orgs).
- **User-Agent** honest and identifiable, e.g.
  `vdp-selfhunt-recon (authorized disclosure research)`. Do not impersonate a
  browser to evade controls — this is recon, not evasion.
- **Timeouts & retries** modest; back off on errors rather than hammering.
- **Never** parallelize across many programs so hard that you look like an
  attack. One program at a time, calmly.

If you ever see signs you're causing load (5xx spikes, rate-limit responses),
stop and reduce. Causing a disruption is both rude and a likely RoE violation.
