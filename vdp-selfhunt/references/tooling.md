# Tooling — Install, Use, and Fall Back

The pipeline prefers well-known open-source recon tools but is designed so that
**no single tool is required**. The bundled scripts detect what's installed and
fall back to `curl` + Python + public APIs. This section is the install and
usage cheat-sheet; reach for it when a script reports a missing binary or you
want a better result.

## Table of contents
1. Baseline (almost always present)
2. ProjectDiscovery suite
3. OWASP Amass
4. URL / archive tools
5. Fingerprinting
6. Fallback matrix (no tools installed)
7. API keys & secrets

---

## 1. Baseline (almost always present)

`curl`, `jq`, `python3`, `bash`, `sort`/`sed`/`grep`. The scripts rely only on
these for their fallback paths. If `python3` is present you can do the whole
pipeline — just slower and with less coverage than the dedicated tools.

Handy glue:
- `anew` — append-only dedupe across runs (`go install github.com/tomnomnom/anew@latest`).
  Fallback: `sort -u`.

## 2. ProjectDiscovery suite

Install (Go ≥ 1.21):
```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   # needs libpcap
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest
# ensure $GOPATH/bin (usually ~/go/bin) is on PATH
```

Roles:
- **subfinder** — passive subdomain enumeration (`-all -silent`, add provider
  API keys in `~/.config/subfinder/provider-config.yaml` for depth).
- **dnsx** — fast DNS resolution + wildcard handling.
- **httpx** — live-host probing, titles, status, tech detect, headers.
- **naabu** — port scanning (**RoE-gated**; top-ports, low rate only).
- **katana** — polite crawler for endpoint discovery.
- **tlsx** — TLS/cert introspection (SANs → more hosts).

## 3. OWASP Amass

```bash
# Go install, or use the project's released binary / container image.
go install -v github.com/owasp-amass/amass/v4/...@master
```
Use **passive** mode for this skill: `amass enum -passive -d example.com -silent`.
Active/brute modes are RoE-gated like port scanning.

## 4. URL / archive tools

- **gau** — fetch known URLs from public archives (Wayback, CommonCrawl, etc.):
  `go install github.com/lc/gau/v2/cmd/gau@latest`
- **waymore** — deeper archive pull: `pipx install waymore` (or pip).

These query public datasets, not the target — safe and passive.

## 5. Fingerprinting

- **httpx -td** — primary tech detection (no extra install).
- **whatweb** — `apt-get install whatweb` or from source; broader plugin set.

## 6. Fallback matrix (no tools installed)

| Step | Preferred tool | Dependency-free fallback |
|---|---|---|
| security.txt fetch/parse | — | `curl` + `scripts/parse_security_txt.py` |
| Subdomain enum | subfinder / amass | crt.sh via `curl`+`jq` (`scripts/recon.sh --ct-only`) |
| Scope filter | — | `scripts/scope_filter.py` (pure Python) |
| DNS resolve | dnsx | Python `socket.getaddrinfo` (built into `recon.sh`) |
| Live probe | httpx | `curl -sSI` + title grep loop |
| Tech detect | httpx -td / whatweb | `Server`/`X-Powered-By` headers + body signatures via `curl` |
| URLs | gau / waymore | crt.sh + robots/sitemap via `curl` |
| Port scan | naabu | **skip** (don't improvise port scanning) |

The scripts choose the best available path automatically and print a one-line
note telling you what to install for better coverage. A dependency-free run is
fully valid — it just sees less.

## 7. API keys & secrets

Some sources (Censys, Shodan, Chaos, SecurityTrails, and subfinder providers)
need API keys for good coverage.

- Use the **user's own** keys; ask for them through the session's secure
  credential mechanism, never by having the user paste a key into chat.
- Put keys in each tool's own config (e.g. subfinder's provider config), not in
  the repo, not in `scope.json`, not in the dossier.
- Respect each API's rate limits and terms.
- Never send the user's identity, email, or project details to these services
  unless the user explicitly asks.
