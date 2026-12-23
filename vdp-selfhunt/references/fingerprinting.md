# Fingerprinting & Surface Mapping

Goal: for the live, in-scope hosts, learn *what they are* and *what's
interesting about them* — without sending anything designed to trigger or
confirm a vulnerability. Identification is recon; payloads are not.

Precondition: `assets/in-scope.txt` resolved to live hosts. Work from
`assets/live.txt`.

## Table of contents
1. Probe live web hosts
2. Technology fingerprinting
3. Light content & endpoint discovery
4. Categorize into leads
5. The recon / testing boundary (what NOT to do)

---

## 1. Probe live web hosts

`httpx` is the workhorse — it confirms which hosts serve HTTP(S) and collects
metadata in one polite pass:
```bash
httpx -l assets/resolved.txt -silent \
  -sc -title -server -tech-detect -ip -cname -location -websocket \
  -rl 50 -c 20 \
  -o assets/live.txt -json -o assets/live.jsonl
```
Collected per host: status code, page title, `Server` header, detected
technologies, IP/CNAME, redirects. That alone paints most of the picture.

**No httpx?** Fall back to `curl -sSI` (headers) + a title grep via
`curl -sS | grep -i '<title>'`, scripted over the host list at low concurrency.

---

## 2. Technology fingerprinting

- `httpx -td` (tech detect, Wappalyzer-style) is usually enough.
- `whatweb` for a second opinion / more plugins:
  ```bash
  whatweb -q --no-errors -i assets/live.txt
  ```
- TLS/cert details via `tlsx` can reveal org structure, internal hostnames in
  SANs, and cert issuers.

What you care about for leads:
- **Named products & versions** (CMS, frameworks, app servers, WAFs, CDNs).
- **End-of-life / legacy stacks** (old PHP, outdated CMS, deprecated frameworks)
  — high-value *leads*, since they correlate with known issue classes. Record
  the observation; do not probe for the issue itself.
- **Default / install pages**, verbose error pages, debug banners.
- **Security headers present/absent** (CSP, HSTS, etc.) — observational only.

---

## 3. Light content & endpoint discovery

"Light" means reading what the site already exposes and what's in public
archives — not brute-forcing or fuzzing.

- **Public robots / sitemap**: `curl -sS https://host/robots.txt`,
  `/sitemap.xml` — reveals intended paths and sometimes sensitive ones.
- **Historical URLs** from public archives (no target contact):
  ```bash
  gau --threads 5 example.com | sort -u > assets/urls.txt
  # or: waymore -i example.com -mode U
  ```
- **Light crawl** of in-scope live hosts with `katana` (respect robots, modest
  depth/rate):
  ```bash
  katana -list assets/live.txt -silent -depth 2 -jc -rl 50 -c 10 \
    -o assets/crawled-urls.txt
  ```
- Extract interesting endpoints from the URL sets: `/api/`, `/admin`, `/login`,
  `/graphql`, `/.git/`, `/actuator`, `/swagger`, backup/archive extensions.
  These are **leads** — note them; do not fetch-and-probe for exploitation.

Keep crawl depth and rate modest. The aim is a map, not a mirror of the site.

---

## 4. Categorize into leads

Turn raw data into the prioritized list a human hunter wants. Suggested buckets
(put these in the dossier):

- **Authentication surfaces** — login/admin panels, SSO endpoints, password
  reset flows.
- **APIs** — REST/GraphQL/SOAP endpoints, swagger/openapi docs, mobile backends.
- **Non-production** — `dev`, `staging`, `test`, `uat`, `qa`, `demo` hosts that
  are in scope. Often weaker, but confirm they are in scope.
- **Legacy / EOL technology** — outdated stacks flagged in fingerprinting.
- **Forgotten / orphaned assets** — hosts with default pages, parked content, or
  stale certs; possible subdomain-takeover *candidates* (flag as a lead; confirm
  only with passive DNS/CNAME evidence, never by claiming the takeover).
- **Information exposure** — public `.git`, directory listings, verbose errors,
  exposed config — as observed, not as exploited.

For each lead, record: host/URL, what was observed, why it's interesting, and
the next **safe recon** step (e.g. "manually review the login flow", "check the
API docs for auth model") — never an exploit step.

---

## 5. The recon / testing boundary (what NOT to do)

This skill stops here. Do **not**, as part of this workflow:
- Send payloads (XSS/SQLi/SSRF/command-injection/template-injection probes).
- Attempt authentication bypass, credential brute force, or default-cred login.
- Fuzz parameters, directories (brute-force content discovery), or APIs.
- Run `nuclei` vulnerability/CVE/exploit templates. (Technology/`info` detection
  templates are fingerprinting and acceptable; vuln templates cross into
  testing and are out of scope for this skill.)
- Confirm a subdomain takeover, IDOR, or any issue by actually performing it.
- Download or access data that isn't yours.

If the user wants to validate a lead, that is a separate, consent-driven step
governed strictly by the program's RoE — surface the boundary explicitly and let
the user decide; don't cross it silently inside recon.
