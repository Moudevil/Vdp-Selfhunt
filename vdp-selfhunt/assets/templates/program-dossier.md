# Recon Dossier — <PROGRAM / ORGANIZATION>

> Reconnaissance summary for an **authorized, self-hosted** disclosure program.
> Recon & discovery only. Every item below is an observation or an unverified
> lead — nothing here has been exploited or confirmed by testing.

## 1. Authorization & program

| | |
|---|---|
| Organization | <name> |
| Program type | VDP (recognition-only) / Bug bounty (paid) |
| Hosting | Self-hosted / Hybrid |
| security.txt | `<url>` (Expires: `<date>`, valid: yes/no) |
| Policy URL | `<url>` |
| Contact | `<mailto / url>` |
| Safe harbor | present / absent |
| Retrieved | `<YYYY-MM-DD>` |

**Authorization statement:** <one line confirming testing of in-scope assets is
invited by the published program, with the evidence URL>.

## 2. Scope (rules of engagement)

**In scope**
- `<asset / wildcard / range>`

**Out of scope**
- `<asset>`

**Prohibited actions**
- `<e.g. automated scanning, DoS, social engineering, accessing user data>`

**Rate / method guidance:** <as stated, or the conservative default used>.

## 3. Asset inventory

- Names discovered (pre-filter): `<n>`
- In scope after filtering: `<n>`
- Resolving: `<n>`
- Live web endpoints: `<n>`

Full lists: `assets/in-scope.txt`, `assets/resolved.txt`, `assets/live.txt`
(+ `assets/live.jsonl` metadata). Dropped hosts and why: `assets/dropped.txt`.

## 4. Live surface (fingerprint)

| Host / URL | Status | Server / Tech | Title | Notes |
|---|---|---|---|---|
| `<url>` | 200 | nginx / WordPress 5.x | <title> | <observation> |

## 5. Leads for a human (prioritized)

Each lead is an **observation**, not a finding. For each: what was seen, why it
may be interesting, and the next **safe recon** step (never an exploit step).

1. **<lead title>** — `<host/url>`
   - Observed: <what, factually>
   - Why interesting: <the hypothesis>
   - Next safe step: <manual review / read docs / passive check>

Suggested buckets: auth/login panels · APIs (REST/GraphQL/swagger) · non-prod
(dev/staging/uat) · legacy/EOL tech · forgotten/orphaned assets (takeover
*candidates*) · information exposure (public `.git`, dir listing, verbose errors).

## 6. Boundaries respected

- Stayed within in-scope assets only (scope_filter applied before any probing).
- No vulnerability payloads, no exploitation, no data accessed.
- Port scanning: <skipped / limited top-ports because RoE explicitly permit>.
- Politeness: rate `<n>` rps, concurrency `<n>`, honest User-Agent.

## 7. If reporting a real issue

Report to `<Contact>` per the program's instructions. Use
`assets/templates/disclosure-report.md`. Keep it factual and minimal; honor the
disclosure timeline; include only what proves the issue.
