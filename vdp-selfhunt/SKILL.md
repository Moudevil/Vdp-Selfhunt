---
name: vdp-selfhunt
description: >-
  Discover and recon self-hosted vulnerability disclosure programs (VDPs) and
  independent bug-bounty programs — organizations that run their own
  security.txt / responsible-disclosure page on their own domain rather than
  through HackerOne, Bugcrowd, Intigriti or a similar platform. Use this
  whenever the user wants to find VDP or bug-bounty targets, check whether a
  company accepts security reports, parse a program's scope and rules of
  engagement, enumerate a target's authorized attack surface (subdomains, live
  hosts, open services, technology stack), or assemble a recon dossier before
  hunting — even phrased loosely as "find me some bug bounty targets", "does
  example.com have a VDP?", "is this in scope?", or "map the attack surface of
  <target>". This skill is recon and discovery ONLY: it maps attack surface that
  a program has explicitly authorized and never performs exploitation,
  vulnerability confirmation, or intrusive testing.
---

# VDP Self-Hunt — Recon & Discovery for Self-Hosted Disclosure Programs

A disciplined workflow for finding **self-hosted** vulnerability disclosure
programs (VDPs) and independent bug-bounty programs, confirming that testing is
authorized, understanding exactly what is in scope, and mapping the authorized
attack surface into a clean dossier a human can then hunt.

"Self-hosted" means the program lives on the organization's **own** domain — a
`security.txt`, a `/security` or `/responsible-disclosure` policy page, a
`report a vulnerability` form — rather than being managed on a third-party
bug-bounty platform. These are abundant, often less crowded than platform
programs, and ideal for a repeatable recon pipeline.

## Read this before you do anything: what this skill is and is not

This skill covers **discovery and reconnaissance only**. It stops at the point
where you have a complete, scope-filtered map of the authorized attack surface
and a prioritized list of *leads* for a human to investigate.

It deliberately does **not** cover, and you must not use it to perform:

- Exploitation or proof-of-concept attacks of any kind.
- Active vulnerability confirmation (sending payloads: SQLi/XSS/SSRF probes,
  auth-bypass attempts, fuzzing parameters, brute-forcing credentials, etc.).
- Denial-of-service, load testing, or anything that degrades a service.
- Accessing, modifying, or exfiltrating data that is not yours.
- Testing assets that are out of scope, or methods a program prohibits.

Why the hard line: recon on an authorized, published program is low-risk and
welcome, but the moment you send an *exploit* you have crossed from "mapping"
into "testing", and that is only acceptable within a program's explicit rules,
with the user's informed intent, and is out of this skill's remit. If the user
wants to go further, surface that boundary to them explicitly rather than
drifting across it.

## The authorization gate (non-negotiable)

Recon is only appropriate against assets an organization has **invited** people
to look at. Before enumerating anything, you must establish authorization:

1. **Find a published invitation to test.** A valid `security.txt`
   (RFC 9116), a responsible-disclosure / VDP policy page, a bug-bounty page, or
   an equivalent public statement that the organization accepts security
   reports. No published program → treat the target as *not authorized*: do not
   enumerate it, and tell the user what you found instead.
2. **Read the policy and extract the rules of engagement (RoE).** In-scope
   assets, out-of-scope assets, prohibited actions, allowed methods, rate
   limits, safe-harbor language, and whether automated tooling is permitted.
3. **Only proceed on explicitly in-scope assets, using only allowed methods.**
   If the policy forbids automated scanning, port scanning, or specific
   techniques, honor that even for recon.
4. **If authorization is unclear, stop and ask the user.** Do not guess your way
   past a missing or ambiguous policy.

Record the authorization evidence (policy URL, scope text, date retrieved) in
the dossier so every later action is traceable to it.

See `references/authorization-and-scope.md` for how to find, fetch, and parse
policies and `security.txt`, and how to turn them into a machine-checkable
scope file.

## Golden rules for every run

- **Stay in scope, always.** Every host you touch must match an in-scope rule
  and no out-of-scope rule. Run every candidate asset list through
  `scripts/scope_filter.py` before probing anything. When in doubt, exclude.
- **Prefer passive over active.** Certificate transparency, public datasets, and
  OSINT reveal most of the surface with zero packets to the target. Only move to
  active DNS resolution and HTTP probing once scope is confirmed, and only if the
  RoE permit it.
- **Be gentle.** Low concurrency, sane rate limits, a descriptive and honest
  User-Agent, and no aggressive port sweeps unless the RoE clearly allow them.
  You are a guest. The default posture is "quiet and respectful".
- **Fingerprint, don't attack.** Identifying technologies, titles, headers, and
  live endpoints is recon. Sending anything designed to trigger or confirm a
  vulnerability is not — that is out of this skill's scope (see above).
- **Protect the user and the target.** Never put the user's identity, email, or
  project details into third-party requests unless they ask. Never store or
  forward data retrieved from a target beyond the recon artifacts themselves.
- **Be honest in the dossier.** Distinguish confirmed facts from guesses. A lead
  is a lead ("login panel on legacy stack"), not a finding.

## Workflow

Work through these phases in order. Each links to a reference file with the
detailed commands, sources, and fallbacks (tools degrade gracefully — the
scripts fall back to `curl`/Python/CT logs when a specialized binary is absent).

### Phase 0 — Set up the workspace
Create a per-engagement working directory and keep all artifacts there, so a run
is reproducible and reviewable:
```
<workdir>/
├── program.json         # discovered program + authorization evidence
├── scope.json           # parsed in/out scope rules (feeds scope_filter.py)
├── assets/
│   ├── subdomains.txt    # all discovered, pre-filter
│   ├── in-scope.txt      # after scope_filter.py
│   ├── resolved.txt      # DNS-resolved in-scope hosts
│   └── live.txt          # httpx-confirmed live hosts (+ metadata jsonl)
└── dossier.md           # final human-readable report
```

### Phase 1 — Discover the program
Find self-hosted VDP/bounty programs, or confirm whether a given target runs
one. Primary signal is `security.txt`; secondary signals are policy pages, open
directories (e.g. disclose.io), search dorks, and CT-log pivoting.
→ `references/discovery.md`. Helper: `scripts/discover_security_txt.sh`.

### Phase 2 — Confirm authorization & parse scope
Fetch and validate `security.txt` and the linked policy. Extract RoE into a
structured `scope.json` (in-scope patterns, out-of-scope patterns, prohibited
methods, rate guidance). This is the authorization gate from above.
→ `references/authorization-and-scope.md`. Helpers:
`scripts/parse_security_txt.py`, `scripts/scope_filter.py`.

### Phase 3 — Enumerate assets (in-scope only)
Subdomain enumeration (passive first: CT logs, subfinder/amass passive sources),
then DNS resolution of what survives the scope filter. Optional, RoE-permitting:
light service discovery.
→ `references/recon.md`. Helper: `scripts/recon.sh`.

### Phase 4 — Probe & fingerprint live surface
Identify live web hosts and their technologies, titles, status codes, headers,
and interesting endpoints (historical URLs, robots/sitemap, light crawl).
Technology/identification only — no vulnerability payloads.
→ `references/fingerprinting.md`.

### Phase 5 — Map surface & write the dossier
Categorize the surface into leads a human would prioritize (admin/login panels,
APIs, dev/staging hosts, legacy or EOL tech, forgotten subdomains, exposed
non-prod). Produce `dossier.md` plus structured data.
→ Template: `assets/templates/program-dossier.md`.

## Tooling

The pipeline is built around well-known, open recon tools but **degrades
gracefully** — no tool is mandatory. If a binary is missing, the scripts fall
back to `curl`, Python, and public APIs (crt.sh, etc.), and they tell you what
to install for a better result.

Preferred stack (install notes in `references/tooling.md`):
- **ProjectDiscovery**: `subfinder`, `dnsx`, `httpx`, `naabu`, `katana`, `tlsx`
- **OWASP**: `amass` (passive)
- **URLs/history**: `gau`, `waymore`
- **Fingerprint**: `httpx -td` (tech detect), `whatweb`
- **Glue**: `curl`, `jq`, `anew`, `python3`

Respect every RoE constraint on tooling. If a program forbids automated
scanning, drop to passive-only sources and manual confirmation.

## Output

Deliver a `dossier.md` per program using `assets/templates/program-dossier.md`,
plus the structured artifacts (`scope.json`, `live.txt` and its JSONL metadata).
When reporting to the user, lead with: whether testing is authorized, the exact
in-scope surface you confirmed live, and the top handful of leads — each marked
as an unverified lead, with the next *safe* recon step, never an exploit.

## A note on reporting a real vulnerability

If, during recon, the user later discovers an actual vulnerability and wants to
report it, that disclosure goes to the program's published `Contact` from
`security.txt` / the policy, following the program's instructions. Keep reports
factual and minimal, honor any disclosure timeline, and never include data
beyond what proves the issue. A ready-to-fill template is at
`assets/templates/disclosure-report.md`.
