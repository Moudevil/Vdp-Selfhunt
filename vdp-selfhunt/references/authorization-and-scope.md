# Authorization & Scope

This is the most important phase. Everything downstream is only legitimate
because an organization published an invitation to test and you stayed within
its rules. Get this right and the rest is safe; skip it and nothing else is.

## Table of contents
1. The authorization gate, step by step
2. `security.txt` (RFC 9116)
3. Reading the disclosure / VDP policy
4. Building `scope.json`
5. Edge cases and when to stop

---

## 1. The authorization gate, step by step

1. **Locate a published program** (see `discovery.md`). You need at least one of:
   a valid `security.txt`, a responsible-disclosure/VDP policy page, or a
   bug-bounty page on the organization's own property.
2. **Fetch the policy and the `Contact`.** Save the raw text and the URL and the
   retrieval date into `program.json`.
3. **Extract the rules of engagement (RoE).** Parse scope and prohibitions into
   `scope.json`.
4. **Decide:** Is recon of in-scope assets authorized, and by which methods?
   - Yes → proceed, limited to in-scope assets and allowed methods.
   - Unclear or no program → stop; report what you found and ask the user.

Treat the absence of a program as "not authorized." A company with no published
disclosure channel has not invited testing, and enumerating it is not in scope
for this skill.

---

## 2. `security.txt` (RFC 9116)

A machine-readable file that tells researchers how to report issues. Canonical
locations, in priority order:

```
https://<domain>/.well-known/security.txt      # canonical per RFC 9116
https://<domain>/security.txt                   # legacy fallback
```

Fetch politely and follow redirects:
```bash
curl -sS -L --max-time 20 -A "vdp-selfhunt-recon (authorized disclosure research)" \
  "https://example.com/.well-known/security.txt"
```

Parse it with `scripts/parse_security_txt.py` (handles both locations, validates
fields, and flags an expired file):
```bash
python3 scripts/parse_security_txt.py https://example.com -o program.json
```

Fields that matter (RFC 9116):

| Field | Meaning / how you use it |
|---|---|
| `Contact` | **Required.** Where reports go (mailto:, tel:, or URL). |
| `Policy` | URL of the disclosure policy — **read this for scope & RoE**. |
| `Expires` | **Required.** If in the past, the file is stale — note it and verify the policy is still live before relying on it. |
| `Encryption` | PGP key for encrypting a report. |
| `Acknowledgments` | Hall-of-fame page — also a good source of *other* self-hosted programs to pivot to. |
| `Preferred-Languages` | Languages to write the report in. |
| `Canonical` | The URI(s) where this file is meant to live — mismatch can mean a copied/spoofed file. |
| `Hiring` | Irrelevant to recon; ignore. |

A `security.txt` that lives on the organization's own domain and points to a
`Policy` on the same domain is the strongest signal of a genuine **self-hosted**
program. If `Contact`/`Policy` point at `hackerone.com`, `bugcrowd.com`,
`intigriti.com`, etc., it is a *platform* program — out of this skill's focus;
note it and move on unless the user wants it anyway.

---

## 3. Reading the disclosure / VDP policy

The `Policy` URL (or a `/security`, `/responsible-disclosure`, `/.well-known/`
page) is where the real rules live. Read it in full and pull out:

- **In-scope assets** — explicit domains, wildcards (`*.example.com`), IP
  ranges, apps, or "all assets we own". Capture exactly as stated.
- **Out-of-scope assets** — specific subdomains, third-party services,
  acquisitions, marketing sites, etc. These *override* in-scope.
- **Prohibited actions** — common ones: automated scanning, high request
  volume, DoS/stress testing, social engineering, physical, testing against
  production data, accessing other users' data, brute force. Capture every one.
- **Allowed methods / rate guidance** — some programs explicitly permit scanners
  at a capped rate; others ban them outright.
- **Safe harbor** — a statement that good-faith research within scope won't be
  pursued legally. Its presence is reassuring; its absence is worth flagging to
  the user.
- **Reward / recognition** — bounty vs. recognition-only (VDP). Record it; it
  helps the user prioritize.
- **Reporting requirements** — where and how to report, required format,
  disclosure timeline.

If the policy forbids a technique, it is forbidden even in recon. For example, a
blanket "no automated scanning" means you drop port scanning and brute-forced
subdomain wordlists and rely on passive sources plus light, manual probing.

---

## 4. Building `scope.json`

Translate the human policy into machine-checkable rules that
`scripts/scope_filter.py` can enforce on every asset list. Schema:

```json
{
  "program": "Example Inc",
  "policy_url": "https://example.com/.well-known/security.txt -> https://example.com/security-policy",
  "retrieved": "2026-12-23",
  "authorized": true,
  "reward": "recognition-only",
  "safe_harbor": true,
  "in_scope": [
    "example.com",
    "*.example.com",
    "api.example.net"
  ],
  "out_of_scope": [
    "blog.example.com",
    "*.marketing.example.com",
    "status.example.com"
  ],
  "prohibited": [
    "automated-scanning",
    "dos",
    "social-engineering",
    "accessing-user-data"
  ],
  "rate_guidance": "no explicit rate stated; default to <=5 rps, low concurrency",
  "notes": "Acquisitions explicitly out of scope. PII must never be accessed."
}
```

Scope-matching conventions (implemented in `scope_filter.py`):
- A bare domain `example.com` matches that host exactly **and** its subdomains
  only if an explicit wildcard is present. Keep `example.com` and
  `*.example.com` as separate entries so intent is explicit.
- `*.example.com` matches any subdomain but **not** the apex (add the apex
  separately if the policy includes it).
- `out_of_scope` always wins over `in_scope`.
- IP/CIDR entries are matched as networks.
- Anything matching no `in_scope` rule is dropped.

If `"authorized": false` or `in_scope` is empty, **stop** — there is nothing to
enumerate.

---

## 5. Edge cases and when to stop

- **No `security.txt` and no policy page.** Not authorized. Report "no published
  program found" and stop. Optionally tell the user where you looked.
- **Expired `security.txt`.** Note it. Verify the policy page is still live and
  unchanged; if it is, proceed cautiously and flag the staleness in the dossier.
- **Policy links to a platform (HackerOne/Bugcrowd/etc.).** It's a platform
  program; recon rules and scope live on the platform. Out of this skill's
  self-hosted focus — tell the user.
- **"We do not run a bug bounty / do not authorize testing."** Explicit refusal.
  Stop immediately; do not enumerate.
- **Scope says "all assets we own" with no list.** Treat conservatively: enumerate
  only assets you can firmly attribute to the organization (shared registrant,
  cert SANs, ASN) and ask the user before expanding. Over-broad scope is where
  researchers accidentally hit third parties.
- **Ambiguity of any kind.** Ask the user. A thirty-second clarification is
  cheaper than touching an out-of-scope host.
