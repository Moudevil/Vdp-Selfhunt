# Discovery — Finding Self-Hosted VDP / Bounty Programs

Two modes:
- **A. "Does *this* target run a program?"** — you have a company/domain and want
  to confirm and locate its program.
- **B. "Find me programs to hunt."** — you want to build a list of self-hosted
  programs from scratch.

Both converge on the same artifact: a confirmed program with a `Contact` and a
`Policy`, handed to `authorization-and-scope.md`.

## Table of contents
1. Mode A — check a known target
2. Mode B — find programs at scale
3. Telling self-hosted from platform-hosted
4. Pivoting from one program to more

---

## 1. Mode A — check a known target

Check the standard, well-known locations in order and stop at the first hit:

```bash
bash scripts/discover_security_txt.sh example.com
```

That script checks, politely and with timeouts:
1. `https://example.com/.well-known/security.txt`  (RFC 9116 canonical)
2. `https://example.com/security.txt`
3. Common policy pages: `/security`, `/security-policy`,
   `/responsible-disclosure`, `/.well-known/security`, `/vdp`,
   `/report-a-vulnerability`, `/bug-bounty`, `/security/disclosure`
4. The apex and `www.` host.

Also worth a human look:
- Footer links on the homepage ("Security", "Trust", "Responsible Disclosure").
- A `trust.example.com` / `security.example.com` subdomain.
- The company's security or trust center.

If none of these exist, the target has not published an invitation to test →
not authorized (see the authorization gate).

---

## 2. Mode B — find programs at scale

Passive, public sources — none of these touch a target's own infrastructure
beyond fetching its public `security.txt`:

**Open directories & datasets**
- **disclose.io** maintains an open directory of disclosure programs
  (`github.com/disclose/diodb`, the `program-list`/`policies` data). Great for
  self-hosted programs with safe-harbor language.
- **securitytxt.org** and community-maintained lists of sites publishing
  `security.txt`.
- Public "awesome bug bounty" / VDP lists on GitHub (treat as leads; re-verify
  each program's current policy yourself — lists go stale).

**Internet-wide scan data** (query, don't scan):
- Censys / Shodan for hosts serving a `security.txt` or disclosure language.
  Example Censys-style query concept: services where the HTTP body of
  `/.well-known/security.txt` contains `Contact:`.
- These usually need an API key; use the user's own key and respect the API's
  rate limits. Put the key via a credential prompt, never in the dossier.

**Search dorks** (run in a normal search engine, as a human would):
```
inurl:"/.well-known/security.txt" "Contact:"
intext:"responsible disclosure" "in scope" -hackerone -bugcrowd
inurl:security.txt "Policy:"
intitle:"vulnerability disclosure policy"
```
Dorks surface candidates; always re-fetch and parse the real file before trusting it.

**Certificate transparency as a seed**
CT logs (crt.sh) let you discover domains owned by an organization, which you
then check for `security.txt` in Mode A:
```bash
bash scripts/discover_security_txt.sh --from-ct "Example Inc"
```

For every candidate, run Mode A to confirm a real, current program before adding
it to a target list.

---

## 3. Telling self-hosted from platform-hosted

This skill targets **self-hosted** programs. Classify each program by where its
`Contact`/`Policy` resolve:

- **Self-hosted** — `Contact`/`Policy` on the org's own domain
  (`security@example.com`, `https://example.com/security`). ✅ in focus.
- **Platform-hosted** — points to `hackerone.com`, `bugcrowd.com`,
  `intigriti.com`, `yeswehack.com`, `hackenproof.com`, etc. ⏭️ note and skip
  unless the user asks; scope/RoE live on the platform.
- **Hybrid** — self-hosted `security.txt` that *also* links a platform. Follow
  the policy the org marks as authoritative.

`parse_security_txt.py` flags the likely class by inspecting the `Contact`/
`Policy`/`Canonical` hosts.

---

## 4. Pivoting from one program to more

Once you have one confirmed program, cheap pivots to find related ones:
- **Acknowledgments / hall-of-fame** page (from `security.txt`) often links peers
  or shows the program is active and rewarding.
- **Same organization, other brands/domains** — check CT logs and the org's ASN
  for sibling domains, then Mode A each.
- **Shared infrastructure** — companies in the same group sometimes share a
  disclosure template; the footer link pattern repeats.

Keep every confirmed program as its own entry with its own `scope.json`. Never
blend scopes across programs.
