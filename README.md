# Vdp-Selfhunt

An **agent skill** for recon & discovery of **self-hosted** vulnerability
disclosure programs (VDPs) and independent bug-bounty programs — the kind that
companies run on their own domain (`security.txt`, a responsible-disclosure
page) rather than through HackerOne, Bugcrowd, Intigriti, and similar platforms.

It is written in the portable **Agent Skills** format (a `SKILL.md` with bundled
references, scripts, and templates), so it loads in Hermes and in any agent that
supports the skills convention — and any agent can simply read `SKILL.md`
directly.

> **Scope of the skill: recon & discovery only.** It finds programs, confirms
> that testing is authorized, parses scope and rules of engagement, and maps the
> authorized attack surface into a dossier of *leads*. It does **not** perform
> exploitation, vulnerability confirmation, or any intrusive testing — and it
> enforces a hard authorization/scope gate before touching anything. Use it only
> for good-faith research on programs that have published an invitation to test.

## What's here

```
vdp-selfhunt/                 # the skill (portable, package-able)
├── SKILL.md                  # entry point: workflow + the non-negotiable rules
├── references/               # detailed, load-as-needed docs
│   ├── authorization-and-scope.md   # security.txt (RFC 9116), RoE, scope.json
│   ├── discovery.md                 # finding self-hosted programs
│   ├── recon.md                     # in-scope asset enumeration
│   ├── fingerprinting.md            # tech detection & surface mapping
│   └── tooling.md                   # install/use + fallbacks
├── scripts/                  # reusable helpers (degrade gracefully, no tool required)
│   ├── discover_security_txt.sh     # does a target publish a program?
│   ├── parse_security_txt.py        # RFC 9116 parser + self-hosted/platform classifier
│   ├── scope_filter.py              # keep only in-scope assets (the key safety step)
│   └── recon.sh                     # passive enum -> scope filter -> resolve -> probe
├── assets/templates/         # output templates
│   ├── program-dossier.md
│   └── disclosure-report.md
└── evals/                    # test cases (runnable with `claude plugin eval`)
```

## The workflow in one glance

```
discover program ─► confirm authorization & parse scope ─► enumerate in-scope
assets ─► probe & fingerprint ─► map surface & write dossier
```

Each phase is detailed in `vdp-selfhunt/SKILL.md`, which points into the
`references/` files as needed.

## Install / use

**Any agent (generic):** point the agent at `vdp-selfhunt/SKILL.md`. The
frontmatter `description` tells it when to trigger; the body links everything
else. The scripts need only `bash`, `curl`, `python3`, and (ideally) `jq`; they
fall back to public APIs when the specialist recon tools are absent.

**Hermes / skills-aware agents:** place or symlink the `vdp-selfhunt/` folder
wherever that agent loads skills from. Because it is a standard `SKILL.md`
package, no conversion is needed.

**Claude Code:** copy or symlink the skill into your skills directory, e.g.
```bash
ln -s "$(pwd)/vdp-selfhunt" ~/.claude/skills/vdp-selfhunt
```
then invoke it with `/vdp-selfhunt` or let it trigger from a matching request.

**Recon tooling (optional, recommended):** see
`vdp-selfhunt/references/tooling.md` for installing the ProjectDiscovery suite
(`subfinder`, `dnsx`, `httpx`, …), Amass, and friends. Everything works without
them, just with less coverage.

## Responsible use

This project is for **authorized** security research only. Only recon programs
that have published an invitation to test, stay strictly within their scope and
rules of engagement, be gentle with other people's infrastructure, and report
findings through the program's published channel. If authorization is unclear,
stop and ask. The skill is built to make that discipline the default path, not
an afterthought.
