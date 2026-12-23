#!/usr/bin/env python3
"""
parse_security_txt.py — Fetch and parse an RFC 9116 security.txt.

Turns a target (bare domain, root URL, or a direct security.txt URL), a local
file, or stdin into a structured JSON record: the parsed fields, validation
(required fields, expiry), and a best-effort classification of whether the
program is SELF-HOSTED or lives on a bug-bounty PLATFORM.

Recon/discovery use only. This only reads a public, published file.

Usage:
    python3 parse_security_txt.py example.com            # tries well-known paths
    python3 parse_security_txt.py https://example.com/.well-known/security.txt
    python3 parse_security_txt.py --file ./security.txt
    cat security.txt | python3 parse_security_txt.py -
    python3 parse_security_txt.py example.com -o program.json

Fetching uses `curl` when available (so it inherits any proxy / CA config in the
environment) and falls back to urllib. TLS verification is never disabled.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

# Multi-value per RFC 9116: Contact, Encryption, Acknowledgments,
# Preferred-Languages (comma list), Canonical, Policy, Hiring may repeat.
MULTI_FIELDS = {
    "contact", "encryption", "acknowledgments", "acknowledgements",
    "canonical", "policy", "hiring",
}
KNOWN_FIELDS = MULTI_FIELDS | {"expires", "preferred-languages"}

PLATFORM_HOSTS = (
    "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com",
    "hackenproof.com", "openbugbounty.org", "bugbounty.jp", "immunefi.com",
    "yogosha.com", "hackrfi.com", "safehats.com", "zerocopter.com",
)

WELL_KNOWN_PATHS = ("/.well-known/security.txt", "/security.txt")
USER_AGENT = "vdp-selfhunt-recon (authorized disclosure research)"


def fetch(url: str, timeout: int = 20) -> tuple[str, str | None]:
    """Return (body, error). Prefer curl; fall back to urllib."""
    if shutil.which("curl"):
        try:
            res = subprocess.run(
                ["curl", "-sS", "-L", "--max-time", str(timeout),
                 "-A", USER_AGENT, url],
                capture_output=True, text=True, timeout=timeout + 5,
            )
            if res.returncode == 0 and res.stdout:
                return res.stdout, None
            return "", (res.stderr.strip() or f"curl exit {res.returncode}")
        except subprocess.TimeoutExpired:
            return "", "timeout"
        except Exception as exc:  # pragma: no cover - defensive
            return "", str(exc)
    # urllib fallback
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace"), None
    except Exception as exc:
        return "", str(exc)


def candidate_urls(target: str) -> list[str]:
    """Expand a bare domain / root URL into security.txt candidate URLs."""
    target = target.strip()
    if target.endswith("security.txt"):
        return [target if "://" in target else "https://" + target]
    if "://" in target:
        p = urlparse(target)
        base = f"{p.scheme}://{p.netloc}"
    else:
        base = "https://" + target.rstrip("/")
    return [base + path for path in WELL_KNOWN_PATHS]


def strip_pgp(text: str) -> str:
    """Drop a PGP cleartext-signature wrapper, keeping the signed body."""
    if "BEGIN PGP SIGNED MESSAGE" not in text:
        return text
    lines, out, in_body = text.splitlines(), [], False
    for line in lines:
        if line.startswith("-----BEGIN PGP SIGNED MESSAGE"):
            in_body = True
            continue
        if line.startswith("Hash:") and in_body and not out:
            continue  # the Hash: header line right after BEGIN
        if line.startswith("-----BEGIN PGP SIGNATURE"):
            break
        if in_body:
            out.append(line)
    return "\n".join(out) if out else text


def parse(text: str) -> dict:
    fields: dict[str, list[str]] = {}
    for raw in strip_pgp(text).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        fields.setdefault(key, []).append(value)
    return fields


def hosts_of(fields: dict) -> list[str]:
    hosts = []
    for key in ("policy", "contact", "canonical", "acknowledgments",
                "acknowledgements"):
        for v in fields.get(key, []):
            v = v.strip()
            if v.lower().startswith("mailto:"):
                dom = v.split("@", 1)[-1].lower()
                if dom:
                    hosts.append(dom)
            elif "://" in v:
                netloc = urlparse(v).netloc.lower()
                if netloc:
                    hosts.append(netloc.split(":")[0])
    return hosts


def classify(fields: dict, target_host: str | None) -> str:
    hosts = hosts_of(fields)
    if not hosts:
        return "unknown"
    if any(any(h == p or h.endswith("." + p) for p in PLATFORM_HOSTS)
           for h in hosts):
        # If every contact/policy host is a platform -> platform; mixed -> hybrid
        all_platform = all(
            any(h == p or h.endswith("." + p) for p in PLATFORM_HOSTS)
            for h in hosts
        )
        return "platform" if all_platform else "hybrid"
    return "self-hosted"


def check_expiry(fields: dict) -> dict:
    vals = fields.get("expires", [])
    if not vals:
        return {"present": False, "expired": None, "value": None}
    raw = vals[0]
    parsed = None
    for fmt in (None,):  # try ISO 8601 first
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            break
        except ValueError:
            pass
    if parsed is None:
        return {"present": True, "expired": None, "value": raw,
                "note": "could not parse Expires timestamp"}
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return {"present": True, "value": raw,
            "expired": parsed < datetime.now(timezone.utc)}


def build_record(target: str, source_url: str | None, fields: dict) -> dict:
    target_host = None
    if target:
        target_host = (urlparse(target).netloc if "://" in target else target)
        target_host = (target_host or "").split(":")[0].lower() or None

    expiry = check_expiry(fields)
    cls = classify(fields, target_host)
    errors, warnings = [], []
    if not fields.get("contact"):
        errors.append("missing required field: Contact")
    if not expiry["present"]:
        warnings.append("missing required field: Expires")
    elif expiry.get("expired"):
        warnings.append(f"security.txt is EXPIRED (Expires: {expiry['value']}) "
                        "— verify the policy is still live before relying on it")
    if not fields.get("policy"):
        warnings.append("no Policy URL — read the disclosure page manually for scope/RoE")

    unknown = sorted(set(fields) - KNOWN_FIELDS)
    if unknown:
        warnings.append("non-standard fields present: " + ", ".join(unknown))

    return {
        "target": target,
        "source_url": source_url,
        "retrieved": datetime.now(timezone.utc).date().isoformat(),
        "valid_security_txt": not errors,
        "classification": cls,          # self-hosted | platform | hybrid | unknown
        "authorized_signal": cls in ("self-hosted", "hybrid"),
        "fields": {k: v for k, v in sorted(fields.items())},
        "contact": fields.get("contact", []),
        "policy": fields.get("policy", []),
        "expires": expiry,
        "errors": errors,
        "warnings": warnings,
        "next_step": (
            "Read the Policy URL and build scope.json (see "
            "references/authorization-and-scope.md)."
            if not errors else
            "No valid program found — treat target as NOT authorized."
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch & parse an RFC 9116 security.txt.")
    ap.add_argument("target", nargs="?", help="domain, URL, or '-' for stdin")
    ap.add_argument("--file", help="read security.txt from a local file")
    ap.add_argument("-o", "--out", help="write JSON here (default: stdout)")
    ap.add_argument("--timeout", type=int, default=20)
    args = ap.parse_args()

    source_url, text, err = None, None, None

    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        source_url = f"file:{args.file}"
        target = args.file
    elif args.target == "-":
        text = sys.stdin.read()
        source_url = "stdin"
        target = "stdin"
    elif args.target:
        target = args.target
        for url in candidate_urls(args.target):
            body, err = fetch(url, args.timeout)
            if body and ("contact:" in body.lower() or "policy:" in body.lower()):
                text, source_url = body, url
                break
        if text is None:
            rec = {
                "target": target, "source_url": None,
                "retrieved": datetime.now(timezone.utc).date().isoformat(),
                "valid_security_txt": False, "classification": "unknown",
                "authorized_signal": False,
                "errors": [f"no security.txt found at well-known paths"
                           f"{' (' + err + ')' if err else ''}"],
                "warnings": [],
                "next_step": "Check for a disclosure policy page manually "
                             "(/security, /responsible-disclosure). If none, "
                             "the target is NOT authorized.",
            }
            emit(rec, args.out)
            return 2
    else:
        ap.error("provide a target, --file, or '-' for stdin")

    rec = build_record(target, source_url, parse(text))
    emit(rec, args.out)
    return 0 if rec["valid_security_txt"] else 2


def emit(rec: dict, out: str | None) -> None:
    data = json.dumps(rec, indent=2, ensure_ascii=False)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(data + "\n")
        print(f"[+] wrote {out}  (classification: {rec.get('classification')}, "
              f"valid: {rec.get('valid_security_txt')})", file=sys.stderr)
    else:
        print(data)


if __name__ == "__main__":
    raise SystemExit(main())
