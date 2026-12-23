#!/usr/bin/env python3
"""
scope_filter.py — Keep only in-scope assets, drop everything else.

The single most important safety step in recon: before you resolve or probe any
host, run the candidate list through the program's scope rules so that no
out-of-scope or unscoped host is ever touched.

Reads a scope.json (see references/authorization-and-scope.md) and a list of
hosts (file or stdin), and writes the ones that are in scope. out_of_scope
always wins over in_scope; anything matching no in_scope rule is dropped.

Matching rules:
  example.com        -> matches that host exactly (NOT subdomains)
  *.example.com      -> matches any subdomain, NOT the apex
  .example.com       -> same as *.example.com (convenience)
  10.0.0.0/8         -> CIDR; matches IPs in the network (and bare IP hosts)
  1.2.3.4            -> exact IP
Hosts are compared case-insensitively; a trailing dot and a :port are stripped.

Usage:
  python3 scope_filter.py --scope scope.json --in subdomains.txt --out in-scope.txt
  cat subdomains.txt | python3 scope_filter.py --scope scope.json
  python3 scope_filter.py --scope scope.json --in hosts.txt \
      --out in-scope.txt --dropped dropped.txt
"""
import argparse
import ipaddress
import json
import sys


def load_scope(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        scope = json.load(fh)
    if scope.get("authorized") is False:
        print("[!] scope.json has \"authorized\": false — nothing is in scope. "
              "Stop here.", file=sys.stderr)
    return scope


def norm_host(h: str) -> str:
    h = h.strip().lower()
    if not h:
        return ""
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]          # strip any path
    h = h.rsplit("@", 1)[-1]        # strip user@ if present
    h = h.split(":", 1)[0]          # strip :port
    return h.rstrip(".")


def as_ip(h: str):
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        return None


def compile_rules(entries):
    """Return (domain_exact, domain_suffix, networks)."""
    exact, suffix, nets = set(), [], []
    for raw in entries or []:
        e = raw.strip().lower().rstrip(".")
        if not e:
            continue
        if "/" in e and as_net(e) is not None:
            nets.append(as_net(e))
            continue
        ip = as_ip(e)
        if ip is not None:
            nets.append(ipaddress.ip_network(e))
            continue
        if e.startswith("*."):
            suffix.append(e[2:])
        elif e.startswith("."):
            suffix.append(e[1:])
        else:
            exact.add(e)
    return exact, suffix, nets


def as_net(e: str):
    try:
        return ipaddress.ip_network(e, strict=False)
    except ValueError:
        return None


def matches(host: str, rules) -> bool:
    exact, suffix, nets = rules
    ip = as_ip(host)
    if ip is not None:
        return any(ip in net for net in nets)
    if host in exact:
        return True
    for s in suffix:
        if host == s:          # apex not covered by *.; only if listed exactly
            continue
        if host.endswith("." + s):
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Filter hosts to in-scope only.")
    ap.add_argument("--scope", required=True, help="path to scope.json")
    ap.add_argument("--in", dest="infile", help="host list file (default stdin)")
    ap.add_argument("--out", help="write in-scope hosts here (default stdout)")
    ap.add_argument("--dropped", help="optional: write dropped hosts here")
    ap.add_argument("--quiet", action="store_true", help="suppress the summary")
    args = ap.parse_args()

    scope = load_scope(args.scope)
    in_rules = compile_rules(scope.get("in_scope"))
    out_rules = compile_rules(scope.get("out_of_scope"))

    if not (in_rules[0] or in_rules[1] or in_rules[2]):
        print("[!] scope.json has an empty in_scope — nothing to enumerate. "
              "Re-read the policy.", file=sys.stderr)
        return 3

    src = open(args.infile, encoding="utf-8") if args.infile else sys.stdin
    raw_hosts = [norm_host(line) for line in src]
    if args.infile:
        src.close()

    kept, dropped, seen = [], [], set()
    for h in raw_hosts:
        if not h or h in seen:
            continue
        seen.add(h)
        if matches(h, out_rules):
            dropped.append((h, "out_of_scope"))
        elif matches(h, in_rules):
            kept.append(h)
        else:
            dropped.append((h, "not_in_scope"))

    kept.sort()
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    for h in kept:
        out.write(h + "\n")
    if args.out:
        out.close()

    if args.dropped:
        with open(args.dropped, "w", encoding="utf-8") as fh:
            for h, why in sorted(dropped):
                fh.write(f"{h}\t{why}\n")

    if not args.quiet:
        n_oos = sum(1 for _, w in dropped if w == "out_of_scope")
        n_nis = sum(1 for _, w in dropped if w == "not_in_scope")
        print(f"[+] in-scope: {len(kept)}  |  dropped: {len(dropped)} "
              f"(out_of_scope={n_oos}, not_in_scope={n_nis})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
