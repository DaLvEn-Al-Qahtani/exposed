"""exposed command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import SEVERITY_ORDER
from .scanner import Scanner
from .wordlist import CATEGORIES

COLORS = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
BOLD, DIM, RESET = "\033[1m", "\033[90m", "\033[0m"


def _parse_headers(items):
    headers = {}
    for item in items or []:
        if ":" not in item:
            raise ValueError(f"bad --header {item!r}, expected 'Name: value'")
        name, _, value = item.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def render_text(result, color):
    def paint(t, c):
        return f"{c}{t}{RESET}" if color else t

    out = [paint(result.base, BOLD) +
           f"   probed {result.probed} paths, {len(result.hits)} exposed"]
    if result.errors:
        out[0] += f", {len(result.errors)} error(s)"
    out.append("")
    if not result.hits:
        out.append("  Nothing exposed from the checklist. (Absence of a hit is not proof of safety.)")
    for h in result.hits:
        tag = paint(f"[{h.severity.upper():6}]", COLORS[h.severity])
        out.append(f"  {tag} {h.path}  ({CATEGORIES.get(h.category, h.category)})")
        out.append(paint(f"           {h.url}", DIM))
        out.append(paint(f"           {h.status} {h.content_type} {h.length}B - {h.reason}", DIM))
    return "\n".join(out)


def build_parser():
    p = argparse.ArgumentParser(
        prog="exposed",
        description="Check a website for files and endpoints that are commonly exposed by "
                    "mistake: VCS metadata, .env, backups, DB dumps, admin/debug panels.",
        epilog="Only scan sites you own or are explicitly authorised to test. exposed requests "
               "a fixed checklist of known paths, one at a time with a delay. It does not "
               "brute-force or crawl.",
    )
    p.add_argument("targets", nargs="*", help="site URL(s), e.g. https://example.com")
    p.add_argument("-c", "--category", action="append", choices=sorted(CATEGORIES),
                   help="only probe these categories (repeatable)")
    p.add_argument("-H", "--header", action="append", metavar="'Name: value'",
                   help="extra request header (repeatable)")
    p.add_argument("--delay", type=float, default=0.4, help="seconds between requests (default 0.4)")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--timeout", type=float, default=12.0)
    p.add_argument("-k", "--insecure", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                   help="exit 2 if any hit is at least this severe")
    p.add_argument("--list", action="store_true", help="list the checklist and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list:
        from .wordlist import PATHS
        for path, cat, sev, _ in PATHS:
            print(f"{sev:6} {cat:8} {path}")
        return 0
    if not args.targets:
        parser.error("give at least one target URL (or use --list)")
    try:
        headers = _parse_headers(args.header)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    categories = set(args.category) if args.category else None
    color = (not args.no_color and args.format == "text" and sys.stdout.isatty()
             and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")

    results = []
    for target in args.targets:
        results.append(Scanner(target, args.timeout, args.insecure, args.delay, headers)
                       .run(categories))
    for r in results:
        for e in r.errors:
            print(f"warning: {e}", file=sys.stderr)

    if args.format == "json":
        print(json.dumps([{
            "base": r.base, "probed": r.probed, "errors": r.errors,
            "hits": [{"path": h.path, "url": h.url, "category": h.category,
                      "severity": h.severity, "status": h.status, "reason": h.reason,
                      "content_type": h.content_type, "length": h.length} for h in r.hits],
        } for r in results], indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render_text(r, color) for r in results))

    if args.fail_on is not None:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        for r in results:
            if any(SEVERITY_ORDER.index(h.severity) <= threshold for h in r.hits):
                return 2
    return 0
