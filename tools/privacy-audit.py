#!/usr/bin/env python3
"""Privacy scrub audit (G7-01).

Scans the tracked files of the repository and reports identifying details that
must not appear in anything shared: absolute home paths, private network
addresses, tailnet host names, the owner persona name, staff names and
household machine names, and email addresses that are not noreply or example
addresses.

Usage: privacy-audit.py [--root DIR] [--json]
Exit 0 when there are no hits, 1 when there are hits, 2 on a usage or read
error. tools/privacy-allow.txt may exempt reviewed lines ("path:rule").
Standard library only; no network.
"""

import argparse
import json
import os
import re
import subprocess
import sys

SKIP_DIRS = {"node_modules", "vendor", ".git"}
# Every tracked file that is not text (database fixtures, images and other binaries) is scanned byte by byte.
TEXT_EXT = {
    ".go", ".md", ".txt", ".json", ".ts", ".tsx", ".js", ".mjs", ".css",
    ".html", ".py", ".sh", ".yml", ".yaml", ".toml", ".service", ".svg", "",
}

# Each rule is (name, compiled pattern). Patterns that would match themselves
# are split so this file does not report itself.
RULES = [
    ("home-path", re.compile(r"(?:" + "/ho" + r"me/|/Us" + r"ers/|[A-Za-z]:\\Users\\)[A-Za-z0-9._-]+")),
    ("private-ipv4", re.compile(
        r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3})(?![\d.])")),
    ("private-ipv6", re.compile(r"(?i)(?<![0-9a-f:])f[cd][0-9a-f]{2}:[0-9a-f:]*")),
    ("tailnet-host", re.compile(r"\.ts" + r"\.net\b", re.I)),
    ("owner-name", re.compile(r"watch" + r"er", re.I)),
    ("staff-name", re.compile(
        r"\b(?:" + "|".join([
            "babb" + "age", "stok" + "er", "stev" + "ens", "jeev" + "es",
            "charl" + "es", "inkl" + "ing", "mo" + "do", "gri" + "mm",
        ]) + r")\b", re.I)),
    ("machine-name", re.compile(
        r"\b(?:" + "|".join([
            "aito" + "wer", "hugg" + "in", "kidto" + "wer2?", "mun" + "inn",
        ]) + r")\b", re.I)),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
]

EMAIL_OK = re.compile(r"(?i)(noreply|@example\.|@users\.noreply\.github\.com$|@[A-Za-z0-9.-]+\.invalid$)")


def list_files(root):
    try:
        out = subprocess.run(
            ["git", "-C", root, "ls-files", "-z"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
        ).stdout
        files = [p for p in out.decode("utf-8", "replace").split("\0") if p]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    files = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            files.append(os.path.relpath(os.path.join(base, n), root))
    return sorted(files)


def load_allow(root):
    path = os.path.join(root, "tools", "privacy-allow.txt")
    allow = set()
    if not os.path.exists(path):
        return allow
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            allow.add(line)
    return allow


def scan(root):
    allow = load_allow(root)
    hits = []
    for rel in list_files(root):
        parts = rel.replace("\\", "/").split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]):
            continue
        full = os.path.join(root, rel)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        try:
            # Read as bytes and decode latin-1 so binary fixtures are scanned too.
            with open(full, "rb") as f:
                lines = f.read().decode("latin-1").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for no, line in enumerate(lines, 1):
            for rule, pat in RULES:
                for m in pat.finditer(line):
                    if rule == "email" and EMAIL_OK.search(m.group(0)):
                        continue
                    if rel + ":" + rule in allow:
                        continue
                    hits.append({"path": rel, "line": no, "rule": rule})
                    break
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(description="privacy scrub audit")
    ap.add_argument("--root", default=None)
    ap.add_argument("--json", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return 2
    root = args.root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if not os.path.isdir(root):
        print("privacy-audit: root is not a directory", file=sys.stderr)
        return 2
    try:
        hits = scan(root)
    except OSError as e:
        print("privacy-audit: " + str(e), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(hits, indent=1))
    else:
        for h in hits:
            print("%s:%d: %s" % (h["path"], h["line"], h["rule"]))
        print("privacy-audit: %d hit(s)" % len(hits), file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
