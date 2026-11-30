#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import os
import pathlib
import re
import shutil
import subprocess
import sys


def collect_paths():
    if shutil.which("git"):
        try:
            tracked = (
                subprocess.check_output(["git", "ls-files", "-z"], stderr=subprocess.DEVNULL)
                .decode("utf-8", "surrogateescape")
                .split("\0")
            )
            untracked = (
                subprocess.check_output(
                    ["git", "ls-files", "--others", "--exclude-standard", "-z"],
                    stderr=subprocess.DEVNULL,
                )
                .decode("utf-8", "surrogateescape")
                .split("\0")
            )
            paths = sorted({p for p in tracked + untracked if p})
            if paths:
                return paths
        except (subprocess.CalledProcessError, OSError):
            pass

    paths = []
    for root, dirs, files in os.walk("."):
        dirs[:] = sorted(
            d for d in dirs if d != ".git" and not d.startswith("build")
        )
        for name in sorted(files):
            rel = os.path.relpath(os.path.join(root, name), ".")
            if rel.startswith("./"):
                rel = rel[2:]
            paths.append(rel.replace(os.sep, "/"))
    return sorted(paths)


def is_disallowed_path(path):
    parts = path.split("/")
    name = parts[-1]
    if name.startswith(".awactiwow" + "-") or any(p.startswith(".awactiwow" + "-") for p in parts):
        return True
    if name == ".DS_" + "Store":
        return True
    if name.startswith(".gitlab-" + "ci"):
        return True
    if ".vs" + "code" in parts:
        return True
    if path.startswith("docs/" + "research/"):
        return True
    if path == "docs/" + "MANUAL_RUNBOOK.md":
        return True
    return False


paths = collect_paths()

needles = [
    "/" + "Users/",
    "/" + "home/",
    "192." + "168.",
    "jo" + "hn@",
    "ze" + "ro.local",
    "ar" + "ch.local",
    "awactiwow" + "-live",
    "optical" + "_work",
    "open" + "claw",
    "johns" + "-MacBook",
    "applewatch" + "android",
    "IdsApplication" + "Route",
    "0x1" + "c8",
    "0x1" + "c9",
    "0.0.0.0" + ":4179",
    "verbatim " + "extraction",
    "verbatim " + "excerpts",
]
needles_bytes = [(n, n.encode("ascii")) for n in needles]
rx_0666 = re.compile(rb"(?:\b" + b"0666" + rb"\b|0o" + b"666)")

path_violations = []
content_violations = []

for path in paths:
    if not os.path.lexists(path):
        continue
    if is_disallowed_path(path):
        path_violations.append(path)
    if path == "tools/hygiene_check.sh":
        continue
    p = pathlib.Path(path)
    if not p.is_file() or p.stat().st_size > 2_000_000:
        continue
    try:
        data = p.read_bytes()
    except OSError:
        continue
    for label, needle_b in needles_bytes:
        if needle_b in data:
            content_violations.append((path, label))
    if rx_0666.search(data):
        content_violations.append((path, "0666/0o666 mode"))

if path_violations or content_violations:
    for path in path_violations:
        print(f"disallowed file path in repository: {path}", file=sys.stderr)
    for path, needle in content_violations:
        print(f"possible private/lab text {needle!r} in {path}", file=sys.stderr)
    sys.exit(1)

print(f"Hygiene check passed: {len(paths)} paths scanned")
PY
