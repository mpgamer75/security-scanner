#!/usr/bin/env python3
"""Tamper-evident audit trail for a scan run.

reports/audit.jsonl is a hash chain: every entry embeds the SHA-256 of the
previous one. `finalize` also records a manifest of every output file.

The chain detects edits made after the fact; it does not prove who wrote it.
Sign the log (`security --sign`) when it has to stand as evidence.

Usage:
    audit.py append   DIR EVENT [key=value ...]
    audit.py finalize DIR
    audit.py verify   DIR
"""
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

GENESIS = "0" * 64
LOG = os.path.join("reports", "audit.jsonl")
MANIFEST = os.path.join("reports", "MANIFEST.sha256")
_UNLISTED = {LOG, MANIFEST, LOG + ".asc"}


def _digest(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    blob = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def append(outdir, event, fields):
    path = os.path.join(outdir, LOG)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Scan steps run in parallel: hold a lock across read-last + write.
    with open(path, "a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        handle.seek(0)
        lines = handle.read().splitlines()
        last = json.loads(lines[-1]) if lines else {"seq": 0, "hash": GENESIS}
        entry = dict(fields)
        entry.update(
            seq=last["seq"] + 1,
            time=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            event=event,
            prev=last["hash"],
        )
        entry["hash"] = _digest(entry)
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def _files(outdir):
    found = []
    for root, _dirs, names in os.walk(outdir):
        for name in names:
            rel = os.path.relpath(os.path.join(root, name), outdir)
            if rel not in _UNLISTED:
                found.append(rel)
    return sorted(found)


def finalize(outdir):
    manifest = os.path.join(outdir, MANIFEST)
    with open(manifest, "w", encoding="utf-8") as handle:
        for rel in _files(outdir):
            handle.write("%s  %s\n" % (sha256_file(os.path.join(outdir, rel)), rel))
    append(outdir, "finalize", {"manifest_sha256": sha256_file(manifest)})


def verify(outdir):
    """Return a list of problems (empty when the run is intact)."""
    try:
        with open(os.path.join(outdir, LOG), encoding="utf-8") as handle:
            entries = [json.loads(line) for line in handle]
    except (OSError, ValueError) as exc:
        return ["unreadable audit log: %s" % exc]
    problems, prev = [], GENESIS
    for number, entry in enumerate(entries, 1):
        if (entry.get("seq"), entry.get("prev")) != (number, prev):
            problems.append("chain broken at entry %d" % number)
        if entry.get("hash") != _digest(entry):
            problems.append("entry %d was modified" % number)
        prev = entry.get("hash")
    if not entries or entries[-1].get("event") != "finalize":
        return problems + ["run was not finalized (interrupted or truncated)"]
    manifest = os.path.join(outdir, MANIFEST)
    if not os.path.isfile(manifest):
        return problems + ["manifest is missing"]
    if sha256_file(manifest) != entries[-1].get("manifest_sha256"):
        problems.append("manifest was modified")
    listed = {}
    with open(manifest, encoding="utf-8") as handle:
        for line in handle:
            digest, rel = line.rstrip("\n").split("  ", 1)
            listed[rel] = digest
    present = set(_files(outdir))
    for rel, digest in listed.items():
        if rel not in present:
            problems.append("missing file: %s" % rel)
        elif sha256_file(os.path.join(outdir, rel)) != digest:
            problems.append("modified file: %s" % rel)
    problems += ["unlisted file: %s" % rel for rel in sorted(present - set(listed))]
    return problems


def main(argv):
    if len(argv) >= 4 and argv[1] == "append":
        append(argv[2], argv[3], dict(item.split("=", 1) for item in argv[4:]))
        return 0
    if len(argv) == 3 and argv[1] == "finalize":
        finalize(argv[2])
        return 0
    if len(argv) == 3 and argv[1] == "verify":
        problems = verify(argv[2])
        for problem in problems:
            print("[FAIL] %s" % problem)
        if not problems:
            print("[OK] audit chain and output files are intact")
        return 1 if problems else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
