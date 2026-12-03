# -*- coding: utf-8 -*-
"""
Defensive secret-hygiene scanner for the RedirectAnalyzer educational project (Lab 11).
Scans git-tracked source files for accidental private keys, API tokens, or credentials
and saves a machine-readable JSON report separate from SAST and SCA results.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

sys.stdout.reconfigure(encoding="utf-8")

PATTERNS = [
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("TELEGRAM_BOT_TOKEN", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("GENERIC_SECRET_ASSIGN", re.compile(r"(?i)(api_key|secret_key|private_key|auth_token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("DEFAULT_SALT_LITERAL", re.compile(r'envOrDefault\("RA_AUDIT_SALT",\s*"([^"]+)"\)')),
]

SKIP_PREFIXES = ("artifacts/", "package-lock.json", "go.sum")


def get_tracked_files(repo_root: str):
    res = subprocess.run(
        ["git", "-C", repo_root, "ls-files"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["before", "after"], required=True)
    args = parser.parse_args()

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    rev = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    files = get_tracked_files(repo_root)
    scanned = []
    findings = []

    for rel in files:
        norm = rel.replace("\\", "/")
        if norm.startswith(SKIP_PREFIXES) or norm.endswith((".png", ".pdf", ".exe", ".db")):
            continue
        full = os.path.join(repo_root, rel)
        if not os.path.isfile(full):
            continue
        scanned.append(norm)
        try:
            with open(full, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, line in enumerate(f, 1):
                    for rule_id, rx in PATTERNS:
                        if rx.search(line):
                            findings.append({
                                "rule": rule_id,
                                "file": norm,
                                "line": lineno,
                                "snippet": line.strip()[:120],
                            })
        except OSError:
            continue

    report = {
        "tool": "local-secret-hygiene-scan",
        "phase": args.phase,
        "revision": rev,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "files_scanned": len(scanned),
        "findings_count": len(findings),
        "findings": findings,
    }

    out_dir = os.path.join(repo_root, "artifacts", "security")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"secrets-{args.phase}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"[SECRETS {args.phase}] rev={rev} files={len(scanned)} findings={len(findings)} -> {out_path}")
    for item in findings:
        print(f"  - {item['rule']} at {item['file']}:{item['line']} :: {item['snippet']}")


if __name__ == "__main__":
    main()
