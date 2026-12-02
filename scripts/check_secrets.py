"""CI static secret scan across tracked/source files (offline, zero external dependencies)."""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "results"}
SKIP_EXTS = {".joblib", ".png", ".jpg", ".pyc", ".db", ".sqlite"}
# Allow synthetic test fixtures that construct fake patterns in tests/evaluation
ALLOW_FILES = {
    "tests/test_detectors.py",
    "tests/test_hardening.py",
    "tests/test_week3_policy.py",
    "tests/test_evaluation.py",
    "tests/test_siem.py",
    "app/upstream.py",
    "scripts/check_secrets.py",
}

PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA(?!IOSFODNN7EXAMPLE\b)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_or_groq_key", re.compile(r"\b(?:sk|gsk)_[A-Za-z0-9_\-]{20,}\b")),
    ("sk_proj_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aegis_api_key", re.compile(r"\bagk_[0-9a-f]{8}_[A-Za-z0-9_\-]{20,}\b")),
]


def main() -> int:
    findings: list[str] = []
    if (ROOT / ".env").exists():
        findings.append(".env file present in workspace (must not be committed)")
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_EXTS or rel in ALLOW_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for name, pat in PATTERNS:
            if pat.search(text):
                findings.append(f"{rel}: matched {name}")
    if findings:
        print("Secret scan FAILED:")
        for item in findings:
            print(" -", item)
        return 1
    print("Secret scan PASSED (0 findings).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
