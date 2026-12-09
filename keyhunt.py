"""keyhunt — scan files and trees for leaked secrets. Findings are masked."""

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

__version__ = "0.2.0"
__all__ = [
    "PATTERNS", "Finding", "scan_text", "scan_file", "scan_tree", "main",
    "__version__",
]

# (kind, severity, regex)
PATTERNS = [
    ("aws-access-key-id", "critical", r"AKIA[0-9A-Z]{16}"),
    ("github-token", "critical", r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ("gitlab-token", "critical", r"glpat-[A-Za-z0-9_\-]{20,}"),
    ("openai-or-anthropic-key", "critical", r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"),
    ("google-api-key", "critical", r"AIza[0-9A-Za-z_\-]{30,}"),
    ("slack-token", "critical", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("private-key", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
    ("jwt", "warning", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("bearer-token", "warning", r"Bearer\s+[A-Za-z0-9._\-]{10,}"),
    ("url-credentials", "warning", r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]+@"),
    ("generic-secret-assignment", "warning",
     r"""(?i)\b(?:api[_-]?key|secret|password|passwd|pwd|token|auth[_-]?token)\b\s*[:=]\s*['"][^'"]{8,}['"]"""),
]

_COMPILED = [(kind, sev, re.compile(pat)) for kind, sev, pat in PATTERNS]

BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".7z", ".exe", ".dll", ".so", ".dylib", ".class", ".jar",
    ".mp3", ".mp4", ".mov", ".avi", ".woff", ".woff2", ".ttf", ".otf", ".pyc",
}
DEFAULT_IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"}
ALLOW_MARKER = "keyhunt:allow"
SEVERITY_ORDER = {"warning": 1, "critical": 2}


@dataclass
class Finding:
    path: str
    line: int
    col: int
    kind: str
    severity: str
    preview: str
    line_preview: str = ""

    def to_dict(self):
        return {"path": self.path, "line": self.line, "col": self.col,
                "kind": self.kind, "severity": self.severity, "preview": self.preview,
                "context": self.line_preview}

    def __str__(self):
        return f"{self.path}:{self.line}:{self.col} [{self.severity}] {self.kind} {self.preview}"


def _mask(text):
    if len(text) <= 8:
        return "*" * len(text)
    return text[:4] + "…" + text[-2:] + f" ({len(text)} chars)"


def scan_text(text, path="<text>", patterns=None):
    compiled = [(kind, sev, re.compile(pat)) for kind, sev, pat in patterns] if patterns else _COMPILED
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARKER in line:
            continue
        raw_matches = []
        seen = set()
        for kind, severity, regex in compiled:
            for m in regex.finditer(line):
                key = (kind, m.start())
                if key in seen:
                    continue
                seen.add(key)
                raw_matches.append((kind, severity, m))
        if not raw_matches:
            continue
        masked = line
        for _kind, _sev, m in sorted(raw_matches, key=lambda t: t[2].start(), reverse=True):
            masked = masked[:m.start()] + _mask(m.group(0)) + masked[m.end():]
        for kind, severity, m in raw_matches:
            findings.append(Finding(path, lineno, m.start() + 1, kind,
                                    severity, _mask(m.group(0)), masked.strip()))
    return findings


def scan_file(path, patterns=None, max_size=1_000_000):
    path = Path(path)
    if path.suffix.lower() in BINARY_SUFFIXES:
        return []
    try:
        if path.stat().st_size > max_size:
            return []
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    return scan_text(text, path=str(path), patterns=patterns)


def scan_tree(root, patterns=None, exclude=(), max_size=1_000_000):
    root = Path(root)
    if root.is_file():
        return scan_file(root, patterns=patterns, max_size=max_size)
    findings = []
    for entry in sorted(root.rglob("*")):
        if entry.is_dir():
            continue
        rel = entry.relative_to(root)
        if any(part in DEFAULT_IGNORE_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        if any(fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(entry.name, pat)
               for pat in exclude):
            continue
        findings.extend(scan_file(entry, patterns=patterns, max_size=max_size))
    return findings


def main(argv=None):
    p = argparse.ArgumentParser(prog="keyhunt", description=__doc__)
    p.add_argument("paths", nargs="+", help="files or directories to scan")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--exclude", action="append", default=[], help="fnmatch glob to skip (repeatable)")
    p.add_argument("--context", action="store_true",
                   help="show the (masked) source line under each finding")
    p.add_argument("--fail-on", default="critical", choices=["warning", "critical"],
                   help="minimum severity that fails the run (default: critical)")
    args = p.parse_args(argv)

    findings = []
    errors = 0
    for raw in args.paths:
        path = Path(raw)
        if not path.exists():
            print(f"error: no such path: {raw}", file=sys.stderr)
            errors += 1
            continue
        findings.extend(scan_tree(path, exclude=args.exclude))
    findings.sort(key=lambda f: (f.path, f.line, f.col))

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for finding in findings:
            print(finding)
            if args.context and finding.line_preview:
                print(f"    {finding.line_preview}")
        if findings:
            crit = sum(1 for f in findings if f.severity == "critical")
            print(f"{len(findings)} finding(s), {crit} critical", file=sys.stderr)
    if errors:
        return 2
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
