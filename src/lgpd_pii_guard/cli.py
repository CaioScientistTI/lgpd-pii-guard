"""Command-line interface for scanning files/directories for LGPD PII & secrets and redacting text."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .redactor import redact_text

_TEXT_EXTENSIONS = frozenset(
    {".txt", ".log", ".json", ".csv", ".md", ".py", ".ts", ".js", ".env", ".yaml", ".yml", ".sql"}
)
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", "dist", ".next"})


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and (path.suffix.lower() in _TEXT_EXTENSIONS or path.name.startswith(".env")):
            files.append(path)
    return files


def scan_path(target: Path, *, redact_uuid_pix: bool = False) -> dict[str, object]:
    files = _iter_target_files(target)
    findings_by_file: list[dict[str, object]] = []
    total_findings = 0

    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        res = redact_text(content, redact_uuid_pix=redact_uuid_pix)
        if res.count > 0:
            total_findings += res.count
            findings_by_file.append(
                {
                    "file": str(file_path),
                    "count": res.count,
                    "categories": sorted({f.category for f in res.findings}),
                }
            )

    return {
        "target": str(target),
        "files_scanned": len(files),
        "total_findings": total_findings,
        "files": findings_by_file,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lgpd-pii-guard",
        description="LGPD PII & secret scanner/redactor for logs, CSV exports, and CI pipelines.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a file or directory for unmasked LGPD PII and secrets.")
    scan_p.add_argument("path", type=Path, help="File or directory to scan.")
    scan_p.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    scan_p.add_argument("--fail-on-findings", action="store_true", help="Exit 1 if any PII/secret is found.")
    scan_p.add_argument("--pix-uuid", action="store_true", help="Also flag UUID-formatted PIX keys.")

    red_p = sub.add_parser("redact", help="Redact LGPD PII from inline text or a file.")
    red_p.add_argument("--text", type=str, help="Inline text to redact.")
    red_p.add_argument("--file", type=Path, help="File whose contents should be redacted to stdout.")
    red_p.add_argument("--known-name", action="append", default=[], help="Known customer/person name to redact.")

    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.path.exists():
            print(f"Error: path not found: {args.path}", file=sys.stderr)
            return 2
        report = scan_path(args.path, redact_uuid_pix=args.pix_uuid)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(
                f"Scanned {report['files_scanned']} file(s) in {report['target']}: "
                f"{report['total_findings']} finding(s)."
            )
            for item in report["files"]:  # type: ignore[union-attr]
                print(f"  - {item['file']}: {item['count']} ({', '.join(item['categories'])})")
        if args.fail_on_findings and int(report["total_findings"]) > 0:  # type: ignore[arg-type]
            return 1
        return 0

    if args.command == "redact":
        if args.text is None and args.file is None:
            print("Error: provide --text or --file.", file=sys.stderr)
            return 2
        raw = args.text if args.text is not None else args.file.read_text(encoding="utf-8")
        result = redact_text(raw, known_names=args.known_name)
        print(result.text)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
