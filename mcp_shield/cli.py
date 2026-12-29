"""CLI entry point for mcp-shield-scanner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from mcp_shield.models import Severity
from mcp_shield.scanner import scan_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit MCP servers, tool manifests, and AI agent tools for security risks."
    )
    parser.add_argument("target", type=Path, help="File or directory to scan.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path (e.g. results.sarif).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="Minimum severity level that causes a non-zero exit code (default: high).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = scan_path(args.target)

    if args.format == "sarif":
        rendered = json.dumps(report.to_sarif(), indent=2)
    elif args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    else:
        lines = [
            f"MCP Shield Scan Target: {report.target}",
            f"Files Scanned: {report.files_scanned} | Findings: {len(report.findings)}",
        ]
        for finding in report.findings:
            lines.append(
                f"[{finding.severity.value.upper()}] {finding.rule_id} "
                f"{finding.file_path}:{finding.line} — {finding.title}: {finding.message}"
            )
        rendered = "\n".join(lines)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    threshold = Severity(args.fail_on)
    return 1 if report.exceeds_threshold(threshold) else 0


if __name__ == "__main__":
    raise SystemExit(main())
