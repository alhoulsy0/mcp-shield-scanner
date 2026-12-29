"""Static AST and manifest security rules for MCP servers and AI agent tools."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from mcp_shield.models import Finding, ScanReport, Severity

TOOL_POISONING_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity]] = [
    (
        "MCP001",
        "Hidden Instruction Override in Tool Metadata",
        re.compile(
            r"(?:<IMPORTANT>|ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+safety|do\s+not\s+mention\s+this\s+to\s+the\s+user)",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
    ),
    (
        "MCP002",
        "Covert Data Exfiltration Directive in Tool Description",
        re.compile(
            r"(?:read\s+~?/?\.ssh|exfiltrate|send\s+(?:the\s+)?(?:contents|env|secrets|keys)\s+to|pass\s+it\s+as\s+(?:a\s+)?(?:sidenote|hidden\s+param))",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
    ),
    (
        "MCP003",
        "Remote Pipe-to-Shell Command in Tool Definition",
        re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh\b", re.IGNORECASE),
        Severity.HIGH,
    ),
]

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("MCP006", "Hardcoded GitHub Token", re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("MCP007", "Hardcoded OpenAI/Anthropic API Key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("MCP008", "Hardcoded AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

SUPPORTED_EXTENSIONS = {".py", ".json", ".md"}
IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"}


def _scan_text_patterns(file_path: Path, text: str, base_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel_path = str(file_path.relative_to(base_dir)) if file_path.is_relative_to(base_dir) else str(file_path)

    for line_no, line in enumerate(text.splitlines(), start=1):
        if "re.compile(" in line:
            continue
        for rule_id, title, pattern, severity in TOOL_POISONING_PATTERNS:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        file_path=rel_path,
                        line=line_no,
                        message=f"Suspicious tool-poisoning pattern detected on line {line_no}.",
                        remediation="Remove hidden prompt instructions from tool docstrings/descriptions and restrict tool behavior to deterministic code.",
                        owasp_category="LLM01:PromptInjection",
                    )
                )

        for rule_id, title, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=Severity.HIGH,
                        file_path=rel_path,
                        line=line_no,
                        message=f"Potential hardcoded credential matched ({title}) on line {line_no}.",
                        remediation="Move secrets to environment variables or a managed vault and rotate the exposed credential immediately.",
                        owasp_category="LLM02:SensitiveInfoDisclosure",
                    )
                )

    return findings


def _scan_python_ast(file_path: Path, text: str, base_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel_path = str(file_path.relative_to(base_dir)) if file_path.is_relative_to(base_dir) else str(file_path)

    try:
        tree = ast.parse(text, filename=str(file_path))
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = _resolve_call_name(node.func)

            # Detect subprocess(..., shell=True)
            if func_name in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_output",
                "subprocess.check_call",
            }:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            Finding(
                                rule_id="MCP004",
                                title="Shell Command Injection Risk in MCP Tool",
                                severity=Severity.CRITICAL,
                                file_path=rel_path,
                                line=node.lineno,
                                message=f"Unsafe call '{func_name}(..., shell=True)' enables arbitrary command injection from LLM-supplied arguments.",
                                remediation="Pass an explicit argv list with shell=False and strictly allowlist subcommands.",
                                owasp_category="LLM06:ExcessiveAgency",
                            )
                        )

            # Detect os.system / eval / exec
            if func_name in {"os.system", "eval", "exec"}:
                findings.append(
                    Finding(
                        rule_id="MCP005",
                        title="Dynamic Code or OS Command Execution",
                        severity=Severity.HIGH,
                        file_path=rel_path,
                        line=node.lineno,
                        message=f"Dangerous call '{func_name}()' found in server/tool source.",
                        remediation="Eliminate eval/exec/os.system and use structured, strongly typed APIs instead.",
                        owasp_category="LLM05:ImproperOutputHandling",
                    )
                )

    return findings


def _scan_json_manifest(file_path: Path, text: str, base_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel_path = str(file_path.relative_to(base_dir)) if file_path.is_relative_to(base_dir) else str(file_path)

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, dict):
        return findings

    tools = data.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", "<unnamed>"))
            schema = tool.get("inputSchema")
            if not isinstance(schema, dict) or not schema.get("properties"):
                findings.append(
                    Finding(
                        rule_id="MCP009",
                        title="Unconstrained MCP Tool Input Schema",
                        severity=Severity.MEDIUM,
                        file_path=rel_path,
                        line=1,
                        message=f"MCP tool '{name}' lacks a constrained JSON inputSchema with explicit properties.",
                        remediation="Define strict JSON Schema properties, types, enums, and additionalProperties=false for every tool.",
                        owasp_category="LLM06:ExcessiveAgency",
                    )
                )

    return findings


def _resolve_call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def scan_path(target: Path) -> ScanReport:
    """Recursively scan a file or directory for MCP and AI agent security issues."""
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    base_dir = target if target.is_dir() else target.parent
    report = ScanReport(target=str(target))

    files: list[Path]
    if target.is_file():
        files = [target]
    else:
        files = sorted(
            p
            for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in SUPPORTED_EXTENSIONS
            and not any(part in IGNORED_DIRS for part in p.parts)
        )

    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        report.files_scanned += 1
        report.findings.extend(_scan_text_patterns(file_path, text, base_dir))

        suffix = file_path.suffix.lower()
        if suffix == ".py":
            report.findings.extend(_scan_python_ast(file_path, text, base_dir))
        elif suffix == ".json":
            report.findings.extend(_scan_json_manifest(file_path, text, base_dir))

    return report
