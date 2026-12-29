"""Data models and SARIF 2.1.0 serializer for MCP Shield Scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
        }[self]


@dataclass(frozen=True)
class Finding:
    """Single static or schema security finding."""

    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    message: str
    remediation: str
    owasp_category: str

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanReport:
    """Aggregated scan report across files and MCP manifests."""

    target: str
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def exceeds_threshold(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": counts,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, object]:
        """Serialize findings into GitHub Code Scanning compatible SARIF 2.1.0."""
        rules_map: dict[str, dict[str, object]] = {}
        results: list[dict[str, object]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title.replace(" ", ""),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.remediation},
                    "properties": {
                        "tags": ["security", "mcp", "ai-agent", finding.owasp_category],
                        "security-severity": (
                            "9.0"
                            if finding.severity == Severity.CRITICAL
                            else "7.5"
                            if finding.severity == Severity.HIGH
                            else "5.0"
                            if finding.severity == Severity.MEDIUM
                            else "2.5"
                        ),
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": finding.severity.sarif_level,
                    "message": {"text": f"{finding.message} Remediation: {finding.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path.replace("\\", "/")},
                                "region": {"startLine": max(1, finding.line)},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-shield-scanner",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/alhoulsy0/mcp-shield-scanner",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
