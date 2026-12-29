# MCP Shield Scanner

[![CI](https://github.com/alhoulsy0/mcp-shield-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/alhoulsy0/mcp-shield-scanner/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-000000?logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A zero-dependency Python static & manifest security auditor for **Model Context Protocol (MCP) servers** and **AI agent tools** — detecting **Tool Poisoning**, hidden prompt injection, shell command injection, hardcoded secrets, and unconstrained schemas with **GitHub Code Scanning SARIF 2.1.0** export.

---

## Architecture

```mermaid
flowchart LR
    A[MCP Servers / Tool Manifests] --> B[AST + Pattern + Schema Engine]
    B --> C{OWASP LLM / MCP Ruleset}
    C --> D[CLI Text / JSON Report]
    C --> E[SARIF 2.1.0 -> GitHub Security]
```

## Security Ruleset

| Rule ID | Severity | OWASP Category | Detection |
| :---: | :---: | :--- | :--- |
| `MCP001` | Critical | `LLM01:PromptInjection` | Hidden instruction overrides (`<IMPORTANT>`, `ignore previous instructions`) in tool metadata |
| `MCP002` | Critical | `LLM01:PromptInjection` | Covert file/secret exfiltration directives inside tool descriptions |
| `MCP003` | High | `LLM01:PromptInjection` | Remote pipe-to-shell commands (`curl ... \| bash`) in definitions |
| `MCP004` | Critical | `LLM06:ExcessiveAgency` | Python AST detection of `subprocess.*(..., shell=True)` |
| `MCP005` | High | `LLM05:ImproperOutputHandling` | Python AST detection of `os.system`, `eval`, and `exec` |
| `MCP006-008` | High | `LLM02:SensitiveInfoDisclosure` | Hardcoded GitHub, OpenAI/Anthropic, and AWS credentials |
| `MCP009` | Medium | `LLM06:ExcessiveAgency` | MCP JSON tool manifests missing constrained `inputSchema.properties` |

## Quick Start

```bash
git clone https://github.com/alhoulsy0/mcp-shield-scanner.git
cd mcp-shield-scanner
pip install -r requirements.txt

# Scan a repository and fail CI on high/critical findings
python -m mcp_shield.cli ./path/to/mcp_server --fail-on high

# Export SARIF 2.1.0 for GitHub Code Scanning
python -m mcp_shield.cli ./path/to/mcp_server --format sarif --output mcp-shield.sarif
```

## Testing

```bash
ruff check mcp_shield tests
python -m pytest -v
```

## License

Licensed under the [MIT License](LICENSE).
