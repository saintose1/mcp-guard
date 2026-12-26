# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.4.x   | Yes       |
| 0.3.x   | Yes       |
| < 0.3   | No        |

## Security Architecture & Threat Model

MCP-Guard is designed as a **local Zero-Trust security boundary** between an AI harness (Google Antigravity, OpenAI Codex, OpenCode, Claude Code, Claude Desktop, Cursor, or custom MCP clients) and local or remote MCP servers.

Key security invariants:

- **Fail-Closed Enforcement**: Policy evaluation errors, HITL approval timeouts, and unverified tool mutations in strict/quarantine modes default to `DENY`.
- **Stdout Purity (`stdio` transport)**: Proxy diagnostics and security alerts are never written to `stdout`; only valid single-line JSON-RPC 2.0 messages are emitted.
- **Local-Only Hub Binding**: The shared Hub and embedded Web Dashboard bind to `127.0.0.1` by default and enforce local bearer token authentication (`X-MCP-Guard-Token`) plus `Host`/`Origin` checks to mitigate CSRF and DNS rebinding attacks.
- **Allowlist-Only Scanner API**: `POST /api/scan` rejects unknown JSON fields and never executes arbitrary shell commands—only local harness configs or the built-in `evil-server` may be audited.
- **Verified Distribution & Safe CI Action**: One-line installers (`install.ps1`, `install.sh`) and the official composite GitHub Action (`action.yml`) verify release binaries against `SHA256SUMS.txt` before installation/execution, pass action inputs strictly via `env:` without `eval`, and keep SARIF upload opt-in.
- **Zero External Runtime Dependencies**: All detection rules, cryptographic pinning, DLP scanners, and dashboard assets execute locally with no outbound telemetry or external LLM API calls.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, submit vulnerability reports privately through **GitHub Security Advisories**:

- https://github.com/saintose1/mcp-guard/security/advisories/new

Please include:

1. Affected component (`pinning`, `poisoning`, `policy`, `dlp`, `proxy`, `hub`, `dashboard`, `clientcfg`, `tray`, `autostart`).
2. Reproduction steps or proof-of-concept payload (JSON-RPC message, YAML policy, or harness config snippet).
3. Impact assessment and suggested remediation, if known.

We aim to acknowledge reports within 48 hours and publish coordinated fixes promptly.
