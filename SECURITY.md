# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.5.x   | Yes       |
| 0.4.x   | Yes       |
| < 0.4   | No        |

## Security Architecture & Threat Model

MCP-Guard is designed as a **local Zero-Trust security boundary** between an AI harness (Google Antigravity, OpenAI Codex, OpenCode, Claude Code, Claude Desktop, Cursor, or custom MCP clients) and local or remote MCP servers.

Key security invariants:

- **Fail-Closed Enforcement**: Policy evaluation errors, HITL approval timeouts, and unverified tool mutations in strict/quarantine modes default to `DENY`.
- **Stdout Purity (`stdio` transport)**: Proxy diagnostics and security alerts are never written to `stdout`; only valid single-line JSON-RPC 2.0 messages are emitted.
- **Local-Only Hub Binding & Session Isolation**: The shared Hub and embedded Web Dashboard bind to `127.0.0.1` by default, authenticate all sensitive API/SSE/export endpoints, isolate browser sessions via `HttpOnly; SameSite=Strict` cookies plus per-session CSRF tokens (never embedding `hub.token` in HTML), and validate exact loopback `Host`/`Origin` headers to mitigate CSRF and DNS rebinding attacks.
- **Pre-Connection Network & Filesystem Scope**: Network/SSRF checks inspect extracted URLs, hostnames, and special-use IPv4/IPv6 ranges before forwarding tool calls, while filesystem checks enforce traversal protection and per-decision symlink resolution. Because MCP-Guard inspects MCP messages rather than acting as an OS kernel sandbox, pair it with OS/container isolation when running untrusted binaries.
- **Active Execution Warning for Dynamic `scan`**: Static `mcp-guard scan --config` and `--all` parse configuration files without spawning MCP servers. Dynamic `mcp-guard scan -- <command>` executes the target server in a supervised process tree solely to run `initialize` + paginated `tools/list`.
- **Supported Config & Protocol Scope**: Surgical lossless editing preserves comments, formatting, and arbitrary-precision JSON numbers for JSON/JSONC (`mcpServers`, OpenCode `mcp`/`mcp.servers`) and Codex TOML `[mcp_servers.<name>]` / `[mcp_servers.<name>.env]` sections; unsupported TOML constructs fail closed without altering the file. Supported MCP handshake profiles span `2024-11-05` through `2025-11-25`.
- **Allowlist-Only Scanner API**: `POST /api/scan` enforces strict JSON decoding, concurrency limits, and disabled-server checks, and never executes arbitrary shell commands—only allowlisted local harness configs or the built-in `evil-server` may be audited.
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
