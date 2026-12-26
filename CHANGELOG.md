# Changelog

All notable changes to **MCP-Guard** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-26

### Added
- **Reproducible Security & Latency Benchmark Suite (`internal/bench`, `mcp-guard bench`, `docs/benchmarks.md`)**:
  - Open 50-case deterministic corpus executed end-to-end against the real `pipeline.Pipeline` (30 attacks across 6 threat categories + 20 benign developer false-positive cases) plus a full request+response latency microbenchmark (`p50`/`p95`/`p99` µs and throughput).
  - Supports terminal output, `--markdown`, `--json`, and `--iterations N`, returning exit code `1` on any missed attack or false positive for CI regression gating.
- **SARIF 2.1.0 Export & Configurable CI Thresholds (`internal/scanner/sarif.go`, `mcp-guard scan`)**:
  - Added `--sarif <path>` (or `-` for stdout) emitting GitHub Code Scanning compatible SARIF 2.1.0 with deduplicated rule descriptors, `security-severity` scores (`9.5` / `7.8` / `5.3` / `2.5`), normalized forward-slash or logical `mcp://` artifact URIs, and deterministic SHA-256 `primaryLocationLineHash` fingerprints.
  - Added `--fail-on critical|high|medium|low|none` (default `high`, backwards-compatible).
- **Official Composite GitHub Action (`action.yml`)**:
  - Supports `config`, `all`, and `stdio` scan modes, exposes `sarif-file`, `critical-count`, `high-count`, and `findings-count` outputs, passes all inputs exclusively through `env:` (no shell interpolation or `eval`), verifies downloaded binaries against `SHA256SUMS.txt` (with local `source` build fallback), and supports opt-in GitHub Code Scanning SARIF upload (`upload-sarif: "true"`).
- **SHA-256 Verified One-Line Installers & Scoop Manifest (`install.ps1`, `install.sh`, `packaging/scoop/mcp-guard.json`)**:
  - Added Windows PowerShell 5.1+/7+ installer (`install.ps1`) and POSIX `sh` macOS/Linux installer (`install.sh`) with strict `SHA256SUMS.txt` verification prior to touching the install directory and non-admin PATH integration.
  - Added Windows Scoop manifest in `packaging/scoop/mcp-guard.json` with `autoupdate`.

## [0.3.0] - 2026-12-25

### Added
- **Pure-Go Windows System Tray (`internal/tray`, `cmd/mcp-guard-tray`)**:
  - Dedicated silent GUI launcher (`mcp-guard-tray.exe`, built with `-ldflags="-H=windowsgui"`) with zero console window on double-click and single-instance mutex guard (`Local\MCPGuardTraySingleInstance`).
  - Procedurally rendered 3-state 32x32 `.ico` shield icon (**Calm** green, **Attention** amber for pending HITL approvals, **Alert** crimson for Rug Pull / critical blocks) with live hover tooltip and Explorer `TaskbarCreated` recovery.
  - Right-click context menu with live Hub status, pending approvals counter, standalone app-window launch (`--app=http://127.0.0.1:4040 --window-size=1280,820`), 1-click *Scan All Harnesses*, 1-click *Run Red-Team Demo*, *Mute Notifications*, *Start with Windows*, and *Open Audit Log Folder*.
- **Native Background OS Notifications (`internal/notify`)**:
  - Debounced (`3s`), mute-aware desktop notifications via Win32 `Shell_NotifyIconW` (`NIF_INFO` Action Center toasts with click-to-open), macOS `osascript`, and Linux `notify-send`.
  - Alerts on `PENDING` HITL approvals, `RUG_PULL`, critical/high `BLOCKED` threats, and `REDACTED` secrets; routine `ALLOWED` calls never trigger notifications.
- **No-Admin OS Autostart (`internal/autostart`)**:
  - `mcp-guard autostart enable | disable | status` supporting Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, macOS `~/Library/LaunchAgents/io.mcpguard.tray.plist`, and Linux `~/.config/autostart/mcp-guard.desktop`.
- **PWA & Opt-In Web Notifications**:
  - Added `/static/manifest.webmanifest` and `/static/icon.svg` for 1-click standalone PWA installation, URL hash deep-linking (`#overview`, `#traffic`, `#approvals`, `#pins`), and quiet opt-in background browser notifications.
- **CLI & Release Pipeline**:
  - Added `mcp-guard tray [--listen ...] [--open]` and dynamic `-X main.version` injection in `.github/workflows/release.yml`.

## [0.2.0] - 2026-12-24

### Added
- **Native Support for 6 AI Harnesses (`internal/clientcfg`, `internal/scanner`)**:
  - Modular config adapters for **Google Antigravity** (safe 0-byte empty file handling), **OpenAI Codex** (lossless section-aware TOML editor preserving comments, `[mcp_servers.<name>.env]`, and forward-slash Windows paths), **OpenCode** (JSONC comment & trailing-comma stripper preserving `https://`, `command: [...]` arrays, and `environment`), **Claude Code** (`~/.claude.json` and `.mcp.json`), **Claude Desktop**, and **Cursor**.
  - Added `mcp-guard status`, `mcp-guard dashboard`, `mcp-guard scan --all`, and `--project` support for `init` / `unwrap`.
- **Expanded Local Hub API (`internal/hub`)**:
  - Added `GET /api/harnesses`, `GET /api/telemetry?window=24h|6h|1h`, `POST /api/scan` (strict allowlist), `GET /api/audit/export?format=json|csv`, and `POST /api/pins/sync` with live SSE broadcasting.
- **Unslop Live Security Console (`internal/dashboard`)**:
  - Full graphite security console redesign (`#0f0f10` / `#141415` / `#19191b`), 3D SHA-256 seal inside `Pinned integrity`, smooth SVG `Inspection telemetry` chart with amber/crimson incident stems, `Pending gate` with `A`/`D` hotkeys, global `/` search, scanner modal, and block-formatted unified diffs.

## [0.1.0] - 2026-12-24

### Added
- **Core Zero-Trust MCP Proxy (`internal/protocol`, `internal/proxy`)**:
  - Full JSON-RPC 2.0 single/batch support, canonical ID request/response correlator, `stdio` wrapper (`mcp-guard wrap`) with strict `stdout` purity, and `Streamable HTTP` + SSE reverse proxy (`mcp-guard proxy`).
- **5 Defense Engines (`internal/security/...`)**:
  - Cryptographic SHA-256 Tool Pinning (`tofu`, `quarantine`, `strict`) with Rug Pull diff generation.
  - Deterministic Tool Poisoning, Unicode steganography / BiDi / Tag smuggling, cross-tool shadowing, and Indirect Prompt Injection detector.
  - Declarative YAML Policy Engine with `strict`/`developer`/`readonly` presets, Filesystem Sandbox (Path Traversal + symlink resolution), Shell Guard, SQL Guard, SSRF Guard, Rate Limiter, and Loop Circuit-Breaker.
  - Bidirectional DLP secret scanner with Shannon entropy check and JSON-safe structural redaction.
  - Fail-closed Human-in-the-Loop (HITL) approval manager and shared multi-instance Hub + JSONL audit store.
- **Built-In Red-Team Demo (`mcp-guard demo`)**:
  - End-to-end 5-attack simulator executing through real `mcp-guard wrap` and `evil-server`.
