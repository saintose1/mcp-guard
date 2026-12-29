# Changelog

All notable changes to **MCP-Guard** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-29

Comprehensive security, reliability, concurrency, protocol, UI, and supply-chain hardening resolving all **117** findings from a full adversarial engineering audit (`MG-001`–`MG-117`) and adding a 12-target Go Fuzz suite while preserving pure-Go (`CGO_ENABLED=0`) builds with a single external dependency (`gopkg.in/yaml.v3`).

### Security
- **Per-Exchange HTTP Isolation & Strict Content-Encoding (`internal/proxy`, `internal/protocol`)**: Isolated per-request HTTP correlation contexts to prevent cross-client mixups, enforced strict `Origin`/loopback host validation, handled compressed responses cleanly (failing closed on unsupported `Content-Encoding`), enforced explicit frame/body/timeout bounds, and implemented a full WHATWG-compliant bounded SSE decoder.
- **Hub Authentication, Browser Sessions & CSRF (`internal/hub`, `internal/dashboard`)**: Protected all sensitive read/write/SSE/export endpoints, removed `hub.token` from rendered HTML in favor of `HttpOnly; SameSite=Strict` session cookies plus per-session CSRF tokens, locked down `POST /api/pins/reset` against accidental full wipes on malformed bodies, added atomic `hub.token` creation (`0600`), and added strict concurrency/EOF/disabled-server controls to `/api/scan`.
- **Upfront Structural DLP & Pinning v2 (`internal/security/dlp`, `internal/security/pinning`, `internal/security/pipeline`)**: Moved structural JSON DLP (preserving 64-bit integers via `UseNumber`) ahead of audit/HITL/logging previews, added single-pass overlap-resolved redaction, `DSN_CREDENTIALS`, JSON object key scanning, and `resources/read` URI scanning; upgraded Pinning to transactional atomic v2 storage with `OutputSchema`/extra-field hashing, injective keys, batch `VerifyBatch`, SHA-256 hex validation, and bounded diffs.
- **HITL Session Isolation & Linearization (`internal/hitl`)**: Scoped `Session` approvals strictly to `(client, server, tool)` so shared Hub grants never leak across clients, linearized concurrent resolution/cancellation/timeout outcomes, bounded pending queues, and separated safe HITL previews with SHA-256 argument digests.
- **Policy, Sandbox, Shell/SQL & SSRF Hardening (`internal/config`, `internal/security/policy`, `internal/security/poisoning`)**: Enforced strict YAML decoding (`KnownFields`, single-document EOF) with presence-aware server overrides (`Optional`), deterministic `deny > ask > allow` precedence, fail-closed path resolution with per-decision symlink-ancestor memoization (~2× faster latency vs unmemoized checks), context-aware Shell/SQL lexers, fixed wildcard `*` backtracking in `MatchGlob`, full IANA IPv4/IPv6/NAT64/`%zone` SSRF filtering, and `sort.Search` bounded eviction in the rate/loop limiter.

### Fixed & Changed
- **Lossless Atomic Config Adapters (`internal/clientcfg`, `internal/filetxn`)**: Replaced non-atomic writes with atomic temp+fsync+rename transactions, stopped `unwrap` from silently overwriting user edits, added surgical lossless JSON/JSONC patching (preserving comments, trailing commas, and large integers), strict JSONC validation (preserving token boundaries and rejecting malformed double commas/unterminated comments), Codex TOML BOM preservation, secret-free `--dry-run` diffs, and per-server config provenance (`ConfigPath`/`Scope`).
- **Supervised Process Trees & Scanner/SARIF Precision (`internal/procutil`, `internal/scanner`, `internal/demo`)**: Added cross-platform process-tree supervision (Windows Job Objects + POSIX process groups) with single `Wait()`, paginated `tools/list` with cursor/cycle/cap guards, versioned MCP handshake (`2025-11-25` → `2025-03-26`) + `ping` reply, word-boundary schema matching with nested object traversal, strict `npx`/`uvx` exact-pin checks, RFC 8089 UNC + checkout-relative SARIF URIs, `mcpGuard/v1` fingerprints, and isolated test/demo state.
- **O(1) Audit Ring & Console UX (`internal/audit`, `internal/dashboard`)**: Replaced linear buffer shifts with O(1) ring indexing, added log rotation and streaming CSV formula neutralization, unified `event_id`/`seq` delivery, aligned telemetry counters, added `AbortController`, modal focus trapping, lossless large-integer JSON formatting, and background hotkey guards.
- **Pure-Go Tray, Notifications & Autostart (`internal/tray`, `internal/notify`, `internal/autostart`, `internal/buildinfo`)**: Fixed Win32 `unsafe.Pointer` lifetime (`checkptr=2` clean), added HiDPI `SM_CXSMICON` shield icons, bounded balloon queue, UTF-16 surrogate-safe copying, SSE idle/header watchdogs, bounded timeout-safe notification worker, validated browser URL launcher, Freedesktop/Windows/macOS autostart escaping/validation, and a single shared build version (`internal/buildinfo`).
- **Supply-Chain CI/CD, Action & Installers (`.github/workflows/*`, `action.yml`, `install.ps1`, `install.sh`, `packaging/scoop/mcp-guard.json`)**: Pinned all GitHub Actions to commit SHAs, switched `action.yml` to fail-closed pinned tags + `command-args-json` + `report-ready`, added Go `1.22`/`1.24` CI matrix + `-unsafeptr` + structural SARIF/Scoop checks, split release build/publish jobs with `windows/arm64` binaries and SLSA provenance attestations, and upgraded installers to redirect-based latest lookup + atomic transactional swaps with rollback.

### Added
- **12 Go Fuzz Targets**: Added property-based fuzzing across `internal/protocol`, `internal/proxy`, `internal/clientcfg`, `internal/security/dlp`, `internal/security/policy`, `internal/security/poisoning`, `internal/security/pinning`, and `internal/scanner`.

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
