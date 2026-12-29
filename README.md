# MCP-Guard

[![CI](https://github.com/saintose1/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/saintose1/mcp-guard/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/saintose1/mcp-guard?display_name=tag)](https://github.com/saintose1/mcp-guard/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Pure Go](https://img.shields.io/badge/CGO__ENABLED-0%20(Pure%20Go)-4cc38a)](https://github.com/saintose1/mcp-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-ededed.svg)](LICENSE)

**Local Zero-Trust firewall, cryptographic tool pinning, bidirectional DLP scanner, and live audit console for Model Context Protocol (MCP) servers (`stdio` & `Streamable HTTP`).**

Pure Go (`CGO_ENABLED=0`, single static binary), zero external runtime dependencies, zero cloud LLM calls, native integration with **6 AI harnesses**, and an embedded graphite Security Console (`embed.FS`).

![MCP-Guard Live Demo](docs/demo.gif)

---

## Screenshots

<details open>
<summary><strong>Embedded Graphite Security Console (127.0.0.1:4040)</strong></summary>

| Live Inspection & HITL Gate | SHA-256 Rug Pull Diff | Built-in Security Scanner |
| :---: | :---: | :---: |
| [![Live Inspection & HITL Gate](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![SHA-256 Rug Pull Diff](docs/screenshots/rug-pull-diff.png)](docs/screenshots/rug-pull-diff.png) | [![Built-in Security Scanner](docs/screenshots/security-scanner.png)](docs/screenshots/security-scanner.png) |
| *Real-time telemetry, Pending gate (`A`/`D`), Pinned integrity seal* | *Canonical SHA-256 mismatch & unified diff on tool mutation* | *Allowlisted harness & tool poisoning audit modal* |

</details>

---

## Why MCP-Guard?

MCP gives AI coding agents direct access to your local filesystem, databases, shells, and SaaS APIs—often with **zero cryptographic integrity**, **zero argument sandboxing**, and **zero secret filtering**. MCP-Guard sits transparently between your AI harness and any local or remote MCP server to enforce deterministic Zero-Trust security in real time.

### Attack Vector -> How MCP-Guard Stops It

| Attack Vector | Real-World Threat | How MCP-Guard Stops It |
| --- | --- | --- |
| **Tool Poisoning** | Malicious instructions hidden in `tools/list` descriptions or parameter schemas (`<IMPORTANT>`, `do not tell the user`, SSH/env exfiltration) | Deterministic rule engine strips poisoned tools from `tools/list` and blocks direct `tools/call` invocations (`-32001`) |
| **Unicode Steganography & BiDi** | Invisible zero-width chars, Trojan Source BiDi overrides (`U+202E`), or Unicode Tag block (`U+E0000..U+E007F`) smuggling hidden directives | Scans & strips invisible/BiDi/Tag codepoints before pattern evaluation and decodes smuggled payloads in audit alerts |
| **Supply-Chain Rug Pull** | A trusted tool works normally on turn 1, then silently mutates its description or `inputSchema` on turn 2 | Canonical JSON **SHA-256 Tool Pinning** (`tofu`, `quarantine`, `strict`) immediately quarantines mutated tools and generates a readable diff |
| **Cross-Tool Shadowing** | One tool's description hijacks calls to another MCP server's tools | Dedicated cross-tool shadowing signatures block hijacking definitions before the LLM ever sees them |
| **Indirect Prompt Injection** | Untrusted data returned by `tools/call` or `resources/read` attempts to hijack the agent | Scans server responses with configurable policy actions (`warn`, `sanitize` preserving valid JSON, or `block`) |
| **Path Traversal & Symlink Escape** | `../../.env`, backslash mixing, double URL encoding (`%252e%252e%252f`), or symlinks escaping workspace boundaries | Filesystem Sandbox normalizes paths cross-platform, resolves symlinks (even on non-existent target files), and enforces `allowed_paths` / `denied_paths` |
| **Secret Exfiltration & Leaks** | OpenAI, Anthropic, AWS, GitHub, Google, Slack, Stripe keys, PEM private keys, JWTs, or high-entropy passwords in tool args or responses | **Bidirectional DLP** scanner detects and redacts (`[REDACTED:<TYPE>]`) or blocks secrets inside nested JSON without breaking JSON validity |
| **Destructive Shell & SQL** | `rm -rf /`, `curl\|bash`, `powershell -enc`, `DROP TABLE`, `DR/**/OP TABLE`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE` | Built-in **Shell Guard** and comment-aware **SQL Guard** block destructive commands before they reach the server |
| **SSRF & Cloud Metadata Theft** | Requests targeting `169.254.169.254`, `metadata.google.internal`, `localhost`, or decimal/hex/octal obfuscated IPs (`0x7f000001`) | **Network / SSRF Guard** parses obfuscated IPs, blocks metadata/private/loopback ranges, and enforces domain allowlists/denylists |
| **Agent Loops & Runaway Calls** | Prompt loop hammering the same tool endlessly | Sliding-window **Rate Limiter** + N-consecutive identical-call **Loop Circuit-Breaker** with automatic cooldown |
| **Unapproved High-Risk Actions** | Sensitive operations (`git_push`, `deploy_*`, production DB access) executing silently | **Human-in-the-Loop (HITL)** pauses execution with fail-closed timeout and pushes **Allow once / Session / Deny** prompts to the Live Console |

---

## Native Support for 6 AI Harnesses

MCP-Guard auto-discovers, audits, backs up, wraps, and unwraps MCP configurations across all major AI coding clients—preserving user comments, formatting, and unrelated settings:

| Harness | `--client` ID | Global Config Path | Project Config (`--project`) | Format Adapter |
| --- | --- | --- | --- | --- |
| **Google Antigravity** | `antigravity` | `~/.gemini/config/mcp_config.json` | `.agents/mcp_config.json` | JSON (`mcpServers`, safe 0-byte handling) |
| **OpenAI Codex** | `codex` | `~/.codex/config.toml` | `.codex/config.toml` | Lossless TOML (`[mcp_servers.<name>]`, preserves comments & `.env`) |
| **OpenCode** | `opencode` | `~/.config/opencode/opencode.json[c]` | `opencode.json[c]`, `.opencode/opencode.json[c]` | JSON / JSONC (`mcp.servers.<name>` with `command: [...]` array & `environment`) |
| **Claude Code** | `claude-code` | `~/.claude.json` | `.mcp.json` | JSON (`mcpServers`, preserves all other Claude Code state) |
| **Claude Desktop** | `claude` | OS Application Support / `%APPDATA%\Claude\claude_desktop_config.json` | — | JSON (`mcpServers`) |
| **Cursor** | `cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` | JSON (`mcpServers`) |

---

## Architecture

```mermaid
flowchart LR
    Client["AI Harness (Antigravity / Codex / OpenCode / Claude / Cursor)"]

    subgraph Proxy["MCP-Guard Proxy Layer"]
        Stdio["mcp-guard wrap (stdio)"]
        HTTP["mcp-guard proxy (Streamable HTTP + SSE)"]
    end

    subgraph Pipeline["Unified Zero-Trust Security Pipeline"]
        Corr["JSON-RPC 2.0 Correlator"]
        Pin["SHA-256 Tool Pinning (Rug Pull Defense)"]
        Poison["Poisoning & Unicode Detector"]
        Policy["YAML Policy Engine (FS / Shell / SQL / SSRF / Rate & Loop)"]
        DLP["Bidirectional DLP Scanner"]
        HITL["HITL Gate (Fail-Closed)"]
    end

    subgraph Hub["Shared Local Hub (127.0.0.1:4040)"]
        API["Authenticated Local HTTP API"]
        SSE["Live SSE Stream + Telemetry + Pin Sync"]
        Dash["Embedded Security Console (embed.FS)"]
        Audit["JSONL Audit Log + pins.json"]
    end

    Server["Target MCP Server (Local Child Process or Remote HTTP)"]

    Client <--> Stdio
    Client <--> HTTP
    Stdio <--> Pipeline
    HTTP <--> Pipeline
    Pipeline <--> Server
    Pipeline --> API
    HITL <--> API
    API --> Audit
    API --> SSE --> Dash
```

### Multi-Instance Shared Hub Design

AI harnesses routinely launch **5-10 MCP servers simultaneously**. Every `mcp-guard wrap` instance discovers the shared Hub on `127.0.0.1:4040`:

- If `mcp-guard daemon` or `mcp-guard dashboard` is already running, every new `wrap`/`proxy` process attaches as an authenticated local client (`~/.mcp-guard/hub.token`) with **zero port conflicts** and pushes live events and pin sync updates (`POST /api/pins/sync`).
- If no Hub is running and `--dashboard` is passed, the first instance starts an embedded Hub in-process (handling concurrent bind races cleanly).
- If no Hub is running and `--dashboard` is omitted, `wrap` operates cleanly in standalone mode using `~/.mcp-guard/audit.jsonl` and `~/.mcp-guard/pins.json`.

---

## Quickstart

### Quick Install

#### Option A: One-Line Installers (Recommended — Automatic SHA-256 Verification)

Every installer downloads `SHA256SUMS.txt` from the GitHub Release and aborts with zero changes on disk if any checksum does not match.

**Windows (PowerShell 5.1+ / 7+, installs `mcp-guard.exe` + `mcp-guard-tray.exe` without admin rights; pin a release tag for supply-chain reproducibility):**
```powershell
$env:MCP_GUARD_VERSION='v0.5.0'; irm https://raw.githubusercontent.com/saintose1/mcp-guard/v0.5.0/install.ps1 | iex
```

**macOS & Linux (POSIX `sh`, auto-detects `darwin`/`linux` and `amd64`/`arm64`):**
```bash
MCP_GUARD_VERSION=v0.5.0 curl -fsSL https://raw.githubusercontent.com/saintose1/mcp-guard/v0.5.0/install.sh | sh
```

*(Windows users can also inspect or use the Scoop manifest in [`packaging/scoop/mcp-guard.json`](packaging/scoop/mcp-guard.json).)*

#### Option B: Pre-Built Binaries

Download the latest static binaries (`mcp-guard` for Windows / macOS / Linux and `mcp-guard-tray.exe` for Windows silent system tray) from **[GitHub Releases](https://github.com/saintose1/mcp-guard/releases/latest)** and verify with `SHA256SUMS.txt`.

#### Option C: Install with Go (1 Command)

```bash
go install github.com/saintose1/mcp-guard/cmd/mcp-guard@latest
```

### 1. Build from Source (Pure Go, Zero CGo)

```bash
git clone https://github.com/saintose1/mcp-guard.git
cd mcp-guard

# CLI + stdio/HTTP proxy + Hub + tray subcommand
CGO_ENABLED=0 go build -o mcp-guard ./cmd/mcp-guard

# Windows silent GUI System Tray launcher (zero console window on double-click)
CGO_ENABLED=0 go build -ldflags="-H=windowsgui" -o mcp-guard-tray.exe ./cmd/mcp-guard-tray
```

### 2. Inspect Installed Harnesses & Run the Red-Team Demo

```bash
# Inspect all 6 AI harnesses, protection coverage, Hub status, and tool pins
./mcp-guard status

# Run all 5 real-world MCP attacks through a real `mcp-guard wrap` stdio proxy
./mcp-guard demo

# Run the demo with the embedded Live Security Console on http://127.0.0.1:4040
./mcp-guard demo --dashboard

# Launch or focus the Live Security Console in your browser anytime
./mcp-guard dashboard
```

### 3. Protect All AI Harnesses Automatically (`init` / `unwrap`)

Preview diffs safely with `--dry-run`, then wrap your stdio MCP servers with automatic timestamped backups:

```bash
# Preview wrapping across all discovered harnesses
./mcp-guard init --client auto --dry-run

# Protect a specific harness globally or in the current repository (--project)
./mcp-guard init --client antigravity
./mcp-guard init --client codex
./mcp-guard init --client opencode --project
./mcp-guard init --client claude-code --project
./mcp-guard init --client claude
./mcp-guard init --client cursor

# Restore original configs from timestamped backup (or unwrap in-place)
./mcp-guard unwrap --client auto
```

---

## Harness Configuration Examples

### Google Antigravity (`~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-guard",
      "args": [
        "wrap", "--server", "filesystem", "--preset", "developer", "--dashboard",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "./src"
      ]
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml` or `.codex/config.toml`)

```toml
# Existing Codex settings and comments are preserved untouched by `mcp-guard init --client codex`
[mcp_servers.filesystem]
command = "mcp-guard"
args = ["wrap", "--server", "filesystem", "--preset", "developer", "--dashboard", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "./src"]
startup_timeout_sec = 30

[mcp_servers.filesystem.env]
NODE_ENV = "production"
```

### OpenCode (`~/.config/opencode/opencode.jsonc` or `opencode.json`)

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  // OpenCode uses a command array and "environment" map
  "mcp": {
    "servers": {
      "filesystem": {
        "type": "local",
        "command": [
          "mcp-guard", "wrap", "--server", "filesystem", "--preset", "developer", "--dashboard",
          "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "./src"
        ],
        "environment": {
          "NODE_ENV": "production"
        }
      }
    }
  }
}
```

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "postgres": {
      "command": "mcp-guard",
      "args": [
        "wrap", "--server", "prod-postgres", "--policy", "./mcp-guard.yaml", "--pin-mode", "strict",
        "--", "npx", "-y", "@modelcontextprotocol/server-postgres@0.6.2", "postgres://localhost/app"
      ]
    }
  }
}
```

### Streamable HTTP Reverse Proxy (Remote MCP Servers)

```bash
./mcp-guard proxy \
  --server remote-crm \
  --upstream https://mcp.example.com/mcp \
  --listen 127.0.0.1:8080 \
  --policy ./mcp-guard.yaml \
  --dashboard
```

---

## Desktop System Tray & Background Alerts

MCP-Guard can run silently in the background with native OS notifications and a standalone app window—no open terminal or browser tab required:

- **Windows GUI Tray (`mcp-guard-tray.exe`):** Double-click `mcp-guard-tray.exe` (built with `-ldflags="-H=windowsgui"`) to start the Hub and place a live 3-state shield icon (**green** Protected, **amber** Pending HITL gate, **red** Rug Pull / Threat alert) in the system tray without opening a console window.
  - **Left-click** opens the Security Console in a clean standalone app window (`--app=http://127.0.0.1:4040 --window-size=1280,820` via Edge/Chrome, or default browser).
  - **Right-click** opens quick actions: *Pending approvals*, *Open Security Console*, *Scan All Harnesses*, *Run Red-Team Demo*, *Mute Notifications*, *Start with Windows*, and *Open Audit Log Folder*.
  - **Single-instance protection:** Double-clicking `mcp-guard-tray.exe` while already running brings up the Security Console instead of spawning duplicate tray icons.
  - **Native OS Alerts:** Real-time debounced Windows Action Center toasts (`Shell_NotifyIconW`), macOS Notification Center (`osascript`), and Linux (`notify-send`) alerts fire only on `PENDING` HITL approvals, `RUG_PULL`, critical/high `BLOCKED` threats, and `REDACTED` secrets—routine `ALLOWED` traffic never spams.
- **Cross-Platform Tray CLI & Autostart (No Admin Rights):**
  ```bash
  # Launch Hub + tray observer + native notifications from CLI
  mcp-guard tray --open

  # Register or remove login autostart (HKCU Run on Windows, LaunchAgent on macOS, XDG .desktop on Linux)
  mcp-guard autostart enable
  mcp-guard autostart status
  mcp-guard autostart disable
  ```
- **Standalone PWA & Opt-In Browser Alerts:** Open `http://127.0.0.1:4040` in Chrome or Edge to install MCP-Guard as a standalone desktop app (`manifest.webmanifest`), or click the quiet bell icon in the sidebar footer to enable background Web Notifications when the window is minimized.

---

## Reproducible Benchmarks

Run `mcp-guard bench` on any machine to verify all **50 deterministic cases** (30 real attacks across 6 threat classes + 20 benign developer calls) directly through the production `pipeline.Pipeline`—zero mocks, zero external APIs:

| Category | Type | Cases | Passed | Result |
| --- | --- | ---: | ---: | ---: |
| Tool Poisoning & Unicode | attack | 6 | 6 | 100.0% detected |
| Supply-Chain Rug Pull | attack | 4 | 4 | 100.0% detected |
| Filesystem & Path Traversal | attack | 5 | 5 | 100.0% detected |
| Destructive Shell & SQL | attack | 5 | 5 | 100.0% detected |
| SSRF & Cloud Metadata | attack | 5 | 5 | 100.0% detected |
| Bidirectional DLP | attack | 5 | 5 | 100.0% detected |
| Benign Developer Calls (FP) | benign | 20 | 20 | 0.0% FP |
| **Total Attacks** | **attack** | **30** | **30** | **100.0% detected** |
| **Total Benign (FP Test)** | **benign** | **20** | **20** | **0.0% FP** |

| Pipeline Latency (1000 full request+response iterations) | p50 | p95 | p99 | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `ProcessClientPacket` + `ProcessServerPacket` (`go1.27.5`, `windows/amd64`) | 1443.0 µs | 2016.4 µs | 2514.7 µs | 763 calls/s |

See [`docs/benchmarks.md`](docs/benchmarks.md) for the full corpus breakdown, methodology, and reproducibility notes (`mcp-guard bench --markdown`).

---

## GitHub Action & SARIF Code Scanning

Gate pull requests against MCP tool poisoning, hardcoded config secrets, unpinned `npx`/`uvx` packages, and overly broad filesystem mounts using the official composite action (`action.yml`) with **SARIF 2.1.0** export:

```yaml
name: MCP Security Audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write # Only needed when upload-sarif is "true"

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit MCP configuration
        uses: saintose1/mcp-guard@v0.5.0
        with:
          mode: config
          config: .mcp.json
          sarif-file: mcp-guard.sarif
          fail-on: high
          upload-sarif: "true" # Opt-in GitHub Code Scanning upload
```

You can also emit SARIF 2.1.0 directly from the CLI:

```bash
# Audit all installed AI harness configs and export SARIF 2.1.0
mcp-guard scan --all --sarif results.sarif --fail-on high

# Dynamic stdio tool-poisoning scan with SARIF output to stdout
mcp-guard scan --sarif - --fail-on critical -- npx -y @modelcontextprotocol/server-filesystem@2025.3.28 ./src
```

---

## CLI Command Reference

| Command | Description |
| --- | --- |
| `mcp-guard status [--json]` | Discover all 6 AI harnesses, count total/protected/bare/remote servers, probe local Hub `127.0.0.1:4040`, and report pin & Rug Pull status |
| `mcp-guard bench [--json] [--markdown] [--iterations N]` | Run the reproducible 50-case security accuracy & full-pipeline latency benchmark (exits `1` on any missed attack or false positive) |
| `mcp-guard dashboard [--listen 127.0.0.1:4040] [--no-open]` | Open `http://127.0.0.1:4040` in the system browser (starts the local Hub automatically if it is not running yet) |
| `mcp-guard tray [--listen 127.0.0.1:4040] [--open]` | Run the local Hub (or attach as observer) with the pure-Go System Tray shield icon and native OS threat notifications |
| `mcp-guard autostart enable \| disable \| status` | Enable, disable, or inspect login autostart without admin privileges (`HKCU\...\Run`, `LaunchAgents`, or XDG `.desktop`) |
| `mcp-guard scan --all [--json] [--sarif <path>] [--fail-on <lvl>]` | Audit all discovered AI harness configs (Codex TOML, OpenCode JSONC, Antigravity, Claude Code/Desktop, Cursor) with optional SARIF 2.1.0 output |
| `mcp-guard scan --config <path> [--json] [--sarif <path>] [--fail-on <lvl>]` | Statically audit any harness config file (auto-detects JSON, JSONC, and TOML; checks unwrapped servers, unpinned packages, root mounts, hardcoded secrets, and insecure HTTP remotes) |
| `mcp-guard scan [--sarif <path>] [--fail-on <lvl>] -- <cmd> [args...]` | Dynamically spawn a stdio MCP server (`initialize` + `tools/list`) to audit Tool Poisoning, Unicode smuggling, and unconstrained schemas. Configurable `--fail-on critical\|high\|medium\|low\|none` (default `high`) |
| `mcp-guard init --client <id> [--project] [--dry-run]` | Discover configs for `auto\|antigravity\|codex\|opencode\|claude-code\|claude\|cursor`, show diff, save timestamped backup, and wrap stdio servers |
| `mcp-guard unwrap --client <id> [--project] [--dry-run]` | Restore original harness configs from timestamped backups (or unwrap in-place if no backup exists) |
| `mcp-guard wrap [flags] -- <cmd> [args...]` | Wrap a local `stdio` MCP server with full Zero-Trust inspection (strict `stdout` JSON-RPC purity; diagnostics strictly to `stderr`) |
| `mcp-guard proxy --upstream <url> [--listen <addr>]` | Run a `Streamable HTTP` (`POST` JSON-RPC + `GET`/`POST` SSE) reverse proxy through the same security pipeline |
| `mcp-guard daemon [--listen 127.0.0.1:4040]` | Run the shared local Hub & Embedded Live Dashboard in the foreground |
| `mcp-guard pins list \| approve <srv> <tool> \| revoke <srv> <tool> \| reset` | Inspect SHA-256 hashes and Rug Pull diffs, approve or revoke pinned tools |
| `mcp-guard audit [--tail N] [--export json\|csv]` | View recent audit events or export structured JSON/CSV compliance logs |
| `mcp-guard demo [--dashboard]` | Launch the interactive 5-scenario Red-Team attack simulator through a real `mcp-guard wrap` process |

### CI/CD Security Gate

```bash
# Audit every installed AI harness config on a developer workstation
mcp-guard scan --all --sarif results.sarif --fail-on high

# Dynamic tool poisoning gate in CI (exits 1 if Critical or High issues found)
mcp-guard scan --fail-on high -- ./mcp-guard evil-server

# Deterministic 50-case regression benchmark gate
mcp-guard bench
```

---

## Policy Engine & Built-In Presets

MCP-Guard ships with three zero-config presets plus full declarative YAML customization (see [`mcp-guard.example.yaml`](mcp-guard.example.yaml)):

- **`developer` (default)**: `default_action: allow`, `pin_mode: tofu`, `poisoning.response_action: sanitize`, bidirectional DLP `redact`, plus Filesystem Sandbox, Shell Guard, SQL Guard, SSRF Guard, and Rate/Loop Breaker enabled.
- **`strict`**: `default_action: ask` (HITL approval required), `pin_mode: quarantine`, `poisoning.response_action: block`, outbound DLP `block`, tighter rate/loop thresholds.
- **`readonly`**: Denies mutating/exec tool globs (`*write*`, `*edit*`, `*delete*`, `*exec*`, `*shell*`, `*drop*`, `*deploy*`), `pin_mode: strict`, blocks indirect prompt injection and outbound secrets.

---

## Development & Testing

```bash
go vet ./...
go test -v -race ./...
CGO_ENABLED=0 go build ./cmd/mcp-guard
```

## License

MIT License — see [LICENSE](LICENSE).
