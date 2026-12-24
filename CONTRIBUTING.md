# Contributing to MCP-Guard

Thank you for helping strengthen Model Context Protocol security. Contributions of bug fixes, new AI harness adapters, detection rules, and tests are welcome.

## Development Prerequisites

- **Go 1.22+**
- **Pure Go invariant (`CGO_ENABLED=0`)**: Production binaries MUST compile cleanly with `CGO_ENABLED=0` across Windows, macOS, and Linux. Do not introduce CGo dependencies.
- **Zero external runtime telemetry or cloud LLM dependencies**: All detection rules and UI assets (`embed.FS`) must run 100% locally.

## Running Tests & Builds

```bash
# Static analysis
go vet ./...

# Full unit + E2E test suite with race detector
go test -v -count=1 -race ./...

# Build CLI binary (pure Go)
CGO_ENABLED=0 go build -o mcp-guard ./cmd/mcp-guard

# Build Windows silent GUI tray launcher (pure Go)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui" -o mcp-guard-tray.exe ./cmd/mcp-guard-tray

# Run the built-in 5-attack Red-Team smoke test
./mcp-guard demo
```

## Adding a New AI Harness Adapter

AI client configuration discovery, wrapping, and unwrapping live in [`internal/clientcfg/`](internal/clientcfg/):

1. Check whether the harness uses an existing format adapter (`json_mcpservers`, `toml_codex`, or `jsonc_opencode`) or requires a new implementation of the `Adapter` interface in `internal/clientcfg/types.go`.
2. Register the harness constant and its global/project config paths in `allHarnessSpecs()` and `normalizeClientID()` inside [`internal/clientcfg/manager.go`](internal/clientcfg/manager.go).
3. Ensure `Inspect`, `Wrap`, and `UnwrapInPlace`:
   - Handle 0-byte / empty config files without errors.
   - Preserve user comments, formatting, and all unrelated keys.
   - Are idempotent on repeated `Wrap` calls and create timestamped backups before modifying disk files.
4. Add unit tests covering inspect, wrap, idempotency, backup restore, and in-place unwrap in [`internal/clientcfg/manager_test.go`](internal/clientcfg/manager_test.go) and static audit coverage in [`internal/scanner/scanner_test.go`](internal/scanner/scanner_test.go).

## Adding a DLP Pattern or Security Guard Rule

- **DLP secrets**: Add high-precision regex rules in [`internal/security/dlp/scanner.go`](internal/security/dlp/scanner.go) (ordered from most specific to generic) and test both detection and JSON-safe structural redaction in [`internal/security/dlp/dlp_test.go`](internal/security/dlp/dlp_test.go). Never commit real credentials in tests—construct synthetic strings cleanly.
- **Poisoning / Indirect Prompt Injection**: Add deterministic patterns in [`internal/security/poisoning/detector.go`](internal/security/poisoning/detector.go) and include both positive detection and benign no-false-positive tests in [`internal/security/poisoning/poisoning_test.go`](internal/security/poisoning/poisoning_test.go).
- **Policy Guards (Filesystem, Shell, SQL, SSRF)**: Update [`internal/security/policy/guards.go`](internal/security/policy/guards.go) and add bypass/regression vectors in [`internal/security/policy/policy_test.go`](internal/security/policy/policy_test.go).

## Pull Request Guidelines

- Keep PRs focused on a single feature or bug fix.
- Verify `go vet ./...`, `go test -count=1 -race ./...`, and `CGO_ENABLED=0 go build` pass locally before opening a PR.
- Security vulnerabilities should be reported privately via [SECURITY.md](SECURITY.md), never in public issues or PRs.
