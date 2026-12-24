## Summary

<!-- Briefly explain what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / AI harness adapter
- [ ] Security rule / detection improvement
- [ ] UI / Dashboard improvement
- [ ] Documentation / CI

## Verification Checklist

- [ ] `go vet ./...` passes with zero warnings
- [ ] `go test -count=1 -race ./...` passes 100%
- [ ] `CGO_ENABLED=0 go build ./cmd/mcp-guard` and `./cmd/mcp-guard-tray` build cleanly (pure Go, no CGo)
- [ ] Unit/E2E tests added or updated for the change
- [ ] No real secrets or sensitive local config files included
