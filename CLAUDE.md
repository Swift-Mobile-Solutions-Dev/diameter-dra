# CLAUDE.md — Repository Engineering Rules

## Overview
`diameter-dra` is an open-source (Apache 2.0) carrier-grade **S6a/S6d Diameter Routing Agent** (RFC 6733 + 3GPP TS 29.272) written in Go, importing [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for configuration, Web GUI, and observability.

## Language & Build Standards
- **Go version:** Go 1.23+.
- **Module path:** `github.com/Swift-Mobile-Solutions-Dev/diameter-dra`
- **Required checks before opening or updating any PR:**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
- Keep packages clean, idiomatic, and modular (`cmd/`, `internal/`, `pkg/`).
- Keep individual source files concise and focused (target **under ~500 lines** per file; split cohesive helpers when a file grows beyond that).
- Prefer standard library (`log/slog`, `net/netip`, `crypto/tls`, `sync`, `context`) and minimal, well-maintained dependencies.

## Concurrency & Protocol Hygiene
- All shared state (peer state machines, pending transaction tables, Hop-by-Hop ID maps, hot-reloaded configs) must be race-free under `go test -race`.
- Use `atomic.Pointer` for lock-free config snapshots on the hot path.
- Preserve End-to-End IDs and sponsor `Origin-Realm`/`Origin-Host` toward the IPX; rewrite Hop-by-Hop IDs cleanly with bounded transaction TTLs.
- Fail closed on unknown peers and return `DIAMETER_UNABLE_TO_DELIVER` (3002) when backend HSS routes are unavailable.

## Open-Source Hygiene
- This repository is **100% public under Apache 2.0**.
- Never commit private IPs, customer/operator names, credentials, internal URLs, or proprietary schemas. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and test IMSIs (`00101...`, `99999...`) in examples and tests.

## Workflow & Merge Rules
- **NEVER edit `.github/workflows/*`** unless an issue explicitly instructs you to do so.
- Open all pull requests against `main`.
- If a PR is closed, stop immediately — do not reopen or create a duplicate PR.
