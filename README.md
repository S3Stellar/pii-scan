# pii-scan

[![CI](https://github.com/S3Stellar/pii-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/S3Stellar/pii-scan/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/S3Stellar/pii-scan.svg)](https://pkg.go.dev/github.com/S3Stellar/pii-scan) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Fast, dependency-free personal-data (PII) scanner written in Go. Use it as a **CLI** in CI pipelines, as an **HTTP service**, or as an **MCP server** so AI agents (Claude, Cursor and others) can call it as a tool.

```text
$ pii-scan scan testdata/sample
testdata/sample/customers.csv:2:13   email        high    d********@example.com
testdata/sample/customers.csv:2:35   credit_card  high    **** **** **** 1111
testdata/sample/customers.csv:2:55   iban         high    *******************9999
testdata/sample/customers.csv:2:92   israeli_id   high    *****6782
testdata/sample/server.log:3:39      us_ssn       high    ***-**-6789
scanned 2 files (0 skipped), 11 findings [credit_card=2 email=3 iban=2 ipv4=1 israeli_id=1 phone=1 us_ssn=1]
```

## Why regex + validator

A regex alone flags order numbers, timestamps and build IDs. Every detector here pairs a cheap pattern that **proposes** candidates with a validator that **confirms** them:

| Type | Validation |
|---|---|
| `credit_card` | Luhn (mod-10), issuer prefix and length per network (Visa, Mastercard, Amex, Discover, JCB, Diners), consistent separators |
| `iban` | Country-specific length and ISO 13616 mod-97 = 1, computed incrementally (no big integers) |
| `israeli_id` | Teudat Zehut check digit (1/2 weights, digit sums) |
| `us_ssn` | Rejects numbers the SSA never issues (000, 666, 9xx areas, 00 groups, 0000 serials) |
| `ipv4` | Four octets 0-255, no leading zeros |
| `email`, `phone` | Pattern match; phones are upgraded to high confidence only near a keyword |

Other design points:

- **Precedence, no double counting.** Detectors run strongest-checksum first and claim their span, so a Luhn-valid card is never also reported as a phone number or ID.
- **Context-aware confidence.** Weakly validated types (9-digit IDs, phones, SSNs) start as `medium` and become `high` when a keyword such as "teudat zehut", "ת.ז", "ssn" or "mobile" appears nearby. Use `-min-confidence high` to cut noise.
- **Masked by default.** Raw values never leave the process. The `Value` field is excluded from JSON and only masked forms are printed.
- **Streaming and concurrency.** Files are read line by line with `bufio.Scanner` through a bounded worker pool (`GOMAXPROCS` workers by default). Binary files (NUL in the first 8 KB), oversized files and hidden directories such as `.git` are skipped. Context cancellation stops the walk and the workers cleanly, and output is sorted for deterministic diffs.

## Usage

```bash
go install github.com/S3Stellar/pii-scan/cmd/pii-scan@latest

pii-scan scan ./data                              # text report
pii-scan scan -format json -fail ./repo           # JSON, exit 1 if anything is found (CI gate)
pii-scan scan -types card,iban -min-confidence high ./exports
cat dump.sql | pii-scan scan -                    # stdin
```

### HTTP API

```bash
pii-scan serve -addr :8080
curl -s localhost:8080/v1/scan -H 'Content-Type: application/json' \
  -d '{"text":"card 4111 1111 1111 1111","types":["credit_card"]}'
curl -s --data-binary @big.log localhost:8080/v1/scan   # raw bodies are streamed
```

- `POST /v1/scan` takes JSON (`text`, optional `types`, `min_confidence`) or a raw text body. Bodies are capped at 10 MB, and larger ones get `413`.
- `GET /healthz` is the liveness probe.
- `GET /metrics` exposes Prometheus counters: requests, errors, bytes scanned, findings by type and scan time.
- The server uses read/write timeouts and shuts down gracefully on SIGINT/SIGTERM.

### MCP server (for AI agents)

```bash
pii-scan mcp -root /path/the/agent/may/read
```

The server speaks newline-delimited JSON-RPC 2.0 over stdio (MCP `2025-06-18`): `initialize`, `ping`, `tools/list` and `tools/call`. It exposes two tools:

- `scan_text {text, types?}` scans text the agent already has.
- `scan_path {path}` scans a file or directory **inside `-root` only**. Path traversal is neutralised by cleaning the path against the root, and results use root-relative paths so the host layout is never disclosed. The tool is disabled when `-root` is not set.

Example Claude Code configuration:

```json
{ "mcpServers": { "pii-scan": { "command": "pii-scan", "args": ["mcp", "-root", "/data/exports"] } } }
```

### Docker

```bash
docker build -t pii-scan .
docker run -p 8080:8080 pii-scan                 # HTTP API
docker run -i pii-scan scan - < file.txt          # CLI
```

The image uses a multi-stage build onto distroless `static:nonroot`: a static binary, no shell, running as a non-root user.

## Clients

- **Ruby:** [`clients/ruby`](clients/ruby) is a zero-dependency gem (`pii_scan`) with a `pii-scan-rb` CLI, retries with backoff, streaming file uploads, a git pre-commit hook example and a log-scrubbing `Logger` formatter for Rails.

## Development

```bash
go test ./...                                     # unit, HTTP and MCP protocol tests
go test -race ./...                               # needs cgo (CI runs it on Linux)
go test ./internal/detect -run '^$' -fuzz FuzzScan -fuzztime 30s
go test ./internal/detect -run '^$' -bench . -benchmem
```

CI on GitHub Actions runs gofmt, `go vet` and tests (with the race detector on Linux, plus Windows). It also runs a 20-second fuzz smoke test, builds the binary, self-scans the sample data, then builds the Docker image and smoke-tests the HTTP API.

Layout: `internal/detect` (validators, detectors, masking), `internal/scan` (streaming and worker pool), `internal/server` (HTTP), `internal/mcp` (MCP over stdio), `cmd/pii-scan` (CLI).

Only the Go standard library is used.

## License

MIT
