# pii_scan (Ruby client)

A zero-dependency Ruby client and CLI for [pii-scan](../../README.md). It finds credit cards, IBANs, Israeli IDs, US SSNs, emails, phones and IPv4 addresses in text and files. Results are **always masked**, so raw values never come back over the wire.

It uses only the standard library (`net/http`, `json`) and needs Ruby 3.1 or later.

## Install

```bash
gem install specific_install && gem specific_install https://github.com/S3Stellar/pii-scan.git -d clients/ruby
# or, in a Gemfile:
gem "pii_scan", git: "https://github.com/S3Stellar/pii-scan.git", glob: "clients/ruby/*.gemspec"
```

Start a server with `pii-scan serve` or `docker run -p 8080:8080 pii-scan`.

## Library

```ruby
require "pii_scan"

client = PiiScan::Client.new(base_url: "http://localhost:8080") # default: $PII_SCAN_URL
result = client.scan("card 4111 1111 1111 1111, mail dana@example.com",
                     types: %w[credit_card email], min_confidence: "high")

result.any?                # => true
result.high_risk?          # => true  (card / IBAN / SSN, or any high-confidence finding)
result.count(:email)       # => 1
result.findings.first      # => #<struct PiiScan::Finding type="credit_card", line=1, col=6, masked="**** **** **** 1111", ...>

client.scan_file("export.csv")       # streams the file; nothing is loaded into memory
client.scan_io(io)                   # any IO / StringIO
client.healthy?                      # GET /healthz
```

**Errors:** `PiiScan::HTTPError` (`#status`, `#body`), `PiiScan::TooLarge` (413), `PiiScan::ConnectionError`. All inherit from `PiiScan::Error`.

**Retries:** connection errors and 5xx responses are retried with exponential backoff (`retries: 2` by default). 4xx responses are never retried, and neither is a body streamed from a non-rewindable IO such as `$stdin`.

## CLI

```bash
pii-scan-rb export.csv logs/app.log           # file:line:col  type  confidence  masked
git show HEAD:config/seed.sql | pii-scan-rb -  # stdin
pii-scan-rb --types credit_card,iban --json --fail data/*.csv
```

`--fail` exits with status 1 when anything is found, which makes it usable as a CI gate. Status 2 means a usage error or that the server can't be reached.

## Examples

- [`examples/pre-commit`](examples/pre-commit) is a git hook that blocks commits whose **staged** content contains personal data.
- [`examples/log_scrubber.rb`](examples/log_scrubber.rb) is a `Logger` formatter (works with Rails) that replaces findings with their masked form before log lines leave the host. If the scanner is down it fails closed and withholds the line.

## Development

```bash
bundle install && bundle exec rake    # unit tests run against an in-process fake server
PII_SCAN_URL=http://localhost:8080 bundle exec rake   # also runs the integration tests against a real server
```
