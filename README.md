# trivy-ignore-validator

Validate that every entry in a `.trivyignore` file has no fixed version available. If a fix exists, the ignore is **invalid** — it should be patched instead.

## What it does

- Parses a `.trivyignore` file (supports CVE IDs, vendor IDs, comments, inline comments)
- Queries the [OSV.dev API](https://osv.dev) for each vulnerability ID in parallel
- Reports which ignores are **invalid** because a fixed version exists
- Reports which ignores are **valid** because no fix is known

## Installation

### Download a binary

Pre-built binaries for Linux, macOS, and Windows (amd64 + arm64) are available on the [Releases](https://github.com/zamedic/trivy-ignore-validator/releases) page.

```bash
# Linux amd64
curl -LO https://github.com/zamedic/trivy-ignore-validator/releases/latest/download/validate_linux_amd64.tar.gz
tar -xzf validate_linux_amd64.tar.gz
./validate --file .trivyignore

# macOS arm64
curl -LO https://github.com/zamedic/trivy-ignore-validator/releases/latest/download/validate_darwin_arm64.tar.gz
tar -xzf validate_darwin_arm64.tar.gz
./validate --file .trivyignore

# Windows
curl -LO https://github.com/zamedic/trivy-ignore-validator/releases/latest/download/validate_windows_amd64.zip
unzip validate_windows_amd64.zip
.\validate.exe --file .trivyignore
```

### Build from source

```bash
git clone https://github.com/zamedic/trivy-ignore-validator.git
cd trivy-ignore-validator
go build -o validate ./cmd/validate
```

### Install via goreleaser

```bash
brew install goreleaser
goreleaser install
```

## Usage

```bash
# Basic usage
./validate --file .trivyignore

# JSON output (good for CI)
./validate --file .trivyignore --json

# More parallel workers
./validate --file .trivyignore --workers 20

# Azure Pipelines markdown summary
./validate --file .trivyignore --azure-devops
```

### CLI options

| Option | Description |
|---|---|
| `--file`, `-f` | Path to the `.trivyignore` file (required) |
| `--json` | Output results as JSON instead of text |
| `--workers` | Number of parallel OSV API requests (default: 10) |
| `--azure-devops` | Append Azure Pipelines Markdown summary to output |

### Exit codes

- `0` — All ignores are valid (no fixes available)
- `1` — One or more ignores are invalid (a fix exists)
- `2` — File not found or other error

## How it works

The OSV.dev vulnerability database ([osv.dev](https://osv.dev)) provides a free API at `https://api.osv.dev/v1/vulns/<id>`.

For each vulnerability ID in your `.trivyignore`:

1. The tool queries `GET https://api.osv.dev/v1/vulns/<id>`
2. It checks `affected[].ranges[].events[].fixed` in the response
3. If a `fixed` version is recorded → the ignore is **invalid** (flag it)
4. If the ID is not found (404) → treat as **unknown**, assume valid
5. If found but no `fixed` field → **valid** (no fix known)

OSV rate-limits are generous. The tool uses goroutines to parallelize requests.

## Azure Pipelines Example

```yaml
- task: Bash@3
  displayName: 'Validate trivyignore'
  inputs:
    script: |
      ./validate --file .trivyignore --json --azure-devops
  continueOnError: true  # Don't fail the build; validation warnings are informational
```

Use `continueOnError: false` if you want invalid ignores to break the build.

## `.trivyignore` format

The tool handles standard trivyignore formats:

```
# Comment
CVE-2021-44228
GHSA-abcd-1234-efgh
CVE-2022-0001  # inline comment
```

## Limitations

- **Unknown IDs** — If OSV has no record for an ID (vendor-specific or very new), the tool treats it as valid. You may want to audit these manually.
- **Ecosystem scope** — OSV covers many ecosystems but not all. If OSV doesn't track a given vulnerability, it won't be flagged.
- **Fixed version accuracy** — The `fixed` version comes from OSV's parsed advisory data. Verify critical fixes independently.
- **Rate limiting** — OSV's API is generous but not unlimited. The default 10 parallel workers is conservative; reduce if you see 429 errors.

## File structure

```
trivy-ignore-validator/
├── cmd/validate/main.go      # CLI entry point
├── internal/
│   ├── trivyignore/parser.go # Parser for .trivyignore files
│   ├── osv/client.go         # OSV.dev API client
│   └── output/
│       ├── text.go           # Human-readable output
│       ├── json.go           # JSON output
│       └── azure.go          # Azure Pipelines Markdown summary
├── go.mod
├── .goreleaser.yaml
└── README.md
```
