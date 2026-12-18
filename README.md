# SessionGate Blast-Radius Linter

[![CI](https://github.com/Lunmii/sessiongate-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/Lunmii/sessiongate-lint/actions/workflows/ci.yml)

Static security & worst-case spend analyzer for **GitHub Actions workflows** and **SessionGate IAM templates** — zero dependencies, zero AWS credentials required.

> **Why scan before merge?** Real AWS IAM testing in `eu-north-1` shows that once an active STS session warms S3's authorization cache, inline `PutRolePolicy` denies can take up to **`~239s`** to cut off in-flight access. Catching standing keys, wildcards, and oversized policies in Pull Requests eliminates that blast radius before any workflow touches AWS.

Catches before merge:
- **Standing AWS Keys in Workflows:** Flags `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` usage and unguarded `pull_request_target` + AI agent steps.
- **AWS STS 2,048-Byte Session Policy Overflow:** Computes exact worst-case rendered JSON bytes from parameter `max_length` bounds before STS rejects tokens at runtime.
- **IAM Wildcards & Unbounded Actions:** Blocks `Action: "*"` / `s3:*`, `Resource: "*"`, unanchored regexes (`^...$`), and TTLs outside `1..3600s`.
- **Detection-Window Dollar Exposure:** Estimates worst-case API call volume and dollar exposure inside your kill-switch + IAM propagation window.

## Quick Start (GitHub Action)

Add to any repository (`.github/workflows/sessiongate-lint.yml`):

```yaml
name: SessionGate Blast-Radius Linter

on:
  pull_request:

permissions:
  contents: read

jobs:
  blast-radius-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Lunmii/sessiongate-lint@v0.1.0
        with:
          workflows-dir: "./.github/workflows"
          policies-dir: "./policies" # optional if your repo has no SessionGate templates yet
          detection-window: "30"
          fail-on-high: "true"
```

## CLI Usage

```bash
go install github.com/Lunmii/sessiongate-lint/cmd/sessiongate-lint@latest
sessiongate-lint -dir ./examples/policies -workflows-dir ./.github/workflows -format markdown
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
