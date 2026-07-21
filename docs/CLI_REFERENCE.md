# CLI Reference

## Installation

```bash
pip install s3-sentinel
# or for development
pip install -e ".[dev]"
```

---

## Global Options

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--profile` | `-p` | `default` | AWS CLI profile to use |
| `--region` | `-r` | all regions | AWS region (scans all if omitted) |
| `--verbose` | `-v` | `False` | Enable verbose/debug output |
| `--quiet` | `-q` | `False` | Suppress non-essential output |

---

## Commands

### `s3-sentinel scan` (Full Scan)

Runs complete pipeline: discover buckets → scan → score → report.

```bash
s3-sentinel scan \
  --profile prod \
  --output ./reports \
  --format json,csv,html \
  --bucket my-bucket
```

| Option | Default | Description |
|--------|---------|-------------|
| `--output` / `-o` | `./reports` | Output directory for reports |
| `--format` / `-f` | `json` | Report formats (comma-separated: json,csv,html) |
| `--bucket` / `-b` | `None` | Scan a specific bucket (all if omitted) |
| `--min-severity` | `low` | Minimum severity to report (info/low/medium/high/critical) |
| `--exclude-buckets` | `None` | Comma-separated bucket names to skip |
| `--max-objects` | `1000` | Max objects to inspect per bucket |

---

### `s3-sentinel check` (Single Bucket Quick Check)

Quick security assessment for a specific bucket.

```bash
s3-sentinel check \
  --profile prod \
  --bucket my-sensitive-bucket \
  --verbose
```

| Option | Default | Description |
|--------|---------|-------------|
| `--bucket` / `-b` | Required | Bucket name to check |
| `--verbose` | `False` | Show all policy and ACL details |

---

### `s3-sentinel report` (Generate Report from Existing Data)

Generate reports from a previously saved scan JSON.

```bash
s3-sentinel report \
  --input ./reports/scan_2026-07-21.json \
  --format html \
  --output ./reports
```

| Option | Default | Description |
|--------|---------|-------------|
| `--input` / `-i` | Required | Path to scan results JSON |
| `--output` / `-o` | `./reports` | Output directory |
| `--format` / `-f` | `json` | Report formats (json,csv,html) |

---

### `s3-sentinel version`

Display version information.

```bash
s3-sentinel version
```

---

## Usage Examples

### Quick security check on all buckets
```bash
s3-sentinel scan -p production -f json,html -o ./security-reports
```

### Scan a single bucket with full detail
```bash
s3-sentinel check -p production -b customer-data-bucket --verbose
```

### Scan and export CSV for compliance team
```bash
s3-sentinel scan -p production -f csv -o ./compliance
```

### Only report critical findings (CI/CD gate)
```bash
s3-sentinel scan -p ci -f json --min-severity critical
# Exit code 1 if critical findings exist
```

### Exclude known-public buckets (e.g., static assets)
```bash
s3-sentinel scan --exclude-buckets website-assets,public-docs -f json
```

### Re-generate HTML report from existing scan data
```bash
s3-sentinel report -i ./reports/scan_latest.json -f html -o ./reports
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success, no findings above threshold |
| 1 | Findings detected above minimum severity |
| 2 | Configuration error |
| 3 | AWS credential/access error |
| 4 | Runtime error |

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `AWS_PROFILE` | Default AWS profile (overridden by `--profile`) |
| `AWS_DEFAULT_REGION` | Default region (overridden by `--region`) |
| `AWS_ACCESS_KEY_ID` | AWS access key (alternative to profile) |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key |
| `S3_SENTINEL_LOG_LEVEL` | Logging level (DEBUG, INFO, WARNING, ERROR) |
| `S3_SENTINEL_OUTPUT_DIR` | Default output directory for reports |
| `S3_SENTINEL_MAX_OBJECTS_PER_BUCKET` | Max objects to inspect per bucket |
| `S3_SENTINEL_ROLE_ARN` | Cross-account role to assume for scanning |
| `S3_SENTINEL_NO_COLOR` | Disable colored output (set to any value) |
