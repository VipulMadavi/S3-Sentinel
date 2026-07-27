# S3 Sentinel

**AWS S3 Bucket Exposure Scanner** — detect misconfigurations, score risk, export reports.

![Python](https://img.shields.io/badge/Python-3.12-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Alpha-orange)

## What It Does

S3 Sentinel scans your AWS S3 buckets for security issues:

- **Public access detection** — buckets and objects exposed to the internet
- **Bucket policy analysis** — overly permissive policies
- **ACL inspection** — legacy ACLs granting unintended access
- **Encryption checks** — unencrypted data at rest
- **Versioning status** — protection against accidental deletion
- **Logging audit** — whether access logging is enabled
- **Lifecycle rules** — missing data retention policies
- **Data sensitivity** — heuristic classification of exposed content
- **Risk scoring** — weighted 0–100 score with severity bands

## Quick Start

```bash
# Install
pip install -e ".[dev]"

# Configure
cp .env.example .env
# Edit .env with your AWS credentials

# Run
s3-sentinel scan
s3-sentinel scan --bucket my-bucket --format html
s3-sentinel check --bucket my-bucket
```

## Docker

```bash
docker build -t s3-sentinel .
docker run --env-file .env s3-sentinel scan
docker run --env-file .env s3-sentinel scan --bucket my-bucket --format json
```

## Reports

Export findings as JSON, CSV, or HTML:

```bash
s3-sentinel scan --format json --output ./reports
s3-sentinel scan --format csv --output ./reports
s3-sentinel scan --format html --output ./reports
```

## Development

```bash
# Tests
pytest
pytest --cov=s3_sentinel

# Lint
ruff check src/ tests/ --fix
ruff format src/ tests/

# Type check
mypy src/
```

## Test Infrastructure

Terraform configs in `terraform/` create intentionally misconfigured buckets for scanner validation:

```bash
cd terraform && terraform init && terraform apply
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — system design and patterns
- [Walkthrough](docs/WALKTHROUGH.md) — setup and usage guide

## Tech Stack

Python 3.12 · Boto3 · Typer · Rich · Pydantic · Pandas · Pytest · Docker · Terraform · GitHub Actions

## License

MIT
