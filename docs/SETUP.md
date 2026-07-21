# Setup Guide

## Prerequisites

- Python 3.12+
- AWS CLI configured with credentials
- pip or uv package manager

---

## Installation

### From Source (Development)

```bash
# Clone the repository
git clone https://github.com/yourusername/s3-sentinel.git
cd s3-sentinel

# Create virtual environment
python -m venv .venv

# Activate (Windows)
.venv\Scripts\activate

# Activate (Linux/macOS)
source .venv/bin/activate

# Install in editable mode with dev dependencies
pip install -e ".[dev]"
```

### Using uv (Recommended)

```bash
# Install uv if not present
pip install uv

# Create environment and install
uv venv
uv pip install -e ".[dev]"
```

---

## AWS Credentials Setup

### Option 1: AWS CLI Profile (Recommended)

```bash
# Configure a named profile
aws configure --profile s3-scanner

# Use with the tool
s3-sentinel scan --profile s3-scanner
```

### Option 2: Environment Variables

```bash
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_DEFAULT_REGION=us-east-1
```

### Option 3: IAM Role (EC2/Lambda/ECS)

If running on AWS infrastructure, attach the scanner IAM role to the compute resource. No credentials needed in code.

### Option 4: SSO

```bash
aws sso login --profile sso-scanner
s3-sentinel scan --profile sso-scanner
```

---

## Required AWS Permissions

Create a policy with the minimum permissions documented in `docs/IAM_PERMISSIONS.md` and attach it to the scanning identity.

Quick setup:

```bash
# Create the scanner policy
aws iam create-policy \
  --policy-name S3SentinelScannerPolicy \
  --policy-document file://docs/scanner-policy.json

# Attach to scanning user/role
aws iam attach-user-policy \
  --user-name s3-sentinel-scanner \
  --policy-arn arn:aws:iam::ACCOUNT_ID:policy/S3SentinelScannerPolicy
```

---

## Configuration

### Environment Variables

Copy the template and edit:

```bash
cp .env.example .env
# Edit .env with your values
```

### Scanner Configuration

All tunable parameters are in `config/settings.toml`:

- **Scoring weights** — adjust risk weight per check type
- **Severity bands** — customize threshold breakpoints
- **Sensitivity patterns** — add file extensions or filename patterns
- **Scanner limits** — max objects per bucket, timeouts

### Logging Configuration

Logging behavior is in `config/logging.toml`:

- Log level (DEBUG/INFO/WARNING/ERROR)
- Output format
- Optional file logging

---

## Verification

### Test AWS Connectivity

```bash
# Verify credentials work
aws sts get-caller-identity --profile s3-scanner

# Verify S3 read access
aws s3 ls --profile s3-scanner
```

### Run the Tool

```bash
# Check version
s3-sentinel version

# Quick scan of all buckets
s3-sentinel scan --profile s3-scanner

# Scan a specific bucket
s3-sentinel scan --profile s3-scanner --bucket my-bucket --format html
```

### Run Tests

```bash
# All tests (no AWS credentials needed — uses moto mocks)
pytest

# With coverage
pytest --cov=s3_sentinel --cov-report=html

# Specific module
pytest tests/test_scanners/

# Only unit tests
pytest -m unit
```

---

## Development Setup

### Install Pre-commit Hooks

```bash
pip install pre-commit
pre-commit install
```

### Linting & Type Checking

```bash
# Lint
ruff check src/ tests/

# Auto-fix lint issues
ruff check src/ tests/ --fix

# Format
ruff format src/ tests/

# Type check
mypy src/
```

---

## Troubleshooting

### "AccessDenied" errors during scan

The scanner lacks required S3 permissions. Compare your policy with `docs/IAM_PERMISSIONS.md` and add missing actions.

Common missing permissions:
- `s3:GetBucketPublicAccessBlock` — needed for public access checks
- `s3:GetBucketPolicy` — needed for policy analysis
- `s3:GetObjectAcl` — needed for object-level scanning

### "ThrottlingException" errors

The scanner is hitting AWS API rate limits. The tool handles this with exponential backoff, but for accounts with many buckets (100+), consider:
- Scanning specific buckets with `--bucket`
- Reducing `max_objects_per_bucket` in `config/settings.toml`
- Running during off-peak hours

### "NoCredentialProviders" error

No AWS credentials found. Verify:
1. AWS CLI is configured: `aws configure list`
2. Profile name matches: `aws sts get-caller-identity --profile YOUR_PROFILE`
3. Credentials haven't expired (especially for SSO/temporary credentials)
4. `.env` file exists if using environment variables

### Empty results

- Verify the account has S3 buckets: `aws s3 ls`
- Check `--min-severity` filter isn't filtering everything out
- Check `--exclude-buckets` isn't excluding your targets
- Enable verbose mode: `s3-sentinel scan --verbose`

---

## Docker (Optional)

Run the tool without installing Python or dependencies locally.

### Build

```bash
docker build -t s3-sentinel .
```

### Run

```bash
# Show help
docker run --rm s3-sentinel

# Full scan (mount AWS credentials read-only)
docker run --rm \
  -v ~/.aws:/home/scanner/.aws:ro \
  -v ./reports:/app/reports \
  s3-sentinel scan --profile default --output /app/reports

# Scan specific bucket
docker run --rm \
  -v ~/.aws:/home/scanner/.aws:ro \
  s3-sentinel scan --bucket my-bucket --format json

# Using environment variables instead of profile
docker run --rm \
  -e AWS_ACCESS_KEY_ID=AKIA... \
  -e AWS_SECRET_ACCESS_KEY=... \
  -e AWS_DEFAULT_REGION=us-east-1 \
  -v ./reports:/app/reports \
  s3-sentinel scan --output /app/reports --format html
```

### Notes

- AWS credentials are **never** baked into the image — always mounted/injected at runtime
- The container runs as a non-root user (`scanner`) for security
- Reports are written to `/app/reports` inside the container — mount a local directory to persist them
- The image uses a multi-stage build (~100MB final size)

---

## Terraform Test Infrastructure

Provision intentionally vulnerable S3 buckets for testing:

```bash
cd terraform
terraform init
terraform plan
terraform apply

# Note the output bucket names
# Run your scan against them
s3-sentinel scan --profile default

# Clean up when done
terraform destroy
```

See `terraform/README.md` for details on what gets provisioned.
