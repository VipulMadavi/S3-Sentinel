# Walkthrough

A step-by-step guide for developers getting started with S3 Sentinel.

## Prerequisites

- Python 3.12+
- AWS account with S3 access (or use the Terraform test infrastructure)
- `uv` or `pip` for package management

## Setup

### 1. Clone the repo

```bash
git clone https://github.com/yourusername/s3-sentinel.git
cd s3-sentinel
```

### 2. Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
.venv\Scripts\activate     # Windows
```

### 3. Install in development mode

```bash
pip install -e ".[dev]"
```

### 4. Configure environment

```bash
cp .env.example .env
# Edit .env with your AWS credentials
```

### 5. Verify installation

```bash
s3-sentinel version
```

## Running a Scan

```bash
# Scan all buckets in default profile
s3-sentinel scan

# Scan a specific bucket
s3-sentinel scan --bucket my-bucket-name

# Use a specific AWS profile and region
s3-sentinel scan --profile production --region us-west-2

# Export as HTML
s3-sentinel scan --format html --output ./my-reports
```

## Running Tests

```bash
# All tests
pytest

# With coverage
pytest --cov=s3_sentinel --cov-report=html

# Only unit tests
pytest -m unit

# Only integration tests (mocked AWS)
pytest -m integration
```

## Linting & Type Checking

```bash
# Lint and auto-fix
ruff check src/ tests/ --fix

# Format
ruff format src/ tests/

# Type check
mypy src/
```

## Project Structure

See `docs/ARCHITECTURE.md` for the system design and `.kiro/steering/structure.md` for folder conventions.

## Contributing

1. Fork the repo
2. Create a branch from `main`
3. Make your changes
4. Run `pytest` and `ruff check`
5. Submit a PR

## Using Terraform Test Infrastructure

The `terraform/` directory contains IaC to provision intentionally-vulnerable S3 buckets for testing the scanner against real (but safe) misconfigurations.

```bash
cd terraform
terraform init
terraform plan
terraform apply
# Run your scan against the provisioned buckets
# When done:
terraform destroy
```
