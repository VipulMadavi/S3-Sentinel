# Tech — Stack, Dependencies & Commands

## Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.12 |
| CLI | Typer + Rich |
| AWS SDK | Boto3 |
| Models | Pydantic v2 |
| Data | Pandas |
| Templates | Jinja2 |
| Testing | Pytest + Moto |
| Linting | Ruff |
| Types | Mypy (strict mode) |
| Packaging | Hatch (PEP 621) |
| Container | Docker |
| IaC | Terraform |
| CI/CD | GitHub Actions |

## Common Commands

```bash
# Install (dev mode)
pip install -e ".[dev]"

# Run the CLI
s3-sentinel scan
s3-sentinel version

# Tests
pytest
pytest --cov=s3_sentinel
pytest -m unit
pytest -m integration

# Lint
ruff check src/ tests/ --fix
ruff format src/ tests/

# Type check
mypy src/

# Docker
docker build -t s3-sentinel .
docker run --env-file .env s3-sentinel scan

# Terraform (test infra)
cd terraform && terraform init && terraform apply
```

## Key Dependencies

| Package | Purpose | Pinned |
|---------|---------|--------|
| boto3 >=1.35.0 | AWS S3 API calls | minor |
| typer >=0.12.0 | CLI framework | minor |
| rich >=13.9.0 | Terminal UI | minor |
| pydantic >=2.9.0 | Data validation/models | minor |
| pandas >=2.2.0 | Tabular report data | minor |
| jinja2 >=3.1.0 | HTML report templates | minor |
| moto[s3] >=5.0.0 | AWS mocking for tests | dev |
| ruff >=0.6.0 | Linter + formatter | dev |
| mypy >=1.11.0 | Static type checker | dev |
