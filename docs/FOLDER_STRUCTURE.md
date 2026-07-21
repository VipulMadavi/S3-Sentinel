# S3 Sentinel — Folder Structure

## Complete Project Layout

```
s3-sentinel/
├── README.md                       # Project overview, quick start, badges
├── pyproject.toml                  # Project metadata, dependencies, scripts
├── Dockerfile                      # Container image for running s3-sentinel
├── .dockerignore                   # Files excluded from Docker build context
├── .gitignore                      # Python/IDE/Terraform/Docker ignores
├── .editorconfig                   # Editor formatting rules
├── .env.example                    # Environment variable template
│
├── .github/
│   └── workflows/
│       ├── ci.yml                  # GitHub Actions: lint, test, build
│       └── docker.yml              # Docker build and push on release
│
├── .kiro/
│   └── steering/
│       ├── product.md              # What this project does, constraints, status
│       ├── structure.md            # Folder layout and conventions
│       └── tech.md                 # Stack, dependencies, common commands
│
├── config/
│   ├── settings.toml               # Scoring weights, sensitivity patterns, thresholds
│   └── logging.toml                # Log format and level configuration
│
├── src/
│   └── s3_sentinel/
│       ├── __init__.py             # Package version and metadata
│       │
│       ├── cli/                    # CLI Entry Points
│       │   ├── __init__.py
│       │   └── main.py             # Typer app: scan, check, report, version commands
│       │
│       ├── scanners/               # Security Checks (one file per check)
│       │   ├── __init__.py
│       │   ├── public_access.py    # Block Public Access settings
│       │   ├── bucket_policy.py    # Bucket policy analysis
│       │   ├── acl.py              # ACL inspection
│       │   ├── encryption.py       # Server-side encryption check
│       │   ├── versioning.py       # Versioning status
│       │   ├── logging_check.py    # Access logging configuration
│       │   ├── lifecycle.py        # Lifecycle rule analysis
│       │   ├── objects.py          # Object-level public access
│       │   └── orchestrator.py     # Coordinates all scanners per bucket
│       │
│       ├── models/                 # Pydantic Data Models
│       │   ├── __init__.py
│       │   ├── findings.py         # BucketFinding, ObjectFinding
│       │   ├── report.py           # BucketReport, ScanResult
│       │   └── config.py           # Settings model (parsed from TOML)
│       │
│       ├── scoring/                # Risk Scoring Engine
│       │   ├── __init__.py
│       │   └── engine.py           # Weighted scoring, severity bands
│       │
│       ├── reporters/              # Output Formatters
│       │   ├── __init__.py
│       │   ├── json_report.py      # JSON export
│       │   ├── csv_report.py       # CSV export
│       │   ├── html_report.py      # HTML report with Jinja2
│       │   └── templates/
│       │       └── report.html.j2  # Jinja2 HTML template
│       │
│       └── utils/                  # Shared Utilities
│           ├── __init__.py
│           ├── aws_session.py      # Boto3 session/client factory
│           ├── logging.py          # Structured logging setup
│           ├── config_loader.py    # TOML config loading + validation
│           └── exceptions.py       # Custom exception hierarchy
│
├── tests/                          # Test Suite
│   ├── __init__.py
│   ├── conftest.py                 # Shared fixtures (moto-mocked S3 buckets)
│   ├── test_cli.py                 # CLI smoke tests
│   ├── test_scanners/
│   │   ├── __init__.py
│   │   ├── test_public_access.py
│   │   ├── test_bucket_policy.py
│   │   ├── test_acl.py
│   │   ├── test_encryption.py
│   │   ├── test_versioning.py
│   │   ├── test_logging.py
│   │   └── test_lifecycle.py
│   ├── test_scoring/
│   │   ├── __init__.py
│   │   └── test_engine.py
│   └── test_reporters/
│       ├── __init__.py
│       ├── test_json_report.py
│       ├── test_csv_report.py
│       └── test_html_report.py
│
├── terraform/                      # Intentionally Vulnerable Test Infrastructure
│   ├── main.tf                     # Provider config, module calls
│   ├── variables.tf                # Input variables
│   ├── outputs.tf                  # Bucket names for scanner input
│   ├── buckets.tf                  # S3 buckets with various misconfigurations
│   └── README.md                   # Terraform usage instructions
│
└── docs/                           # Living Documentation
    ├── ARCHITECTURE.md             # System design and data flow
    ├── CLI_REFERENCE.md            # CLI commands and options
    ├── CODE_AUDIT.md               # Pre-release audit checklist
    ├── DESIGN_DECISIONS.md         # Rationale for every choice
    ├── DETECTION_RULES.md          # What the scanner detects and why
    ├── FOLDER_STRUCTURE.md         # This file
    ├── FUTURE_IMPROVEMENTS.md      # Roadmap and enhancement ideas
    ├── IAM_PERMISSIONS.md          # Minimum AWS permissions required
    ├── IMPLEMENTATION_TRACKER.md   # Phase-wise progress tracking
    ├── RISK_SCORING.md             # Scoring model documentation
    ├── SESSION_LOG.md              # Session continuity log
    ├── SETUP.md                    # Installation & credentials guide
    ├── SKILLS.md                   # Recommended agent skills
    └── WALKTHROUGH.md              # Step-by-step usage guide
```

---

## Directory Purposes

### `config/`
Human-editable TOML files that control scanner behavior. Scoring weights, sensitivity patterns, and thresholds live here. No code changes needed to tune the scanner.

### `src/s3_sentinel/`
Main package. All business logic lives here, organized by responsibility.

### `src/s3_sentinel/cli/`
Typer CLI entry point. Parses arguments, initializes AWS session, kicks off the scan pipeline.

### `src/s3_sentinel/scanners/`
One file per security check. Each scanner takes a boto3 S3 client + bucket name, runs its check, and returns typed findings. The `orchestrator.py` coordinates all scanners for a given bucket.

### `src/s3_sentinel/models/`
Pydantic v2 data models shared across all layers. Defines the shape of findings, reports, and config.

### `src/s3_sentinel/scoring/`
Risk scoring engine. Takes raw findings, applies weights from config, produces 0–100 scores with severity bands.

### `src/s3_sentinel/reporters/`
Output formatting. Each format (JSON, CSV, HTML) is its own module. Reporters are interchangeable (Strategy pattern). HTML uses Jinja2 templates.

### `src/s3_sentinel/utils/`
Cross-cutting concerns: AWS session management, config loading, logging, exception hierarchy.

### `tests/`
Mirrors source structure. Uses `moto` for S3 API mocking and `pytest` fixtures for realistic bucket configurations.

### `terraform/`
Infrastructure-as-Code for intentionally vulnerable S3 buckets. Used for integration testing and demo. Spin up with `terraform apply`, destroy after with `terraform destroy`.

### `docs/`
Living documentation. Checked into version control. Updated alongside code every milestone.

### `.kiro/steering/`
AI development context. Keeps project state, conventions, and stack info available across sessions.
