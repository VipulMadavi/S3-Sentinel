# Design Decisions

Every architectural and technology choice documented with rationale.

---

## 1. Language: Python 3.12

**Decision:** Use Python 3.12 as the sole implementation language.

**Rationale:**
- Boto3 (official AWS SDK) is Python-first with complete S3 API coverage
- Python dominates the cloud security tooling ecosystem (Prowler, ScoutSuite, Pacu all use Python)
- Rich typing support (3.12 generics, TypedDict, dataclasses)
- Mature testing ecosystem (pytest, moto)
- Security engineers are most likely to extend/customize Python tools

**Alternatives Considered:**
- Go: Better performance, but this is I/O-bound (API calls), not CPU-bound
- Rust: Overkill for a scanning tool that waits on network responses
- TypeScript: Weaker AWS SDK story for S3 security-specific operations

---

## 2. CLI Framework: Typer + Rich

**Decision:** Use Typer for CLI argument handling and Rich for terminal output.

**Rationale:**
- Typer provides type-safe arguments with automatic help generation from type hints
- Rich gives us progress bars, tables, color-coded severity, and panels out of the box
- Both integrate naturally (Typer uses Rich under the hood)
- Zero-ceremony CLI definition — a function signature IS the CLI interface

**Alternatives Considered:**
- Click: More mature but more boilerplate; Typer is built on Click anyway
- argparse: Too low-level, too much manual code for the UX we want
- Fire: Magic-based, harder to document, poor help output

---

## 3. Configuration Format: TOML

**Decision:** All tunable parameters live in TOML files under `config/`.

**Rationale:**
- Native to the Python ecosystem (PEP 680 — `tomllib` in stdlib since 3.11)
- Human-readable and supports comments (unlike JSON)
- Naturally maps to nested Python dicts
- Consistent with `pyproject.toml` — one format for the whole project

**Alternatives Considered:**
- YAML: Requires external dependency, implicit typing can cause bugs (e.g., `yes` → `True`)
- JSON: No comments, harder for operators to edit
- Python files: Security risk (code execution in config) and harder to validate
- INI: Too flat for nested structures like scoring weights

---

## 4. Data Validation: Pydantic v2

**Decision:** Use Pydantic v2 for all data models (findings, bucket reports, scan results).

**Rationale:**
- Type-safe data models with automatic validation
- Excellent JSON serialization/deserialization for report export
- Model-to-dict conversion for Pandas DataFrame construction
- Validates config at load time (fail fast on bad settings)
- 5–50x faster than Pydantic v1

**Alternatives Considered:**
- dataclasses: No validation built-in, manual serialization
- attrs: Good but less ecosystem integration, no JSON schema export
- TypedDict: No runtime validation, easy to pass bad data silently

---

## 5. Testing: Pytest + Moto

**Decision:** Use pytest for testing and moto for AWS S3 API mocking.

**Rationale:**
- pytest: Fixtures, parametrize, clear assertion errors, plugin ecosystem
- moto: Mocks S3 API at the HTTP level — tests never hit real AWS
- Combination enables fast, deterministic, offline testing
- Can create realistic bucket configurations (policies, ACLs, objects) in tests

**Alternatives Considered:**
- unittest: More boilerplate, less readable
- localstack: Heavier, slower, requires Docker running
- VCR.py: Records real responses, but requires initial AWS access and breaks on API changes
- botocore stubber: More fragile, tests break when response shapes change

---

## 6. Report Formats: JSON + CSV + HTML (Strategy Pattern)

**Decision:** Support three output formats via interchangeable reporter classes.

**Rationale:**
- **JSON**: Machine-readable, for CI/CD integration and SIEM ingestion
- **CSV**: Spreadsheet-friendly, for compliance teams and management reporting
- **HTML**: Visual, self-contained, for sharing with stakeholders who don't use CLIs

**Design:**
- All reporters implement the same interface (Strategy pattern)
- Findings model is format-agnostic — reporters are pure transformers
- HTML uses Jinja2 templates — can be customized without touching Python
- New formats (PDF, SARIF) can be added without modifying existing code

**Alternatives Considered:**
- JSON only: Limits audience, not everyone can read JSON
- PDF: Harder to generate, requires heavy dependencies (WeasyPrint/ReportLab)
- SARIF: Good for GitHub integration but niche; can be added as v2 feature

---

## 7. Risk Scoring: Weighted Multi-Factor Formula

**Decision:** Use a weighted additive scoring model (0–100) with configurable weights.

**Rationale:**
- Different misconfigurations have different impact levels
- A public bucket with sensitive data is far worse than a public bucket with static assets
- Weighted scoring lets organizations tune to their risk appetite via `config/settings.toml`
- Severity bands (Critical/High/Medium/Low/Info) give clear prioritization

**Scoring Formula:**
```
score = Σ (check_score × weight) × sensitivity_multiplier
```

**Alternatives Considered:**
- Simple pass/fail: No prioritization — 50 findings all equally "bad"
- CVSS: Designed for vulnerabilities, not misconfigurations
- Fixed severity (HIGH/MED/LOW): Too coarse, can't rank within a band

---

## 8. Stateless Design (No Database)

**Decision:** Keep the tool stateless — no database, no persistent storage.

**Rationale:**
- Scan results are ephemeral — run, report, fix, rescan
- Avoids deployment complexity (no DB to manage, no migrations)
- JSON output can feed into external systems (SIEM, JIRA, Slack webhooks)
- Simple to containerize — no volumes needed beyond output directory

**Trade-off:** No built-in drift detection or historical comparison. Can be added in v2 by diffing JSON outputs across runs.

---

## 9. Modular Scanner Design (One File Per Check)

**Decision:** Separate scanner modules for each security check (public access, encryption, versioning, etc.).

**Rationale:**
- Single Responsibility — each file does exactly one thing
- Enables parallel development — contributors work on different scanners independently
- Enables selective scanning (future: skip checks via config)
- Clear test boundaries — each scanner has a dedicated test file
- Easy to add new checks without modifying existing code (Open/Closed)

---

## 10. boto3 Session Factory Pattern

**Decision:** Centralize boto3 session/client creation in `utils/aws_session.py`.

**Rationale:**
- Single place to configure region, profile, retry behavior, role assumption
- Makes testing trivial — mock the factory, not every boto3 call
- Supports multi-account scanning via STS AssumeRole in one place
- Consistent error handling for credential issues across all scanners

---

## 11. Exception Hierarchy

**Decision:** Define custom exceptions in `utils/exceptions.py`.

**Rationale:**
- Distinguish between "access denied" (skip bucket, warn) vs "throttled" (retry) vs "config error" (abort)
- Enables targeted error handling at each layer
- Rich error messages for CLI users

**Hierarchy:**
```
S3SentinelError (base)
├── ConfigurationError       # Bad config file or missing settings
├── AWSAccessDeniedError     # Scanner lacks permissions for a bucket
├── AWSThrottlingError       # Rate limited by AWS
├── BucketNotFoundError      # Specified bucket doesn't exist
├── ScanError                # Generic scanner failure
└── ReportGenerationError    # Output file/template failure
```

---

## 12. Docker: Multi-Stage Build

**Decision:** Use multi-stage Docker build with slim base image.

**Rationale:**
- Stage 1 (builder): Install deps, build wheel
- Stage 2 (runtime): Copy only the wheel + installed packages — no build tools
- Results in ~100MB image vs ~800MB if naively copying everything
- No source code in final image — only the installed package

**Alternatives Considered:**
- Single-stage: Works but produces bloated images with pip, gcc, etc.
- Distroless: Too restrictive — need shell for debugging in production
- Alpine: Smaller but musl libc causes subtle compatibility issues with some Python packages

---

## 13. Terraform for Test Infrastructure

**Decision:** Use Terraform to provision intentionally-vulnerable S3 buckets.

**Rationale:**
- Repeatable, version-controlled test environment
- Documents exactly what misconfigurations we test against
- Easy to spin up and tear down (`terraform apply` / `terraform destroy`)
- Serves as integration test target AND documentation of what the scanner detects

**What Gets Provisioned:**
- Public bucket (Block Public Access disabled + public ACL)
- Bucket with overly permissive policy
- Unencrypted bucket
- Bucket without versioning or logging
- Bucket with sensitive-looking objects
- Properly secured bucket (control/baseline)

---

## 14. GitHub Actions CI/CD

**Decision:** Three workflows — test, lint, Docker build/publish.

**Rationale:**
- **Test workflow**: Runs pytest on every push/PR, matrix across Python versions
- **Lint workflow**: Ruff + mypy — catches issues before review
- **Docker workflow**: Builds and pushes image on tag/release

**Alternatives Considered:**
- GitLab CI: Project is GitHub-hosted
- CircleCI: Adds vendor lock-in, GitHub Actions is sufficient
- Jenkins: Too heavy for an open-source project
