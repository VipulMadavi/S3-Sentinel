# Product — S3 Sentinel

## What It Does

S3 Sentinel is a CLI tool that scans AWS S3 buckets for security misconfigurations. It checks public access, bucket policies, ACLs, encryption, versioning, logging, lifecycle rules, and object-level exposure. It scores risk and exports reports.

## Constraints

- Python 3.12 only
- Must work with standard AWS credential chain (env vars, profiles, instance roles)
- No persistent storage — stateless scanner
- Reports are generated per-run, not tracked over time
- Must be safe to run in production accounts (read-only access)

## Current Status

### Done
- [x] Project scaffold and tooling
- [x] CLI shell (Typer + Rich banner)
- [x] Config files (settings.toml, logging.toml)
- [x] Documentation (ARCHITECTURE, WALKTHROUGH, SESSION_LOG)
- [x] Dev tooling (ruff, mypy, pytest configured)

### Next
- [ ] AWS session management (boto3 session factory)
- [ ] Bucket discovery (list all buckets)
- [ ] Core scanners (public access, ACL, policy, encryption, versioning, logging, lifecycle)
- [ ] Object-level scanning
- [ ] Risk scoring engine
- [ ] Report generation (JSON, CSV, HTML)
- [ ] Docker containerization
- [ ] Terraform test infrastructure
- [ ] GitHub Actions CI/CD
