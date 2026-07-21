# Architecture

## Overview

S3 Sentinel is a CLI-based security scanner that inspects AWS S3 buckets for misconfigurations, scores risk, and exports actionable reports.

## System Diagram

```
┌──────────────────────────────────────────────────────────┐
│                      CLI (Typer)                          │
│  Commands: scan, version                                 │
└───────────────────────────┬──────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────┐
│                    Scan Orchestrator                      │
│  Coordinates scanners, collects findings                 │
└───────────────────────────┬──────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  Scanner:    │   │  Scanner:    │   │  Scanner:    │
│  Public      │   │  Encryption  │   │  Objects     │
│  Access      │   │  Versioning  │   │  Sensitivity │
│  ACL/Policy  │   │  Logging     │   │              │
└──────┬───────┘   └──────┬───────┘   └──────┬───────┘
       │                   │                   │
       └───────────────────┼───────────────────┘
                           ▼
┌──────────────────────────────────────────────────────────┐
│                    Scoring Engine                         │
│  Weighted risk calculation → severity bands              │
└───────────────────────────┬──────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────┐
│                    Reporters                              │
│  JSON │ CSV │ HTML                                       │
└──────────────────────────────────────────────────────────┘
```

## Design Principles

1. **Single Responsibility** — Each scanner checks one concern.
2. **Open/Closed** — Add new scanners without modifying existing ones.
3. **Dependency Inversion** — Scanners depend on abstract AWS interface, not boto3 directly.
4. **Strategy Pattern** — Reporters are interchangeable output strategies.
5. **Configuration as Data** — All thresholds live in `config/`, not hardcoded.

## Data Flow

1. CLI parses arguments, initializes AWS session.
2. Orchestrator discovers buckets (or uses specified bucket).
3. Each scanner runs independently, returns typed findings.
4. Scoring engine calculates risk per bucket.
5. Reporter formats and writes output.

## Key Models

- `BucketFinding` — Individual finding (what, where, severity).
- `BucketReport` — Aggregated findings + score for one bucket.
- `ScanResult` — Full scan output across all buckets.

## Technology Choices

| Decision | Choice | Rationale |
|----------|--------|-----------|
| CLI framework | Typer + Rich | Auto-generated help, type safety, beautiful output |
| Data models | Pydantic v2 | Validation, serialization, performance |
| AWS SDK | Boto3 | Official SDK, full S3 API coverage |
| Testing | Pytest + Moto | Fast isolated tests with mocked AWS |
| Packaging | Hatch + pyproject.toml | Modern PEP 621 standard |
