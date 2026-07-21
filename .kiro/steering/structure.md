# Structure — Folder Layout & Conventions

## Directory Tree

```
s3-sentinel/
├── src/s3_sentinel/         # Main package (src layout)
│   ├── cli/                 # Typer CLI commands
│   │   └── main.py          # App entry point
│   ├── scanners/            # One module per security check
│   ├── models/              # Pydantic data models
│   ├── reporters/           # Output formatters (JSON, CSV, HTML)
│   ├── scoring/             # Risk scoring logic
│   └── utils/               # AWS session, logging, helpers
├── tests/                   # Pytest test suite
├── config/                  # Runtime configuration (not code)
│   ├── settings.toml        # Scanner thresholds, scoring weights
│   └── logging.toml         # Log format and level
├── docs/                    # Living documentation
│   ├── ARCHITECTURE.md
│   ├── WALKTHROUGH.md
│   └── SESSION_LOG.md
├── terraform/               # IaC for test infrastructure
├── .github/workflows/       # CI/CD pipelines
├── .kiro/steering/          # AI steering context
├── .env.example             # Required environment variables
├── .editorconfig            # Editor formatting rules
├── .gitignore
├── pyproject.toml           # Single source of truth for deps + tools
├── Dockerfile
└── README.md
```

## Conventions

- **One scanner = one file.** Each check (e.g., `encryption.py`, `public_access.py`) is self-contained.
- **Models are shared.** All scanners return Pydantic models from `models/`.
- **Config is data.** Scoring weights, thresholds, and patterns live in `config/`, not hardcoded.
- **Tests mirror source.** `tests/test_scanners/test_encryption.py` tests `scanners/encryption.py`.
- **No circular imports.** Dependency flows: `cli → scanners → models`, `cli → reporters → models`.
