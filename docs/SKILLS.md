# Recommended Agent Skills

Skills that enhance development productivity for this project. Install via `npx skills add <package>`.

---

## Core Skills (Highly Recommended)

### 1. AWS SDK Python Usage
**Package:** `aws/agent-toolkit-for-aws@aws-sdk-python-usage`
**Purpose:** Official AWS guidance for boto3 usage patterns, error handling, pagination, and best practices.

```bash
npx skills add aws/agent-toolkit-for-aws@aws-sdk-python-usage -g -y
```

### 2. AWS S3 Skill
**Package:** `itsmostafa/aws-agent-skills@s3`
**Purpose:** S3-specific patterns, bucket policy structures, ACL configurations.

```bash
npx skills add itsmostafa/aws-agent-skills@s3 -g -y
```

### 3. Pytest Testing
**Package:** `pluginagentmarketplace/custom-plugin-python@pytest-testing`
**Purpose:** Pytest patterns, fixtures, mocking strategies, and test organization.

```bash
npx skills add pluginagentmarketplace/custom-plugin-python@pytest-testing -g -y
```

---

## Architecture & Quality Skills

### 4. Senior Architect
**Package:** `alirezarezvani/claude-skills@senior-architect`
**Purpose:** Software architecture decision-making, modular design patterns, scalability.

```bash
npx skills add alirezarezvani/claude-skills@senior-architect -g -y
```

### 5. Python Backend Architecture Review
**Package:** `rknall/claude-skills@python-backend-architecture-review`
**Purpose:** Python-specific architecture review, module structure, dependency management.

```bash
npx skills add rknall/claude-skills@python-backend-architecture-review -g -y
```

### 6. Python CLI (Typer)
**Package:** `narumiruna/agent-skills@python-cli-typer`
**Purpose:** Typer CLI patterns, argument handling, Rich integration.

```bash
npx skills add narumiruna/agent-skills@python-cli-typer -g -y
```

---

## Security Skills

### 7. Security Hardening
**Package:** `aradotso/security-skills@openclaw-security-hardening`
**Purpose:** Security hardening patterns, secure coding practices, vulnerability prevention.

```bash
npx skills add aradotso/security-skills@openclaw-security-hardening -g -y
```

### 8. Security Watchdog
**Package:** `aradotso/security-skills@openclaw-security-watchdog`
**Purpose:** Security monitoring, audit logging, suspicious pattern detection.

```bash
npx skills add aradotso/security-skills@openclaw-security-watchdog -g -y
```

---

## Already Activated (Built-in)

These skills are already available in the current Kiro environment and don't need installation:

| Skill | Purpose |
|-------|---------|
| `senior-fullstack` | Full-stack development patterns and best practices |
| `backend-dev-guidelines` | Backend architecture, layered design, error handling |
| `api-security-best-practices` | Security patterns for authentication, authorization |
| `systematic-debugging` | Structured approach to debugging and troubleshooting |
| `lint-and-validate` | Code quality validation after changes |

---

## Installation Script (All Recommended)

Run this to install all recommended external skills at once:

```bash
npx skills add aws/agent-toolkit-for-aws@aws-sdk-python-usage -g -y
npx skills add itsmostafa/aws-agent-skills@s3 -g -y
npx skills add pluginagentmarketplace/custom-plugin-python@pytest-testing -g -y
npx skills add alirezarezvani/claude-skills@senior-architect -g -y
npx skills add rknall/claude-skills@python-backend-architecture-review -g -y
npx skills add narumiruna/agent-skills@python-cli-typer -g -y
npx skills add aradotso/security-skills@openclaw-security-hardening -g -y
npx skills add aradotso/security-skills@openclaw-security-watchdog -g -y
```

---

## When to Use Which Skill

| Task | Skill to Activate |
|------|-------------------|
| Writing boto3 S3 code | `aws-sdk-python-usage` |
| S3 bucket operations | `s3` |
| Writing tests | `pytest-testing` |
| Designing module structure | `senior-architect` |
| Reviewing Python architecture | `python-backend-architecture-review` |
| Building CLI commands | `python-cli-typer` |
| Security review | `security-hardening` + `security-watchdog` |
| Debugging issues | `systematic-debugging` (built-in) |
| After code changes | `lint-and-validate` (built-in) |
