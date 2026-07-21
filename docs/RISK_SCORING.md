# Risk Scoring Model

## Overview

The risk scoring model assigns a numeric score (0–100) to each bucket, enabling meaningful prioritization across potentially hundreds of S3 buckets.

---

## Scoring Formula

### Per-Bucket Score

```
bucket_score = Σ (check_score × check_weight) × sensitivity_multiplier
```

Where:
- `check_score` = severity of finding for each check (0–10)
- `check_weight` = importance weight from `config/settings.toml`
- `sensitivity_multiplier` = based on detected data classification

### Final Score Normalization

```python
final_score = min(100, bucket_score_normalized_to_100)
```

---

## Component Definitions

### 1. Check Weights (configurable in `config/settings.toml`)

| Check | Weight | Rationale |
|-------|--------|-----------|
| Public access | 0.30 | Highest impact — directly exposes data |
| Bucket policy | 0.20 | Policy misconfigs enable access |
| ACL exposure | 0.15 | Legacy ACLs are often overlooked |
| Encryption | 0.15 | Data at rest protection |
| Versioning | 0.05 | Deletion protection |
| Logging | 0.05 | Audit trail |
| Lifecycle | 0.05 | Data retention hygiene |
| Data sensitivity | 0.05 | Content classification |

**Weights must sum to 1.0.**

### 2. Check Severity Scores (0–10)

Each scanner assigns a severity based on what it finds:

#### Public Access Scanner
| Finding | Score |
|---------|-------|
| Block Public Access all disabled + public ACL/policy | 10 |
| Block Public Access partially disabled + public policy | 9 |
| Block Public Access disabled (no current public access) | 7 |
| Block Public Access partially disabled | 5 |
| All Block Public Access settings enabled | 0 |

#### Bucket Policy Scanner
| Finding | Score |
|---------|-------|
| `Principal: "*"`, Action: `s3:*`, no conditions | 10 |
| `Principal: "*"`, Action: `s3:GetObject`, no conditions | 8 |
| Cross-account access without external ID | 6 |
| `Principal: "*"` with strong conditions (VPC/IP) | 3 |
| No policy or properly restricted | 0 |

#### ACL Scanner
| Finding | Score |
|---------|-------|
| `AllUsers` WRITE or FULL_CONTROL | 10 |
| `AllUsers` READ | 8 |
| `AuthenticatedUsers` any grant | 6 |
| Unknown account grants | 5 |
| Only owner access | 0 |

#### Encryption Scanner
| Finding | Score |
|---------|-------|
| No encryption + public access | 10 |
| No encryption (private) | 7 |
| SSE-S3 (AWS-managed keys) | 3 |
| SSE-KMS (customer key) | 0 |

#### Versioning Scanner
| Finding | Score |
|---------|-------|
| Suspended (was previously enabled) | 7 |
| Disabled | 5 |
| Enabled without MFA Delete | 2 |
| Enabled with MFA Delete | 0 |

#### Logging Scanner
| Finding | Score |
|---------|-------|
| No logging + public bucket | 8 |
| No logging (private) | 5 |
| Circular logging (logs to self) | 4 |
| Logging properly configured | 0 |

#### Lifecycle Scanner
| Finding | Score |
|---------|-------|
| No lifecycle rules | 5 |
| Incomplete multipart not cleaned | 3 |
| Aggressive deletion (< 30 days) | 3 |
| Proper lifecycle configured | 0 |

### 3. Sensitivity Multiplier

Applied as a final multiplier based on detected data patterns in object keys:

| Classification | Multiplier | Trigger |
|---------------|------------|---------|
| High (secrets, PII, keys) | 2.0 | `.pem`, `.key`, `*password*`, `*ssn*`, etc. |
| Medium (structured data) | 1.5 | `.csv`, `.xlsx`, `.sql`, `*backup*` |
| Low (static assets) | 1.0 | `.jpg`, `.css`, `.js`, `.html` |
| Unknown (can't classify) | 1.2 | No matching patterns |

---

## Score Interpretation

### Severity Bands

| Score Range | Severity | Color | Action |
|-------------|----------|-------|--------|
| 80–100 | Critical | 🔴 Red | Immediate remediation required |
| 60–79 | High | 🟠 Orange | Remediate within 7 days |
| 40–59 | Medium | 🟡 Yellow | Remediate within 30 days |
| 20–39 | Low | 🔵 Blue | Review at next audit |
| 0–19 | Info | ⚪ Gray | Informational, no action needed |

---

## Scoring Examples

### Example 1: Public Bucket with Sensitive Data

```
Public access:  10 × 0.30 = 3.00
Bucket policy:  8  × 0.20 = 1.60
ACL exposure:   8  × 0.15 = 1.20
Encryption:     7  × 0.15 = 1.05
Versioning:     5  × 0.05 = 0.25
Logging:        5  × 0.05 = 0.25
Lifecycle:      5  × 0.05 = 0.25
Sensitivity:    0  × 0.05 = 0.00

Raw sum = 7.60 (out of 10 max)
Normalized to 100 = 76
Sensitivity multiplier = 2.0 (detected .pem files)
Final score = min(100, 76 × 2.0) = 100 → CRITICAL
```

### Example 2: Private Bucket, No Encryption

```
Public access:  0  × 0.30 = 0.00
Bucket policy:  0  × 0.20 = 0.00
ACL exposure:   0  × 0.15 = 0.00
Encryption:     7  × 0.15 = 1.05
Versioning:     5  × 0.05 = 0.25
Logging:        5  × 0.05 = 0.25
Lifecycle:      3  × 0.05 = 0.15
Sensitivity:    0  × 0.05 = 0.00

Raw sum = 1.70 (out of 10 max)
Normalized to 100 = 17
Sensitivity multiplier = 1.2 (unknown content)
Final score = min(100, 17 × 1.2) = 20 → LOW
```

### Example 3: Well-Configured Bucket

```
Public access:  0  × 0.30 = 0.00
Bucket policy:  0  × 0.20 = 0.00
ACL exposure:   0  × 0.15 = 0.00
Encryption:     0  × 0.15 = 0.00
Versioning:     0  × 0.05 = 0.00
Logging:        0  × 0.05 = 0.00
Lifecycle:      0  × 0.05 = 0.00
Sensitivity:    0  × 0.05 = 0.00

Raw sum = 0.00
Final score = 0 → INFO (well-configured)
```

---

## Configuration

All weights and thresholds are configurable in `config/settings.toml`:

```toml
[scoring.weights]
public_access = 0.30
bucket_policy = 0.20
acl_exposure = 0.15
encryption = 0.15
versioning = 0.05
logging = 0.05
lifecycle = 0.05
data_sensitivity = 0.05

[scoring.bands]
critical = 80
high = 60
medium = 40
low = 20
```

---

## Design Rationale

1. **Weighted model** — not all checks are equal. A public bucket is far worse than missing lifecycle rules.
2. **Configurable** — organizations can tune weights to match their risk appetite.
3. **Multiplier for sensitivity** — a public bucket with `.pem` files is worse than a public bucket with `.jpg` files.
4. **Capped at 100** — prevents score inflation from many minor findings.
5. **Clear bands** — enables consistent prioritization and SLA-based remediation.
