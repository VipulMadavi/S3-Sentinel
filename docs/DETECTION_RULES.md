# Detection Rules

Complete catalog of S3 misconfigurations and exposure risks detected by the scanner.

---

## 1. Public Access Detection

### What It Detects
- Block Public Access settings disabled (account-level or bucket-level)
- Public ACLs (`public-read`, `public-read-write`, `authenticated-read`)
- Bucket policies granting access to `"Principal": "*"`
- Objects with public ACLs

### Why It Matters
Public S3 buckets are the #1 cause of cloud data breaches. A single misconfigured bucket can expose millions of records to the entire internet.

### Severity Levels
| Pattern | Severity |
|---------|----------|
| Block Public Access all disabled + public policy | Critical (10) |
| Public ACL on bucket with sensitive data | Critical (10) |
| Bucket policy allows `Principal: "*"` with no conditions | Critical (9) |
| Public ACL on bucket (no sensitive data detected) | High (8) |
| Block Public Access partially disabled | High (7) |
| `authenticated-read` ACL (any AWS account) | Medium (6) |

---

## 2. Bucket Policy Analysis

### What It Detects
- Wildcard principal (`"Principal": "*"` or `"Principal": {"AWS": "*"}`)
- Overly permissive actions (`s3:*`, `s3:Get*`, `s3:Put*`)
- Missing conditions on public-facing statements
- Cross-account access without external ID or MFA
- Policies allowing `s3:DeleteBucket` or `s3:PutBucketPolicy` to external principals

### Severity Levels
| Pattern | Severity |
|---------|----------|
| `Principal: "*"`, Action: `s3:*`, no conditions | Critical (10) |
| `Principal: "*"`, Action: `s3:GetObject`, no conditions | High (8) |
| Cross-account access without conditions | Medium (6) |
| `Principal: "*"` with restrictive conditions (IP/VPC) | Low (3) |

---

## 3. ACL Analysis

### What It Detects
- `public-read` — anyone on the internet can list/read
- `public-read-write` — anyone can read AND write
- `authenticated-read` — any AWS account can read
- `log-delivery-write` on non-logging buckets
- ACL grants to `AllUsers` or `AuthenticatedUsers` groups

### AWS ACL Grant Groups
| URI | Meaning | Risk |
|-----|---------|------|
| `http://acs.amazonaws.com/groups/global/AllUsers` | Everyone on the internet | Critical |
| `http://acs.amazonaws.com/groups/global/AuthenticatedUsers` | Any AWS account | High |
| `http://acs.amazonaws.com/groups/s3/LogDelivery` | S3 log delivery | Low (expected) |

### Severity Levels
| Pattern | Severity |
|---------|----------|
| `AllUsers` + WRITE or FULL_CONTROL | Critical (10) |
| `AllUsers` + READ | High (8) |
| `AuthenticatedUsers` + any grant | Medium (6) |
| ACL grants to specific unknown accounts | Medium (5) |

---

## 4. Encryption Analysis

### What It Detects
- No default encryption configured
- SSE-S3 (AWS-managed keys — less control)
- SSE-KMS (customer-managed keys — preferred)
- Bucket policy missing `aws:SecureTransport` condition (allows HTTP)

### Severity Levels
| Pattern | Severity |
|---------|----------|
| No encryption + public access | Critical (9) |
| No encryption (private bucket) | High (7) |
| SSE-S3 only (no KMS) | Low (3) |
| No `aws:SecureTransport` enforcement | Medium (5) |
| SSE-KMS with dedicated key | Info (1) |

---

## 5. Versioning Analysis

### What It Detects
- Versioning disabled (no protection against accidental deletion)
- Versioning suspended (was enabled, then turned off — suspicious)
- MFA Delete not enabled on versioned buckets

### Why It Matters
Without versioning, a single `DeleteObject` call permanently destroys data. Suspended versioning may indicate a compromise attempt (attacker disabling protection).

### Severity Levels
| Pattern | Severity |
|---------|----------|
| Versioning suspended (was previously enabled) | High (7) |
| Versioning disabled on bucket with sensitive data | Medium (6) |
| Versioning disabled (non-sensitive bucket) | Low (3) |
| Versioning enabled but no MFA Delete | Low (2) |
| Versioning enabled + MFA Delete | Info (1) |

---

## 6. Logging Analysis

### What It Detects
- Server access logging disabled
- No CloudTrail data events for S3
- Logging target bucket is the same bucket (circular)
- Logging target bucket is publicly accessible

### Severity Levels
| Pattern | Severity |
|---------|----------|
| No logging + public bucket | High (7) |
| No logging (private bucket) | Medium (5) |
| Circular logging (logs to self) | Medium (4) |
| Logging enabled to secure target | Info (1) |

---

## 7. Lifecycle Configuration

### What It Detects
- No lifecycle rules (data retained forever)
- No expiration rules for incomplete multipart uploads
- No transition rules (no cost optimization)
- Lifecycle rules that delete data too quickly (< 30 days)

### Severity Levels
| Pattern | Severity |
|---------|----------|
| No lifecycle + large bucket (>10GB estimated) | Medium (5) |
| No lifecycle (small bucket) | Low (3) |
| Incomplete multipart uploads not cleaned | Low (2) |
| Aggressive deletion (< 30 days) | Low (3) |
| Proper lifecycle configured | Info (1) |

---

## 8. Object-Level Public Access

### What It Detects
- Individual objects with public ACLs
- Objects accessible via presigned URLs with long expiration (not checked — requires different approach)
- Content-Type mismatches suggesting sensitive data served publicly

### How It Works
1. List up to N objects per bucket (configurable, default: 1000)
2. Check object ACL for each
3. Flag objects with `AllUsers` or `AuthenticatedUsers` grants
4. Cross-reference with sensitivity patterns

### Severity Levels
| Pattern | Severity |
|---------|----------|
| Public object matching sensitive filename pattern | Critical (10) |
| Public object (any) in otherwise private bucket | High (8) |
| Public object in intentionally public bucket | Info (1) |

---

## 9. Data Sensitivity Classification

### What It Detects
Heuristic classification based on object keys (filenames):

### High Sensitivity Patterns
| Pattern | Category |
|---------|----------|
| `*.pem`, `*.key`, `*.pfx`, `*.p12` | Cryptographic keys |
| `*.env`, `*.credentials`, `*.secret` | Secrets/credentials |
| `*password*`, `*credential*`, `*secret*` | Named secrets |
| `*ssn*`, `*credit*card*`, `*bank*` | PII/financial |
| `*.sql`, `*.db`, `*.dump`, `*.bak` | Database backups |

### Medium Sensitivity Patterns
| Pattern | Category |
|---------|----------|
| `*.csv`, `*.xlsx` | Structured data (may contain PII) |
| `*.tar.gz`, `*.zip` (in backup paths) | Compressed backups |
| `*backup*`, `*export*` | Data exports |
| `*internal*`, `*confidential*` | Named sensitive content |

### Low Sensitivity Patterns
| Pattern | Category |
|---------|----------|
| `*.jpg`, `*.png`, `*.gif` | Images |
| `*.js`, `*.css`, `*.html` | Static web assets |
| `*.log` | Log files |

### Sensitivity Multiplier (applied to risk score)
| Classification | Multiplier |
|---------------|------------|
| High sensitivity | 2.0 |
| Medium sensitivity | 1.5 |
| Low sensitivity | 1.0 |
| Unknown | 1.2 |

---

## 10. Combined Risk Scenarios

The scanner identifies particularly dangerous combinations:

| Scenario | Combined Severity | Description |
|----------|-------------------|-------------|
| Public + Unencrypted + Sensitive data | Critical (100) | Data breach in progress |
| Public + No logging | Critical (90) | Breach with no audit trail |
| Public + Versioning suspended | Critical (85) | Possible active compromise |
| No encryption + No versioning + Sensitive data | High (70) | High exposure risk |
| Private + Unencrypted + Sensitive data | Medium (50) | Internal risk |
| Private + Proper controls | Info (5) | Well-configured |
