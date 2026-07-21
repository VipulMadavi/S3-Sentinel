# Minimum AWS Permissions for the Scanner

## Overview

S3 Sentinel requires **read-only** access to S3 resources and a few related services. It never creates, modifies, or deletes any AWS resources.

---

## Scanner Policy (JSON)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3SentinelBucketRead",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketLifecycleConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketTagging",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::*"
      ]
    },
    {
      "Sid": "S3SentinelObjectRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObjectAcl",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::*",
        "arn:aws:s3:::*/*"
      ]
    },
    {
      "Sid": "S3SentinelAccountLevel",
      "Effect": "Allow",
      "Action": [
        "s3:GetAccountPublicAccessBlock"
      ],
      "Resource": "*"
    },
    {
      "Sid": "S3SentinelIdentity",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Permission Breakdown

### Bucket Discovery

| Action | Purpose |
|--------|---------|
| `s3:ListAllMyBuckets` | Discover all S3 buckets in the account |
| `s3:GetBucketLocation` | Determine bucket region for regional API calls |

### Security Configuration Checks

| Action | Purpose |
|--------|---------|
| `s3:GetBucketPublicAccessBlock` | Check Block Public Access settings |
| `s3:GetBucketPolicy` | Retrieve bucket policy document for analysis |
| `s3:GetBucketPolicyStatus` | Check if policy grants public access |
| `s3:GetBucketAcl` | Inspect bucket-level ACL grants |
| `s3:GetBucketEncryption` | Check default encryption configuration |
| `s3:GetBucketVersioning` | Check versioning status |
| `s3:GetBucketLogging` | Check access logging configuration |
| `s3:GetBucketLifecycleConfiguration` | Check lifecycle rules |

### Object-Level Checks

| Action | Purpose |
|--------|---------|
| `s3:ListBucket` | List objects in a bucket (for object-level scanning) |
| `s3:GetObjectAcl` | Check individual object ACLs for public access |

### Account-Level

| Action | Purpose |
|--------|---------|
| `s3:GetAccountPublicAccessBlock` | Check account-wide Block Public Access |
| `sts:GetCallerIdentity` | Verify scanner identity and account |

### Metadata

| Action | Purpose |
|--------|---------|
| `s3:GetBucketTagging` | Read bucket tags for context/filtering |

---

## Security Considerations

- This policy grants **read-only** access — it cannot modify any S3 configuration
- Resource scoping: Bucket-level actions are scoped to `arn:aws:s3:::*` (all buckets in the account)
- Object-level actions are scoped to `arn:aws:s3:::*/*` (all objects)
- The scanner never reads object contents — only metadata and ACLs
- Consider adding conditions to restrict the scanner:

### Optional Conditions

```json
{
  "Condition": {
    "IpAddress": {
      "aws:SourceIp": ["10.0.0.0/8"]
    },
    "StringEquals": {
      "aws:RequestedRegion": ["us-east-1", "us-west-2"]
    }
  }
}
```

---

## Restricting to Specific Buckets

If you want to scan only specific buckets (e.g., in a CI pipeline):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3SentinelScopedAccess",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketLifecycleConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketLocation",
        "s3:GetBucketTagging",
        "s3:ListBucket",
        "s3:GetObjectAcl"
      ],
      "Resource": [
        "arn:aws:s3:::my-bucket-1",
        "arn:aws:s3:::my-bucket-1/*",
        "arn:aws:s3:::my-bucket-2",
        "arn:aws:s3:::my-bucket-2/*"
      ]
    },
    {
      "Sid": "S3SentinelListBuckets",
      "Effect": "Allow",
      "Action": "s3:ListAllMyBuckets",
      "Resource": "*"
    },
    {
      "Sid": "S3SentinelIdentity",
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    }
  ]
}
```

---

## Multi-Account Scanning

For scanning multiple accounts via AWS Organizations, add this trust policy to the scanner role in each target account:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::MANAGEMENT_ACCOUNT:role/S3SentinelOrchestrator"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "s3-sentinel-external-id"
        }
      }
    }
  ]
}
```

And add `sts:AssumeRole` to the orchestrator role in the management account:

```json
{
  "Sid": "AssumeS3SentinelRole",
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::*:role/S3SentinelScanner"
}
```

---

## Managed Policy Alternative

For convenience, you can use the AWS-managed `SecurityAudit` policy which includes all required permissions (plus much more). Only recommended for initial testing — prefer the minimal custom policy for production.

```bash
aws iam attach-user-policy \
  --user-name s3-sentinel-scanner \
  --policy-arn arn:aws:iam::aws:policy/SecurityAudit
```
