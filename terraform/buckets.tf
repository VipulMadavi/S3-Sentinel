# --- Bucket 1: Well-configured (control group) ---
resource "aws_s3_bucket" "secure" {
  bucket = "${var.prefix}-secure-${local.suffix}"
}

resource "aws_s3_bucket_versioning" "secure" {
  bucket = aws_s3_bucket.secure.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure" {
  bucket = aws_s3_bucket.secure.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "secure" {
  bucket                  = aws_s3_bucket.secure.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_logging" "secure" {
  bucket        = aws_s3_bucket.secure.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "secure/"
}

resource "aws_s3_bucket_lifecycle_configuration" "secure" {
  bucket = aws_s3_bucket.secure.id

  rule {
    id     = "cleanup-incomplete-uploads"
    status = "Enabled"

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# --- Bucket 2: Public access (intentionally vulnerable) ---
resource "aws_s3_bucket" "public_exposed" {
  bucket = "${var.prefix}-public-exposed-${local.suffix}"
}

resource "aws_s3_bucket_public_access_block" "public_exposed" {
  bucket                  = aws_s3_bucket.public_exposed.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public_exposed" {
  bucket = aws_s3_bucket.public_exposed.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.public_exposed.arn}/*"
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.public_exposed]
}

# --- Bucket 3: No encryption, no versioning ---
resource "aws_s3_bucket" "unencrypted" {
  bucket = "${var.prefix}-unencrypted-${local.suffix}"
}

resource "aws_s3_bucket_public_access_block" "unencrypted" {
  bucket                  = aws_s3_bucket.unencrypted.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Bucket 4: Overly permissive policy (wildcard actions) ---
resource "aws_s3_bucket" "overpermissive" {
  bucket = "${var.prefix}-overpermissive-${local.suffix}"
}

resource "aws_s3_bucket_public_access_block" "overpermissive" {
  bucket                  = aws_s3_bucket.overpermissive.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "overpermissive" {
  bucket = aws_s3_bucket.overpermissive.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "WildcardAccess"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.overpermissive.arn,
          "${aws_s3_bucket.overpermissive.arn}/*"
        ]
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.overpermissive]
}

# --- Bucket 5: Logging target ---
resource "aws_s3_bucket" "logs" {
  bucket = "${var.prefix}-logs-${local.suffix}"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# --- Bucket 6: Sensitive data with no protection ---
resource "aws_s3_bucket" "sensitive_exposed" {
  bucket = "${var.prefix}-sensitive-${local.suffix}"
}

resource "aws_s3_bucket_public_access_block" "sensitive_exposed" {
  bucket                  = aws_s3_bucket.sensitive_exposed.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Upload a dummy sensitive file for object scanner to detect
resource "aws_s3_object" "fake_key" {
  bucket  = aws_s3_bucket.sensitive_exposed.id
  key     = "secrets/api.key"
  content = "FAKE-KEY-FOR-TESTING-ONLY"
}

resource "aws_s3_object" "fake_env" {
  bucket  = aws_s3_bucket.sensitive_exposed.id
  key     = "config/.env"
  content = "DB_PASSWORD=fake-password-for-testing"
}

resource "aws_s3_object" "fake_csv" {
  bucket  = aws_s3_bucket.sensitive_exposed.id
  key     = "exports/customers.csv"
  content = "name,email,ssn\nJohn,john@example.com,000-00-0000"
}
