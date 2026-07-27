output "secure_bucket" {
  description = "Well-configured bucket (should score 0)"
  value       = aws_s3_bucket.secure.id
}

output "public_exposed_bucket" {
  description = "Public bucket with exposed objects (should score HIGH)"
  value       = aws_s3_bucket.public_exposed.id
}

output "unencrypted_bucket" {
  description = "Bucket with no encryption or versioning (should score MEDIUM)"
  value       = aws_s3_bucket.unencrypted.id
}

output "overpermissive_bucket" {
  description = "Bucket with wildcard s3:* policy (should score CRITICAL)"
  value       = aws_s3_bucket.overpermissive.id
}

output "sensitive_bucket" {
  description = "Bucket with sensitive files exposed (should score CRITICAL)"
  value       = aws_s3_bucket.sensitive_exposed.id
}

output "logs_bucket" {
  description = "Logging target bucket"
  value       = aws_s3_bucket.logs.id
}
