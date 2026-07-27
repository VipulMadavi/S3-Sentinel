# S3 Sentinel — Terraform Vulnerable Lab
# Creates intentionally misconfigured S3 buckets for testing the scanner.
# WARNING: These buckets have security issues ON PURPOSE. Do NOT use in production.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "s3-sentinel"
      Environment = "testing"
      ManagedBy   = "terraform"
      Purpose     = "vulnerability-lab"
    }
  }
}

# Random suffix to avoid bucket name collisions
resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  suffix = random_id.suffix.hex
}
