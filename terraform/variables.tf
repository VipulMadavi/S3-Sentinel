variable "aws_region" {
  description = "AWS region for the test lab"
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Prefix for bucket names"
  type        = string
  default     = "sentinel-lab"
}
