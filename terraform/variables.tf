variable "aws_region" {
  type        = string
  description = "AWS region for the workload and its baseline."
  default     = "us-east-1"
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch log retention. The gate requires at least 365."
  default     = 365
}

variable "evidence_retention_mode" {
  type        = string
  description = "Object Lock mode. COMPLIANCE cannot be shortened or bypassed by anyone, root included, so the bucket cannot be deleted until every lock expires."
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_retention_mode)
    error_message = "Use GOVERNANCE or COMPLIANCE."
  }
}

variable "evidence_retention_days" {
  type        = number
  description = "Default Object Lock retention for evidence."
  default     = 90

  validation {
    condition     = var.evidence_retention_days >= 30
    error_message = "Keep evidence for at least 30 days."
  }
}

variable "lambda_reserved_concurrency" {
  type        = number
  description = "Reserved concurrency for the intake function. AWS keeps some capacity unreserved, so a new account with a low concurrency quota needs a quota increase first."
  default     = 10
}

variable "api_rate_limit" {
  type        = number
  description = "Steady-state API requests per second."
  default     = 20
}

variable "api_burst_limit" {
  type        = number
  description = "API burst size."
  default     = 40
}

variable "alert_email" {
  type        = string
  description = "Address subscribed to security alarms. Empty means no subscription."
  default     = ""
}

variable "sandbox_teardown" {
  type        = bool
  description = "Let destroy empty the buckets, including GOVERNANCE-locked evidence. Never set this in production."
  default     = false
}
