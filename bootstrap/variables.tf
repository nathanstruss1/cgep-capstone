variable "aws_region" {
  type        = string
  description = "Region for the state bucket. Use the same one as the workload."
  default     = "us-east-1"
}

variable "github_owner" {
  type        = string
  description = "GitHub user or organisation that owns the fork."
}

variable "github_repo" {
  type        = string
  description = "Repository name, without the owner."
}

variable "github_owner_id" {
  type        = string
  description = "Numeric owner id: gh api repos/OWNER/REPO --jq .owner.id"
}

variable "github_repo_id" {
  type        = string
  description = "Numeric repository id: gh api repos/OWNER/REPO --jq .id"
}

variable "immutable_subject" {
  type        = bool
  description = "True for repositories created, renamed or transferred after 15 July 2026."
  default     = true
}

variable "create_oidc_provider" {
  type        = bool
  description = "An AWS account holds one GitHub identity provider. Set false if yours already has it."
  default     = true
}
