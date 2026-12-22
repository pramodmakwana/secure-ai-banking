variable "name" {
  description = "Prefix for resource names. The bucket name must be unique across AWS."
  type        = string
  default     = "secure-ai-banking"
}

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  description = "AWS account that owns the resources."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "An AWS account ID has 12 digits."
  }
}

variable "github_repository" {
  description = "The one repository whose releases may assume the role, as owner/name."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "Use owner/name, with no wildcard."
  }
}

variable "evidence_days" {
  description = "How long release evidence is kept and can't be deleted."
  type        = number
  default     = 365
}
