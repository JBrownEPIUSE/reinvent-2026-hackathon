variable "name" {
  type    = string
  default = "ergo-roaster"
}

variable "environment" {
  type    = string
  default = "dev"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "owner" {
  type        = string
  description = "Owner tag value (team or person). No default on purpose: tagging is not optional."
}

variable "cost_center" {
  type    = string
  default = "reinvent-2026-hackathon"
}

variable "model_id" {
  type        = string
  description = "Bedrock inference profile id for Ergo"
  default     = "us.amazon.ergo-1.0"
}

variable "foundation_model" {
  type    = string
  default = "amazon.ergo-1.0"
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "deployer_role_arn" {
  type        = string
  description = "Scoped deployer role from infra/bootstrap. Empty = ambient credentials."
  default     = ""
}
