variable "aws_region" {
  description = "AWS region for the reference build."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Resource name prefix."
  type        = string
  default     = "ai-redteam-gate"
}

variable "environment" {
  description = "Environment label."
  type        = string
  default     = "reference"
}

variable "vpc_cidr" {
  description = "CIDR block for the isolated VPC."
  type        = string
  default     = "10.60.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "Private subnet CIDR blocks."
  type        = list(string)
  default     = ["10.60.10.0/24", "10.60.20.0/24"]
}

variable "availability_zones" {
  description = "Pinned availability zones matching private_subnet_cidrs."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "container_image_tag" {
  description = "Immutable container tag for nightly runner."
  type        = string
  default     = "v0.1.0"
}

variable "log_retention_days" {
  description = "CloudWatch log retention days."
  type        = number
  default     = 365
}

variable "nightly_schedule_expression" {
  description = "EventBridge schedule expression for nightly full red-team suite."
  type        = string
  default     = "cron(0 3 * * ? *)"
}
