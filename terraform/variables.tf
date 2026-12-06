variable "aws_region" {
  description = "AWS region to deploy resources into"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix applied to AWS resource names"
  type        = string
  default     = "ephemeral-share"
}

variable "instance_type" {
  description = "EC2 instance type for running the containerized FastAPI service"
  type        = string
  default     = "t3.micro"
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class"
  type        = string
  default     = "db.t4g.micro"
}

variable "db_name" {
  description = "PostgreSQL database name"
  type        = string
  default     = "ephemeral_share"
}

variable "db_username" {
  description = "PostgreSQL master username"
  type        = string
  default     = "ephemeral_user"
}

variable "db_password" {
  description = "PostgreSQL master password (pass via TF_VAR_db_password or terraform.tfvars)"
  type        = string
  sensitive   = true
}

variable "allowed_ssh_cidr" {
  description = "Your IPv4 CIDR block permitted to SSH into EC2 (e.g. 203.0.113.10/32)"
  type        = string
}

variable "key_name" {
  description = "Optional existing AWS EC2 Key Pair name for SSH access"
  type        = string
  default     = null
}

variable "container_image" {
  description = "Docker image URI to run on EC2 (e.g. ghcr.io/<user>/ephemeral-share:latest)"
  type        = string
}
