variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "allowed_admin_cidr" {
  type = string
}

variable "db_password" {
  type      = string
  sensitive = true
}

