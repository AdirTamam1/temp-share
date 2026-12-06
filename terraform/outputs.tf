output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.main.id
}

output "app_public_ip" {
  description = "Public IPv4 address of the EC2 application server"
  value       = aws_instance.app.public_ip
}

output "app_url" {
  description = "HTTP URL of the deployed application (place behind HTTPS/Caddy/ALB for browser Web Crypto)"
  value       = "http://${aws_instance.app.public_ip}"
}

output "rds_endpoint" {
  description = "Private RDS PostgreSQL endpoint"
  value       = aws_db_instance.postgres.endpoint
}
