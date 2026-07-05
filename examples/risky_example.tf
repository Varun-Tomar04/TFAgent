# examples/risky_example.tf
# ─────────────────────────────────────────────────────────────────────────────
# This file contains INTENTIONAL misconfigurations to demonstrate the agent's
# detection capabilities. Use it to generate a test plan JSON.
#
# Run: terraform init && terraform plan -out=tfplan.binary
#      terraform show -json tfplan.binary > tfplan.json
#      python3 ../agent.py --plan tfplan.json --report-only
# ─────────────────────────────────────────────────────────────────────────────

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# ❌ ISSUE: S3 bucket with public ACL — agent should flag as CRITICAL
resource "aws_s3_bucket" "data_store" {
  bucket = "my-company-sensitive-data"

  tags = {
    Environment = "production"
    CostCenter  = "engineering"
  }
}

resource "aws_s3_bucket_acl" "data_store_acl" {
  bucket = aws_s3_bucket.data_store.id
  acl    = "public-read"  # ❌ CRITICAL: Public read access to sensitive data bucket
}

resource "aws_s3_bucket_versioning" "data_store_versioning" {
  bucket = aws_s3_bucket.data_store.id
  versioning_configuration {
    status = "Disabled"  # ❌ MEDIUM: Versioning disabled — no recovery from accidental deletes
  }
}

# ❌ ISSUE: No server-side encryption on S3 — agent should flag as HIGH
# Missing: aws_s3_bucket_server_side_encryption_configuration

# ❌ ISSUE: RDS with publicly accessible flag — agent should flag as CRITICAL
resource "aws_db_instance" "main_db" {
  identifier        = "prod-main-db"
  engine            = "postgres"
  engine_version    = "14"
  instance_class    = "db.r6g.4xlarge"  # ❌ COST: Very large instance — agent should flag
  allocated_storage = 500

  db_name  = "appdb"
  username = "admin"
  password = "SuperSecret123!"  # ❌ CRITICAL: Hardcoded credentials

  publicly_accessible    = true   # ❌ CRITICAL: DB exposed to internet
  skip_final_snapshot    = true   # ❌ HIGH: No final snapshot = data loss risk on destroy
  deletion_protection    = false  # ❌ HIGH: Can be deleted without protection
  storage_encrypted      = false  # ❌ HIGH: No encryption at rest

  vpc_security_group_ids = [aws_security_group.wide_open.id]
}

# ❌ ISSUE: Security group allowing all traffic — agent should flag as CRITICAL
resource "aws_security_group" "wide_open" {
  name        = "wide-open-sg"
  description = "Allows all inbound traffic"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]  # ❌ CRITICAL: All traffic from anywhere
    description = ""
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ❌ ISSUE: IAM policy with wildcard permissions — agent should flag as CRITICAL
resource "aws_iam_policy" "overly_permissive" {
  name        = "app-policy"
  description = "Application IAM policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"          # ❌ CRITICAL: Wildcard action
        Resource = "*"          # ❌ CRITICAL: Wildcard resource
      }
    ]
  })
}

# ❌ ISSUE: EC2 instance — large, no monitoring — agent should flag cost risk
resource "aws_instance" "app_server" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "c5.18xlarge"  # ❌ COST: Very large instance type

  monitoring = false  # ❌ LOW: Detailed monitoring disabled

  tags = {
    Name = "app-server"
  }
}

# ✅ GOOD: This is fine — agent should not flag this
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name        = "main-vpc"
    Environment = "production"
  }
}
