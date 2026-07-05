"""
Remediation Engine
==================
Maps scanner finding rule IDs to concrete HCL remediation snippets.
Each snippet is a ready-to-paste Terraform fix for the identified issue.

This is a key resume differentiator: the agent doesn't just report problems,
it generates actionable fixes.
"""


# Rule ID → HCL remediation template
# {resource} is replaced with the actual resource address at render time
REMEDIATIONS: dict[str, dict] = {

    # ── Security Group ────────────────────────────────────────────────────

    "restrict_sg_cidr": {
        "title": "Restrict security group to known IP ranges",
        "hcl": """\
# Replace 0.0.0.0/0 with specific trusted CIDR blocks.
# For internal services, use your VPC CIDR or a bastion host IP.
resource "aws_security_group" "example" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]   # Internal VPC range only
    description = "HTTPS from internal network"
  }
}""",
    },

    "restrict_sg_port": {
        "title": "Restrict dangerous port to known IP ranges",
        "hcl": """\
# Never expose SSH/RDP/DB ports to 0.0.0.0/0.
# Use a bastion host, VPN, or AWS Systems Manager Session Manager instead.
resource "aws_security_group" "example" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.1.2.3/32"]  # Bastion host IP only
    description = "SSH from bastion only"
  }
}

# Better: use SSM Session Manager and remove SSH entirely:
# https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html""",
    },

    # ── S3 ────────────────────────────────────────────────────────────────

    "s3_remove_public_acl": {
        "title": "Remove public S3 ACL and block public access",
        "hcl": """\
resource "aws_s3_bucket_acl" "example" {
  bucket = aws_s3_bucket.example.id
  acl    = "private"   # Changed from public-read / public-read-write
}

# Also add a public access block to prevent future changes:
resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.example.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}""",
    },

    "s3_enable_encryption": {
        "title": "Enable S3 server-side encryption",
        "hcl": """\
resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id

  rule {
    apply_server_side_encryption_by_default {
      # Option 1: SSE-S3 (simpler, AWS-managed keys)
      sse_algorithm = "AES256"

      # Option 2: SSE-KMS (customer-managed keys, recommended for sensitive data)
      # sse_algorithm     = "aws:kms"
      # kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = true   # Reduces KMS API costs
  }
}""",
    },

    "s3_enable_versioning": {
        "title": "Enable S3 bucket versioning",
        "hcl": """\
resource "aws_s3_bucket_versioning" "example" {
  bucket = aws_s3_bucket.example.id
  versioning_configuration {
    status = "Enabled"
  }
}""",
    },

    "s3_block_public_access": {
        "title": "Add S3 public access block",
        "hcl": """\
resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.example.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}""",
    },

    # ── IAM ───────────────────────────────────────────────────────────────

    "iam_remove_wildcard": {
        "title": "Replace wildcard IAM permissions with least-privilege policy",
        "hcl": """\
# Replace Action: * with only the specific actions needed.
# Use the AWS Policy Generator or IAM Access Analyzer to identify required permissions.
resource "aws_iam_policy" "example" {
  name        = "app-least-privilege"
  description = "Scoped policy following least-privilege principle"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        # List ONLY the specific actions your application actually uses:
        Action   = [
          "s3:GetObject",
          "s3:PutObject",
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
        ]
        # Scope to specific resources, not "*":
        Resource = [
          "arn:aws:s3:::your-bucket-name/*",
          "arn:aws:sqs:us-east-1:123456789:your-queue",
        ]
      }
    ]
  })
}

# Tip: run `aws iam generate-service-last-accessed-details` to see
# which actions are actually being used before locking down.""",
    },

    # ── RDS ───────────────────────────────────────────────────────────────

    "rds_disable_public": {
        "title": "Disable RDS public accessibility",
        "hcl": """\
resource "aws_db_instance" "example" {
  # ... your existing config ...

  publicly_accessible = false   # Changed from true

  # Place the DB in private subnets:
  db_subnet_group_name   = aws_db_subnet_group.private.name
  vpc_security_group_ids = [aws_security_group.rds_private.id]
}

resource "aws_db_subnet_group" "private" {
  name       = "rds-private-subnet-group"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
}""",
    },

    "rds_enable_encryption": {
        "title": "Enable RDS storage encryption",
        "hcl": """\
resource "aws_db_instance" "example" {
  # ... your existing config ...

  storage_encrypted = true
  kms_key_id        = aws_kms_key.rds.arn   # Use customer-managed key
}

resource "aws_kms_key" "rds" {
  description             = "KMS key for RDS encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  tags = {
    Purpose = "rds-encryption"
  }
}

# NOTE: Encryption can only be enabled at creation time.
# For existing unencrypted instances, you must:
#   1. Create a snapshot
#   2. Copy snapshot with encryption enabled
#   3. Restore from encrypted snapshot
#   4. Promote and cut over""",
    },

    "rds_enable_deletion_protection": {
        "title": "Enable RDS deletion protection and final snapshot",
        "hcl": """\
resource "aws_db_instance" "example" {
  # ... your existing config ...

  deletion_protection       = true    # Prevents accidental deletion
  skip_final_snapshot       = false   # Creates snapshot before deletion
  final_snapshot_identifier = "${var.environment}-${var.db_name}-final-snapshot"

  # Also enable automated backups:
  backup_retention_period = 7         # Days to retain automated backups
  backup_window           = "03:00-04:00"
}""",
    },

    "rds_remove_credentials": {
        "title": "Move RDS credentials to AWS Secrets Manager",
        "hcl": """\
# 1. Create a secret in Secrets Manager
resource "aws_secretsmanager_secret" "db_password" {
  name                    = "${var.environment}/db/password"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "db_password" {
  secret_id     = aws_secretsmanager_secret.db_password.id
  secret_string = var.db_password   # Passed in at apply time, never in code
}

# 2. Reference it in your RDS config
resource "aws_db_instance" "example" {
  # ... your existing config ...

  password = jsondecode(data.aws_secretsmanager_secret_version.db_password.secret_string)["password"]

  # Alternatively, use manage_master_user_password (Terraform 1.5+):
  # manage_master_user_password = true
}

# 3. In variables.tf — mark as sensitive so it never appears in logs:
variable "db_password" {
  type      = string
  sensitive = true
}""",
    },

    # ── EC2 ───────────────────────────────────────────────────────────────

    "ec2_enable_monitoring": {
        "title": "Enable EC2 detailed monitoring",
        "hcl": """\
resource "aws_instance" "example" {
  # ... your existing config ...

  monitoring = true   # Enables 1-minute CloudWatch metric granularity
                      # (default is 5-minute intervals)
}""",
    },

    "ec2_right_size": {
        "title": "Right-size EC2 instance type",
        "hcl": """\
# Start with a smaller instance and scale based on actual metrics.
# Use AWS Compute Optimizer to get data-driven recommendations.
resource "aws_instance" "example" {
  # ... your existing config ...

  instance_type = "t3.medium"   # Start here and scale up with evidence

  # Enable auto-scaling instead of a single large instance:
  # Consider using an aws_autoscaling_group with target tracking policies
}

# AWS Compute Optimizer command to get recommendations:
# aws compute-optimizer get-ec2-instance-recommendations \
#   --instance-arns arn:aws:ec2:us-east-1:123:instance/i-xxx""",
    },

    # ── EKS ───────────────────────────────────────────────────────────────

    "eks_enable_secrets_encryption": {
        "title": "Enable EKS secrets envelope encryption",
        "hcl": """\
resource "aws_eks_cluster" "example" {
  # ... your existing config ...

  encryption_config {
    resources = ["secrets"]
    provider {
      key_arn = aws_kms_key.eks.arn
    }
  }
}

resource "aws_kms_key" "eks" {
  description             = "EKS secrets encryption key"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}""",
    },

    "eks_enable_logging": {
        "title": "Enable EKS control plane logging",
        "hcl": """\
resource "aws_eks_cluster" "example" {
  # ... your existing config ...

  enabled_cluster_log_types = [
    "api",
    "audit",
    "authenticator",
    "controllerManager",
    "scheduler",
  ]
}""",
    },

    # ── KMS ───────────────────────────────────────────────────────────────

    "kms_enable_rotation": {
        "title": "Enable KMS automatic key rotation",
        "hcl": """\
resource "aws_kms_key" "example" {
  # ... your existing config ...

  enable_key_rotation = true   # Rotates key material annually (free for symmetric keys)
}""",
    },

    # ── CloudTrail ────────────────────────────────────────────────────────

    "cloudtrail_log_validation": {
        "title": "Enable CloudTrail log file validation",
        "hcl": """\
resource "aws_cloudtrail" "example" {
  # ... your existing config ...

  enable_log_file_validation = true   # Detects log tampering via SHA-256 hashes
}""",
    },

    # ── GCP ───────────────────────────────────────────────────────────────

    "gcp_restrict_firewall": {
        "title": "Restrict GCP firewall rule source ranges",
        "hcl": """\
resource "google_compute_firewall" "example" {
  name    = "allow-internal-https"
  network = google_compute_network.main.name

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  # Replace 0.0.0.0/0 with specific ranges:
  source_ranges = ["10.0.0.0/8"]   # Internal network only
  target_tags   = ["web-server"]   # Target specific instance tags
}""",
    },

    "gcp_bucket_uniform_access": {
        "title": "Enable GCS uniform bucket-level access",
        "hcl": """\
resource "google_storage_bucket" "example" {
  # ... your existing config ...

  uniform_bucket_level_access = true   # Disables per-object ACLs, enforces IAM only
}""",
    },

    "gke_private_nodes": {
        "title": "Enable GKE private nodes",
        "hcl": """\
resource "google_container_cluster" "example" {
  # ... your existing config ...

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false   # Keep false unless you don't need kubectl from outside
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }

  ip_allocation_policy {}   # Required for private clusters
}""",
    },

    # ── Azure ─────────────────────────────────────────────────────────────

    "azure_restrict_nsg": {
        "title": "Restrict Azure NSG inbound rules",
        "hcl": """\
resource "azurerm_network_security_group" "example" {
  # ... your existing config ...

  security_rule {
    name                       = "allow-https-inbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.0.0.0/8"   # Restrict to known ranges
    destination_address_prefix = "*"
  }

  # Add explicit deny-all rule at lowest priority:
  security_rule {
    name                       = "deny-all-inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}""",
    },

    "azure_disable_public_blob": {
        "title": "Disable Azure storage public blob access",
        "hcl": """\
resource "azurerm_storage_account" "example" {
  # ... your existing config ...

  allow_nested_items_to_be_public = false   # Replaces deprecated allow_blob_public_access
  public_network_access_enabled   = false   # Disable entirely if not serving public content
}""",
    },

    # ── Graph blast radius (GRAPH-001/002/003) ────────────────────────────

    "reduce_blast_radius": {
        "title": "Reduce destroy blast radius — split apply or pin lifecycle",
        "hcl": """\
# When destroying a resource with many transitive dependents, prefer one of:
#
# 1) Add a temporary `prevent_destroy` lifecycle while you migrate dependents:
resource "aws_vpc" "legacy" {
  # ... existing config ...
  lifecycle {
    prevent_destroy = true   # Remove only after dependents are migrated
  }
}
#
# 2) Split into a multi-stage apply:
#    stage 1 — destroy leaf dependents (instances, dbs, lbs)
#    stage 2 — destroy intermediate (subnets, security groups, route tables)
#    stage 3 — destroy the root (VPC) once nothing references it
#
# 3) For zero-downtime migration, stand up the replacement infrastructure first,
#    flip traffic, then destroy the legacy stack.""",
    },

    # ── Graph force-replace (GRAPH-004) ───────────────────────────────────

    "use_create_before_destroy": {
        "title": "Use create_before_destroy for force-replaced resources with dependents",
        "hcl": """\
# A force-replacement on a resource with many dependents risks downtime
# during the destroy/create window. Add create_before_destroy so the new
# resource is provisioned first and dependents are re-pointed atomically.
resource "aws_lb" "example" {
  # ... existing config ...
  lifecycle {
    create_before_destroy = true
  }
}

# For resources that don't support create_before_destroy (e.g. some
# stateful services), do a blue/green migration instead: provision the
# replacement under a new name, migrate traffic, then destroy the old one.""",
    },
}


class RemediationEngine:

    def suggest(self, findings: list[dict]) -> list[dict]:
        """
        For each finding that has a known remediation rule,
        return a remediation dict with the HCL snippet.
        Deduplicates: only one remediation per rule type.
        """
        seen_rules = set()
        remediations = []

        # Sort by severity so critical fixes come first
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: severity_order.get(f.get("severity", "info"), 4)
        )

        for finding in sorted_findings:
            rule = finding.get("rule")
            if not rule or rule in seen_rules:
                continue
            if rule not in REMEDIATIONS:
                continue

            seen_rules.add(rule)
            remediation = REMEDIATIONS[rule]
            remediations.append({
                "rule":        rule,
                "title":       remediation["title"],
                "hcl":         remediation["hcl"],
                "severity":    finding.get("severity"),
                "resource":    finding.get("resource"),
                "finding_id":  finding.get("id"),
            })

        return remediations
