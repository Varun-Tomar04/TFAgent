"""
Cost Scanner
============
Detects potentially expensive or wasteful resource configurations
by analysing the Terraform plan without requiring external API calls.

For production use, integrate with the Infracost API for real cost data.
"""

# Rough monthly cost estimates (USD) for common resource types
# These are approximations for flagging purposes only
COST_ESTIMATES = {
    # EC2 instance types (on-demand, us-east-1)
    "p4d.24xlarge": 32_000,
    "p3.16xlarge":  12_000,
    "p3.8xlarge":    6_000,
    "x1e.32xlarge": 26_000,
    "x1.32xlarge":  13_000,
    "x1e.16xlarge": 13_000,
    "inf1.48xlarge": 5_000,
    "r6g.16xlarge":  3_000,
    "m5.24xlarge":   3_500,
    "c5.24xlarge":   3_000,
    "r5.24xlarge":   4_500,
    "r5.16xlarge":   3_000,
    "i3.16xlarge":   4_000,
    # Catch patterns
    "24xlarge": 3_000,
    "16xlarge": 2_000,
    "12xlarge": 1_500,
    "8xlarge":    800,
    "4xlarge":    400,
    "2xlarge":    200,
    "xlarge":     100,
    "large":       50,
    "small":       15,
    "micro":        8,
    "nano":         4,
}

EXPENSIVE_RDS_CLASSES = {
    "db.r5.24xlarge": 15_000,
    "db.r5.16xlarge": 10_000,
    "db.r5.12xlarge":  7_500,
    "db.r5.8xlarge":   5_000,
    "db.r5.4xlarge":   2_500,
    "db.r5.2xlarge":   1_200,
    "db.r5.xlarge":      600,
    "db.r6g.2xlarge":  1_000,
}


class CostScanner:

    EXPENSIVE_INSTANCE_THRESHOLD = 500    # USD/month
    LARGE_DISK_GB_THRESHOLD       = 1000  # GB
    LARGE_DISK_COST_PER_GB        = 0.10  # USD/GB/month (gp3)
    EXPENSIVE_DISK_THRESHOLD      = 200   # USD/month

    def scan(self, plan: dict) -> list[dict]:
        findings = []
        for change in plan.get("resource_changes", []):
            actions = change.get("change", {}).get("actions", [])
            if "no-op" in actions and len(actions) == 1:
                continue

            rtype   = change.get("type", "")
            address = change.get("address", "")
            after   = change.get("change", {}).get("after") or {}

            findings += self._check_resource(rtype, address, after, actions)

        return findings

    def _check_resource(self, rtype, address, cfg, actions) -> list[dict]:
        checks = {
            "aws_instance":       self._ec2_cost,
            "aws_rds_instance":   self._rds_cost,
            "aws_db_instance":    self._rds_cost,
            "aws_ebs_volume":     self._ebs_cost,
            "aws_nat_gateway":    self._nat_cost,
            "aws_elasticsearch_domain": self._es_cost,
            "aws_opensearch_domain":    self._es_cost,
            "google_compute_instance":  self._gcp_instance_cost,
            "azurerm_virtual_machine":  self._azure_vm_cost,
        }
        fn = checks.get(rtype)
        if fn:
            return fn(address, cfg, actions)
        return []

    def _ec2_cost(self, address, cfg, actions) -> list[dict]:
        findings = []
        instance_type = cfg.get("instance_type", "")
        estimated = self._estimate_ec2(instance_type)

        if estimated >= self.EXPENSIVE_INSTANCE_THRESHOLD:
            sev = "high" if estimated >= 2000 else "medium"
            findings.append(self._finding(
                "COST-001", sev,
                f"Expensive EC2 instance type: {instance_type} (~${estimated:,}/mo)",
                f"Resource `{address}` uses `{instance_type}` estimated at ~${estimated:,}/month. "
                "Confirm this is the right size; consider Reserved Instances or Savings Plans for predictable workloads.",
                address, "ec2_right_size",
                {"instance_type": instance_type, "estimated_monthly_usd": estimated},
            ))

        # Check for missing auto-scaling (large single instances)
        if "8xlarge" in instance_type or "16xlarge" in instance_type or "24xlarge" in instance_type:
            if "create" in actions:
                findings.append(self._finding(
                    "COST-002", "info",
                    f"Large instance created without auto-scaling context",
                    f"Resource `{address}` is a very large instance. Ensure this is not a candidate for "
                    "an Auto Scaling Group which could reduce costs during low-traffic periods.",
                    address, "ec2_consider_asg",
                    {"instance_type": instance_type},
                ))

        return findings

    def _rds_cost(self, address, cfg, actions) -> list[dict]:
        findings = []
        instance_class = cfg.get("instance_class", "")
        estimated = EXPENSIVE_RDS_CLASSES.get(instance_class)

        if not estimated:
            # Pattern match
            for pattern, cost in EXPENSIVE_RDS_CLASSES.items():
                if pattern.split(".")[-1] in instance_class:
                    estimated = cost
                    break

        if estimated and estimated >= 500:
            sev = "high" if estimated >= 2000 else "medium"
            findings.append(self._finding(
                "COST-010", sev,
                f"Expensive RDS instance class: {instance_class} (~${estimated:,}/mo)",
                f"Resource `{address}` uses `{instance_class}` estimated at ~${estimated:,}/month. "
                "Consider Aurora Serverless for variable workloads or smaller instances with read replicas.",
                address, "rds_right_size",
                {"instance_class": instance_class, "estimated_monthly_usd": estimated},
            ))

        if not cfg.get("multi_az", False) and "create" in actions:
            findings.append(self._finding(
                "COST-011", "info",
                "RDS instance not configured for Multi-AZ (cost vs availability trade-off)",
                f"Resource `{address}` does not use Multi-AZ. For production, enable Multi-AZ for HA "
                "(note: ~doubles cost). For dev/test, this is expected.",
                address, "rds_consider_multi_az", {},
            ))

        return findings

    def _ebs_cost(self, address, cfg, actions) -> list[dict]:
        findings = []
        size_gb = cfg.get("size", 0)
        volume_type = cfg.get("type", "gp2")

        if size_gb >= self.LARGE_DISK_GB_THRESHOLD:
            est_cost = size_gb * self.LARGE_DISK_COST_PER_GB
            findings.append(self._finding(
                "COST-020", "medium",
                f"Large EBS volume: {size_gb} GB (~${est_cost:.0f}/mo)",
                f"Resource `{address}` creates a {size_gb}GB EBS volume. "
                "Review whether this size is necessary and consider using S3 for archival data.",
                address, "ebs_review_size",
                {"size_gb": size_gb, "volume_type": volume_type, "estimated_monthly_usd": est_cost},
            ))

        if volume_type == "gp2" and size_gb >= 100:
            findings.append(self._finding(
                "COST-021", "low",
                f"EBS volume uses gp2 — consider migrating to gp3 to save ~20%",
                f"Resource `{address}` uses `gp2` volume type. gp3 provides same or better performance "
                "at ~20% lower cost.",
                address, "ebs_upgrade_to_gp3",
                {"volume_type": "gp2", "size_gb": size_gb},
            ))

        return findings

    def _nat_cost(self, address, cfg, actions) -> list[dict]:
        if "create" in actions:
            return [self._finding(
                "COST-030", "info",
                "NAT Gateway created (~$32/mo + data transfer costs)",
                f"Resource `{address}` creates a NAT Gateway. Base cost ~$32/month plus $0.045/GB data transfer. "
                "Ensure only necessary traffic routes through NAT; consider VPC endpoints for AWS services.",
                address, "nat_consider_endpoints",
                {"estimated_base_monthly_usd": 32},
            )]
        return []

    def _es_cost(self, address, cfg, actions) -> list[dict]:
        findings = []
        cluster = cfg.get("cluster_config", {})
        instance_type = cluster.get("instance_type", "")
        instance_count = cluster.get("instance_count", 1)
        estimated_per_node = self._estimate_ec2(instance_type.replace(".search", ""))
        total = estimated_per_node * instance_count

        if total >= 500:
            findings.append(self._finding(
                "COST-040", "medium",
                f"Elasticsearch/OpenSearch cluster estimated at ~${total:,}/mo",
                f"Resource `{address}` runs {instance_count}× `{instance_type}`. "
                "Review sizing and consider UltraWarm or Cold Storage tiers for infrequent data.",
                address, "es_review_sizing",
                {"instance_type": instance_type, "instance_count": instance_count, "estimated_monthly_usd": total},
            ))
        return findings

    def _gcp_instance_cost(self, address, cfg, actions) -> list[dict]:
        machine_type = cfg.get("machine_type", "")
        if any(large in machine_type for large in ["n2-standard-32", "n2-standard-64", "n2-highmem", "m2-", "c2-"]):
            return [self._finding(
                "COST-050", "medium",
                f"Large GCP Compute instance: {machine_type}",
                f"Resource `{address}` uses a large machine type. Review sizing and consider committed use discounts.",
                address, "gcp_right_size",
                {"machine_type": machine_type},
            )]
        return []

    def _azure_vm_cost(self, address, cfg, actions) -> list[dict]:
        vm_size = cfg.get("vm_size", "")
        if any(large in vm_size for large in ["Standard_M", "Standard_L", "Standard_G", "Standard_NC", "Standard_NV"]):
            return [self._finding(
                "COST-060", "medium",
                f"Large/GPU Azure VM: {vm_size}",
                f"Resource `{address}` uses `{vm_size}`. Review sizing and consider Azure Reservations.",
                address, "azure_right_size",
                {"vm_size": vm_size},
            )]
        return []

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #

    def _estimate_ec2(self, instance_type: str) -> int:
        if not instance_type:
            return 0
        if instance_type in COST_ESTIMATES:
            return COST_ESTIMATES[instance_type]
        for pattern, cost in COST_ESTIMATES.items():
            if pattern in instance_type:
                return cost
        return 0

    def _finding(self, rule_id, severity, title, description, resource, rule, detail) -> dict:
        return {
            "id":          rule_id,
            "scanner":     "cost",
            "severity":    severity,
            "title":       title,
            "description": description,
            "resource":    resource,
            "rule":        rule,
            "detail":      detail,
        }
