"""
Compliance Scanner
==================
Checks for common compliance framework requirements:
  - CIS AWS Foundations Benchmark
  - PCI-DSS relevant controls
  - SOC2 relevant controls
  - GDPR-relevant data handling
"""


class ComplianceScanner:

    def scan(self, plan: dict) -> list[dict]:
        findings = []
        for change in plan.get("resource_changes", []):
            actions = change.get("change", {}).get("actions", [])
            if "no-op" in actions and len(actions) == 1:
                continue
            rtype   = change.get("type", "")
            address = change.get("address", "")
            after   = change.get("change", {}).get("after") or {}
            findings += self._check(rtype, address, after)
        return findings

    def _check(self, rtype, address, cfg) -> list[dict]:
        checks = {
            "aws_s3_bucket":           self._s3_compliance,
            "aws_cloudtrail":          self._cloudtrail_compliance,
            "aws_config_configuration_recorder": self._config_recorder,
            "aws_vpc":                 self._vpc_flow_logs_hint,
            "aws_rds_instance":        self._rds_compliance,
            "aws_db_instance":         self._rds_compliance,
            "aws_iam_account_password_policy": self._iam_password_policy,
        }
        fn = checks.get(rtype)
        return fn(address, cfg) if fn else []

    def _s3_compliance(self, address, cfg) -> list[dict]:
        findings = []
        if not cfg.get("logging"):
            findings.append(self._finding(
                "COMP-001", "medium",
                "S3 bucket access logging not enabled (CIS 2.6 / PCI-DSS 10.2)",
                f"Resource `{address}` does not configure `logging`. "
                "Enable access logging to satisfy CIS AWS 2.6 and PCI-DSS requirement 10.2.",
                address, "s3_enable_logging", {"framework": ["CIS-2.6", "PCI-10.2"]},
            ))
        if not cfg.get("lifecycle_rule"):
            findings.append(self._finding(
                "COMP-002", "low",
                "S3 bucket has no lifecycle policy (GDPR data retention)",
                f"Resource `{address}` does not define a `lifecycle_rule`. "
                "For GDPR compliance, define data retention periods and automatic deletion.",
                address, "s3_lifecycle_policy", {"framework": ["GDPR"]},
            ))
        return findings

    def _cloudtrail_compliance(self, address, cfg) -> list[dict]:
        findings = []
        if not cfg.get("is_multi_region_trail", False):
            findings.append(self._finding(
                "COMP-010", "medium",
                "CloudTrail is not multi-region (CIS 2.1)",
                f"Resource `{address}` does not set `is_multi_region_trail = true`. "
                "CIS AWS 2.1 requires multi-region CloudTrail to capture all API activity.",
                address, "cloudtrail_multi_region", {"framework": ["CIS-2.1"]},
            ))
        if not cfg.get("include_global_service_events", True):
            findings.append(self._finding(
                "COMP-011", "medium",
                "CloudTrail excludes global service events (CIS 2.1)",
                f"Resource `{address}` sets `include_global_service_events = false`. "
                "Global events (IAM, STS) must be captured for CIS compliance.",
                address, "cloudtrail_global_events", {"framework": ["CIS-2.1"]},
            ))
        return findings

    def _config_recorder(self, address, cfg) -> list[dict]:
        if not cfg.get("recording_group", {}).get("all_supported", False):
            return [self._finding(
                "COMP-020", "medium",
                "AWS Config recorder not set to capture all resource types (CIS 2.5)",
                f"Resource `{address}` does not set `all_supported = true` in recording_group.",
                address, "config_all_resources", {"framework": ["CIS-2.5"]},
            )]
        return []

    def _vpc_flow_logs_hint(self, address, cfg) -> list[dict]:
        return [self._finding(
            "COMP-030", "low",
            "Ensure VPC flow logs are enabled for this VPC (CIS 2.9)",
            f"Resource `{address}` creates/modifies a VPC. Verify that an `aws_flow_log` resource "
            "exists for this VPC to satisfy CIS AWS 2.9.",
            address, "vpc_enable_flow_logs", {"framework": ["CIS-2.9"]},
        )]

    def _rds_compliance(self, address, cfg) -> list[dict]:
        findings = []
        if not cfg.get("enabled_cloudwatch_logs_exports"):
            findings.append(self._finding(
                "COMP-040", "medium",
                "RDS instance not exporting logs to CloudWatch (PCI-DSS 10.2)",
                f"Resource `{address}` does not set `enabled_cloudwatch_logs_exports`. "
                "Export audit/error/slow query logs for PCI-DSS 10.2 compliance.",
                address, "rds_enable_log_export", {"framework": ["PCI-10.2"]},
            ))
        if not cfg.get("iam_database_authentication_enabled", False):
            findings.append(self._finding(
                "COMP-041", "low",
                "RDS IAM authentication not enabled (SOC2 access control)",
                f"Resource `{address}` does not enable `iam_database_authentication_enabled`. "
                "IAM-based DB auth provides centralised access control and audit trails.",
                address, "rds_iam_auth", {"framework": ["SOC2"]},
            ))
        return findings

    def _iam_password_policy(self, address, cfg) -> list[dict]:
        findings = []
        checks = [
            ("require_uppercase_characters", "Require uppercase", "CIS-1.5"),
            ("require_lowercase_characters", "Require lowercase", "CIS-1.6"),
            ("require_symbols",              "Require symbols",   "CIS-1.7"),
            ("require_numbers",              "Require numbers",   "CIS-1.8"),
        ]
        for key, label, cis_ref in checks:
            if cfg.get(key) is False:
                findings.append(self._finding(
                    "COMP-050", "medium",
                    f"IAM password policy: {label} disabled ({cis_ref})",
                    f"Resource `{address}` sets `{key} = false`. Enable for CIS {cis_ref}.",
                    address, "iam_password_policy", {"framework": [cis_ref]},
                ))
        min_len = cfg.get("minimum_password_length", 0)
        if min_len < 14:
            findings.append(self._finding(
                "COMP-051", "medium",
                f"IAM password minimum length is {min_len} (CIS-1.9 requires ≥14)",
                f"Resource `{address}` sets `minimum_password_length = {min_len}`. CIS 1.9 requires ≥14.",
                address, "iam_password_policy", {"framework": ["CIS-1.9"]},
            ))
        return findings

    def _finding(self, rule_id, severity, title, description, resource, rule, detail) -> dict:
        return {
            "id":          rule_id,
            "scanner":     "compliance",
            "severity":    severity,
            "title":       title,
            "description": description,
            "resource":    resource,
            "rule":        rule,
            "detail":      detail,
        }
