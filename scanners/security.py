"""
Security Scanner
================
Detects common infrastructure security misconfigurations in Terraform plans.
Covers AWS, GCP, and Azure resources.

Each check returns a finding dict:
  {
    "id":          str,   # unique rule ID e.g. "SEC-001"
    "scanner":     "security",
    "severity":    "critical" | "high" | "medium" | "low" | "info",
    "title":       str,
    "description": str,
    "resource":    str,   # terraform resource address
    "rule":        str,   # short rule name for remediation lookup
    "detail":      dict,  # raw evidence from the plan
  }
"""

from typing import Any


class SecurityScanner:

    def scan(self, plan: dict) -> list[dict]:
        findings = []
        for change in plan.get("resource_changes", []):
            actions = change.get("change", {}).get("actions", [])
            if "no-op" in actions and len(actions) == 1:
                continue  # skip unchanged resources

            rtype   = change.get("type", "")
            address = change.get("address", "")
            after   = change.get("change", {}).get("after") or {}

            findings += self._check_resource(rtype, address, after)

        return findings

    # ------------------------------------------------------------------ #
    #  Router                                                              #
    # ------------------------------------------------------------------ #

    def _check_resource(self, rtype: str, address: str, cfg: dict) -> list[dict]:
        checks = {
            # AWS
            "aws_security_group":          self._aws_sg,
            "aws_security_group_rule":     self._aws_sg_rule,
            "aws_s3_bucket":               self._aws_s3,
            "aws_s3_bucket_acl":           self._aws_s3_acl,
            "aws_s3_bucket_public_access_block": self._aws_s3_public_block,
            "aws_iam_policy":              self._aws_iam_policy,
            "aws_iam_role_policy":         self._aws_iam_policy,
            "aws_rds_instance":            self._aws_rds,
            "aws_db_instance":             self._aws_rds,
            "aws_instance":                self._aws_ec2,
            "aws_eks_cluster":             self._aws_eks,
            "aws_elasticsearch_domain":    self._aws_es,
            "aws_opensearch_domain":       self._aws_es,
            "aws_kms_key":                 self._aws_kms,
            "aws_lb":                      self._aws_lb,
            "aws_alb":                     self._aws_lb,
            "aws_cloudtrail":              self._aws_cloudtrail,
            # GCP
            "google_compute_firewall":     self._gcp_firewall,
            "google_storage_bucket":       self._gcp_storage,
            "google_container_cluster":    self._gcp_gke,
            "google_sql_database_instance": self._gcp_sql,
            # Azure
            "azurerm_network_security_group": self._azure_nsg,
            "azurerm_storage_account":     self._azure_storage,
        }
        fn = checks.get(rtype)
        if fn:
            return fn(address, cfg)
        return []

    # ------------------------------------------------------------------ #
    #  AWS Checks                                                          #
    # ------------------------------------------------------------------ #

    def _aws_sg(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        for rule_type in ("ingress", "egress"):
            for rule in cfg.get(rule_type, []):
                findings += self._check_open_cidr(address, rule, rule_type)
        return findings

    def _aws_sg_rule(self, address: str, cfg: dict) -> list[dict]:
        return self._check_open_cidr(address, cfg, cfg.get("type", "ingress"))

    def _check_open_cidr(self, address: str, rule: dict, direction: str) -> list[dict]:
        findings = []
        cidrs = rule.get("cidr_blocks", []) + rule.get("ipv6_cidr_blocks", [])
        open_cidrs = [c for c in cidrs if c in ("0.0.0.0/0", "::/0")]
        if not open_cidrs:
            return []

        from_port = rule.get("from_port", 0)
        to_port   = rule.get("to_port", 65535)
        protocol  = rule.get("protocol", "-1")

        # All-traffic open
        if protocol in ("-1", "all") or (from_port == 0 and to_port == 0):
            findings.append(self._finding(
                "SEC-001", "critical",
                f"Security group allows ALL {direction} traffic from internet",
                f"Resource `{address}` permits unrestricted {direction} traffic on all ports/protocols from {open_cidrs}. "
                "This exposes the resource to the entire internet.",
                address, "restrict_sg_cidr",
                {"direction": direction, "open_cidrs": open_cidrs, "protocol": protocol},
            ))
            return findings

        # Dangerous ports open to internet
        dangerous_ports = {
            22:   ("SSH",   "critical"),
            3389: ("RDP",   "critical"),
            3306: ("MySQL", "high"),
            5432: ("PostgreSQL", "high"),
            1521: ("Oracle DB",  "high"),
            27017:("MongoDB",    "high"),
            6379: ("Redis",      "high"),
            9200: ("Elasticsearch", "high"),
            2375: ("Docker daemon",  "critical"),
            2379: ("etcd",           "high"),
        }
        for port, (name, sev) in dangerous_ports.items():
            if from_port <= port <= to_port and direction == "ingress":
                findings.append(self._finding(
                    f"SEC-002", sev,
                    f"Security group exposes {name} port {port} to internet",
                    f"Resource `{address}` allows inbound {name} (port {port}) from {open_cidrs}. "
                    "Restrict this to specific trusted IP ranges.",
                    address, "restrict_sg_port",
                    {"port": port, "service": name, "open_cidrs": open_cidrs},
                ))

        return findings

    def _aws_s3(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if cfg.get("acl") in ("public-read", "public-read-write", "authenticated-read"):
            sev = "critical" if cfg.get("acl") == "public-read-write" else "high"
            findings.append(self._finding(
                "SEC-010", sev,
                f"S3 bucket has public ACL: {cfg['acl']}",
                f"Resource `{address}` is configured with ACL `{cfg['acl']}`. "
                "Public ACLs can expose sensitive data to the internet.",
                address, "s3_remove_public_acl",
                {"acl": cfg["acl"]},
            ))

        if not cfg.get("server_side_encryption_configuration"):
            findings.append(self._finding(
                "SEC-011", "medium",
                "S3 bucket has no server-side encryption configured",
                f"Resource `{address}` does not define `server_side_encryption_configuration`. "
                "Enable SSE-S3 or SSE-KMS to encrypt data at rest.",
                address, "s3_enable_encryption",
                {},
            ))

        if cfg.get("versioning") and not cfg["versioning"].get("enabled", False):
            findings.append(self._finding(
                "SEC-012", "low",
                "S3 bucket versioning is disabled",
                f"Resource `{address}` has versioning explicitly disabled. "
                "Enable versioning to protect against accidental deletions.",
                address, "s3_enable_versioning",
                {},
            ))
        return findings

    def _aws_s3_acl(self, address: str, cfg: dict) -> list[dict]:
        if cfg.get("acl") in ("public-read", "public-read-write"):
            return [self._finding(
                "SEC-010", "critical",
                f"S3 bucket ACL resource sets public access: {cfg.get('acl')}",
                f"Resource `{address}` explicitly sets a public ACL.",
                address, "s3_remove_public_acl", {"acl": cfg.get("acl")},
            )]
        return []

    def _aws_s3_public_block(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        blocks = {
            "block_public_acls":       "block public ACLs",
            "block_public_policy":     "block public bucket policies",
            "ignore_public_acls":      "ignore public ACLs",
            "restrict_public_buckets": "restrict public buckets",
        }
        for key, desc in blocks.items():
            if cfg.get(key) is False:
                findings.append(self._finding(
                    "SEC-013", "high",
                    f"S3 public access block disables: {desc}",
                    f"Resource `{address}` explicitly sets `{key} = false`. "
                    "All four S3 public access block settings should be `true` unless intentionally serving public content.",
                    address, "s3_public_access_block",
                    {key: False},
                ))
        return findings

    def _aws_iam_policy(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        policy_doc = cfg.get("policy") or cfg.get("policy_document", "")
        if not policy_doc:
            return []

        import json
        try:
            doc = json.loads(policy_doc) if isinstance(policy_doc, str) else policy_doc
        except Exception:
            return []

        for stmt in doc.get("Statement", []):
            effect  = stmt.get("Effect", "")
            actions = stmt.get("Action", [])
            resource = stmt.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resource, str):
                resource = [resource]

            if effect == "Allow" and "*" in actions and "*" in resource:
                findings.append(self._finding(
                    "SEC-020", "critical",
                    "IAM policy grants full admin privileges (Action:* Resource:*)",
                    f"Resource `{address}` contains a policy statement that allows ALL actions on ALL resources. "
                    "This is equivalent to root access and violates least-privilege.",
                    address, "iam_restrict_wildcard",
                    {"actions": actions, "resources": resource},
                ))
            elif effect == "Allow" and "*" in actions:
                findings.append(self._finding(
                    "SEC-021", "high",
                    "IAM policy uses Action:* wildcard",
                    f"Resource `{address}` allows all actions on specific resources. "
                    "Enumerate the specific actions required instead.",
                    address, "iam_restrict_wildcard",
                    {"actions": actions},
                ))
        return findings

    def _aws_rds(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if cfg.get("publicly_accessible", False):
            findings.append(self._finding(
                "SEC-030", "critical",
                "RDS instance is publicly accessible",
                f"Resource `{address}` has `publicly_accessible = true`. "
                "Database instances should never be directly exposed to the internet.",
                address, "rds_disable_public_access", {},
            ))
        if not cfg.get("storage_encrypted", False):
            findings.append(self._finding(
                "SEC-031", "high",
                "RDS instance has no storage encryption",
                f"Resource `{address}` does not enable `storage_encrypted`. "
                "Enable encryption at rest to protect sensitive data.",
                address, "rds_enable_encryption", {},
            ))
        if cfg.get("deletion_protection") is False:
            findings.append(self._finding(
                "SEC-032", "medium",
                "RDS instance has deletion protection disabled",
                f"Resource `{address}` explicitly disables `deletion_protection`. "
                "Enable this to prevent accidental database deletion.",
                address, "rds_enable_deletion_protection", {},
            ))
        if not cfg.get("backup_retention_period") or cfg["backup_retention_period"] == 0:
            findings.append(self._finding(
                "SEC-033", "medium",
                "RDS instance has no automated backups",
                f"Resource `{address}` has `backup_retention_period` set to 0 or unset.",
                address, "rds_enable_backups", {},
            ))
        return findings

    def _aws_ec2(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if cfg.get("associate_public_ip_address", False):
            findings.append(self._finding(
                "SEC-040", "medium",
                "EC2 instance has public IP association enabled",
                f"Resource `{address}` will receive a public IP. "
                "Consider placing instances behind a load balancer in a private subnet.",
                address, "ec2_disable_public_ip", {},
            ))
        metadata = cfg.get("metadata_options", {})
        if metadata.get("http_tokens", "optional") == "optional":
            findings.append(self._finding(
                "SEC-041", "high",
                "EC2 instance metadata service (IMDSv2) not enforced",
                f"Resource `{address}` allows IMDSv1 (`http_tokens = optional`). "
                "Enforce IMDSv2 to prevent SSRF-based credential theft (used in Capital One breach).",
                address, "ec2_enforce_imdsv2", {},
            ))
        return findings

    def _aws_eks(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        endpoint = cfg.get("kubernetes_network_config", {})
        vpc_config = cfg.get("vpc_config", {})
        if vpc_config.get("endpoint_public_access", True):
            findings.append(self._finding(
                "SEC-050", "high",
                "EKS cluster API endpoint is publicly accessible",
                f"Resource `{address}` has `endpoint_public_access = true`. "
                "Restrict or disable public API access and use private endpoint.",
                address, "eks_disable_public_endpoint", {},
            ))
        return findings

    def _aws_es(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if not cfg.get("encrypt_at_rest", {}).get("enabled", False):
            findings.append(self._finding(
                "SEC-060", "high",
                "Elasticsearch/OpenSearch domain not encrypted at rest",
                f"Resource `{address}` does not enable `encrypt_at_rest`.",
                address, "es_enable_encryption", {},
            ))
        if not cfg.get("node_to_node_encryption", {}).get("enabled", False):
            findings.append(self._finding(
                "SEC-061", "medium",
                "Elasticsearch/OpenSearch node-to-node encryption disabled",
                f"Resource `{address}` does not enable `node_to_node_encryption`.",
                address, "es_enable_node_encryption", {},
            ))
        return findings

    def _aws_kms(self, address: str, cfg: dict) -> list[dict]:
        if cfg.get("enable_key_rotation") is False:
            return [self._finding(
                "SEC-070", "medium",
                "KMS key rotation is disabled",
                f"Resource `{address}` has `enable_key_rotation = false`. "
                "Enable automatic annual key rotation.",
                address, "kms_enable_rotation", {},
            )]
        return []

    def _aws_lb(self, address: str, cfg: dict) -> list[dict]:
        if cfg.get("internal") is False and cfg.get("drop_invalid_header_fields") is False:
            return [self._finding(
                "SEC-080", "low",
                "Public ALB does not drop invalid HTTP header fields",
                f"Resource `{address}` should set `drop_invalid_header_fields = true` to improve security.",
                address, "alb_drop_invalid_headers", {},
            )]
        return []

    def _aws_cloudtrail(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if not cfg.get("enable_log_file_validation", False):
            findings.append(self._finding(
                "SEC-090", "medium",
                "CloudTrail log file validation disabled",
                f"Resource `{address}` does not enable `enable_log_file_validation`. "
                "Enable this to detect log tampering.",
                address, "cloudtrail_log_validation", {},
            ))
        return findings

    # ------------------------------------------------------------------ #
    #  GCP Checks                                                          #
    # ------------------------------------------------------------------ #

    def _gcp_firewall(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        for allow in cfg.get("allow", []):
            if cfg.get("source_ranges") and "0.0.0.0/0" in cfg.get("source_ranges", []):
                ports = allow.get("ports", [])
                protocol = allow.get("protocol", "all")
                if protocol in ("all", "tcp") and (not ports or "0-65535" in ports):
                    findings.append(self._finding(
                        "SEC-100", "critical",
                        "GCP firewall allows all ingress traffic from internet",
                        f"Resource `{address}` permits 0.0.0.0/0 on all TCP ports.",
                        address, "gcp_restrict_firewall", {"source_ranges": cfg.get("source_ranges")},
                    ))
        return findings

    def _gcp_storage(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        for binding in cfg.get("iam_configuration", {}).get("bindings", []):
            if "allUsers" in binding.get("members", []) or "allAuthenticatedUsers" in binding.get("members", []):
                findings.append(self._finding(
                    "SEC-110", "critical",
                    "GCS bucket is publicly accessible via IAM",
                    f"Resource `{address}` grants access to `allUsers` or `allAuthenticatedUsers`.",
                    address, "gcp_remove_public_bucket_iam", {},
                ))
        if not cfg.get("uniform_bucket_level_access"):
            findings.append(self._finding(
                "SEC-111", "medium",
                "GCS bucket uniform access not enabled",
                f"Resource `{address}` does not enable `uniform_bucket_level_access`.",
                address, "gcp_bucket_uniform_access", {},
            ))
        return findings

    def _gcp_gke(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if not cfg.get("private_cluster_config", {}).get("enable_private_nodes", False):
            findings.append(self._finding(
                "SEC-120", "high",
                "GKE cluster nodes are not private",
                f"Resource `{address}` does not enable private nodes.",
                address, "gke_private_nodes", {},
            ))
        if cfg.get("master_auth", {}).get("username"):
            findings.append(self._finding(
                "SEC-121", "high",
                "GKE cluster has basic authentication enabled",
                f"Resource `{address}` sets a username/password for the master. Disable basic auth.",
                address, "gke_disable_basic_auth", {},
            ))
        return findings

    def _gcp_sql(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        for auth_network in cfg.get("settings", {}).get("ip_configuration", {}).get("authorized_networks", []):
            if auth_network.get("value") == "0.0.0.0/0":
                findings.append(self._finding(
                    "SEC-130", "critical",
                    "Cloud SQL instance allows connections from all IPs",
                    f"Resource `{address}` has 0.0.0.0/0 in authorized_networks.",
                    address, "gcp_sql_restrict_network", {},
                ))
        return findings

    # ------------------------------------------------------------------ #
    #  Azure Checks                                                        #
    # ------------------------------------------------------------------ #

    def _azure_nsg(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        for rule in cfg.get("security_rule", []):
            if (rule.get("access") == "Allow"
                    and rule.get("direction") == "Inbound"
                    and rule.get("source_address_prefix") in ("*", "Internet", "0.0.0.0/0")
                    and rule.get("destination_port_range") == "*"):
                findings.append(self._finding(
                    "SEC-200", "critical",
                    "Azure NSG allows all inbound internet traffic",
                    f"Resource `{address}` has a rule permitting all inbound traffic from Internet/any.",
                    address, "azure_restrict_nsg", {"rule_name": rule.get("name")},
                ))
        return findings

    def _azure_storage(self, address: str, cfg: dict) -> list[dict]:
        findings = []
        if cfg.get("allow_blob_public_access", True):
            findings.append(self._finding(
                "SEC-210", "high",
                "Azure storage account allows public blob access",
                f"Resource `{address}` has `allow_blob_public_access = true`.",
                address, "azure_disable_public_blob", {},
            ))
        if not cfg.get("https_traffic_only_enabled", True):
            findings.append(self._finding(
                "SEC-211", "high",
                "Azure storage account allows non-HTTPS traffic",
                f"Resource `{address}` has `https_traffic_only_enabled = false`.",
                address, "azure_storage_https_only", {},
            ))
        return findings

    # ------------------------------------------------------------------ #
    #  Finding factory                                                     #
    # ------------------------------------------------------------------ #

    def _finding(self, rule_id, severity, title, description, resource, rule, detail) -> dict:
        return {
            "id":          rule_id,
            "scanner":     "security",
            "severity":    severity,
            "title":       title,
            "description": description,
            "resource":    resource,
            "rule":        rule,
            "detail":      detail,
        }
