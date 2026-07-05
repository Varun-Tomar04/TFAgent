"""
Diff Analyser
=============
Analyses the nature of changes in a plan — not what is configured,
but what is being *done*. Catches risky patterns like mass destruction,
force-replace on live resources, and dangerous drift.
"""


class DiffAnalyser:

    # Resources where replacement is almost always production-impacting
    HIGH_IMPACT_RESOURCE_TYPES = {
        "aws_rds_instance",
        "aws_db_instance",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_eks_cluster",
        "aws_ecs_cluster",
        "aws_vpc",
        "aws_subnet",
        "aws_internet_gateway",
        "aws_route_table",
        "aws_lb",
        "aws_alb",
        "aws_cloudfront_distribution",
        "aws_route53_zone",
        "google_container_cluster",
        "google_sql_database_instance",
        "google_compute_network",
        "azurerm_kubernetes_cluster",
        "azurerm_sql_server",
        "azurerm_virtual_network",
    }

    def scan(self, plan: dict) -> list[dict]:
        findings = []
        changes = plan.get("resource_changes", [])

        # Collect all actions for aggregate analysis
        destroys         = []
        replacements     = []
        drift_resources  = []

        for change in changes:
            actions = change.get("change", {}).get("actions", [])
            rtype   = change.get("type", "")
            address = change.get("address", "")
            after   = change.get("change", {}).get("after") or {}
            before  = change.get("change", {}).get("before") or {}

            if "delete" in actions and "create" not in actions:
                destroys.append((address, rtype))

            if "delete" in actions and "create" in actions:
                replacements.append((address, rtype))

            # Check for sensitive field changes
            findings += self._check_sensitive_changes(address, rtype, before, after, actions)

        # Aggregate: mass destruction
        if len(destroys) >= 5:
            sev = "critical" if len(destroys) >= 20 else "high"
            findings.append(self._finding(
                "DIFF-001", sev,
                f"Plan destroys {len(destroys)} resources",
                f"This plan destroys {len(destroys)} resources: "
                + ", ".join(f"`{a}`" for a, _ in destroys[:10])
                + ("..." if len(destroys) > 10 else "")
                + ". Verify this is intentional and that stateful data is backed up.",
                "plan",
                "review_mass_destruction",
                {"destroy_count": len(destroys), "resources": [a for a, _ in destroys]},
            ))

        # High-impact replacements (force-replace on critical resources)
        for address, rtype in replacements:
            if rtype in self.HIGH_IMPACT_RESOURCE_TYPES:
                findings.append(self._finding(
                    "DIFF-002", "critical",
                    f"Force-replacement of high-impact resource: {address}",
                    f"Resource `{address}` (type: `{rtype}`) will be **destroyed and recreated**. "
                    "This causes downtime for stateful/network resources. "
                    "Consider a blue/green strategy or in-place migration instead.",
                    address,
                    "review_replacement",
                    {"resource_type": rtype},
                ))

        # Any replacement at all
        if replacements and not any(r in self.HIGH_IMPACT_RESOURCE_TYPES for _, r in replacements):
            for address, rtype in replacements:
                findings.append(self._finding(
                    "DIFF-003", "medium",
                    f"Resource will be destroyed and recreated: {address}",
                    f"Resource `{address}` will be replaced (delete + create). "
                    "If this resource has state or serves traffic, plan for the interruption.",
                    address,
                    "review_replacement",
                    {"resource_type": rtype},
                ))

        return findings

    def _check_sensitive_changes(self, address, rtype, before, after, actions) -> list[dict]:
        findings = []

        if not before or not after:
            return findings

        # IAM policy body changed
        if rtype in ("aws_iam_policy", "aws_iam_role_policy"):
            if before.get("policy") != after.get("policy"):
                findings.append(self._finding(
                    "DIFF-010", "medium",
                    f"IAM policy document is changing: {address}",
                    f"Resource `{address}` has a modified policy document. "
                    "Review the diff carefully to ensure no privilege escalation is occurring.",
                    address, "review_iam_change", {},
                ))

        # Security group rules expanding
        if rtype in ("aws_security_group",):
            before_ingress = set(str(r) for r in before.get("ingress", []))
            after_ingress  = set(str(r) for r in after.get("ingress", []))
            new_rules = after_ingress - before_ingress
            if new_rules:
                findings.append(self._finding(
                    "DIFF-011", "medium",
                    f"Security group is gaining new ingress rules: {address}",
                    f"Resource `{address}` is adding {len(new_rules)} new ingress rule(s). "
                    "Verify these are intentional and not overly permissive.",
                    address, "review_sg_expansion",
                    {"new_rule_count": len(new_rules)},
                ))

        # RDS instance class downgrade (potential performance impact)
        if rtype in ("aws_rds_instance", "aws_db_instance"):
            before_class = before.get("instance_class", "")
            after_class  = after.get("instance_class", "")
            if before_class and after_class and before_class != after_class:
                findings.append(self._finding(
                    "DIFF-020", "medium",
                    f"RDS instance class changing: {before_class} → {after_class}",
                    f"Resource `{address}` is changing instance class from `{before_class}` to `{after_class}`. "
                    "This causes a brief outage during the maintenance window. Plan accordingly.",
                    address, "rds_instance_class_change",
                    {"before": before_class, "after": after_class},
                ))

        # VPC CIDR changes (almost always destructive to existing resources)
        if rtype == "aws_vpc":
            if before.get("cidr_block") != after.get("cidr_block"):
                findings.append(self._finding(
                    "DIFF-030", "critical",
                    f"VPC CIDR block is changing — all subnets/resources will be affected",
                    f"Resource `{address}` is changing its CIDR from `{before.get('cidr_block')}` "
                    f"to `{after.get('cidr_block')}`. This requires re-creating all dependent resources.",
                    address, "vpc_cidr_change",
                    {"before_cidr": before.get("cidr_block"), "after_cidr": after.get("cidr_block")},
                ))

        return findings

    def _finding(self, rule_id, severity, title, description, resource, rule, detail) -> dict:
        return {
            "id":          rule_id,
            "scanner":     "diff",
            "severity":    severity,
            "title":       title,
            "description": description,
            "resource":    resource,
            "rule":        rule,
            "detail":      detail,
        }
