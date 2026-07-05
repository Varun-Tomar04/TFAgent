"""
Orchestrator — coordinates all scanners, scores risk, runs the LLM layer.

Scanner layer is deterministic (security, cost, diff, compliance, graph).
LLM layer is either:
  - agentic (default): bounded tool-calling loop via Investigator
  - single-shot:       LLMReasoner one-shot summary (--no-agentic)
  - fallback:          rule-based summary when no key / errors

The block/pass gate decision is always derived from _score_risk on the
deterministic findings — the LLM cannot influence it.
"""

import json
from typing import Optional

from scanners.security import SecurityScanner
from scanners.cost import CostScanner
from scanners.diff import DiffAnalyser
from scanners.compliance import ComplianceScanner
from scanners.graph import GraphScanner
from agents.investigator import Investigator
from tools.llm import LLMReasoner
from tools.remediation import RemediationEngine


class InfrastructureAgent:
    """
    Agentic orchestrator for Terraform plan analysis.

    Agent loop:
      1. Parse plan → understand what is changing and why it matters
      2. Run specialised scanners in parallel (security, cost, diff, compliance)
      3. Score risk using a weighted composite model
      4. Call LLM to reason about findings and generate natural-language explanations
      5. Generate HCL remediation suggestions for fixable issues
      6. Assemble final report
    """

    RISK_WEIGHTS = {
        "critical": 40,
        "high":     20,
        "medium":   10,
        "low":       3,
        "info":      1,
    }

    def __init__(
        self,
        anthropic_api_key: Optional[str] = None,
        gemini_api_key: Optional[str] = None,
        github_token: Optional[str] = None,
        risk_threshold: int = 70,
        agentic: bool = True,
    ):
        self.anthropic_api_key = anthropic_api_key
        self.gemini_api_key = gemini_api_key
        self.github_token = github_token
        self.risk_threshold = risk_threshold
        self.agentic = agentic

        self.security_scanner   = SecurityScanner()
        self.cost_scanner       = CostScanner()
        self.diff_analyser      = DiffAnalyser()
        self.compliance_scanner = ComplianceScanner()
        self.graph_scanner      = GraphScanner()
        self.llm                = LLMReasoner(api_key=anthropic_api_key)
        self.investigator       = Investigator(api_key=gemini_api_key, graph_scanner=self.graph_scanner)
        self.remediation        = RemediationEngine()

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def analyse(self, plan: dict) -> dict:
        """
        Run the full agent loop against a terraform plan JSON.
        Returns a structured report dict.
        """
        print("[agent] Parsing plan structure...")
        plan_summary = self._parse_plan(plan)

        print(f"[agent] Plan affects {plan_summary['total_changes']} resources "
              f"({plan_summary['creates']} create, {plan_summary['updates']} update, "
              f"{plan_summary['destroys']} destroy)")

        # ── Run all scanners ──────────────────────────────────────────── #
        print("[agent] Running security scanner...")
        security_findings = self.security_scanner.scan(plan)

        print("[agent] Running cost scanner...")
        cost_findings = self.cost_scanner.scan(plan)

        print("[agent] Running diff analyser...")
        diff_findings = self.diff_analyser.scan(plan)

        print("[agent] Running compliance scanner...")
        compliance_findings = self.compliance_scanner.scan(plan)

        print("[agent] Running graph blast-radius scanner...")
        graph_findings = self.graph_scanner.scan(plan)

        all_findings = (
            security_findings
            + cost_findings
            + diff_findings
            + compliance_findings
            + graph_findings
        )

        # ── Score risk (DETERMINISTIC — gate signal) ──────────────────── #
        risk = self._score_risk(all_findings, plan_summary)

        # ── LLM reasoning layer ───────────────────────────────────────── #
        if self.agentic and self.gemini_api_key:
            print("[agent] Running agentic investigator (Gemini tool-calling loop)...")
            llm_analysis = self.investigator.investigate(
                plan=plan, plan_summary=plan_summary,
                findings=all_findings, risk=risk,
            )
            mode = "agentic" if llm_analysis.get("source") == "gemini-agent" else "fallback"
        else:
            print("[agent] Running single-shot LLM summary...")
            llm_analysis = self.llm.reason(
                plan_summary=plan_summary, findings=all_findings, risk=risk,
            )
            source = llm_analysis.get("source")
            mode = "single-shot" if source == "claude" else "fallback"

        agentic_metadata = {
            "mode":       mode,
            "agentic":    self.agentic,
            "provider":   "gemini" if self.gemini_api_key else ("anthropic" if self.anthropic_api_key else None),
            "telemetry":  llm_analysis.pop("_agent_telemetry", None),
        }

        # ── Remediation suggestions ───────────────────────────────────── #
        print("[agent] Generating remediation suggestions...")
        remediations = self.remediation.suggest(all_findings)

        # ── Assemble report ───────────────────────────────────────────── #
        report = {
            "plan_summary": plan_summary,
            "risk": risk,
            "findings": all_findings,
            "remediations": remediations,
            "llm_analysis": llm_analysis,
            "agentic_metadata": agentic_metadata,
            "scanner_counts": {
                "security":   len(security_findings),
                "cost":       len(cost_findings),
                "diff":       len(diff_findings),
                "compliance": len(compliance_findings),
                "graph":      len(graph_findings),
            },
        }

        print("[agent] Analysis complete.\n")
        return report

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    def _parse_plan(self, plan: dict) -> dict:
        """Extract a high-level summary from the raw terraform plan JSON."""
        changes = plan.get("resource_changes", [])
        resource_types = {}
        creates = updates = destroys = no_ops = 0

        for change in changes:
            actions = change.get("change", {}).get("actions", [])
            rtype = change.get("type", "unknown")
            resource_types[rtype] = resource_types.get(rtype, 0) + 1

            if "create" in actions:
                creates += 1
            elif "delete" in actions and "create" in actions:
                # replace
                creates += 1
                destroys += 1
            elif "update" in actions:
                updates += 1
            elif "delete" in actions:
                destroys += 1
            else:
                no_ops += 1

        # Detect high blast-radius signals
        blast_radius_flags = []
        if destroys >= 5:
            blast_radius_flags.append(f"{destroys} resources being destroyed")
        if "aws_vpc" in resource_types or "google_compute_network" in resource_types:
            blast_radius_flags.append("VPC/network changes detected")
        if "aws_iam_role" in resource_types or "aws_iam_policy" in resource_types:
            blast_radius_flags.append("IAM changes detected")
        if "aws_rds_instance" in resource_types or "google_sql_database_instance" in resource_types:
            blast_radius_flags.append("Database instance changes detected")

        return {
            "total_changes": len(changes),
            "creates": creates,
            "updates": updates,
            "destroys": destroys,
            "no_ops": no_ops,
            "resource_types": resource_types,
            "blast_radius_flags": blast_radius_flags,
            "provider": self._detect_provider(resource_types),
        }

    def _detect_provider(self, resource_types: dict) -> str:
        types_str = " ".join(resource_types.keys())
        if "aws_" in types_str:
            return "aws"
        if "google_" in types_str:
            return "gcp"
        if "azurerm_" in types_str:
            return "azure"
        return "unknown"

    def _score_risk(self, findings: list, plan_summary: dict) -> dict:
        """
        Composite risk score 0-100.
        Base: weighted sum of finding severities
        Modifier: blast radius amplifier
        """
        base_score = 0
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            sev = finding.get("severity", "info").lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            base_score += self.RISK_WEIGHTS.get(sev, 1)

        # Blast radius multiplier (max 1.5×)
        blast_multiplier = 1.0
        if plan_summary.get("destroys", 0) >= 10:
            blast_multiplier = 1.5
        elif plan_summary.get("destroys", 0) >= 5:
            blast_multiplier = 1.25
        elif plan_summary.get("blast_radius_flags"):
            blast_multiplier = 1.1

        raw_score = base_score * blast_multiplier
        final_score = min(100, int(raw_score))

        if final_score >= 70:
            verdict = "BLOCK"
            label = "Critical Risk"
        elif final_score >= 40:
            verdict = "WARN"
            label = "Elevated Risk"
        elif final_score >= 15:
            verdict = "REVIEW"
            label = "Moderate Risk"
        else:
            verdict = "PASS"
            label = "Low Risk"

        return {
            "score": final_score,
            "verdict": verdict,
            "label": label,
            "severity_counts": severity_counts,
            "blast_multiplier": blast_multiplier,
        }
