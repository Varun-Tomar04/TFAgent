"""
LLM Reasoner
=============
Single-shot LLM summary path (used when --no-agentic is passed, or as a
fallback path). The agentic tool-calling loop lives in agents/investigator.py.

`rule_based_summary` is exposed at module level so the investigator can
import it as the deterministic fallback when the LLM is unavailable or the
loop budget is exhausted.
"""

import json
import os
from typing import Optional

import requests


ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
MODEL             = "claude-sonnet-4-20250514"


def rule_based_summary(findings: list, risk: dict, reason: Optional[str] = None) -> dict:
    """Deterministic fallback summary used when no LLM call is possible."""
    verdict  = risk.get("verdict", "PASS")
    score    = risk.get("score", 0)
    counts   = risk.get("severity_counts", {})
    critical = counts.get("critical", 0)
    high     = counts.get("high", 0)

    if verdict == "BLOCK":
        summary = (
            f"This plan has a critical risk score of {score}/100. "
            f"It contains {critical} critical and {high} high severity findings "
            "that must be resolved before applying."
        )
    elif verdict in ("WARN", "REVIEW"):
        summary = (
            f"This plan has an elevated risk score of {score}/100. "
            "Review the findings carefully before applying."
        )
    else:
        summary = (
            f"This plan has a low risk score of {score}/100. "
            "No critical issues were detected."
        )

    top_findings = sorted(
        findings,
        key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            .get(f.get("severity", "info"), 4)
    )[:4]

    result = {
        "source":             "fallback",
        "executive_summary":  summary,
        "key_concerns":       [f["title"] for f in top_findings],
        "context_assessment": f"Risk score {score}/100 — verdict: {verdict}.",
        "questions_for_author": [],
        "correlations":       [],
        "severity_disagreements": [],
        "confidence":         0.7,
        "risk_narrative":     summary,
    }
    if reason:
        result["fallback_reason"] = reason
    return result


REASON_SYSTEM = """
You are a senior DevSecOps engineer reviewing a Terraform infrastructure plan.
You have been given:
  1. A plan summary (what resources are changing)
  2. Findings from deterministic scanners (security, cost, diff, compliance)
  3. A composite risk score and verdict

Your job is to add a reasoning layer on top of these raw findings.

Respond ONLY with a JSON object (no preamble, no markdown fences) with:

{
  "executive_summary":   "2-3 sentence non-technical summary of what this plan does and its overall risk",
  "key_concerns":        ["top 3-5 most important concerns in priority order (plain English)"],
  "context_assessment":  "1-2 sentences: does the risk score seem appropriate given the full context?",
  "questions_for_author": ["up to 4 specific, targeted questions the PR author must answer"],
  "confidence":          0.0-1.0,
  "risk_narrative":      "2-3 sentence narrative explaining the risk score in plain language"
}

Be specific and technical. Reference actual resource names from the findings.
Do not repeat findings verbatim — add context and reasoning.
If the risk score is 0 and there are no findings, say so clearly and positively.
"""


class LLMReasoner:

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")

    def reason(self, plan_summary: dict, findings: list, risk: dict) -> dict:
        """
        Call Claude to reason about the combined scanner findings.
        Returns a structured dict with LLM-generated narrative content.
        Falls back gracefully if no API key is configured.
        """
        if not self.api_key:
            print("[llm] No ANTHROPIC_API_KEY — using rule-based summary.")
            return rule_based_summary(findings, risk, reason="no_api_key")

        payload_data = {
            "plan_summary": plan_summary,
            "risk":         risk,
            "findings":     findings,
        }

        user_message = (
            "Please analyse this Terraform plan assessment and provide your reasoning:\n\n"
            + json.dumps(payload_data, indent=2)
        )

        try:
            headers = {
                "x-api-key":         self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type":      "application/json",
            }
            body = {
                "model":      MODEL,
                "max_tokens": 1500,
                "system":     REASON_SYSTEM,
                "messages":   [{"role": "user", "content": user_message}],
            }
            resp = requests.post(ANTHROPIC_API_URL, headers=headers,
                                 json=body, timeout=60)
            resp.raise_for_status()
            raw = resp.json()["content"][0]["text"].strip()

            # Strip markdown fences if present
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            result = json.loads(raw)
            result["source"] = "claude"
            return result

        except Exception as e:
            print(f"[llm] Warning: LLM reasoning failed ({e}), using fallback.")
            return rule_based_summary(findings, risk, reason=f"api_error: {e}")
