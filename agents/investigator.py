"""
Investigator — bounded tool-calling agent for Terraform plan review.

Replaces the one-shot LLM summarizer with a real agent loop. The agent
gets the deterministic findings (from the four scanners + graph blast-radius)
as a starting point and calls tools to investigate further:

  - query_findings        — slice findings by scanner/severity/resource
  - inspect_resource      — view a resource's planned config
  - get_resource_diff     — view a resource's before/after/actions
  - get_blast_radius      — walk the dependency graph from a resource
  - finalize_assessment   — terminal tool, ends the loop

The agent does NOT influence the deterministic risk score / gate decision.
It only adds reasoning, cross-finding correlations, and severity
disagreements that get surfaced to humans for review. This preserves
auditability (gate exit code is always derivable from the rule chain).

Provider: Gemini 2.5 Flash via plain HTTP (no SDK). Falls back to a
rule-based summary on any error / no API key / loop budget exhausted.
"""

import json
import os
from typing import Optional

import requests

from tools.llm import rule_based_summary


GEMINI_API_URL_TPL = (
    "https://generativelanguage.googleapis.com/v1beta/"
    "models/{model}:generateContent?key={key}"
)
GEMINI_MODEL = "gemini-2.5-flash"

MAX_TURNS_DEFAULT       = 8
MAX_TOKENS_PER_TURN     = 1200
MAX_FINDINGS_PER_QUERY  = 50  # cap on query_findings result to keep context bounded
HTTP_TIMEOUT_SECONDS    = 60


INVESTIGATOR_SYSTEM = """You are a senior DevSecOps engineer reviewing a Terraform infrastructure plan in CI/CD.

You have already been given the deterministic scanner findings (security, cost, diff, compliance, graph blast-radius) and the rule-based composite risk score. The block/pass gate decision is already fixed — your job is NOT to overrule it.

Your job is to add depth that the per-resource scanners cannot:
  1. Investigate flagged resources using the tools available to you.
  2. Identify cross-finding correlations — when multiple findings on different resources are really one underlying incident, group them.
  3. Flag any severity disagreements — where you believe the rule-based severity is materially off (under or over). Be specific and rare; do not flag everything.
  4. Generate sharp, targeted questions for the PR author based on what you actually find, not generic ones.

You have these tools:
  - query_findings(scanner?, severity?, resource?) — slice the findings list
  - inspect_resource(address) — view a single resource's planned configuration
  - get_resource_diff(address) — view before/after/actions for a single resource
  - get_blast_radius(address) — walk the dependency graph from a resource (transitive dependents)
  - finalize_assessment(...) — terminal tool, MUST be called exactly once to finish

Investigation protocol:
  - Start with query_findings to see what's flagged at critical/high severity.
  - For each cluster of related findings, inspect resources and check blast radius.
  - Look for patterns: same host, same network, same trust boundary.
  - Then call finalize_assessment with your structured output.

Be specific. Reference actual resource names. Do not repeat findings verbatim — add reasoning. Stay under 6 investigation turns; finalize once you have enough to write a useful assessment."""


# ============================================================== #
#  Tool definitions for Gemini functionDeclarations                #
# ============================================================== #

TOOL_SPECS = [
    {
        "name": "query_findings",
        "description": "Filter the deterministic scanner findings list. All filter args are optional; omit to get everything (capped at 50).",
        "parameters": {
            "type": "object",
            "properties": {
                "scanner":  {"type": "string", "description": "Filter by scanner: security, cost, diff, compliance, graph"},
                "severity": {"type": "string", "description": "Filter by severity: critical, high, medium, low, info"},
                "resource": {"type": "string", "description": "Filter to findings on a specific resource address (e.g. aws_vpc.legacy)"},
            },
        },
    },
    {
        "name": "inspect_resource",
        "description": "Return the planned configuration (change.after) of a single resource by its terraform address.",
        "parameters": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Terraform resource address, e.g. aws_s3_bucket.data_store"},
            },
            "required": ["address"],
        },
    },
    {
        "name": "get_resource_diff",
        "description": "Return the before/after/actions diff for a single resource. Use this to understand what is actually changing.",
        "parameters": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Terraform resource address"},
            },
            "required": ["address"],
        },
    },
    {
        "name": "get_blast_radius",
        "description": "Walk the dependency graph from a resource and return its transitive dependents. Critical for understanding the real impact of destroying or replacing a resource.",
        "parameters": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Terraform resource address to walk from"},
            },
            "required": ["address"],
        },
    },
    {
        "name": "finalize_assessment",
        "description": "Terminal tool. Call exactly once with your final structured assessment. Calling this ends the investigation.",
        "parameters": {
            "type": "object",
            "properties": {
                "executive_summary":  {"type": "string", "description": "2-3 sentence non-technical summary of what the plan does and its overall risk."},
                "key_concerns":       {"type": "array", "items": {"type": "string"},
                                       "description": "Top 3-5 most important concerns in priority order (plain English)."},
                "correlations":       {"type": "array", "items": {
                                           "type": "object",
                                           "properties": {
                                               "finding_ids": {"type": "array", "items": {"type": "string"}},
                                               "narrative":   {"type": "string"},
                                           },
                                       },
                                       "description": "Groups of finding IDs the agent identified as one underlying incident, with a 1-2 sentence narrative."},
                "severity_disagreements": {"type": "array", "items": {
                                           "type": "object",
                                           "properties": {
                                               "finding_id":     {"type": "string"},
                                               "rule_severity":  {"type": "string"},
                                               "agent_severity": {"type": "string"},
                                               "reason":         {"type": "string"},
                                           },
                                       },
                                       "description": "Where the agent believes the rule-based severity is materially off. Be sparing."},
                "questions_for_author": {"type": "array", "items": {"type": "string"},
                                       "description": "Up to 4 specific, targeted questions the PR author must answer."},
                "confidence":         {"type": "number", "description": "Confidence in the assessment, 0.0-1.0."},
                "risk_narrative":     {"type": "string", "description": "2-3 sentence narrative explaining the risk score in plain language."},
            },
            "required": ["executive_summary", "key_concerns", "risk_narrative", "confidence"],
        },
    },
]


# ============================================================== #
#  Tool dispatcher                                                 #
# ============================================================== #

def _tool_query_findings(plan, findings, graph_scanner, scanner=None, severity=None, resource=None):
    matches = findings
    if scanner:
        matches = [f for f in matches if f.get("scanner") == scanner]
    if severity:
        matches = [f for f in matches if f.get("severity") == severity]
    if resource:
        matches = [f for f in matches if f.get("resource") == resource]
    truncated = len(matches) > MAX_FINDINGS_PER_QUERY
    return {
        "count":      len(matches),
        "truncated":  truncated,
        "findings":   [
            {
                "id":       f.get("id"),
                "severity": f.get("severity"),
                "title":    f.get("title"),
                "resource": f.get("resource"),
                "scanner":  f.get("scanner"),
                "rule":     f.get("rule"),
            }
            for f in matches[:MAX_FINDINGS_PER_QUERY]
        ],
    }


def _tool_inspect_resource(plan, findings, graph_scanner, address: str):
    for change in plan.get("resource_changes", []):
        if change.get("address") == address:
            return {
                "address": address,
                "type":    change.get("type"),
                "found":   True,
                "after":   change.get("change", {}).get("after"),
            }
    return {"address": address, "found": False, "error": "address not in plan"}


def _tool_get_resource_diff(plan, findings, graph_scanner, address: str):
    for change in plan.get("resource_changes", []):
        if change.get("address") == address:
            ch = change.get("change", {})
            return {
                "address": address,
                "found":   True,
                "actions": ch.get("actions"),
                "before":  ch.get("before"),
                "after":   ch.get("after"),
            }
    return {"address": address, "found": False, "error": "address not in plan"}


def _tool_get_blast_radius(plan, findings, graph_scanner, address: str):
    return graph_scanner.compute_blast_radius(plan, address)


TOOL_DISPATCH = {
    "query_findings":    _tool_query_findings,
    "inspect_resource":  _tool_inspect_resource,
    "get_resource_diff": _tool_get_resource_diff,
    "get_blast_radius":  _tool_get_blast_radius,
}


# ============================================================== #
#  Investigator                                                    #
# ============================================================== #

class Investigator:

    def __init__(
        self,
        api_key: Optional[str] = None,
        graph_scanner=None,
        max_turns: int = MAX_TURNS_DEFAULT,
        model: str = GEMINI_MODEL,
    ):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        self.graph_scanner = graph_scanner
        self.max_turns = max_turns
        self.model = model

    # ------------------------------------------------------------------ #
    #  Public entry point                                                  #
    # ------------------------------------------------------------------ #

    def investigate(self, plan: dict, plan_summary: dict, findings: list, risk: dict) -> dict:
        """
        Run the bounded tool-calling loop. Always returns a dict shaped
        like rule_based_summary's output (plus extra agentic fields).
        Falls back gracefully if anything goes wrong.
        """
        if not self.api_key:
            print("[investigator] No GEMINI_API_KEY — using rule-based summary.")
            return self._fallback(findings, risk, reason="no_api_key")

        if self.graph_scanner is None:
            return self._fallback(findings, risk, reason="no_graph_scanner")

        url = GEMINI_API_URL_TPL.format(model=self.model, key=self.api_key)
        contents = [{"role": "user", "parts": [{"text": self._build_initial_user_message(plan_summary, findings, risk)}]}]
        request_template = {
            "systemInstruction": {"parts": [{"text": INVESTIGATOR_SYSTEM}]},
            "tools":             [{"functionDeclarations": TOOL_SPECS}],
            "toolConfig":        {"functionCallingConfig": {"mode": "AUTO"}},
            "generationConfig":  {"temperature": 0.2, "maxOutputTokens": MAX_TOKENS_PER_TURN},
        }

        tool_calls_log = []

        try:
            for turn in range(self.max_turns):
                body = dict(request_template)
                body["contents"] = contents
                resp = requests.post(url, json=body, timeout=HTTP_TIMEOUT_SECONDS)
                resp.raise_for_status()
                data = resp.json()

                candidates = data.get("candidates") or []
                if not candidates:
                    return self._fallback(findings, risk, reason=f"empty_response_turn_{turn}", tool_calls=tool_calls_log)

                model_content = candidates[0].get("content") or {}
                model_parts   = model_content.get("parts") or []

                # Append the model's response to the conversation
                contents.append({"role": "model", "parts": model_parts})

                function_calls = [p["functionCall"] for p in model_parts if "functionCall" in p]

                if not function_calls:
                    # Model didn't call any tool — it may have given final text without using finalize_assessment.
                    text = " ".join(p.get("text", "") for p in model_parts if "text" in p).strip()
                    return self._fallback(findings, risk, reason="model_did_not_finalize", tool_calls=tool_calls_log,
                                          extra_text=text)

                # Process tool calls in order; if finalize_assessment is among them, return its args.
                tool_responses = []
                for fc in function_calls:
                    name = fc.get("name")
                    args = fc.get("args") or {}
                    tool_calls_log.append({"turn": turn + 1, "name": name, "input": args})

                    if name == "finalize_assessment":
                        return self._build_final_result(args, tool_calls_log, turns_used=turn + 1)

                    handler = TOOL_DISPATCH.get(name)
                    if handler is None:
                        result = {"error": f"unknown tool: {name}"}
                    else:
                        try:
                            result = handler(plan, findings, self.graph_scanner, **args)
                        except TypeError as e:
                            result = {"error": f"bad arguments to {name}: {e}"}
                        except Exception as e:
                            result = {"error": f"tool {name} raised: {e}"}

                    tool_responses.append({
                        "functionResponse": {
                            "name":     name,
                            "response": {"content": result},
                        }
                    })

                # Feed all tool results back as one user/function turn.
                contents.append({"role": "user", "parts": tool_responses})

            # Loop budget exhausted without finalize_assessment
            return self._fallback(findings, risk, reason="loop_budget_exhausted", tool_calls=tool_calls_log)

        except requests.HTTPError as e:
            detail = ""
            try:
                detail = e.response.text[:300]
            except Exception:
                pass
            print(f"[investigator] HTTP error from Gemini: {e} {detail}")
            return self._fallback(findings, risk, reason=f"http_error: {e}", tool_calls=tool_calls_log)
        except Exception as e:
            print(f"[investigator] Unexpected error: {e}")
            return self._fallback(findings, risk, reason=f"exception: {e}", tool_calls=tool_calls_log)

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #

    def _build_initial_user_message(self, plan_summary: dict, findings: list, risk: dict) -> str:
        compact_findings = [
            {"id": f.get("id"), "severity": f.get("severity"), "title": f.get("title"), "resource": f.get("resource"), "scanner": f.get("scanner")}
            for f in findings
        ]
        payload = {
            "plan_summary":  plan_summary,
            "risk":          risk,
            "findings_compact": compact_findings,
        }
        return (
            "Here is the deterministic scan output. Investigate as needed using your tools, "
            "then call finalize_assessment.\n\n" + json.dumps(payload, indent=2)
        )

    def _build_final_result(self, args: dict, tool_calls_log: list, turns_used: int) -> dict:
        return {
            "source":               "gemini-agent",
            "executive_summary":    args.get("executive_summary", ""),
            "key_concerns":         args.get("key_concerns", []) or [],
            "context_assessment":   args.get("risk_narrative", ""),  # kept for backward compatibility
            "questions_for_author": args.get("questions_for_author", []) or [],
            "correlations":         args.get("correlations", []) or [],
            "severity_disagreements": args.get("severity_disagreements", []) or [],
            "confidence":           float(args.get("confidence", 0.7) or 0.7),
            "risk_narrative":       args.get("risk_narrative", ""),
            "_agent_telemetry": {
                "turns_used": turns_used,
                "tool_calls": tool_calls_log,
            },
        }

    def _fallback(self, findings, risk, reason: str, tool_calls=None, extra_text: str = "") -> dict:
        result = rule_based_summary(findings, risk, reason=reason)
        if tool_calls:
            result["_agent_telemetry"] = {"turns_used": len(set(c["turn"] for c in tool_calls)), "tool_calls": tool_calls}
        if extra_text:
            result["raw_text"] = extra_text
        return result
