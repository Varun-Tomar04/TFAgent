"""
GitHub Integration
==================
Posts the agent's analysis report as a formatted Markdown comment on GitHub PRs.
Automatically deletes stale agent comments before posting a fresh one,
so the PR always shows the latest analysis without comment spam.
"""

import json
from datetime import datetime
from typing import Optional

import requests


GITHUB_API = "https://api.github.com"
# Hidden marker used to identify and replace stale agent comments
COMMENT_MARKER = "<!-- tf-infrastructure-agent -->"


def post_pr_comment(
    token: str,
    repo: str,
    pr_number: int,
    report: dict,
) -> bool:
    """
    Build and post the analysis report as a GitHub PR comment.
    Replaces any existing agent comment on the same PR.
    Returns True on success.
    """
    _delete_stale_comments(token, repo, pr_number)
    body = _build_comment(report)
    return _post_comment(token, repo, pr_number, body)


# ── Comment builder ───────────────────────────────────────────────────────────

def _build_comment(report: dict) -> str:
    risk          = report.get("risk", {})
    llm           = report.get("llm_analysis", {})
    findings      = report.get("findings", [])
    remediations  = report.get("remediations", [])
    plan_summary  = report.get("plan_summary", {})
    scanner_counts = report.get("scanner_counts", {})

    verdict = risk.get("verdict", "PASS")
    score   = risk.get("score", 0)
    counts  = risk.get("severity_counts", {})
    ts      = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    verdict_badge = {
        "BLOCK":  "![BLOCK](https://img.shields.io/badge/verdict-BLOCK-critical)",
        "WARN":   "![WARN](https://img.shields.io/badge/verdict-WARN-orange)",
        "REVIEW": "![REVIEW](https://img.shields.io/badge/verdict-REVIEW-yellow)",
        "PASS":   "![PASS](https://img.shields.io/badge/verdict-PASS-success)",
    }.get(verdict, "")

    verdict_icon = {"BLOCK": "🚫", "WARN": "⚠️", "REVIEW": "🔍", "PASS": "✅"}.get(verdict, "")

    lines = [
        COMMENT_MARKER,
        "",
        f"## {verdict_icon} Terraform Infrastructure Agent Report",
        "",
        f"{verdict_badge} &nbsp; **Risk Score: {score}/100** &nbsp; `{ts}`",
        "",
        "---",
        "",
    ]

    # ── Executive Summary ──
    if llm.get("executive_summary"):
        lines += [
            "### 📋 Executive Summary",
            "",
            llm["executive_summary"],
            "",
        ]

    # ── Plan overview table ──
    lines += [
        "### 📦 Plan Overview",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total resource changes | `{plan_summary.get('total_changes', 0)}` |",
        f"| Creates | `{plan_summary.get('creates', 0)}` |",
        f"| Updates | `{plan_summary.get('updates', 0)}` |",
        f"| Destroys | `{plan_summary.get('destroys', 0)}` |",
        f"| Cloud provider | `{plan_summary.get('provider', 'unknown')}` |",
        "",
    ]

    blast_flags = plan_summary.get("blast_radius_flags", [])
    if blast_flags:
        lines += [
            "> **⚠️ Blast radius flags:**",
            "> " + " · ".join(blast_flags),
            "",
        ]

    # ── Risk score breakdown ──
    lines += [
        "### 🎯 Risk Score Breakdown",
        "",
        "| Severity | Count | Weight |",
        "|----------|-------|--------|",
        f"| 🔴 Critical | {counts.get('critical', 0)} | ×40 |",
        f"| 🟠 High     | {counts.get('high', 0)}     | ×20 |",
        f"| 🟡 Medium   | {counts.get('medium', 0)}   | ×10 |",
        f"| 🔵 Low      | {counts.get('low', 0)}      | ×3  |",
        f"| ⚪ Info      | {counts.get('info', 0)}     | ×1  |",
        "",
        f"**Composite risk score: `{score}/100`** "
        f"(blast radius multiplier: `{risk.get('blast_multiplier', 1.0):.2f}×`)",
        "",
    ]

    if llm.get("risk_narrative"):
        lines += [f"_{llm['risk_narrative']}_", ""]

    # ── Security findings ──
    sec_findings = [f for f in findings if f.get("scanner") == "security"]
    if sec_findings:
        lines += [
            "### 🔒 Security Findings",
            "",
            "<details>",
            f"<summary><strong>{len(sec_findings)} security finding(s)</strong> — click to expand</summary>",
            "",
            "| ID | Severity | Resource | Finding |",
            "|----|----------|----------|---------|",
        ]
        for f in _sort_findings(sec_findings):
            sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}.get(f.get("severity", ""), "")
            lines.append(
                f"| `{f.get('id','')}` | {sev_icon} {f.get('severity','').upper()} "
                f"| `{f.get('resource','')}` | {f.get('title','')} |"
            )
        lines += ["", "</details>", ""]
    else:
        lines += ["### 🔒 Security Findings", "", "✅ No security issues detected.", ""]

    # ── Cost findings ──
    cost_findings = [f for f in findings if f.get("scanner") == "cost"]
    if cost_findings:
        lines += [
            "### 💰 Cost Findings",
            "",
            "<details>",
            f"<summary><strong>{len(cost_findings)} cost finding(s)</strong> — click to expand</summary>",
            "",
            "| Severity | Resource | Finding |",
            "|----------|----------|---------|",
        ]
        for f in _sort_findings(cost_findings):
            sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(f.get("severity", ""), "⚪")
            lines.append(
                f"| {sev_icon} {f.get('severity','').upper()} "
                f"| `{f.get('resource','')}` | {f.get('title','')} |"
            )
        lines += ["", "</details>", ""]

    # ── Diff/operational findings ──
    diff_findings = [f for f in findings if f.get("scanner") == "diff"]
    if diff_findings:
        lines += [
            "### 🔄 Operational Risk Findings",
            "",
            "<details>",
            f"<summary><strong>{len(diff_findings)} diff finding(s)</strong> — click to expand</summary>",
            "",
            "| Severity | Resource | Finding |",
            "|----------|----------|---------|",
        ]
        for f in _sort_findings(diff_findings):
            sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(f.get("severity", ""), "⚪")
            lines.append(
                f"| {sev_icon} {f.get('severity','').upper()} "
                f"| `{f.get('resource','')}` | {f.get('title','')} |"
            )
        lines += ["", "</details>", ""]

    # ── Compliance findings ──
    comp_findings = [f for f in findings if f.get("scanner") == "compliance"]
    if comp_findings:
        lines += [
            "### 📜 Compliance Findings",
            "",
            "<details>",
            f"<summary><strong>{len(comp_findings)} compliance finding(s)</strong> — click to expand</summary>",
            "",
            "| ID | Framework | Resource | Finding |",
            "|----|-----------|----------|---------|",
        ]
        for f in _sort_findings(comp_findings):
            framework = f.get("detail", {}).get("framework", "")
            lines.append(
                f"| `{f.get('id','')}` | `{framework}` "
                f"| `{f.get('resource','')}` | {f.get('title','')} |"
            )
        lines += ["", "</details>", ""]

    # ── Remediation snippets (top 4 critical/high) ──
    top_remediations = [r for r in remediations if r.get("severity") in ("critical", "high")][:4]
    if top_remediations:
        lines += [
            "### 🛠️ Remediation Snippets",
            "",
            "<details>",
            "<summary><strong>Click to see HCL fix suggestions</strong></summary>",
            "",
        ]
        for rem in top_remediations:
            lines += [
                f"#### {rem['title']}",
                f"_Applies to: `{rem.get('resource', 'N/A')}`_",
                "",
                "```hcl",
                rem["hcl"],
                "```",
                "",
            ]
        lines += ["</details>", ""]

    # ── LLM key concerns ──
    key_concerns = llm.get("key_concerns", [])
    if key_concerns:
        lines += [
            "### ⚡ Key Concerns",
            "",
        ]
        for concern in key_concerns:
            lines.append(f"- {concern}")
        lines.append("")

    # ── Questions for PR author ──
    questions = llm.get("questions_for_author", [])
    if questions:
        lines += [
            "### ❓ Questions for PR Author",
            "",
            "_Please address these before this PR can be merged:_",
            "",
        ]
        for i, q in enumerate(questions, 1):
            lines.append(f"{i}. {q}")
        lines.append("")

    # ── Footer ──
    confidence = llm.get("confidence", 0)
    llm_source = llm.get("source", "fallback")
    lines += [
        "---",
        "",
        f"<sub>🤖 **Terraform Infrastructure Agent** · "
        f"Scanners: security ({scanner_counts.get('security', 0)}) · "
        f"cost ({scanner_counts.get('cost', 0)}) · "
        f"diff ({scanner_counts.get('diff', 0)}) · "
        f"compliance ({scanner_counts.get('compliance', 0)}) · "
        f"LLM reasoning: {llm_source} · "
        f"Confidence: {int(confidence * 100)}%</sub>",
        "",
    ]

    return "\n".join(lines)


# ── GitHub API helpers ────────────────────────────────────────────────────────

def _delete_stale_comments(token: str, repo: str, pr_number: int) -> None:
    """Remove previous agent comments to avoid PR comment spam."""
    headers = _headers(token)
    url = f"{GITHUB_API}/repos/{repo}/issues/{pr_number}/comments"
    try:
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        for comment in resp.json():
            if COMMENT_MARKER in comment.get("body", ""):
                requests.delete(
                    f"{GITHUB_API}/repos/{repo}/comments/{comment['id']}",
                    headers=headers, timeout=15
                )
    except Exception as e:
        print(f"[github] Warning: could not clean up old comments: {e}")


def _post_comment(token: str, repo: str, pr_number: int, body: str) -> bool:
    headers = _headers(token)
    url = f"{GITHUB_API}/repos/{repo}/issues/{pr_number}/comments"
    try:
        resp = requests.post(url, headers=headers, json={"body": body}, timeout=30)
        resp.raise_for_status()
        return True
    except Exception as e:
        print(f"[github] Error posting comment: {e}")
        return False


def _headers(token: str) -> dict:
    return {
        "Authorization": f"token {token}",
        "Accept":        "application/vnd.github.v3+json",
        "Content-Type":  "application/json",
    }


def _sort_findings(findings: list) -> list:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda f: order.get(f.get("severity", "info"), 4))
