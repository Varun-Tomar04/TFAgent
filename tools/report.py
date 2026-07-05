"""
Console Report Renderer
=======================
Renders the agent report as formatted terminal output.
Used when running the agent locally or in Jenkins console logs.
"""

from datetime import datetime


# ANSI colour codes
RED    = "\033[91m"
ORANGE = "\033[93m"
YELLOW = "\033[33m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

SEV_COLOUR = {
    "critical": RED,
    "high":     ORANGE,
    "medium":   YELLOW,
    "low":      BLUE,
    "info":     DIM,
}

SEV_ICON = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🔵",
    "info":     "⚪",
}


def render_console_report(report: dict) -> None:
    risk         = report.get("risk", {})
    llm          = report.get("llm_analysis", {})
    findings     = report.get("findings", [])
    remediations = report.get("remediations", [])
    plan_summary = report.get("plan_summary", {})

    verdict = risk.get("verdict", "PASS")
    score   = risk.get("score", 0)
    counts  = risk.get("severity_counts", {})

    verdict_colour = {
        "BLOCK":  RED,
        "WARN":   ORANGE,
        "REVIEW": YELLOW,
        "PASS":   GREEN,
    }.get(verdict, GREEN)

    verdict_icon = {"BLOCK": "🚫", "WARN": "⚠️ ", "REVIEW": "🔍", "PASS": "✅"}.get(verdict, "✅")

    print()
    print(f"{BOLD}{'═' * 60}{RESET}")
    print(f"{BOLD}  {verdict_icon}  VERDICT: {verdict_colour}{verdict}{RESET}{BOLD}   "
          f"Risk Score: {verdict_colour}{score}/100{RESET}")
    print(f"{BOLD}{'═' * 60}{RESET}")
    print()

    # Plan summary
    print(f"{BOLD}{CYAN}Plan Overview{RESET}")
    print(f"  Provider  : {plan_summary.get('provider', 'unknown').upper()}")
    print(f"  Changes   : {plan_summary.get('total_changes', 0)} total  "
          f"({plan_summary.get('creates', 0)} create · "
          f"{plan_summary.get('updates', 0)} update · "
          f"{plan_summary.get('destroys', 0)} destroy)")
    blast = plan_summary.get("blast_radius_flags", [])
    if blast:
        print(f"  {ORANGE}⚠ Blast radius: {', '.join(blast)}{RESET}")
    print()

    # Risk breakdown
    print(f"{BOLD}{CYAN}Risk Breakdown{RESET}")
    print(f"  {RED}Critical: {counts.get('critical', 0)}{RESET}  "
          f"{ORANGE}High: {counts.get('high', 0)}{RESET}  "
          f"{YELLOW}Medium: {counts.get('medium', 0)}{RESET}  "
          f"{BLUE}Low: {counts.get('low', 0)}{RESET}  "
          f"{DIM}Info: {counts.get('info', 0)}{RESET}")
    print()

    # LLM summary
    if llm.get("executive_summary"):
        print(f"{BOLD}{CYAN}Executive Summary{RESET}")
        for line in _wrap(llm["executive_summary"], 56):
            print(f"  {line}")
        print()

    # Findings grouped by scanner
    scanners = ["security", "cost", "diff", "compliance", "graph"]
    scanner_labels = {
        "security":   "Security Findings",
        "cost":       "Cost Findings",
        "diff":       "Operational Risk Findings",
        "compliance": "Compliance Findings",
        "graph":      "Blast Radius Findings",
    }

    for scanner in scanners:
        scanner_findings = [f for f in findings if f.get("scanner") == scanner]
        if not scanner_findings:
            continue

        print(f"{BOLD}{CYAN}{scanner_labels[scanner]} ({len(scanner_findings)}){RESET}")
        for f in _sort_findings(scanner_findings):
            sev   = f.get("severity", "info")
            col   = SEV_COLOUR.get(sev, DIM)
            icon  = SEV_ICON.get(sev, "⚪")
            res   = f.get("resource", "")
            title = f.get("title", "")
            print(f"  {icon} {col}{sev.upper():<9}{RESET}  {DIM}{res}{RESET}")
            print(f"            {title}")
            desc = f.get("description", "")
            if desc and sev in ("critical", "high"):
                for line in _wrap(desc, 52):
                    print(f"            {DIM}{line}{RESET}")
            # Graph findings: show the transitive dependent list
            if scanner == "graph":
                detail = f.get("detail", {}) or {}
                deps = detail.get("transitive_dependents", []) or []
                if deps:
                    sample = deps[:6]
                    extra  = len(deps) - len(sample)
                    print(f"            {DIM}Dependents (depth {detail.get('depth', '?')}): "
                          f"{', '.join(sample)}{f' (+{extra} more)' if extra > 0 else ''}{RESET}")
        print()

    # Remediations (top critical/high only)
    top_rems = [r for r in remediations if r.get("severity") in ("critical", "high")][:3]
    if top_rems:
        print(f"{BOLD}{CYAN}Top Remediation Suggestions{RESET}")
        for rem in top_rems:
            print(f"  {GREEN}▸ {rem['title']}{RESET}")
            print(f"    Applies to: {DIM}{rem.get('resource', 'N/A')}{RESET}")
        print(f"\n  {DIM}(Full HCL snippets posted to GitHub PR){RESET}")
        print()

    # LLM questions
    questions = llm.get("questions_for_author", [])
    if questions:
        print(f"{BOLD}{CYAN}Questions for PR Author{RESET}")
        for i, q in enumerate(questions, 1):
            for j, line in enumerate(_wrap(q, 54)):
                prefix = f"  {i}. " if j == 0 else "     "
                print(f"{prefix}{line}")
        print()

    # Key concerns
    concerns = llm.get("key_concerns", [])
    if concerns:
        print(f"{BOLD}{CYAN}Key Concerns{RESET}")
        for c in concerns:
            print(f"  • {c}")
        print()

    # Cross-finding correlations (agentic only)
    correlations = llm.get("correlations", []) or []
    if correlations:
        print(f"{BOLD}{CYAN}Cross-Finding Correlations{RESET}  {DIM}(agent-identified){RESET}")
        for corr in correlations:
            ids = corr.get("finding_ids", []) or []
            narrative = corr.get("narrative", "")
            print(f"  {GREEN}▸ {', '.join(ids)}{RESET}")
            for line in _wrap(narrative, 54):
                print(f"     {line}")
        print()

    # Severity disagreements (agent flagged for human review — does NOT change gate)
    disagreements = llm.get("severity_disagreements", []) or []
    if disagreements:
        print(f"{BOLD}{ORANGE}Agent Flagged for Human Review{RESET}  "
              f"{DIM}(does not change gate decision){RESET}")
        for d in disagreements:
            fid = d.get("finding_id", "?")
            rule_sev  = d.get("rule_severity", "?")
            agent_sev = d.get("agent_severity", "?")
            reason = d.get("reason", "")
            print(f"  • {fid}: rule={rule_sev}, agent={agent_sev}")
            for line in _wrap(reason, 54):
                print(f"     {DIM}{line}{RESET}")
        print()

    print(f"{BOLD}{'─' * 60}{RESET}")
    confidence = llm.get("confidence", 0)
    source     = llm.get("source", "fallback")

    # Agent telemetry footer
    meta = report.get("agentic_metadata") or {}
    telemetry = meta.get("telemetry") or {}
    mode     = meta.get("mode", "fallback")
    provider = meta.get("provider") or "none"
    if telemetry.get("turns_used"):
        tool_calls = telemetry.get("tool_calls") or []
        print(f"  {DIM}Mode: {mode} · provider: {provider} · "
              f"turns: {telemetry['turns_used']} · tool calls: {len(tool_calls)}{RESET}")
    else:
        print(f"  {DIM}Mode: {mode} · provider: {provider}{RESET}")
    print(f"  {DIM}LLM reasoning: {source} · confidence: {int(confidence*100)}%{RESET}")
    print(f"  {DIM}Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}{RESET}")
    print(f"{BOLD}{'─' * 60}{RESET}")
    print()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines, current = [], []
    length = 0
    for word in words:
        if length + len(word) + (1 if current else 0) > width:
            lines.append(" ".join(current))
            current, length = [word], len(word)
        else:
            current.append(word)
            length += len(word) + (1 if len(current) > 1 else 0)
    if current:
        lines.append(" ".join(current))
    return lines or [""]


def _sort_findings(findings: list) -> list:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda f: order.get(f.get("severity", "info"), 4))
