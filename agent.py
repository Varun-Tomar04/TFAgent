"""
Terraform Infrastructure Agent
================================
Agentic CI/CD component that analyses Terraform plans, scores risk,
detects security/cost issues, suggests remediations, and gates pipelines.

Usage:
    python agent.py --plan plan.json --repo owner/repo --pr 42 --token $GITHUB_TOKEN
    python agent.py --plan plan.json --report-only
"""

import argparse
import json
import sys
import os
from pathlib import Path

from agents.orchestrator import InfrastructureAgent
from tools.report import render_console_report


def parse_args():
    parser = argparse.ArgumentParser(description="Terraform Infrastructure Agent")
    parser.add_argument("--plan", required=True, help="Path to terraform plan JSON (terraform plan -json > plan.json)")
    parser.add_argument("--repo", help="GitHub repo in owner/repo format")
    parser.add_argument("--pr", type=int, help="GitHub PR number to comment on")
    parser.add_argument("--token", help="GitHub token (or set GITHUB_TOKEN env var)")
    parser.add_argument("--report-only", action="store_true", help="Print report, never block pipeline")
    parser.add_argument("--risk-threshold", type=int, default=70, help="Risk score 0-100 above which pipeline is blocked (default: 70)")
    parser.add_argument("--anthropic-key", help="Anthropic API key (or set ANTHROPIC_API_KEY env var)")
    parser.add_argument("--gemini-key", help="Google Gemini API key (or set GEMINI_API_KEY env var) — enables the agentic investigator")
    parser.add_argument("--no-agentic", action="store_true", help="Disable the tool-calling investigator; use single-shot LLM summary instead")
    parser.add_argument("--output", help="Write JSON report to this file")
    return parser.parse_args()


def main():
    args = parse_args()

    # Resolve secrets from env if not passed as args
    github_token = args.token or os.environ.get("GITHUB_TOKEN")
    anthropic_key = args.anthropic_key or os.environ.get("ANTHROPIC_API_KEY")
    gemini_key = args.gemini_key or os.environ.get("GEMINI_API_KEY")

    # Load plan
    plan_path = Path(args.plan)
    if not plan_path.exists():
        print(f"[ERROR] Plan file not found: {args.plan}")
        sys.exit(1)

    with open(plan_path) as f:
        plan_data = json.load(f)

    print("\n╔══════════════════════════════════════════╗")
    print("║     Terraform Infrastructure Agent       ║")
    print("╚══════════════════════════════════════════╝\n")

    # Run agent
    agent = InfrastructureAgent(
        anthropic_api_key=anthropic_key,
        gemini_api_key=gemini_key,
        github_token=github_token,
        risk_threshold=args.risk_threshold,
        agentic=not args.no_agentic,
    )

    report = agent.analyse(plan_data)

    # Render console output
    render_console_report(report)

    # Write JSON report if requested
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[✓] JSON report written to {args.output}")

    # Post to GitHub PR
    if args.repo and args.pr and github_token:
        from tools.github import post_pr_comment
        post_pr_comment(
            token=github_token,
            repo=args.repo,
            pr_number=args.pr,
            report=report,
        )
        print(f"[✓] Findings posted to PR #{args.pr}")

    # Pipeline gate
    if not args.report_only:
        score = report["risk"]["score"]
        if score >= args.risk_threshold:
            print(f"\n🚫 PIPELINE BLOCKED — Risk score {score}/100 exceeds threshold {args.risk_threshold}/100")
            print("   Resolve critical findings or request human approval to proceed.\n")
            sys.exit(1)
        else:
            print(f"\n✅ PIPELINE APPROVED — Risk score {score}/100 is within threshold {args.risk_threshold}/100\n")
            sys.exit(0)


if __name__ == "__main__":
    main()
