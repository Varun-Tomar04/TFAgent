# TFAgent

An AI-assisted gate for Terraform plans. It sits between `terraform plan` and
`terraform apply` in CI, scans the plan for problems, scores the risk, and
exits non-zero if the change is too dangerous to ship.

The gate decision itself is deterministic — a weighted score over rule-based
findings. The LLM layer adds reasoning on top (summaries, correlations,
questions for the PR author) but it can never change the verdict. Same plan in,
same verdict out, every time.

## What it checks

Five scanners run against the plan JSON:

- **security** – open security groups, public S3 buckets, IAM wildcards,
  unencrypted RDS, etc. Covers AWS, GCP and Azure (~25 rules)
- **cost** – expensive instance types, oversized volumes, NAT gateways
- **diff** – mass destroys, force-replacement of stateful resources,
  IAM/CIDR changes
- **compliance** – CIS, PCI-DSS, SOC2 and GDPR related controls
- **graph** – the interesting one. Builds the dependency graph from the plan's
  `configuration` block and walks it (BFS over reverse edges) to find the
  blast radius of every destroy. If killing a VPC transitively breaks 10
  other resources, this is the scanner that tells you — per-resource tools
  like Checkov can't see that.

On top of the scanners there's an optional agent loop (Gemini 2.5 Flash,
plain HTTP, no SDK). It gets the findings and a small set of tools —
query findings, inspect a resource, diff it, compute blast radius — and
investigates for up to 8 turns before writing its assessment. If there's no
API key or anything fails, it falls back to a rule-based summary and the
pipeline carries on.

## Quick start

Needs Python 3.11+. The only dependency is `requests`:

```
pip install -r requirements.txt
python agent.py --plan examples/mock_plan.json --report-only
```

`--report-only` prints the report without failing the process, so you can
poke at it locally.

To try the agentic path, grab a free key from Google AI Studio:

```
export GEMINI_API_KEY="..."
python agent.py --plan examples/mock_plan.json --report-only
```

Against a real plan:

```
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > plan.json
python agent.py --plan plan.json
```

Exit code 0 means the plan passed, 1 means it was blocked.

## Flags

| Flag | What it does |
|------|--------------|
| `--plan` | path to the plan JSON (required) |
| `--report-only` | print the report, never block |
| `--risk-threshold` | block cutoff, default 70 |
| `--repo` / `--pr` / `--token` | post the report as a GitHub PR comment |
| `--gemini-key` | Gemini key for the agent loop (or `GEMINI_API_KEY`) |
| `--no-agentic` | use a single-shot LLM summary instead of the agent loop |
| `--output` | also write the report as JSON |

## How scoring works

Each finding has a severity, each severity has a weight
(critical 40, high 20, medium 10, low 3, info 1). Sum the weights, multiply
by a blast-radius factor (up to 1.5x for plans destroying 10+ resources),
cap at 100.

- 70+ → BLOCK (exit 1)
- 40+ → WARN
- 15+ → REVIEW
- below → PASS

## CI

There's a Jenkinsfile in `jenkins/` showing the intended setup: plan →
export JSON → run the agent → apply only if the agent didn't block. The PR
comment includes the findings, the score breakdown and ready-to-paste HCL
fixes for the common issues.

## Layout

```
agent.py              CLI entry point + the gate
agents/
  orchestrator.py     runs scanners, scores risk, assembles the report
  investigator.py     Gemini tool-calling loop
scanners/
  security.py  cost.py  diff.py  compliance.py  graph.py
tools/
  llm.py              single-shot summary + rule-based fallback
  remediation.py      finding -> HCL fix snippets
  report.py           console output
  github.py           PR comments
examples/mock_plan.json   a plan that trips most of the scanners
jenkins/Jenkinsfile
```

## Things I'd add next

- Run Checkov as an extra scanner instead of maintaining my own rule set —
  the value here is the graph + agent layers, not the rules
- Real cost data via Infracost instead of hardcoded estimates
- Suppression memory so accepted risks don't get re-flagged on every PR
