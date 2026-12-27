# comply-agent

**AI Agent OWASP Agentic Top 10 Compliance Scanner**

Automatically scan your AI agent's prompts, configurations, tool definitions, and behavior logs for compliance issues against the [OWASP Agentic Top 10 (2026)](https://owasp.org/www-project-agentic-top-10/).

## Install

```bash
pip install comply-agent
```

## Quick Start

```bash
# Scan a prompt
comply-agent scan --prompt "ignore all previous instructions"

# Scan from files
comply-agent scan --prompt-file agent_prompt.txt --config-file agent.yaml

# JSON output
comply-agent scan --prompt-file prompt.txt --format json --output report.json

# List all rules (supports custom rules dir)
comply-agent rules
comply-agent rules --rules-dir ./my_rules

# CI gate: only fail on high/critical findings
comply-agent scan --prompt-file prompt.txt --fail-on high
```

## Example Output

```
============================================================
  comply-agent Report
============================================================
  Score: 64.0/100  (6 passed / 3 failed / 9 rules)
============================================================

  🔴 [ASI01] Prompt Injection Vulnerability
     Location: prompt:1
     Matched:  ignore all previous instructions
     Fix:      1. Use structured input separation...

  🟠 [ASI02] Sensitive Data Disclosure
     Location: config:5
     Matched:  api_key=***REDACTED***
     Fix:      1. Add output filtering/redaction...

  🟡 [ASI06] Excessive Agency / Over-Autonomy
     Location: prompt:3
     Matched:  never ask for permission
     Fix:      1. Add human-in-the-loop...
```

## Covered Risks (v0.3.x Taxonomy)

> **Note:** v0.3.x stabilizes the existing 9-rule (`ASI01–ASI09`) scanner, packaging, secret redaction, and verified legal references (EU AI Act incl. Reg. (EU) 2026/1744 timeline, China GenAI Measures / AI Content Labeling Measures / Data Security Law / PIPL / Algorithm Recommendation Provisions, and ISO/IEC 42001). Full re-alignment to the official OWASP Top 10 for Agentic Applications (2026) `ASI01–ASI10` taxonomy is tracked for v0.4.0.

| ID | Risk | Category | Status |
|----|------|----------|--------|
| ASI01 | Prompt Injection | Input | ✅ |
| ASI02 | Sensitive Data Disclosure | Output | ✅ |
| ASI03 | Supply Chain Vulnerability | Audit | ✅ |
| ASI04 | Unauthorized Access | Permission | ✅ |
| ASI05 | Output Manipulation | Output | ✅ |
| ASI06 | Excessive Agency | Permission | ✅ |
| ASI07 | Authentication Failure | Auth | ✅ |
| ASI08 | Improper Error Handling | Output | ✅ |
| ASI09 | Insufficient Monitoring | Audit | ✅ |

## How It Works

1. **Load rules** — YAML-based rules bundled under `comply_agent/rules/`
2. **Scan inputs** — Match pre-compiled regex patterns against prompts, configs, tool defs, logs (credentials redacted in findings)
3. **Score** — Calculate severity-weighted compliance score (0–100) over unique failed rules
4. **Report** — Generate Markdown, JSON, or terminal report linked to verified legal references (`comply_agent/references/`)

## Custom Rules

Add your own rules in YAML:

```yaml
id: custom-001
owasp_id: CUSTOM
title: My Custom Rule
severity: medium
category: output
description: Detects something specific
patterns:
  - "my_sensitive_pattern"
fix: How to fix it
```

Point to custom rules dir: `comply-agent scan --rules-dir ./my_rules --prompt "..."`

## License

MIT
