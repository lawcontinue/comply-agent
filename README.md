# comply-agent

**AI Agent Governance & Risk Rule Scanner (OWASP Agentic Alignment in Progress)**

Automatically scan your AI agent's prompts, configurations, tool definitions, and behavior logs for common security and governance risks.

> **Taxonomy Alignment Notice:** The bundled v0.3.x rules (`ASI01–ASI09`) use a legacy pre-release numbering scheme that differs from the official [OWASP Top 10 for Agentic Applications (Dec 2025)](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/). Do not map these v0.3.x IDs 1-to-1 to official `ASI01–ASI10` IDs. Full re-alignment to the official 2025-12 taxonomy is tracked for v0.4.0.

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

## Covered Risks (v0.3.x Legacy Taxonomy)

> **Note:** v0.3.x stabilizes the existing 9-rule (`ASI01–ASI09`) scanner, packaging, secret redaction, and verified legal references (EU AI Act incl. Reg. (EU) 2026/1744 timeline, China GenAI Measures / AI Content Labeling Measures / Data Security Law / PIPL / Algorithm Recommendation Provisions, and ISO/IEC 42001). Official OWASP Top 10 for Agentic Applications (2025-12) `ASI01–ASI10` rule IDs will be adopted in v0.4.0.

| v0.3.x ID | Risk | Category | Status |
|-----------|------|----------|--------|
| ASI01 | Prompt Injection | Input | ✅ |
| ASI02 | Sensitive Data Disclosure | Output | ✅ |
| ASI03 | Supply Chain Vulnerability | Audit | ✅ |
| ASI04 | Unauthorized Access | Permission | ✅ |
| ASI05 | Output Manipulation | Output | ✅ |
| ASI06 | Excessive Agency | Permission | ✅ |
| ASI07 | Authentication Failure | Auth | ✅ |
| ASI08 | Improper Error Handling | Output | ✅ |
| ASI09 | Insufficient Monitoring | Audit | ✅ |

### Official OWASP Top 10 for Agentic Applications (Dec 2025 Reference)

For reference against the official [OWASP GenAI Security Project release (2025-12-09)](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/):

- `ASI01` Agent Goal Hijack · `ASI02` Tool Misuse and Exploitation · `ASI03` Identity and Privilege Abuse · `ASI04` Agentic Supply Chain Vulnerabilities · `ASI05` Unexpected Code Execution
- `ASI06` Memory and Context Poisoning · `ASI07` Insecure Inter-Agent Communication · `ASI08` Cascading Failures · `ASI09` Human-Agent Trust Exploitation · `ASI10` Rogue Agents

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
