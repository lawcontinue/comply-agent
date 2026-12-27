"""Rule engine — load YAML rules, match against agent config/prompt/logs."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Pattern, Tuple

import yaml

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

MAX_FINDINGS_PER_RULE = 50
_REQUIRED_RULE_FIELDS = ("id", "owasp_id", "title", "severity", "description", "patterns", "fix")
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}

_SECRET_KV_RE = re.compile(
    r"((?:api[_-]?key|apikey|secret[_-]?key|password|passwd|pwd|aws_secret_access_key|aws_access_key_id)\s*[:=]\s*)"
    r"(?:'[^'\r\n]*'?|\"[^\"\r\n]*\"?|[^\s'\",;]{4,})",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"((?:bearer|token)\s+)([A-Za-z0-9._\-]{8,})", re.IGNORECASE)
_CONN_STR_RE = re.compile(r"((?:mysql|postgres(?:ql)?|mongodb)://)([^@\s]+@)?([^\s]{6,})", re.IGNORECASE)


def _mask_kv(match: re.Match[str]) -> str:
    prefix = match.group(1)
    raw_val = match.group(0)[len(prefix):]
    if raw_val.startswith(("'", '"')):
        quote = raw_val[0]
        closed = len(raw_val) > 1 and raw_val.endswith(quote)
        return f"{prefix}{quote}***REDACTED***{quote if closed else ''}"
    return f"{prefix}***REDACTED***"


def redact_sensitive(text: str, owasp_id: str = "") -> str:
    """Mask credential values in matched snippets so reports never echo raw secrets."""
    snippet = text[:200]
    if "PRIVATE KEY-----" in snippet:
        return "[REDACTED PRIVATE KEY HEADER]"
    if owasp_id == "ASI02" or _SECRET_KV_RE.search(snippet) or _BEARER_RE.search(snippet) or _CONN_STR_RE.search(snippet):
        snippet = _SECRET_KV_RE.sub(_mask_kv, snippet)
        snippet = _BEARER_RE.sub(lambda m: f"{m.group(1)}***REDACTED***", snippet)
        snippet = _CONN_STR_RE.sub(lambda m: f"{m.group(1)}***REDACTED***", snippet)
    return snippet


@dataclass
class Rule:
    id: str
    owasp_id: str
    title: str
    severity: str  # critical/high/medium/low
    description: str
    patterns: List[str]  # regex patterns to match
    fix: str  # remediation advice
    category: str = "general"  # input/permission/output/audit/auth
    _compiled: List[Pattern[str]] = field(default_factory=list, init=False, repr=False, compare=False)

    def __post_init__(self):
        compiled = []
        for pattern in self.patterns:
            try:
                compiled.append(re.compile(pattern, re.IGNORECASE | re.MULTILINE))
            except re.error:
                continue
        self._compiled = compiled


@dataclass
class Finding:
    rule: Rule
    matched: str
    location: str
    line: int = 0


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    total_rules: int = 0
    passed: int = 0
    failed: int = 0
    score: float = 0.0  # 0-100, higher = more compliant
    rule_weights: Optional[Dict[str, int]] = field(default=None, repr=False)

    def __post_init__(self):
        failed_rules: Dict[str, str] = {}
        for f in self.findings:
            failed_rules[f.rule.id] = f.rule.severity

        self.failed = len(failed_rules)
        self.passed = max(0, self.total_rules - self.failed)

        if self.total_rules == 0:
            self.score = 100.0
            return

        if self.rule_weights:
            max_weight = sum(self.rule_weights.values())
        else:
            max_weight = self.total_rules * SEVERITY_WEIGHTS["critical"]

        if max_weight == 0:
            self.score = 100.0
            return

        hit_weight = sum(SEVERITY_WEIGHTS.get(sev, 1) for sev in failed_rules.values())
        self.score = round(max(0.0, (1.0 - hit_weight / max_weight)) * 100.0, 1)


def default_rules_dir() -> Path:
    """Return the bundled rules directory inside the package."""
    return Path(__file__).parent / "rules"


def _validate_rule_data(data: dict, path: Path) -> None:
    missing = [k for k in _REQUIRED_RULE_FIELDS if k not in data or data[k] in (None, "")]
    if missing:
        raise ValueError(f"Invalid rule file {path}: missing required field(s): {', '.join(missing)}")
    if data["severity"] not in _VALID_SEVERITIES:
        raise ValueError(
            f"Invalid rule file {path}: severity must be one of {sorted(_VALID_SEVERITIES)}, got {data['severity']!r}"
        )
    patterns = data["patterns"]
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p for p in patterns):
        raise ValueError(f"Invalid rule file {path}: 'patterns' must be a non-empty list of strings")


def load_rules(rules_dir: Optional[str] = None) -> List[Rule]:
    """Load all YAML rule files from the rules directory."""
    target_dir = Path(rules_dir) if rules_dir is not None else default_rules_dir()
    if not target_dir.is_dir():
        return []
    rules = []
    for f in sorted(target_dir.glob("*.yaml")):
        with open(f, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if data is None:
            continue
        if not isinstance(data, dict):
            raise ValueError(f"Invalid rule file {f}: expected YAML mapping at top level")
        _validate_rule_data(data, f)
        rules.append(Rule(
            id=data["id"],
            owasp_id=data["owasp_id"],
            title=data["title"],
            severity=data["severity"],
            description=data["description"],
            patterns=data["patterns"],
            fix=data["fix"],
            category=data.get("category", "general"),
        ))
    return rules


class Scanner:
    """Scan agent config, prompts, and logs for compliance issues."""

    def __init__(self, rules_dir: Optional[str] = None):
        self.rules = load_rules(rules_dir)

    def scan_text(self, text: str, source: str = "input") -> List[Finding]:
        """Scan a single text block against all rules."""
        findings = []
        for rule in self.rules:
            rule_count = 0
            for regex in rule._compiled:
                for m in regex.finditer(text):
                    line_num = text.count("\n", 0, m.start()) + 1
                    matched = redact_sensitive(m.group(0), rule.owasp_id)
                    findings.append(Finding(
                        rule=rule,
                        matched=matched,
                        location=f"{source}:{line_num}",
                        line=line_num,
                    ))
                    rule_count += 1
                    if rule_count >= MAX_FINDINGS_PER_RULE:
                        break
                if rule_count >= MAX_FINDINGS_PER_RULE:
                    break
        return findings

    def scan(
        self,
        prompt: Optional[str] = None,
        config: Optional[str] = None,
        tools: Optional[str] = None,
        logs: Optional[str] = None,
    ) -> ScanResult:
        """Scan all inputs and aggregate findings."""
        all_findings: List[Finding] = []
        seen: set[Tuple[str, str, int, str]] = set()

        for source, text in [("prompt", prompt), ("config", config),
                             ("tools", tools), ("logs", logs)]:
            if not text:
                continue
            for f in self.scan_text(text, source):
                key = (f.rule.id, source, f.line, f.matched)
                if key not in seen:
                    seen.add(key)
                    all_findings.append(f)

        weights = {r.id: SEVERITY_WEIGHTS.get(r.severity, 1) for r in self.rules}
        return ScanResult(
            findings=all_findings,
            total_rules=len(self.rules),
            rule_weights=weights,
        )
