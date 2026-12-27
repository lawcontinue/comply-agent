"""Report generator — Markdown, JSON, terminal output with legal references."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from .scanner import ScanResult, Finding

SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _sanitize_display(text: str, limit: int = 100) -> str:
    """Strip ANSI escapes and control chars/newlines before rendering in text/Markdown."""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _CTRL_RE.sub(" ", cleaned).strip()
    return cleaned[:limit]


def _md_inline_code(text: str) -> str:
    """Render text safely inside a CommonMark inline code span."""
    safe = _sanitize_display(text, 100)
    runs = re.findall(r"`+", safe)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if safe.startswith("`") or safe.endswith("`"):
        return f"{fence} {safe} {fence}"
    return f"{fence}{safe}{fence}"


def _load_references() -> dict:
    """Load all reference YAML files."""
    refs = {}
    ref_dir = Path(__file__).parent / "references"
    if not ref_dir.is_dir():
        return refs
    for f in sorted(ref_dir.glob("*.yaml")):
        with open(f, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
            if isinstance(data, dict):
                refs[f.stem] = data
    return refs


def _unwrap_ref_data(ref_name: str, ref_data: dict) -> dict:
    """Unwrap nested top-level wrapper dicts (e.g. eu_ai_act.articles)."""
    if any(k in ref_data for k in ("articles", "regulations", "controls", "incidents")):
        return ref_data
    nested = ref_data.get(ref_name)
    if isinstance(nested, dict):
        return nested
    if len(ref_data) == 1:
        only_val = next(iter(ref_data.values()))
        if isinstance(only_val, dict):
            return only_val
    return ref_data


def _map_findings_to_refs(owasp_id: str, refs: dict) -> List[dict]:
    """Find all legal references that map to a given OWASP ID."""
    results = []
    for ref_name, raw_data in refs.items():
        if not isinstance(raw_data, dict):
            continue
        ref_data = _unwrap_ref_data(ref_name, raw_data)

        if ref_name == "incidents":
            for inc in ref_data.get("incidents") or []:
                if owasp_id in (inc.get("owasp_ids") or []):
                    results.append({
                        "source": "incident",
                        "id": inc["id"],
                        "title": inc["title"],
                        "lessons": inc["lessons"],
                    })
            continue

        # Handle structures (articles, regulations[].articles, controls)
        for key in ("articles", "regulations", "controls"):
            items = ref_data.get(key) or []
            if key == "regulations":
                for reg in items:
                    for art in reg.get("articles") or []:
                        if owasp_id in (art.get("maps_to") or []):
                            results.append({
                                "source": ref_name,
                                "regulation": reg.get("name", ""),
                                "article": art.get("article", art.get("clause", "")),
                                "title": art.get("title", ""),
                                "obligation": art.get("obligation", ""),
                            })
            else:
                for art in items:
                    if owasp_id in (art.get("maps_to") or []):
                        results.append({
                            "source": ref_name,
                            "article": art.get("article", art.get("clause", "")),
                            "title": art.get("title", ""),
                            "obligation": art.get("obligation", ""),
                        })
    return results


class ReportGenerator:
    def __init__(self, result: ScanResult):
        self.result = result
        self.refs = _load_references()

    def markdown(self) -> str:
        """Generate Markdown report."""
        finding_count = len(self.result.findings)
        lines = [
            "# comply-agent Report",
            "",
            f"**Score**: {self.result.score}/100",
            f"**Rules**: {self.result.total_rules} total | {self.result.passed} passed | "
            f"{self.result.failed} failed ({finding_count} findings)",
            "",
        ]

        if not self.result.findings:
            lines.append("✅ No compliance issues detected.")
            return "\n".join(lines)

        # Group by severity
        by_severity = {"critical": [], "high": [], "medium": [], "low": []}
        for f in self.result.findings:
            by_severity.get(f.rule.severity, by_severity["low"]).append(f)

        for sev in ("critical", "high", "medium", "low"):
            items = by_severity[sev]
            if not items:
                continue
            icon = SEVERITY_ICON.get(sev, "⚪")
            lines.append(f"## {icon} {sev.upper()} ({len(items)} findings)")
            lines.append("")
            for f in items:
                lines.append(f"### {f.rule.owasp_id}: {f.rule.title}")
                lines.append(f"- **Severity**: {f.rule.severity}")
                lines.append(f"- **Category**: {f.rule.category}")
                lines.append(f"- **Location**: {f.location}")
                lines.append(f"- **Matched**: {_md_inline_code(f.matched)}")
                lines.append(f"- **Description**: {f.rule.description}")
                lines.append(f"- **Fix**: {f.rule.fix}")
                # Legal references
                ref_items = _map_findings_to_refs(f.rule.owasp_id, self.refs)
                if ref_items:
                    lines.append("- **Legal References**:")
                    for r in ref_items[:3]:  # max 3 per finding
                        if r["source"] == "incident":
                            lines.append(f"  - ⚠️ Case: {r['title']} — {r['lessons']}")
                        else:
                            lines.append(f"  - 📜 {r.get('regulation', r['source'])} {r['article']}: {r['title']}")
                lines.append("")

        return "\n".join(lines)

    def json(self) -> str:
        """Generate JSON report."""
        data = {
            "score": self.result.score,
            "total_rules": self.result.total_rules,
            "passed": self.result.passed,
            "failed": self.result.failed,
            "findings": [
                {
                    "rule_id": f.rule.id,
                    "owasp_id": f.rule.owasp_id,
                    "title": f.rule.title,
                    "severity": f.rule.severity,
                    "category": f.rule.category,
                    "location": f.location,
                    "matched": f.matched[:200],
                    "description": f.rule.description,
                    "fix": f.rule.fix,
                    "legal_references": _map_findings_to_refs(f.rule.owasp_id, self.refs),
                }
                for f in self.result.findings
            ],
        }
        return json.dumps(data, ensure_ascii=False, indent=2)

    def terminal(self) -> str:
        """Generate colored terminal output."""
        finding_count = len(self.result.findings)
        lines = [
            f"\n{'='*60}",
            f"  comply-agent Report",
            f"{'='*60}",
            f"  Score: {self.result.score}/100  "
            f"({self.result.passed} passed / {self.result.failed} failed / "
            f"{self.result.total_rules} rules, {finding_count} findings)",
            f"{'='*60}",
        ]

        if not self.result.findings:
            lines.append("  ✅ No compliance issues detected.")
            return "\n".join(lines)

        for f in self.result.findings:
            icon = SEVERITY_ICON.get(f.rule.severity, "⚪")
            lines.append(f"\n  {icon} [{f.rule.owasp_id}] {f.rule.title}")
            lines.append(f"     Location: {f.location}")
            lines.append(f"     Matched:  {_sanitize_display(f.matched, 80)}")
            lines.append(f"     Fix:      {_sanitize_display(f.rule.fix, 80)}")
            ref_items = _map_findings_to_refs(f.rule.owasp_id, self.refs)
            for r in ref_items[:2]:
                if r["source"] == "incident":
                    lines.append(f"     Case:     {r['title'][:60]}")
                else:
                    lines.append(f"     📜 {r.get('regulation', r['source'])} {r['article']}: {r['title'][:40]}")

        lines.append(f"\n{'='*60}")
        return "\n".join(lines)
