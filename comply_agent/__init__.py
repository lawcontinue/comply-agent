"""comply-agent — AI Agent OWASP Agentic Top 10 Compliance Scanner"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("comply-agent")
except PackageNotFoundError:  # pragma: no cover - editable/source checkout fallback
    __version__ = "0.3.0"

from .scanner import Scanner, ScanResult, Rule, Finding, load_rules
from .report import ReportGenerator

__all__ = ["Scanner", "ScanResult", "Rule", "Finding", "load_rules", "ReportGenerator", "__version__"]
