"""shoten-check: offline, deterministic checks for AI agent, MCP and skill files."""
from .grading import grade_findings
from .scanner import Finding, Report, is_candidate, load_rules, scan

__version__ = "0.1.0"
__all__ = ["Finding", "Report", "grade_findings", "is_candidate", "load_rules", "scan", "__version__"]
