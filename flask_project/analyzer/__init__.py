"""SecureCode static analysis package.

Provides safe, non-executing Python AST analysis, optional Bandit/Semgrep
integration, severity scoring, and report generation.
"""

from .ast_scanner import scan_source_code, scan_file
from .tool_runner import run_external_tools, check_tool_availability
from .scoring import calculate_security_score

__all__ = [
    "scan_source_code",
    "scan_file",
    "run_external_tools",
    "check_tool_availability",
    "calculate_security_score",
]
