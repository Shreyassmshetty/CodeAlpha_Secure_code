"""External static analysis tool integration (Bandit and Semgrep).

Checks genuine availability in the host environment. Never fabricates results:
if Bandit or Semgrep is not installed, reports the exact status and installation
instructions transparently.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .ast_scanner import Finding, _extract_snippet


BANDIT_SEVERITY_MAP = {
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}

SEMGREP_SEVERITY_MAP = {
    "ERROR": "High",
    "WARNING": "Medium",
    "INFO": "Low",
}


def check_tool_availability() -> Dict[str, Dict[str, Any]]:
    """Inspect whether Python AST, Bandit, and Semgrep are available on this host."""
    bandit_path = shutil.which("bandit")
    semgrep_path = shutil.which("semgrep")

    return {
        "ast_engine": {
            "name": "SecureCode Python AST Engine",
            "installed": True,
            "status": "active",
            "version": "Python 3 stdlib ast",
            "message": "Built-in non-executing Python AST static analyzer active.",
            "install_command": None,
        },
        "bandit": {
            "name": "Bandit",
            "installed": bandit_path is not None,
            "status": "available" if bandit_path else "unavailable",
            "executable": bandit_path,
            "message": (
                "Bandit is installed and ready to inspect Python source files."
                if bandit_path
                else "Bandit is not installed in this runtime environment. No Bandit scan was performed."
            ),
            "install_command": "pip install bandit",
        },
        "semgrep": {
            "name": "Semgrep",
            "installed": semgrep_path is not None,
            "status": "available" if semgrep_path else "unavailable",
            "executable": semgrep_path,
            "message": (
                "Semgrep is installed and ready to run Python security rulesets."
                if semgrep_path
                else "Semgrep is not installed in this runtime environment. No Semgrep scan was performed."
            ),
            "install_command": "pip install semgrep",
        },
    }


def _read_lines(path: Path) -> List[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def run_bandit(target_dir: Path, file_map: Dict[str, str]) -> Tuple[List[Finding], Dict[str, Any]]:
    """Run Bandit CLI safely with shell=False if installed."""
    bandit_bin = shutil.which("bandit")
    if not bandit_bin:
        return [], {
            "name": "Bandit",
            "installed": False,
            "executed": False,
            "status": "unavailable",
            "findings_count": 0,
            "message": (
                "Bandit is not installed on this machine, so a Bandit scan was not executed. "
                "Install it locally using: pip install bandit"
            ),
            "install_command": "pip install bandit",
        }

    try:
        proc = subprocess.run(
            [bandit_bin, "-f", "json", "-q", "-r", str(target_dir)],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        # Bandit exits 0 (no issues) or 1 (issues found)
        if proc.returncode not in (0, 1):
            return [], {
                "name": "Bandit",
                "installed": True,
                "executed": False,
                "status": "error",
                "findings_count": 0,
                "message": f"Bandit exited with code {proc.returncode}: {proc.stderr.strip()[:200]}",
                "install_command": "pip install bandit",
            }

        payload = json.loads(proc.stdout or "{}")
        findings: List[Finding] = []
        for item in payload.get("results", []):
            raw_path = Path(item.get("filename", ""))
            display_name = file_map.get(raw_path.name, raw_path.name)
            line_no = int(item.get("line_number", 1))
            lines = _read_lines(raw_path)
            vuln_line, snippet = _extract_snippet(lines, line_no)
            test_id = str(item.get("test_id", "B000"))
            test_name = str(item.get("test_name", "bandit_finding")).replace("_", " ").title()
            issue_text = str(item.get("issue_text", "Potential security issue reported by Bandit."))
            sev = BANDIT_SEVERITY_MAP.get(str(item.get("issue_severity", "MEDIUM")).upper(), "Medium")
            conf = BANDIT_SEVERITY_MAP.get(str(item.get("issue_confidence", "MEDIUM")).upper(), "Medium")
            more_info = str(item.get("more_info", ""))

            findings.append(
                Finding(
                    rule_id=f"BANDIT-{test_id}",
                    tool="Bandit",
                    vulnerability_name=f"{test_name} ({test_id})",
                    category="Bandit Static Analysis",
                    severity=sev,
                    confidence=conf,
                    file_name=display_name,
                    line_number=line_no,
                    vulnerable_line=vuln_line.strip(),
                    code_snippet=snippet or str(item.get("code", "")).strip(),
                    explanation=issue_text,
                    security_impact=(
                        "Static rule match from Bandit indicating a security weakness that should be "
                        "manually reviewed in context."
                    ),
                    recommended_solution=(
                        f"Refactor the flagged pattern following Python secure coding guidelines. "
                        f"{('Reference: ' + more_info) if more_info else ''}".strip()
                    ),
                    before_code=vuln_line.strip(),
                    after_code="# Refactor flagged line according to Bandit guidance and least-privilege principles.",
                    change_explanation=(
                        "Address the Bandit finding by replacing unsafe APIs or configurations with "
                        "validated, secure alternatives."
                    ),
                )
            )

        return findings, {
            "name": "Bandit",
            "installed": True,
            "executed": True,
            "status": "executed",
            "findings_count": len(findings),
            "message": f"Bandit completed analysis and reported {len(findings)} finding(s).",
            "install_command": "pip install bandit",
        }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], {
            "name": "Bandit",
            "installed": True,
            "executed": False,
            "status": "error",
            "findings_count": 0,
            "message": f"Bandit execution failed safely: {exc}",
            "install_command": "pip install bandit",
        }


def run_semgrep(target_dir: Path, file_map: Dict[str, str]) -> Tuple[List[Finding], Dict[str, Any]]:
    """Run Semgrep CLI safely with shell=False if installed."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return [], {
            "name": "Semgrep",
            "installed": False,
            "executed": False,
            "status": "unavailable",
            "findings_count": 0,
            "message": (
                "Semgrep is not installed on this machine, so a Semgrep scan was not executed. "
                "Install it locally using: pip install semgrep"
            ),
            "install_command": "pip install semgrep",
        }

    try:
        proc = subprocess.run(
            [semgrep_bin, "--config", "auto", "--json", "--quiet", str(target_dir)],
            capture_output=True,
            text=True,
            timeout=25,
            shell=False,
        )
        if proc.returncode not in (0, 1):
            return [], {
                "name": "Semgrep",
                "installed": True,
                "executed": False,
                "status": "error",
                "findings_count": 0,
                "message": f"Semgrep exited with code {proc.returncode}: {proc.stderr.strip()[:200]}",
                "install_command": "pip install semgrep",
            }

        payload = json.loads(proc.stdout or "{}")
        findings: List[Finding] = []
        for item in payload.get("results", []):
            raw_path = Path(item.get("path", ""))
            display_name = file_map.get(raw_path.name, raw_path.name)
            line_no = int(item.get("start", {}).get("line", 1))
            lines = _read_lines(raw_path)
            vuln_line, snippet = _extract_snippet(lines, line_no)
            extra = item.get("extra", {})
            check_id = str(item.get("check_id", "semgrep.rule"))
            sev = SEMGREP_SEVERITY_MAP.get(str(extra.get("severity", "WARNING")).upper(), "Medium")
            msg = str(extra.get("message", "Potential security issue reported by Semgrep."))

            findings.append(
                Finding(
                    rule_id=f"SEMGREP-{check_id.split('.')[-1]}",
                    tool="Semgrep",
                    vulnerability_name=check_id.split(".")[-1].replace("-", " ").title(),
                    category="Semgrep Static Analysis",
                    severity=sev,
                    confidence="High",
                    file_name=display_name,
                    line_number=line_no,
                    vulnerable_line=vuln_line.strip(),
                    code_snippet=snippet,
                    explanation=msg,
                    security_impact=(
                        "Pattern matched by Semgrep security ruleset. Review data flow and input "
                        "validation to confirm exploitability."
                    ),
                    recommended_solution=(
                        "Apply the remediation recommended by the Semgrep rule and validate untrusted inputs."
                    ),
                    before_code=vuln_line.strip(),
                    after_code=str(extra.get("fix", "# Replace unsafe pattern with secure parameterized/validated alternative.")),
                    change_explanation="Eliminates the insecure AST pattern flagged by Semgrep.",
                )
            )

        return findings, {
            "name": "Semgrep",
            "installed": True,
            "executed": True,
            "status": "executed",
            "findings_count": len(findings),
            "message": f"Semgrep completed analysis and reported {len(findings)} finding(s).",
            "install_command": "pip install semgrep",
        }
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], {
            "name": "Semgrep",
            "installed": True,
            "executed": False,
            "status": "error",
            "findings_count": 0,
            "message": f"Semgrep execution failed safely: {exc}",
            "install_command": "pip install semgrep",
        }


def run_external_tools(
    target_dir: Path, file_map: Dict[str, str]
) -> Tuple[List[Finding], Dict[str, Dict[str, Any]]]:
    """Run Bandit and Semgrep when installed and return findings + transparent status."""
    bandit_findings, bandit_status = run_bandit(target_dir, file_map)
    semgrep_findings, semgrep_status = run_semgrep(target_dir, file_map)
    return bandit_findings + semgrep_findings, {
        "bandit": bandit_status,
        "semgrep": semgrep_status,
    }
