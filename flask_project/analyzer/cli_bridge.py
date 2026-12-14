"""CLI bridge used by both the Flask application and Node/Express web backend.

Accepts a directory containing validated `.py` files and an optional JSON manifest
mapping temporary filenames to original display filenames, runs real static analysis
without executing any uploaded code, and outputs structured JSON to stdout.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# Ensure parent package import works when invoked directly
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.ast_scanner import scan_file  # noqa: E402
from analyzer.scoring import calculate_security_score  # noqa: E402
from analyzer.tool_runner import check_tool_availability, run_external_tools  # noqa: E402


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def analyze_directory(target_dir: Path, file_map: Dict[str, str]) -> Dict[str, Any]:
    py_files = sorted(target_dir.glob("*.py"))
    all_findings: List[Dict[str, Any]] = []
    parse_errors: List[str] = []
    scanned_files: List[Dict[str, Any]] = []

    for py_path in py_files:
        display_name = file_map.get(py_path.name, py_path.name)
        findings, syntax_err = scan_file(py_path, display_name=display_name)
        line_count = len(py_path.read_text(encoding="utf-8", errors="replace").splitlines())
        byte_size = py_path.stat().st_size

        if syntax_err:
            parse_errors.append(syntax_err)

        scanned_files.append(
            {
                "file_name": display_name,
                "lines_of_code": line_count,
                "size_bytes": byte_size,
                "findings_count": len(findings),
                "parse_error": syntax_err,
            }
        )
        for f in findings:
            all_findings.append(f.to_dict())

    ast_count = len(all_findings)
    external_findings, external_statuses = run_external_tools(target_dir, file_map)
    for f in external_findings:
        all_findings.append(f.to_dict())

    # Sort findings by severity then file and line number
    all_findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 4),
            item["file_name"],
            item["line_number"],
        )
    )

    # Assign sequential report IDs
    for idx, item in enumerate(all_findings, start=1):
        item["id"] = f"FIND-{idx:03d}"

    summary = calculate_security_score(all_findings)
    summary["total_files_scanned"] = len(py_files)

    tools_status = {
        "ast_engine": {
            "name": "SecureCode Python AST Engine",
            "installed": True,
            "executed": True,
            "status": "executed",
            "findings_count": ast_count,
            "message": f"Python AST static analysis inspected {len(py_files)} file(s) without executing target code.",
            "install_command": None,
        },
        "bandit": external_statuses["bandit"],
        "semgrep": external_statuses["semgrep"],
    }

    return {
        "report_metadata": {
            "tool": "SecureCode – Automated Secure Coding Review Tool",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "notice": "Automated static analysis results are potential findings and must be manually verified.",
        },
        "summary": summary,
        "tools": tools_status,
        "scanned_files": scanned_files,
        "parse_errors": parse_errors,
        "findings": all_findings,
    }


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Missing command argument"}))
        return 1

    if sys.argv[1] == "--check-tools":
        print(json.dumps(check_tool_availability()))
        return 0

    target_dir = Path(sys.argv[1]).resolve()
    if not target_dir.is_dir():
        print(json.dumps({"error": "Target scan directory does not exist"}))
        return 1

    file_map: Dict[str, str] = {}
    manifest_path = target_dir / "manifest.json"
    if manifest_path.is_file():
        try:
            file_map = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            file_map = {}

    report = analyze_directory(target_dir, file_map)
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
