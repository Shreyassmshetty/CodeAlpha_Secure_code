"""SecureCode – Automated Secure Coding Review Tool (Flask Application).

CodeAlpha Cyber Security Internship Project.
Performs strictly non-executing static analysis on uploaded or pasted Python (.py)
source files using Python's AST module plus Bandit and Semgrep when installed.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.utils import secure_filename

from analyzer.cli_bridge import analyze_directory
from analyzer.report_generator import generate_json_report, generate_pdf_report
from analyzer.tool_runner import check_tool_availability
from config import Config

app = Flask(__name__)
app.config.from_object(Config)

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.py$")


def validate_python_file(filename: str, raw_bytes: bytes) -> Tuple[str, str]:
    """Validate extension, filename, size, and UTF-8 text encoding.

    Returns (sanitized_filename, error_message).
    """
    cleaned = secure_filename(filename or "snippet.py")
    if not cleaned.endswith(".py") or not SAFE_FILENAME_RE.match(cleaned):
        return "", f"Invalid filename '{filename}'. Only .py Python source files are supported."

    if len(raw_bytes) == 0:
        return "", f"File '{cleaned}' is empty."

    if len(raw_bytes) > Config.MAX_SINGLE_FILE_BYTES:
        return "", (
            f"File '{cleaned}' exceeds the maximum allowed size of "
            f"{Config.MAX_SINGLE_FILE_BYTES // 1024} KB."
        )

    if b"\x00" in raw_bytes:
        return "", f"File '{cleaned}' appears to be binary and was rejected."

    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return "", f"File '{cleaned}' must be valid UTF-8 Python source code."

    return cleaned, ""


@app.after_request
def apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/tools", methods=["GET"])
def api_tools():
    return jsonify(check_tool_availability())


@app.route("/api/sample", methods=["GET"])
def api_sample():
    sample_path = (Path(__file__).resolve().parent / "samples" / "vulnerable_app.py").resolve()
    content = sample_path.read_text(encoding="utf-8")
    return jsonify({"filename": "vulnerable_app.py", "content": content})


@app.route("/api/scan", methods=["POST"])
def api_scan():
    files_to_scan: List[Tuple[str, bytes]] = []

    if request.content_type and "multipart/form-data" in request.content_type:
        uploaded = request.files.getlist("files")
        for f in uploaded:
            if not f or not f.filename:
                continue
            files_to_scan.append((f.filename, f.read()))
        pasted_code = request.form.get("code", "")
        if pasted_code.strip():
            pasted_name = request.form.get("filename", "editor_snippet.py")
            files_to_scan.append((pasted_name, pasted_code.encode("utf-8")))
    else:
        payload = request.get_json(silent=True) or {}
        incoming_files = payload.get("files", [])
        if isinstance(incoming_files, list):
            for entry in incoming_files:
                if not isinstance(entry, dict):
                    continue
                fname = str(entry.get("filename", "snippet.py"))
                content = str(entry.get("content", ""))
                files_to_scan.append((fname, content.encode("utf-8")))

    if not files_to_scan:
        return jsonify({"error": "Please upload at least one .py file or paste Python code."}), 400

    if len(files_to_scan) > Config.MAX_FILES_PER_SCAN:
        return jsonify({"error": f"Maximum {Config.MAX_FILES_PER_SCAN} files per scan."}), 400

    validated: List[Tuple[str, bytes]] = []
    for raw_name, raw_bytes in files_to_scan:
        safe_name, err = validate_python_file(raw_name, raw_bytes)
        if err:
            return jsonify({"error": err}), 400
        validated.append((safe_name, raw_bytes))

    Config.SCAN_TEMP_ROOT.mkdir(parents=True, exist_ok=True)
    scan_dir = Path(tempfile.mkdtemp(prefix="scan_", dir=Config.SCAN_TEMP_ROOT)).resolve()

    try:
        file_map: Dict[str, str] = {}
        for idx, (display_name, raw_bytes) in enumerate(validated, start=1):
            internal_name = f"target_{idx:02d}.py"
            dest = (scan_dir / internal_name).resolve()
            if not dest.is_relative_to(scan_dir):
                return jsonify({"error": "File confinement check failed."}), 400
            dest.write_bytes(raw_bytes)
            file_map[internal_name] = display_name

        (scan_dir / "manifest.json").write_text(json.dumps(file_map), encoding="utf-8")
        report = analyze_directory(scan_dir, file_map)
        return jsonify(report)
    finally:
        # Always purge uploaded source files immediately after analysis completes
        shutil.rmtree(scan_dir, ignore_errors=True)


@app.route("/api/export/json", methods=["POST"])
def api_export_json():
    report = request.get_json(silent=True)
    if not isinstance(report, dict) or "findings" not in report:
        return jsonify({"error": "Invalid report payload."}), 400
    data = generate_json_report(report)
    return Response(
        data,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=securecode-report.json"},
    )


@app.route("/api/export/pdf", methods=["POST"])
def api_export_pdf():
    report = request.get_json(silent=True)
    if not isinstance(report, dict) or "findings" not in report:
        return jsonify({"error": "Invalid report payload."}), 400
    pdf_bytes, err = generate_pdf_report(report)
    if err:
        return jsonify({"error": err}), 501
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=securecode-report.pdf"},
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=Config.DEBUG)
