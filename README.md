# SecureCode – Automated Secure Coding Review Tool

**CodeAlpha Cyber Security Internship Project**

SecureCode is a web-based Static Application Security Testing (SAST) workbench that inspects Python (`.py`) source code for common security vulnerabilities without ever executing uploaded files. It combines a built-in Python Abstract Syntax Tree (AST) static analyzer with optional **Bandit** and **Semgrep** integration, side-by-side Before/After remediation guidance, and downloadable JSON/PDF reports.

---

## Project Structure

```text
.
├── README.md                                  # Quickstart, architecture & installation guide
├── server.ts                                  # Express + Vite server powering the live web dashboard
├── src/                                       # Interactive React + Tailwind cybersecurity dashboard
└── flask_project/                             # Complete standalone Python Flask internship deliverable
    ├── app.py                                 # Flask server & REST API (/api/scan, /api/tools, /api/export/*)
    ├── config.py                              # Secure Flask settings (size limits, .py allowlist, env secret key)
    ├── requirements.txt                       # Python dependencies (Flask, Bandit, Semgrep, ReportLab)
    ├── PROJECT_DOCUMENTATION.md               # Formal internship documentation & threat model
    ├── analyzer/
    │   ├── __init__.py                        # Analyzer package exports
    │   ├── ast_scanner.py                     # Non-executing Python AST vulnerability engine (10 categories)
    │   ├── tool_runner.py                     # Bandit & Semgrep integration + honest availability detection
    │   ├── scoring.py                         # Approximate weighted security score & disclaimer
    │   ├── report_generator.py                # JSON & ReportLab PDF export utilities
    │   └── cli_bridge.py                      # Safe CLI entrypoint shared by Flask and Express
    ├── templates/index.html                   # Flask HTML dashboard template
    ├── static/css/style.css                   # Dark-theme Flask dashboard stylesheet
    ├── static/js/app.js                       # Safe DOM frontend client for Flask
    └── samples/
        ├── vulnerable_app.py                  # Intentionally vulnerable test application (all 10 categories)
        └── sample_security_report.json        # Real static scan report generated from vulnerable_app.py
```

---

## How Vulnerability Detection Works

1. **Input Validation & Isolation**: Uploaded `.py` files and pasted snippets are validated for extension (`.py`), UTF-8 text encoding, non-binary content, and strict size limits (100 KB per file, max 10 files). Files are written to an ephemeral temporary directory with strict path containment checks and deleted immediately in a `finally` block after scanning.
2. **Non-Executing Python AST Analysis (`analyzer/ast_scanner.py`)**: Source files are parsed strictly with `ast.parse()`. No uploaded code is ever imported, evaluated, or executed. A custom `ast.NodeVisitor` inspects imports, assignments, keyword arguments, dictionary literals, function calls, and exception handlers across 10 vulnerability classes:
   - Hardcoded passwords
   - Exposed API keys & secret tokens
   - SQL injection risks (intra-procedural dynamic SQL tracking + f-string/concatenation checks)
   - Command injection risks (`os.system`, `os.popen`, `subprocess.*` with `shell=True`)
   - Insecure use of `eval()` and `exec()`
   - Insecure deserialization (`pickle`, `marshal`, `dill`, unsafe `yaml.load`)
   - Weak cryptographic algorithms (`MD5`, `SHA-1`, broken ciphers like DES/RC4)
   - Unsafe file handling (dynamic path `open()`, `tempfile.mktemp`, `extractall`, world-writable `chmod`)
   - Improper exception handling (bare `except:`, silent `pass` swallowing)
   - Insecure configurations (Flask `debug=True`, `verify=False`, disabled CSRF)
3. **Bandit & Semgrep Integration (`analyzer/tool_runner.py`)**: Checks for `bandit` and `semgrep` binaries via `shutil.which()`. When installed, runs them via `subprocess.run(..., shell=False)` with strict timeouts and merges real findings into the unified report. When unavailable, clearly reports their status and installation commands without fabricating results.
4. **Approximate Security Score (`analyzer/scoring.py`)**: Calculates an approximate 0–100 project metric starting from 100 (`Critical -25`, `High -15`, `Medium -7`, `Low -3`). This score is an educational summary indicator—never a guarantee of security.

---

## Running the Flask Application Locally

### 1. Create a Python Virtual Environment
```bash
cd flask_project
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .venv\Scripts\activate         # Windows PowerShell
```

### 2. Install Dependencies (Including Bandit & Semgrep)
```bash
pip install -r requirements.txt
```

*(Optional — install external scanners individually if not already installed):*
```bash
pip install bandit semgrep reportlab
```

### 3. Configure Environment Variables (Optional)
```bash
export FLASK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export FLASK_DEBUG=false
```

### 4. Start the Flask Server
```bash
python3 app.py
```
Open `http://127.0.0.1:5000` in your browser, click **Load Sample Vulnerable App**, and run a scan.

### 5. Running the Full Interactive React + Express Workbench Locally
```bash
npm install
npm run dev
```
Open `http://localhost:3000`.
