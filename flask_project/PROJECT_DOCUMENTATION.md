# SecureCode – Formal Project Documentation

**Project Title:** SecureCode – Automated Secure Coding Review Tool  
**Program:** CodeAlpha Cyber Security Internship  

---

## 1. Problem Statement & Objective

Manual security code reviews are slow and easy to overlook during rapid Python development. SecureCode automates first-pass Static Application Security Testing (SAST) for Python source files by identifying common vulnerability patterns before code reaches production, explaining each flaw's security impact, and demonstrating concrete Before/After secure refactoring examples.

---

## 2. System Architecture

1. **Presentation Layer**: Dark-theme cybersecurity dashboard supporting multi-file `.py` uploads, direct code editing, severity statistics, filterable findings inspection, side-by-side Before/After code comparison, and PDF/JSON export.
2. **Application & Validation Layer (`app.py` / `server.ts`)**: Enforces `.py` extension allowlists, strict filename sanitization, UTF-8 text verification, binary/null-byte rejection, per-file size limits (100 KB), and ephemeral directory confinement with automatic deletion after every scan.
3. **Static Analysis Layer (`analyzer/`)**:
   - **AST Engine (`ast_scanner.py`)**: Parses source text into a syntax tree with `ast.parse()` without executing a single line of target code.
   - **External Tool Runner (`tool_runner.py`)**: Detects and invokes `bandit` and `semgrep` with `shell=False` when installed; otherwise reports unavailability transparently with exact installation instructions.
   - **Scoring Module (`scoring.py`)**: Computes an approximate project metric with a clear disclaimer that automated scores cannot guarantee security.
   - **Report Exporter (`report_generator.py`)**: Serializes scan results into structured JSON and formatted PDF documents.

---

## 3. Security Controls Built Into SecureCode

| Control | Implementation |
| :--- | :--- |
| Zero Code Execution | Target files are analyzed strictly via `ast.parse()` and static CLI scanners; uploaded Python code is never executed or imported. |
| File Validation | Extension restricted to `.py`, filename sanitized via regex/basename, null-byte rejection, UTF-8 decoding check, and 100 KB per-file cap. |
| Path Confinement | Ephemeral scan directories verified with canonical path prefix checks (`is_relative_to` / `startsWith(baseDir + path.sep)`) and purged in `finally`. |
| Command Safety | External tools (`python3`, `bandit`, `semgrep`) invoked via argument arrays with `shell=False` and hard timeouts. |
| Output Encoding | Frontend renders all untrusted snippets via React JSX text nodes / `textContent` (never `innerHTML` or `dangerouslySetInnerHTML`). |
| Secret Hygiene | Flask `SECRET_KEY` is loaded from environment variables with a cryptographically random runtime fallback; no live credentials exist in source code. |

---

## 4. Limitations & Manual Verification Requirement

Static analysis detects structural patterns and known dangerous sinks, but cannot verify business-logic flaws, authentication architecture, runtime configuration, or third-party infrastructure controls. All reported findings should be treated as **potential findings requiring manual security verification**, complemented by peer review and dynamic testing.
