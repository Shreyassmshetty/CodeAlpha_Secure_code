"""AST-based Python Static Application Security Testing (SAST) scanner.

Strictly parses Python source code using Python's built-in `ast.parse()` without
ever executing, importing, or evaluating target code.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class Finding:
    rule_id: str
    tool: str
    vulnerability_name: str
    category: str
    severity: str  # Critical, High, Medium, Low
    confidence: str  # High, Medium, Low
    file_name: str
    line_number: int
    vulnerable_line: str
    code_snippet: str
    explanation: str
    security_impact: str
    recommended_solution: str
    before_code: str
    after_code: str
    change_explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


PASSWORD_VAR_PATTERN = re.compile(
    r"(?:^|_)(?:pass(?:word|wd|phrase)?|pwd|db_pass|admin_pass|root_pass|user_pass)(?:$|_)",
    re.IGNORECASE,
)

API_KEY_VAR_PATTERN = re.compile(
    r"(?:^|_)(?:api_?key|secret_?key|access_?token|auth_?token|bearer_?token|"
    r"client_?secret|private_?key|jwt_?secret|signing_?key|aws_?secret|stripe_?key|"
    r"openai_?key|gemini_?key|token)(?:$|_)",
    re.IGNORECASE,
)

# Regex patterns for high-signal credential / key formats embedded in string literals
SECRET_VALUE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID format", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token format", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Google API Key format", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Stripe Secret Key format", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("Private Key PEM block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]

SQL_KEYWORD_PATTERN = re.compile(
    r"\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE)\b",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES: Set[str] = {
    "",
    "none",
    "null",
    "todo",
    "your_password_here",
    "your_api_key_here",
    "replace_me",
    "xxx",
    "***",
}


def _extract_snippet(lines: List[str], line_no: int, context: int = 2) -> Tuple[str, str]:
    """Return (single_line, multi_line_context_with_numbers) safely."""
    if not lines or line_no < 1:
        return "", ""
    idx = min(line_no - 1, len(lines) - 1)
    single_line = lines[idx].rstrip("\r\n")
    start = max(0, idx - context)
    end = min(len(lines), idx + context + 1)
    snippet_lines = [
        f"{i + 1:>4} | {lines[i].rstrip(chr(13) + chr(10))}" for i in range(start, end)
    ]
    return single_line, "\n".join(snippet_lines)


def _get_call_name(node: ast.Call) -> str:
    """Resolve dotted call name like `os.system` or `subprocess.run`."""
    func = node.func
    parts: List[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _is_dynamic_string_expr(node: ast.AST, dynamic_vars: Set[str]) -> bool:
    """Detect whether an AST expression builds a string dynamically (f-string, +, %, .format)."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    if isinstance(node, ast.Name) and node.id in dynamic_vars:
        return True
    return False


def _expr_contains_sql_literal(node: ast.AST) -> bool:
    """Check whether any string constant inside an expression looks like SQL."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if SQL_KEYWORD_PATTERN.search(sub.value):
                return True
    return False


def _get_string_constant(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class SecureCodeASTVisitor(ast.NodeVisitor):
    """Visits Python AST nodes to detect common security vulnerabilities."""

    def __init__(self, source: str, file_name: str) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.file_name = file_name
        self.findings: List[Finding] = []
        self._seen: Set[Tuple[str, int]] = set()
        # Track variables built via dynamic SQL formatting in current scan
        self._dynamic_sql_vars: Set[str] = set()
        self._dynamic_str_vars: Set[str] = set()
        # Track alias imports (e.g. `import subprocess as sp`)
        self._import_aliases: Dict[str, str] = {}

    def _resolve_call_name(self, node: ast.Call) -> str:
        raw = _get_call_name(node)
        if not raw:
            return ""
        parts = raw.split(".")
        root = self._import_aliases.get(parts[0], parts[0])
        return ".".join([root] + parts[1:])

    def _add(
        self,
        *,
        rule_id: str,
        vulnerability_name: str,
        category: str,
        severity: str,
        confidence: str,
        line_number: int,
        explanation: str,
        security_impact: str,
        recommended_solution: str,
        before_code: str,
        after_code: str,
        change_explanation: str,
    ) -> None:
        key = (rule_id, line_number)
        if key in self._seen:
            return
        self._seen.add(key)
        vulnerable_line, code_snippet = _extract_snippet(self.lines, line_number)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                tool="SecureCode AST",
                vulnerability_name=vulnerability_name,
                category=category,
                severity=severity,
                confidence=confidence,
                file_name=self.file_name,
                line_number=line_number,
                vulnerable_line=vulnerable_line.strip(),
                code_snippet=code_snippet,
                explanation=explanation,
                security_impact=security_impact,
                recommended_solution=recommended_solution,
                before_code=before_code or vulnerable_line.strip(),
                after_code=after_code,
                change_explanation=change_explanation,
            )
        )

    # ------------------------------------------------------------------
    # Import tracking (safe static resolution only)
    # ------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name
            self._import_aliases[bound] = alias.name
            if alias.name in {"pickle", "cPickle", "dill", "shelve", "marshal"}:
                # Tracked; flagged on deserialization call sites
                pass
            if alias.name in {"Crypto.Cipher.DES", "Crypto.Cipher.ARC4", "Crypto.Cipher.Blowfish"}:
                self._flag_weak_cipher_import(alias.name, node.lineno)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self._import_aliases[bound] = full
            if mod == "Crypto.Cipher" and alias.name in {"DES", "ARC4", "Blowfish"}:
                self._flag_weak_cipher_import(full, node.lineno)
        self.generic_visit(node)

    def _flag_weak_cipher_import(self, cipher_name: str, lineno: int) -> None:
        self._add(
            rule_id="SC-CRYPTO-002",
            vulnerability_name=f"Weak Cryptographic Cipher ({cipher_name})",
            category="Weak Cryptographic Algorithms",
            severity="High",
            confidence="High",
            line_number=lineno,
            explanation=(
                f"The module `{cipher_name}` implements a legacy symmetric cipher that is "
                "cryptographically broken or has an unsafe key/block size."
            ),
            security_impact=(
                "Attackers can recover plaintext or forge ciphertext through brute-force, "
                "meet-in-the-middle, or key-recovery attacks against weak ciphers like DES or RC4."
            ),
            recommended_solution=(
                "Use modern authenticated encryption such as AES-GCM or Fernet via the "
                "`cryptography` library."
            ),
            before_code=f"from Crypto.Cipher import {cipher_name.split('.')[-1]}",
            after_code=(
                "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                "import os\n\n"
                "key = AESGCM.generate_key(bit_length=256)\n"
                "aesgcm = AESGCM(key)\n"
                "nonce = os.urandom(12)\n"
                "ciphertext = aesgcm.encrypt(nonce, plaintext, None)"
            ),
            change_explanation=(
                "Replaces a broken legacy cipher with AES-256-GCM authenticated encryption, "
                "providing both confidentiality and integrity protection."
            ),
        )

    # ------------------------------------------------------------------
    # Assignments: Hardcoded Passwords, Exposed API Keys, Insecure Configs, Dynamic SQL
    # ------------------------------------------------------------------
    def _inspect_named_assignment(self, name: str, value_node: ast.AST, lineno: int) -> None:
        # Track dynamic string / SQL construction for intra-procedural checks
        if _is_dynamic_string_expr(value_node, self._dynamic_str_vars):
            self._dynamic_str_vars.add(name)
            if _expr_contains_sql_literal(value_node):
                self._dynamic_sql_vars.add(name)

        # Check insecure boolean configurations
        if isinstance(value_node, ast.Constant) and isinstance(value_node.value, bool):
            upper = name.upper()
            if upper == "DEBUG" and value_node.value is True:
                self._add(
                    rule_id="SC-CFG-001",
                    vulnerability_name="Debug Mode Enabled in Configuration",
                    category="Insecure Configurations",
                    severity="Medium",
                    confidence="High",
                    line_number=lineno,
                    explanation=(
                        "Setting `DEBUG = True` enables verbose stack traces and interactive "
                        "debuggers in web frameworks such as Flask or Django."
                    ),
                    security_impact=(
                        "If deployed with debug mode enabled, attackers can inspect internal "
                        "application paths, environment variables, and in Flask's Werkzeug "
                        "debugger potentially execute arbitrary Python code."
                    ),
                    recommended_solution=(
                        "Default debug mode to False and control it via an explicit environment "
                        "variable for local development only."
                    ),
                    before_code=f"{name} = True",
                    after_code=(
                        "import os\n\n"
                        f'{name} = os.environ.get("FLASK_DEBUG", "false").lower() == "true"'
                    ),
                    change_explanation=(
                        "Removes the hardcoded `True` flag and safely defaults debug mode to off "
                        "unless explicitly enabled in a controlled environment."
                    ),
                )
            elif upper == "WTF_CSRF_ENABLED" and value_node.value is False:
                self._add(
                    rule_id="SC-CFG-004",
                    vulnerability_name="CSRF Protection Explicitly Disabled",
                    category="Insecure Configurations",
                    severity="High",
                    confidence="High",
                    line_number=lineno,
                    explanation=(
                        "`WTF_CSRF_ENABLED = False` disables Cross-Site Request Forgery token "
                        "validation on state-changing HTTP forms."
                    ),
                    security_impact=(
                        "Malicious websites can forge authenticated POST requests on behalf of "
                        "logged-in users to modify account settings or perform unauthorized actions."
                    ),
                    recommended_solution="Keep CSRF protection enabled across all form endpoints.",
                    before_code="WTF_CSRF_ENABLED = False",
                    after_code="WTF_CSRF_ENABLED = True",
                    change_explanation=(
                        "Re-enables server-side CSRF token verification for all protected forms."
                    ),
                )

        str_val = _get_string_constant(value_node)
        if str_val is None:
            return

        cleaned = str_val.strip()
        if len(cleaned) < 4 or cleaned.lower() in PLACEHOLDER_VALUES:
            return

        # Hardcoded passwords
        if PASSWORD_VAR_PATTERN.search(name):
            self._add(
                rule_id="SC-CRED-001",
                vulnerability_name="Hardcoded Password in Source Code",
                category="Hardcoded Passwords",
                severity="Critical",
                confidence="High",
                line_number=lineno,
                explanation=(
                    f"A literal credential string is assigned directly to `{name}`. "
                    "Hardcoding passwords embeds secrets in version control history and build artifacts."
                ),
                security_impact=(
                    "Anyone with read access to the repository, backups, or deployed bundle can "
                    "extract the password and compromise databases, admin accounts, or external services."
                ),
                recommended_solution=(
                    "Load passwords from environment variables or a dedicated secrets manager "
                    "(e.g., HashiCorp Vault, AWS Secrets Manager, or `.env` excluded via `.gitignore`)."
                ),
                before_code=f'{name} = "<hardcoded_value>"',
                after_code=(
                    "import os\n\n"
                    f'{name} = os.environ.get("{name.upper()}")\n'
                    f"if not {name}:\n"
                    f'    raise RuntimeError("Missing required {name.upper()} environment variable")'
                ),
                change_explanation=(
                    "Moves the secret out of source code into runtime environment configuration "
                    "and fails fast if the variable is missing."
                ),
            )
            return

        # Exposed API keys / secrets / Flask secret_key
        if API_KEY_VAR_PATTERN.search(name):
            sev = "Critical" if any(k in name.lower() for k in ("api", "secret", "private", "aws", "stripe")) else "High"
            self._add(
                rule_id="SC-CRED-002",
                vulnerability_name="Exposed API Key or Secret in Source Code",
                category="Exposed API Keys",
                severity=sev,
                confidence="High",
                line_number=lineno,
                explanation=(
                    f"A static API key or secret token is hardcoded in `{name}`. "
                    "Credentials stored in Python source files cannot be safely rotated or access-controlled."
                ),
                security_impact=(
                    "Leaked API keys enable unauthorized API usage, financial abuse, session cookie "
                    "forgery (for Flask `SECRET_KEY`), or full third-party account compromise."
                ),
                recommended_solution=(
                    "Store API keys and signing secrets in server-side environment variables and "
                    "rotate any key that has ever been committed to source control."
                ),
                before_code=f'{name} = "<hardcoded_secret>"',
                after_code=(
                    "import os\n\n"
                    f'{name} = os.environ["{name.upper()}"]'
                ),
                change_explanation=(
                    "Reads the secret exclusively from the runtime environment rather than embedding "
                    "it as a string literal in source code."
                ),
            )
            return

        # Check known token format regexes even if variable name is generic
        for label, pattern in SECRET_VALUE_PATTERNS:
            if pattern.search(cleaned):
                self._add(
                    rule_id="SC-CRED-003",
                    vulnerability_name=f"Exposed Secret Literal ({label})",
                    category="Exposed API Keys",
                    severity="Critical",
                    confidence="High",
                    line_number=lineno,
                    explanation=(
                        f"A string literal matching a known credential format ({label}) was detected "
                        f"assigned to `{name}`."
                    ),
                    security_impact=(
                        "Automated scanners continuously harvest exposed keys from repositories, "
                        "often leading to account takeover within minutes."
                    ),
                    recommended_solution=(
                        "Revoke and rotate the credential immediately, purge it from git history, "
                        "and inject it through environment variables."
                    ),
                    before_code=f'{name} = "<exposed_credential_literal>"',
                    after_code=f'import os\n{name} = os.environ.get("{name.upper()}")',
                    change_explanation=(
                        "Eliminates the hardcoded credential literal in favor of environment-based secret loading."
                    ),
                )
                break

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._inspect_named_assignment(target.id, node.value, node.lineno)
            elif isinstance(target, ast.Attribute):
                self._inspect_named_assignment(target.attr, node.value, node.lineno)
            elif isinstance(target, ast.Subscript):
                key = _get_string_constant(target.slice)
                if key:
                    self._inspect_named_assignment(key, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            if isinstance(node.target, ast.Name):
                self._inspect_named_assignment(node.target.id, node.value, node.lineno)
            elif isinstance(node.target, ast.Attribute):
                self._inspect_named_assignment(node.target.attr, node.value, node.lineno)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key_node, val_node in zip(node.keys, node.values):
            if key_node is None or val_node is None:
                continue
            key_str = _get_string_constant(key_node)
            if key_str:
                self._inspect_named_assignment(key_str, val_node, getattr(val_node, "lineno", node.lineno))
        self.generic_visit(node)

    # ------------------------------------------------------------------
    # Function Calls: SQLi, Command Injection, eval/exec, Deserialization,
    # Weak Crypto, Unsafe File Handling, Insecure Configurations
    # ------------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node)
        short_name = call_name.split(".")[-1] if call_name else ""
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}

        # 1. Hardcoded credentials passed as keyword arguments (e.g. connect(password="..."))
        for kw_name, kw_val in kw_map.items():
            if PASSWORD_VAR_PATTERN.search(kw_name) or API_KEY_VAR_PATTERN.search(kw_name):
                self._inspect_named_assignment(kw_name, kw_val, getattr(kw_val, "lineno", node.lineno))

        # 2. Insecure use of eval() / exec()
        if call_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._add(
                rule_id="SC-EVAL-001",
                vulnerability_name=f"Insecure Use of {short_name}()",
                category="Insecure Use of eval()",
                severity="Critical",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    f"Calling `{short_name}()` dynamically interprets and executes Python code at runtime. "
                    "If any part of the input is user-controlled, arbitrary code execution occurs."
                ),
                security_impact=(
                    "An attacker can supply crafted expressions (e.g., `__import__('os').system(...)`) "
                    "to achieve full Remote Code Execution (RCE) on the server."
                ),
                recommended_solution=(
                    "Replace `eval()` with `ast.literal_eval()` for parsing safe Python literals, "
                    "`json.loads()` for JSON data, or an explicit allowlist of operations."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "import ast\n\n"
                    "# Safely parse literal values only (no code execution)\n"
                    "result = ast.literal_eval(user_input)"
                ),
                change_explanation=(
                    "`ast.literal_eval()` evaluates only safe Python data literals (strings, numbers, "
                    "tuples, lists, dicts, booleans, None) and rejects arbitrary function calls."
                ),
            )

        # 3. SQL Injection risks
        if short_name in {"execute", "executemany", "executescript", "raw"} and node.args:
            first_arg = node.args[0]
            is_dyn = _is_dynamic_string_expr(first_arg, self._dynamic_str_vars)
            is_sql_var = isinstance(first_arg, ast.Name) and first_arg.id in self._dynamic_sql_vars
            if is_sql_var or (is_dyn and _expr_contains_sql_literal(first_arg)):
                self._add(
                    rule_id="SC-SQLI-001",
                    vulnerability_name="SQL Injection Risk via Unparameterized Query",
                    category="SQL Injection Risks",
                    severity="Critical",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"The SQL statement passed to `{short_name}()` is dynamically constructed using "
                        "string formatting or concatenation instead of parameterized placeholders."
                    ),
                    security_impact=(
                        "Attackers can inject SQL payloads (such as `' OR '1'='1` or `UNION SELECT`) "
                        "to bypass authentication, exfiltrate sensitive tables, or modify/drop records."
                    ),
                    recommended_solution=(
                        "Use parameterized queries (prepared statements) with placeholders (`?` for "
                        "SQLite or `%s` for PostgreSQL/MySQL) and pass user values as a separate tuple."
                    ),
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code=(
                        'cursor.execute(\n'
                        '    "SELECT id, username FROM users WHERE username = ?",\n'
                        '    (username,)\n'
                        ')'
                    ),
                    change_explanation=(
                        "Separates SQL command structure from untrusted data parameters so the "
                        "database driver escapes input safely and prevents query manipulation."
                    ),
                )

        # 4. Command Injection risks
        if call_name in {"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"}:
            self._add(
                rule_id="SC-CMDI-001",
                vulnerability_name=f"OS Command Injection Risk ({call_name})",
                category="Command Injection Risks",
                severity="Critical",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    f"`{call_name}()` invokes the system shell (`/bin/sh` or `cmd.exe`) to run a command string. "
                    "Any untrusted input interpolated into the string can inject shell metacharacters."
                ),
                security_impact=(
                    "Attackers can append shell operators (`;`, `&&`, `|`, `$(...)`) to execute "
                    "arbitrary system commands with the application's privileges."
                ),
                recommended_solution=(
                    "Use `subprocess.run()` with an argument list (`shell=False`) and validate "
                    "user inputs against a strict allowlist."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "import subprocess\n\n"
                    'subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)'
                ),
                change_explanation=(
                    "Passes command and arguments as a discrete array with `shell=False`, preventing "
                    "the operating system shell from interpreting metacharacters."
                ),
            )

        if call_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            shell_kw = kw_map.get("shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                self._add(
                    rule_id="SC-CMDI-002",
                    vulnerability_name=f"Subprocess Invoked with shell=True ({call_name})",
                    category="Command Injection Risks",
                    severity="High",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"Calling `{call_name}` with `shell=True` passes the command through the "
                        "OS shell interpreter, creating a command injection vector when arguments are dynamic."
                    ),
                    security_impact=(
                        "If user-supplied values reach the command string, attackers can break out "
                        "of the intended command and run arbitrary OS commands."
                    ),
                    recommended_solution=(
                        "Set `shell=False` (the default) and pass the executable and its arguments "
                        "as a list of strings."
                    ),
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code=(
                        "import subprocess\n\n"
                        'result = subprocess.run(["ls", "-la", safe_directory], shell=False, capture_output=True, text=True, check=True)'
                    ),
                    change_explanation=(
                        "Disables shell interpretation (`shell=False`) and passes each argument as an "
                        "isolated list element."
                    ),
                )

        # 5. Insecure Deserialization
        if call_name in {
            "pickle.loads",
            "pickle.load",
            "cPickle.loads",
            "cPickle.load",
            "dill.loads",
            "dill.load",
            "marshal.loads",
            "marshal.load",
            "shelve.open",
        }:
            self._add(
                rule_id="SC-DESER-001",
                vulnerability_name=f"Insecure Deserialization via {call_name}()",
                category="Insecure Deserialization",
                severity="Critical",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    f"`{call_name}()` reconstructs arbitrary Python objects from untrusted byte streams "
                    "and executes `__reduce__` hooks during unpickling."
                ),
                security_impact=(
                    "A crafted pickle payload immediately triggers Remote Code Execution (RCE) "
                    "the moment deserialization runs."
                ),
                recommended_solution=(
                    "Use a data-only serialization format such as JSON (`json.loads`) with explicit "
                    "schema validation instead of `pickle`."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "import json\n\n"
                    "data = json.loads(raw_payload)\n"
                    'if not isinstance(data, dict):\n'
                    '    raise ValueError("Expected JSON object")'
                ),
                change_explanation=(
                    "Switches from executable object deserialization (`pickle`) to passive JSON "
                    "data parsing with type validation."
                ),
            )

        if call_name in {"yaml.load", "yaml.unsafe_load", "yaml.full_load"}:
            loader_kw = kw_map.get("Loader")
            loader_name = ""
            if isinstance(loader_kw, ast.Attribute):
                loader_name = loader_kw.attr
            elif isinstance(loader_kw, ast.Name):
                loader_name = loader_kw.id
            if loader_name not in {"SafeLoader", "CSafeLoader"}:
                self._add(
                    rule_id="SC-DESER-002",
                    vulnerability_name=f"Unsafe YAML Deserialization ({call_name})",
                    category="Insecure Deserialization",
                    severity="High",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"`{call_name}()` without `SafeLoader` can instantiate arbitrary Python objects "
                        "through YAML tags such as `!!python/object/apply`."
                    ),
                    security_impact=(
                        "Processing untrusted YAML input can lead to arbitrary code execution on the server."
                    ),
                    recommended_solution="Replace `yaml.load(...)` with `yaml.safe_load(...)`.",
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code="import yaml\n\nconfig = yaml.safe_load(yaml_content)",
                    change_explanation=(
                        "`yaml.safe_load()` restricts parsing strictly to standard YAML data types "
                        "and blocks Python object instantiation."
                    ),
                )

        # 6. Weak Cryptographic Algorithms
        if call_name in {"hashlib.md5", "hashlib.sha1"}:
            algo = call_name.split(".")[-1].upper()
            self._add(
                rule_id="SC-CRYPTO-001",
                vulnerability_name=f"Weak Hash Algorithm ({algo})",
                category="Weak Cryptographic Algorithms",
                severity="Medium",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    f"`{call_name}()` uses {algo}, which is vulnerable to practical collision attacks "
                    "and is unsuitable for password hashing or cryptographic integrity checks."
                ),
                security_impact=(
                    "Attackers can forge colliding inputs or rapidly crack leaked password hashes "
                    "using modern GPUs and rainbow tables."
                ),
                recommended_solution=(
                    "Use `hashlib.sha256` for data integrity, or dedicated password hashing "
                    "algorithms (`bcrypt`, `argon2-cffi`, or `hashlib.scrypt` / `pbkdf2_hmac`) for passwords."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "import hashlib, os\n\n"
                    "salt = os.urandom(16)\n"
                    'password_hash = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)'
                ),
                change_explanation=(
                    "Replaces fast broken hashing (MD5/SHA-1) with memory-hard salted `scrypt` "
                    "key derivation resistant to brute-force attacks."
                ),
            )

        if call_name == "hashlib.new" and node.args:
            algo_arg = _get_string_constant(node.args[0])
            if algo_arg and algo_arg.lower() in {"md5", "sha1", "md4"}:
                self._add(
                    rule_id="SC-CRYPTO-001",
                    vulnerability_name=f"Weak Hash Algorithm via hashlib.new('{algo_arg}')",
                    category="Weak Cryptographic Algorithms",
                    severity="Medium",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"Instantiating `{algo_arg}` via `hashlib.new()` relies on a deprecated "
                        "hash function with known collision weaknesses."
                    ),
                    security_impact=(
                        "Enables collision forgery and fast offline password cracking."
                    ),
                    recommended_solution="Use SHA-256/SHA-3 for checksums or `scrypt`/`argon2` for passwords.",
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code='import hashlib\ndigest = hashlib.sha256(data).hexdigest()',
                    change_explanation="Upgrades from a deprecated hash algorithm to SHA-256.",
                )

        # 7. Unsafe File Handling
        if call_name == "tempfile.mktemp":
            self._add(
                rule_id="SC-FILE-001",
                vulnerability_name="Insecure Temporary File Creation (tempfile.mktemp)",
                category="Unsafe File Handling",
                severity="Medium",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    "`tempfile.mktemp()` returns a filename without creating the file atomically, "
                    "introducing a Time-of-Check to Time-of-Use (TOCTOU) race condition."
                ),
                security_impact=(
                    "A local attacker can pre-create a symlink at the predicted path to overwrite "
                    "arbitrary files or read sensitive temporary data."
                ),
                recommended_solution=(
                    "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()`, which atomically "
                    "creates the file with restrictive permissions."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "import tempfile\n\n"
                    'with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=True) as tmp:\n'
                    "    tmp.write(data)"
                ),
                change_explanation=(
                    "Atomically creates a securely permissioned temporary file and guarantees cleanup."
                ),
            )

        if call_name == "open" and node.args:
            path_arg = node.args[0]
            if _is_dynamic_string_expr(path_arg, self._dynamic_str_vars):
                self._add(
                    rule_id="SC-FILE-002",
                    vulnerability_name="Potential Path Traversal in Dynamic File Open",
                    category="Unsafe File Handling",
                    severity="High",
                    confidence="Medium",
                    line_number=node.lineno,
                    explanation=(
                        "`open()` receives a dynamically constructed file path without visible "
                        "directory boundary enforcement."
                    ),
                    security_impact=(
                        "If user input influences the filename (e.g., `../../etc/passwd`), attackers "
                        "can read or overwrite sensitive files outside the intended directory."
                    ),
                    recommended_solution=(
                        "Resolve paths with `Path.resolve()` and verify the resolved target remains "
                        "strictly inside the allowed base directory."
                    ),
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code=(
                        "from pathlib import Path\n\n"
                        'BASE_DIR = Path("/app/uploads").resolve()\n'
                        "safe_name = Path(user_filename).name\n"
                        "target = (BASE_DIR / safe_name).resolve()\n"
                        "if not target.is_relative_to(BASE_DIR):\n"
                        '    raise ValueError("Invalid file path")\n'
                        'with open(target, "r", encoding="utf-8") as fh:\n'
                        "    content = fh.read()"
                    ),
                    change_explanation=(
                        "Strips directory components, canonicalizes the target path, and enforces "
                        "containment within `BASE_DIR` before opening."
                    ),
                )

        if short_name == "extractall":
            self._add(
                rule_id="SC-FILE-003",
                vulnerability_name="Unsafe Archive Extraction (Zip Slip / Tar Slip Risk)",
                category="Unsafe File Handling",
                severity="High",
                confidence="Medium",
                line_number=node.lineno,
                explanation=(
                    "Calling `.extractall()` on untrusted tar/zip archives without validating member "
                    "paths allows entries containing `../` to escape the destination directory."
                ),
                security_impact=(
                    "Malicious archives can overwrite arbitrary files on disk, including application "
                    "code, SSH keys, or startup scripts."
                ),
                recommended_solution=(
                    "Validate every archive member path against the target directory before extracting "
                    "(or pass `filter='data'` on Python 3.12+ for `tarfile`)."
                ),
                before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                after_code=(
                    "from pathlib import Path\n\n"
                    "dest = Path(extract_dir).resolve()\n"
                    "for member in archive.infolist():\n"
                    "    member_path = (dest / member.filename).resolve()\n"
                    "    if not member_path.is_relative_to(dest):\n"
                    '        raise ValueError("Archive member escapes target directory")\n'
                    "archive.extractall(dest)"
                ),
                change_explanation=(
                    "Validates every archive entry path against the canonical destination directory "
                    "before extracting files."
                ),
            )

        if call_name == "os.chmod" and len(node.args) >= 2:
            mode_arg = node.args[1]
            if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, int) and (mode_arg.value & 0o002):
                self._add(
                    rule_id="SC-FILE-004",
                    vulnerability_name="Overly Permissive File Permissions (World-Writable)",
                    category="Unsafe File Handling",
                    severity="Medium",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"`os.chmod()` sets permissions `{oct(mode_arg.value)}`, granting write "
                        "access to all users on the host."
                    ),
                    security_impact=(
                        "Any local user or compromised low-privilege service can tamper with or "
                        "replace the file."
                    ),
                    recommended_solution="Apply least-privilege permissions such as `0o600` or `0o640`.",
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code="os.chmod(file_path, 0o600)",
                    change_explanation="Restricts read/write access strictly to the file owner.",
                )

        # 8. Insecure Configurations (Flask app.run(debug=True), requests verify=False, SSL)
        if short_name == "run":
            debug_kw = kw_map.get("debug")
            if isinstance(debug_kw, ast.Constant) and debug_kw.value is True:
                self._add(
                    rule_id="SC-CFG-002",
                    vulnerability_name="Flask Server Started with debug=True",
                    category="Insecure Configurations",
                    severity="High",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        "Running Flask with `debug=True` activates the interactive Werkzeug debugger "
                        "and exposes detailed stack traces to remote clients."
                    ),
                    security_impact=(
                        "If exposed on a network interface, attackers can gain interactive Python "
                        "code execution through the Werkzeug debugger console."
                    ),
                    recommended_solution=(
                        "Disable `debug=True` in production and serve Flask behind a production WSGI "
                        "server such as Gunicorn or Waitress."
                    ),
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code=(
                        "import os\n\n"
                        'debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"\n'
                        'app.run(host="127.0.0.1", port=5000, debug=debug_mode)'
                    ),
                    change_explanation=(
                        "Binds safely to localhost by default and gates debug mode behind an explicit "
                        "environment variable that defaults to False."
                    ),
                )

        if call_name.startswith("requests.") and "verify" in kw_map:
            verify_kw = kw_map["verify"]
            if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
                self._add(
                    rule_id="SC-CFG-003",
                    vulnerability_name="TLS Certificate Verification Disabled (verify=False)",
                    category="Insecure Configurations",
                    severity="High",
                    confidence="High",
                    line_number=node.lineno,
                    explanation=(
                        f"Calling `{call_name}` with `verify=False` disables SSL/TLS certificate "
                        "validation for outbound HTTPS connections."
                    ),
                    security_impact=(
                        "Attackers on the network path can perform Man-in-the-Middle (MitM) attacks "
                        "using self-signed certificates to intercept credentials or alter responses."
                    ),
                    recommended_solution=(
                        "Keep `verify=True` (the default) or pass the path to an internal CA bundle."
                    ),
                    before_code=_extract_snippet(self.lines, node.lineno, 0)[0].strip(),
                    after_code='response = requests.get(api_url, timeout=10, verify=True)',
                    change_explanation=(
                        "Enforces strict TLS certificate validation and adds an explicit network timeout."
                    ),
                )

        self.generic_visit(node)

    # ------------------------------------------------------------------
    # Improper Exception Handling
    # ------------------------------------------------------------------
    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        is_bare = node.type is None
        is_swallowed = len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue))

        if is_bare:
            self._add(
                rule_id="SC-EX-001",
                vulnerability_name="Bare except Clause (Catches System-Exiting Exceptions)",
                category="Improper Exception Handling",
                severity="Low" if not is_swallowed else "Medium",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    "A bare `except:` catches every exception including `KeyboardInterrupt`, "
                    "`SystemExit`, and unexpected security errors, hiding failures from operators."
                ),
                security_impact=(
                    "Silently catching all exceptions can bypass validation checks, conceal "
                    "intrusion attempts, and leave the application in an inconsistent state."
                ),
                recommended_solution=(
                    "Catch only specific expected exception types and log failures with structured "
                    "logging without leaking sensitive internals to users."
                ),
                before_code="try:\n    process_request()\nexcept:\n    pass",
                after_code=(
                    "import logging\n\n"
                    "logger = logging.getLogger(__name__)\n"
                    "try:\n"
                    "    process_request()\n"
                    "except ValueError as exc:\n"
                    '    logger.warning("Invalid input encountered: %s", exc)'
                ),
                change_explanation=(
                    "Narrows the exception handler to specific expected error types and records "
                    "the failure in application logs instead of silently suppressing it."
                ),
            )
        elif is_swallowed:
            self._add(
                rule_id="SC-EX-002",
                vulnerability_name="Silent Exception Swallowing (except ...: pass)",
                category="Improper Exception Handling",
                severity="Low",
                confidence="High",
                line_number=node.lineno,
                explanation=(
                    "Catching an exception and executing only `pass` discards error context and "
                    "prevents detection of operational or security anomalies."
                ),
                security_impact=(
                    "Security controls or file/database checks that fail unexpectedly may be "
                    "silently skipped, causing fail-open behavior."
                ),
                recommended_solution=(
                    "Log the exception securely and handle the error explicitly (e.g., aborting "
                    "the operation or returning a safe error response)."
                ),
                before_code="except Exception:\n    pass",
                after_code=(
                    "except ValueError as exc:\n"
                    '    logger.error("Operation failed safely: %s", exc)\n'
                    "    raise"
                ),
                change_explanation=(
                    "Replaces silent `pass` suppression with explicit logging and fail-closed handling."
                ),
            )

        self.generic_visit(node)


def scan_source_code(source: str, file_name: str = "snippet.py") -> Tuple[List[Finding], Optional[str]]:
    """Parse and statically inspect Python source code without executing it.

    Returns (findings, syntax_error_message).
    """
    try:
        tree = ast.parse(source, filename=file_name)
    except SyntaxError as err:
        return [], f"SyntaxError in {file_name} at line {err.lineno}: {err.msg}"

    visitor = SecureCodeASTVisitor(source=source, file_name=file_name)
    visitor.visit(tree)
    return visitor.findings, None


def scan_file(file_path: Path, display_name: Optional[str] = None) -> Tuple[List[Finding], Optional[str]]:
    """Safely read a UTF-8 Python file and run AST static analysis."""
    name = display_name or file_path.name
    try:
        source = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [], f"File {name} is not valid UTF-8 text and cannot be analyzed."
    return scan_source_code(source, file_name=name)
