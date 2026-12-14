"""Intentionally Vulnerable Sample Python Application for SecureCode Testing.

WARNING: DO NOT deploy or run this file in production. It contains deliberate
security anti-patterns designed solely to verify static analysis detection
across all 10 required vulnerability categories.
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess
import tempfile
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)

# 1. Hardcoded Password (fictional test value for static analysis demonstration)
DB_PASSWORD = "demo_insecure_db_password_9911"

# 2. Exposed API Key & Flask Secret Key (fictional test values for demonstration)
PAYMENT_API_KEY = "demo_hardcoded_payment_api_key_0042"
app.secret_key = "demo_static_flask_session_secret"

# 10. Insecure Configuration: Debug mode hardcoded to True
DEBUG = True


def hash_user_password(password: str) -> str:
    """7. Weak Cryptographic Algorithm: MD5 used for password hashing."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def lookup_user(username: str):
    """3. SQL Injection Risk: Unparameterized f-string query."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def ping_host(hostname: str) -> int:
    """4. Command Injection Risk: Unsanitized shell execution."""
    os.system(f"ping -c 1 {hostname}")
    result = subprocess.run(f"nslookup {hostname}", shell=True, capture_output=True)
    return result.returncode


def calculate_discount(formula: str):
    """5. Insecure Use of eval(): Executes arbitrary Python expressions."""
    return eval(formula)


def load_session_blob(raw_bytes: bytes):
    """6. Insecure Deserialization: Unpickling untrusted bytes."""
    return pickle.loads(raw_bytes)


def parse_user_yaml(yaml_text: str):
    """6. Insecure Deserialization: yaml.load without SafeLoader."""
    return yaml.load(yaml_text, Loader=yaml.Loader)


def read_user_report(filename: str) -> str:
    """8. Unsafe File Handling: Dynamic path open without boundary check + mktemp."""
    tmp_path = tempfile.mktemp(suffix=".log")
    with open("/var/app/reports/" + filename, "r", encoding="utf-8") as fh:
        return fh.read()


def fetch_partner_feed(url: str):
    """10. Insecure Configuration: Disabled TLS verification."""
    return requests.get(url, verify=False)


def parse_audit_entry(raw_entry: str):
    """9. Improper Exception Handling: Bare except clause swallowing all errors."""
    try:
        return int(raw_entry)
    except:
        pass


def cleanup_cache_entry(cache: dict, key: str):
    """9. Improper Exception Handling (Low): Swallowed KeyError without logging."""
    try:
        del cache[key]
    except KeyError:
        pass


if __name__ == "__main__":
    # 10. Insecure Configuration: Flask debug mode enabled
    app.run(host="0.0.0.0", port=5000, debug=True)
