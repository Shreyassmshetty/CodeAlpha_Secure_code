"""Secure configuration for the SecureCode Flask application."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    # Load SECRET_KEY from environment; fall back to ephemeral cryptographically strong key
    SECRET_KEY: str = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

    # Strictly cap upload payload size (512 KB total request, 100 KB per file)
    MAX_CONTENT_LENGTH: int = 512 * 1024
    MAX_SINGLE_FILE_BYTES: int = 100 * 1024
    MAX_FILES_PER_SCAN: int = 10

    # Allowlist strictly Python source files
    ALLOWED_EXTENSIONS = {".py"}

    # Never default debug mode to True
    DEBUG: bool = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    # Dedicated isolated workspace for ephemeral scan files (deleted immediately after scan)
    SCAN_TEMP_ROOT: Path = BASE_DIR / ".scan_tmp"
