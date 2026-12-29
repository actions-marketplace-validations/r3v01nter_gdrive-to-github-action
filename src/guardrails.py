#!/usr/bin/env python3
"""Safe ZIP extraction and security/size/case/secret guardrails for Google Drive sync.

Can be executed standalone (via CLI flags or environment variables) or imported
directly in Python tests via ``run_guardrails(...)``.
"""

from __future__ import annotations

import argparse
import base64
import codecs
import gzip
import hashlib
import json
import lzma
import math
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import time
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Set, Tuple

DEFAULT_MAX_RAW_FILES = 5000
DEFAULT_MAX_STAGED_FILES = 5000
DEFAULT_MAX_ZIP_ENTRIES = 10000
DEFAULT_MAX_RAW_BYTES = 1073741824  # 1 GiB
DEFAULT_MAX_SINGLE_BYTES = 95 * 1024 * 1024  # 95 MiB
DEFAULT_MAX_UNZIP_TOTAL = 500 * 1024 * 1024  # 500 MiB
DEFAULT_SCAN_TIMEOUT_SEC = 120.0
STREAM_CHUNK = 64 * 1024  # 64 KiB streaming read/write/hash chunk
CHUNK_BYTES = 1024 * 1024  # 1 MiB chunked secret scan window (divisible by 4 for UTF-32)
CHUNK_OVERLAP = 8192  # covers long OIDC/GCP JWTs across 1 MiB boundaries
BIN_CHUNK_OVERLAP = 32768  # byte overlap covers UTF-32 long JWTs across 1 MiB boundaries
ASCII_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{8,}")
UTF16LE_PRINTABLE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){8,}")
UTF16BE_PRINTABLE_RUN_RE = re.compile(rb"(?:\x00[\x20-\x7e\t\r\n]){8,}")
UTF32LE_PRINTABLE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00\x00\x00){8,}")
UTF32BE_PRINTABLE_RUN_RE = re.compile(rb"(?:\x00\x00\x00[\x20-\x7e\t\r\n]){8,}")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060\ufeff]")
JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
BIDI_CONTROL_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

ZIP_MAGICS: Tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
OFFICE_ZIP_EXTS = frozenset({".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"})
TAR_SUFFIXES: Tuple[str, ...] = (".tar", ".tgz", ".tar.gz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz")
GZIP_MAGIC = b"\x1f\x8b"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"

# Permanently blocked IDE, VCS, hook, CI, and environment execution paths (cannot be overridden).
PERMANENT_PROTECTED_NAMES = frozenset({
    ".git",
    ".github",
    ".vscode",
    ".devcontainer",
    ".idea",
    ".husky",
    ".githooks",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
    ".envrc",
    ".direnv",
    ".gitconfig",
    ".lldbinit",
    ".pre-commit-config.yaml",
    ".gitlab-ci.yml",
    "jenkinsfile",
    ".circleci",
    ".zed",
})

# AI agent instruction & MCP config directories/filenames blocked by default to prevent
# indirect prompt-injection "rules file backdoor" commits unless explicitly opted in.
AGENT_CONFIG_DIRS = frozenset({
    ".cursor",
    ".claude",
    ".gemini",
    ".windsurf",
    ".cline",
    ".roo",
    ".codex",
    ".continue",
    ".junie",
    ".kiro",
    ".amazonq",
    ".opencode",
    ".agent",
    ".agents",
    ".trae",
})

AGENT_CONFIG_FILES = frozenset({
    ".mcp.json",
    "mcp.json",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    ".muserules",
    ".goosehints",
    ".aider.conf.yml",
    ".aider.conf.yaml",
    "opencode.json",
    "opencode.jsonc",
})

# Build execution surface files blocked by default; opt in via allow_build_config_files=true.
BUILD_CONFIG_FILES = frozenset({
    "makefile",
    "gnumakefile",
    "setup.py",
    "pyproject.toml",
    "build.rs",
    ".yarnrc.yml",
})

WINDOWS_RESERVED_NAMES = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    "COM\u00b9",
    "COM\u00b2",
    "COM\u00b3",
    "LPT\u00b9",
    "LPT\u00b2",
    "LPT\u00b3",
})
WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')

# High-precision credential filename rules (avoids blocking normal docs such as
# .env.example, token_budget.md, or credentials_guide.md).
SENSITIVE_REGEXES: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^\.env$", re.I),
    re.compile(r"^\.env\.(?!(?:example|sample|template)$).+$", re.I),
    re.compile(r"^auth\.json$", re.I),
    re.compile(r"^rclone\.conf$", re.I),
    re.compile(r"^\.git-credentials$", re.I),
    re.compile(r"^_netrc$", re.I),
    re.compile(r"^terraform\.tfstate(?:\..+)?$", re.I),
    re.compile(r"\.tfvars$", re.I),
    re.compile(r"\.pem$", re.I),
    re.compile(r"\.key$", re.I),
    re.compile(r"\.p8$", re.I),
    re.compile(r"\.ppk$", re.I),
    re.compile(r"\.ovpn$", re.I),
    re.compile(r"^id_rsa", re.I),
    re.compile(r"^id_ed25519", re.I),
    re.compile(r"^id_ecdsa", re.I),
    re.compile(r"^id_dsa", re.I),
    re.compile(r"\.pfx$", re.I),
    re.compile(r"\.p12$", re.I),
    re.compile(r"\.jks$", re.I),
    re.compile(r"\.keystore$", re.I),
    re.compile(r"\.kdbx$", re.I),
    re.compile(r"^\.npmrc$", re.I),
    re.compile(r"^\.pypirc$", re.I),
    re.compile(r"^\.netrc$", re.I),
    re.compile(r"^\.htpasswd$", re.I),
    re.compile(r"^kubeconfig", re.I),
    re.compile(r"^client_secret.*\.json$", re.I),
    re.compile(r"^service[-_]?account.*\.json$", re.I),
    re.compile(r"(?:^|[-_.])sa[-_]?key.*\.json$", re.I),
    re.compile(
        r"^(?:credentials|secrets?|tokens?)\.(?:json|ya?ml|toml|ini|txt|env|xml|cfg)$",
        re.I,
    ),
)

SENSITIVE_PATH_REGEXES: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)\.aws/credentials$", re.I),
    re.compile(r"(?:^|/)\.docker/config\.json$", re.I),
    re.compile(r"(?:^|/)\.kube/config$", re.I),
    re.compile(r"(?:^|/)application_default_credentials\.json$", re.I),
    re.compile(r"(?:^|/)\.ssh/config$", re.I),
    re.compile(r"(?:^|/)\.ssh/authorized_keys$", re.I),
    re.compile(r"(?:^|/)gcloud/credentials\.db$", re.I),
)

SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}")),
    ("GOOGLE_OAUTH_CLIENT_SECRET", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}")),
    ("GOOGLE_OAUTH_ACCESS_TOKEN", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}")),
    ("API_KEY_SK", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    (
        "GCP_SA_JSON",
        re.compile(
            r'"type"\s*:\s*"service_account"[\s\S]{0,4096}"private_key"\s*:\s*"-----BEGIN'
        ),
    ),
    (
        "JWT",
        re.compile(r"\b(?:ey|ew)[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    (
        "DB_URL_PASSWORD",
        re.compile(
            r"\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|amqp|amqps|oracle|jdbc:[a-z]+)://[^:\s/]+:[^@\s<>{}]{4,}@"
        ),
    ),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    (
        "SLACK_TOKEN",
        re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{20,}|xapp-[0-9]+-[A-Za-z0-9-]{20,})"),
    ),
    (
        "SLACK_WEBHOOK",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"),
    ),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{20,}")),
    ("PYPI_TOKEN", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{40,}")),
    ("SENDGRID_API_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,}")),
    ("TELEGRAM_BOT_TOKEN", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b")),
)

# For binary printable-run scans, strip leading \b on distinctive token prefixes so
# tokens glued directly after header ASCII bytes (e.g. "ELFghp_...", "AAAAghp_...") still match.
_PREFIX_GLUE_RULES = frozenset({
    "GITHUB_TOKEN", "GOOGLE_API_KEY", "GOOGLE_OAUTH_CLIENT_SECRET",
    "GOOGLE_OAUTH_ACCESS_TOKEN", "API_KEY_SK", "AWS_ACCESS_KEY",
    "STRIPE_KEY", "SLACK_TOKEN", "GITLAB_TOKEN", "HUGGINGFACE_TOKEN",
    "NPM_TOKEN", "PYPI_TOKEN", "SENDGRID_API_KEY", "JWT",
})
BINARY_SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(rx.pattern[2:], rx.flags))
    if (name in _PREFIX_GLUE_RULES and rx.pattern.startswith(r"\b"))
    else (name, rx)
    for name, rx in SECRET_RULES
)

# Fast literal anchors to avoid running expensive regexes on clean binary chunks.
_SCAN_LITERAL_ANCHORS: Tuple[str, ...] = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "AIza", "GOCSPX-",
    "ya29.", "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "AKIA",
    "ASIA", "PRIVATE KEY", "service_account", "ey", "ew", "Bearer", "://", "xox",
    "xapp-", "hooks.slack.com", "glpat-", "hf_", "npm_", "pypi-AgEI", "SG.",
    ":AA", "password", "passwd", "api_key", "apikey", "client_secret",
    "access_token", "secret_key",
)

GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:password|passwd|api_key|apikey|client_secret|access_token|secret_key)\b\s*[:=]\s*["']?([^\s"'`,;)}\]]{16,})"""
)
PLACEHOLDER_SUBSTRINGS: Tuple[str, ...] = (
    "your_", "example", "placeholder", "dummy", "changeme", "replace_me",
    "xxxx", "****", "test_", "synthetic_", "redact", "sample",
)

# Strictly non-text binary container/executable signatures (>= 4 bytes containing NUL,
# control bytes, or invalid UTF-8 sequences). Short 2-3 byte headers (gzip, JPEG) and
# pure-ASCII-prefix formats (GIF8, RIFF, OggS, %PDF-, ftyp, MZ, ID3) are validated
# structurally AND checked for real binary payload evidence below.
BINARY_MAGICS: Tuple[bytes, ...] = (
    b"\x89PNG\r\n\x1a\n",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x7fELF",
    b"\x00asm",
    b"SQLite format 3\x00",
)

# Violation priority when multiple rules fire in the final scan.
ERROR_CODE_PRIORITY: Tuple[str, ...] = (
    "SECRET_DETECTED",
    "PROTECTED_PATH_BLOCKED",
    "AGENT_CONFIG_BLOCKED",
    "BUILD_CONFIG_BLOCKED",
    "DISGUISED_ARCHIVE",
    "UNSUPPORTED_ARCHIVE",
    "WINDOWS_UNSAFE_FILENAME",
    "CASE_COLLISION",
    "PATH_COLLISION",
    "SIZE_CEILING_EXCEEDED",
    "SCAN_TIMEOUT",
)


@dataclass
class GuardrailResult:
    staged_count: int
    staged_bytes: int
    unzipped_count: int
    skipped_nested_count: int
    elapsed_seconds: float


class GuardrailError(RuntimeError):
    """Raised when a hard security, size, collision, or integrity guardrail blocks sync."""

    def __init__(self, message: str, error_code: str = "GUARDRAIL_BLOCKED") -> None:
        super().__init__(message)
        self.error_code = error_code


def safe_log_str(value: str) -> str:
    """Escape control characters/newlines and neutralize leading GitHub Actions '::' commands."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", value)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned


def _format_display_path(rel_path: str, show_names: bool) -> str:
    if show_names:
        return safe_log_str(rel_path)
    digest = hashlib.sha256(rel_path.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"<redacted:{digest}>"


def parse_bool(value: str, default: bool = False) -> bool:
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return default
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"Invalid boolean value: {value!r}")


def sha256_file(fp: Path, chunk_size: int = STREAM_CHUNK) -> str:
    """Compute SHA-256 hex digest using bounded streaming reads."""
    digest = hashlib.sha256()
    with open(fp, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            digest.update(buf)
    return digest.hexdigest()


def decode_zip_name(info: zipfile.ZipInfo) -> str:
    """Decode legacy non-UTF-8 ZIP member names via CP437 -> GBK fallback."""
    name = info.filename
    if (info.flag_bits & 0x800) == 0:
        try:
            raw_bytes = name.encode("cp437")
            name = raw_bytes.decode("gbk")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    return name.replace("\\", "/")


def _has_real_binary_evidence(head: bytes) -> bool:
    """Return True only when sample bytes are non-UTF-8 or exceed 10% NUL bytes.

    Plain printable ASCII/UTF-8 text (or text with a single injected NUL byte)
    returns False so header-prefix polyglots cannot bypass secret scanning.
    """
    if not head:
        return False
    if (head.count(0) / len(head)) > 0.10:
        return True
    try:
        codecs.getincrementaldecoder("utf-8")(errors="strict").decode(head, final=False)
    except UnicodeDecodeError:
        return True
    return False


def is_pe_executable(head: bytes) -> bool:
    """Return True only when bytes start with MZ, have a valid PE signature, and binary payload after it."""
    if len(head) < 64 or head[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    return (
        64 <= e_lfanew
        and e_lfanew + 4 < len(head)
        and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
        and _has_real_binary_evidence(head[e_lfanew + 4 :])
    )


def is_id3v2_audio(head: bytes) -> bool:
    """Return True only for genuine ID3v2 headers (version 2/3/4, synchsafe size) with binary payload."""
    return (
        len(head) > 10
        and head[:3] == b"ID3"
        and head[3] in (2, 3, 4)
        and head[4] == 0
        and all(b < 0x80 for b in head[6:10])
        and _has_real_binary_evidence(head[10:])
    )


def is_gzip_archive(head: bytes) -> bool:
    """Return True only for structurally valid gzip headers backed by binary payload after the 10-byte header."""
    return (
        len(head) > 10
        and head[:2] == b"\x1f\x8b"
        and head[2] == 8
        and (head[3] & 0xE0) == 0
        and _has_real_binary_evidence(head[10:])
    )


def is_jpeg_image(head: bytes) -> bool:
    """Return True only for structurally valid JPEG markers backed by binary payload after the 4-byte marker."""
    if len(head) <= 4 or head[:3] != b"\xff\xd8\xff":
        return False
    marker = head[3]
    valid_marker = (0xE0 <= marker <= 0xEF) or marker in (0xDB, 0xFE, 0xC0, 0xC2, 0xC4, 0xDD)
    return valid_marker and _has_real_binary_evidence(head[4:])


def is_ascii_magic_binary(head: bytes) -> bool:
    """Structurally validate ASCII-prefix formats and require real binary payload bytes after the prefix."""
    if len(head) > 14 and head[:6] in (b"GIF87a", b"GIF89a"):
        return _has_real_binary_evidence(head[6:])
    if len(head) > 12 and head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"WEBP", b"AVI ", b"RMID", b"RMP3"):
        return _has_real_binary_evidence(head[12:])
    if len(head) > 28 and head[:4] == b"OggS" and head[4] == 0:
        return _has_real_binary_evidence(head[28:])
    if len(head) > 5 and head.startswith(b"%PDF-"):
        return _has_real_binary_evidence(head[5:])
    if len(head) > 12 and head[4:8] == b"ftyp" and int.from_bytes(head[0:4], "big") >= 16:
        return _has_real_binary_evidence(head[12:])
    return False


def is_known_binary_header(head: bytes) -> bool:
    if head.startswith(BINARY_MAGICS):
        return True
    if is_pe_executable(head):
        return True
    if is_id3v2_audio(head):
        return True
    if is_gzip_archive(head):
        return True
    if is_jpeg_image(head):
        return True
    if is_ascii_magic_binary(head):
        return True
    return False


def detect_text_encoding(head: bytes) -> Optional[str]:
    # UTF-32 BOM checks MUST precede UTF-16 LE BOM because b"\xff\xfe\x00\x00" starts with b"\xff\xfe".
    if head.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if head.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"

    # Check genuine binary signatures before BOM-less UTF-32/UTF-16 heuristics so
    # binary formats with many high zero bytes are never misclassified as wide text.
    if is_known_binary_header(head):
        return None

    if len(head) >= 8:
        aligned = head[: (len(head) // 4) * 4]
        n_chars = len(aligned) // 4
        le_zero_high = sum(
            1
            for i in range(0, len(aligned), 4)
            if aligned[i + 2] == 0 and aligned[i + 3] == 0 and aligned[i] != 0
        )
        be_zero_high = sum(
            1
            for i in range(0, len(aligned), 4)
            if aligned[i] == 0 and aligned[i + 1] == 0 and aligned[i + 3] != 0
        )
        if le_zero_high > n_chars * 0.6:
            return "utf-32-le"
        if be_zero_high > n_chars * 0.6:
            return "utf-32-be"

    if len(head) >= 4:
        aligned16 = head[: (len(head) // 2) * 2]
        even_zero = sum(1 for i in range(0, len(aligned16), 2) if aligned16[i] == 0)
        odd_zero = sum(1 for i in range(1, len(aligned16), 2) if aligned16[i] == 0)
        half = len(aligned16) / 2
        if odd_zero > half * 0.6 and even_zero < half * 0.1:
            return "utf-16-le"
        if even_zero > half * 0.6 and odd_zero < half * 0.1:
            return "utf-16-be"

    # Skip only >10% NUL ratio after excluding spoofed header bytes (gzip/ID3v2/JPEG/PE)
    # so header NUL padding cannot hide short plaintext secrets.
    sample = head
    if head.startswith((b"\x1f\x8b", b"ID3")) and len(head) > 10:
        sample = head[10:]
    elif head.startswith(b"\xff\xd8\xff") and len(head) > 4:
        sample = head[4:]
    elif head[:2] == b"MZ" and len(head) >= 64:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if 64 <= e_lfanew and e_lfanew + 4 < len(head) and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            sample = head[e_lfanew + 4 :]
    if sample and (sample.count(0) / len(sample)) > 0.10:
        return None
    return "utf-8"


def _collision_key(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_valid_jwt_candidate(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    for seg in parts[:2]:
        padded = seg + "=" * (-len(seg) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8"))
            if not isinstance(obj, dict):
                return False
        except Exception:
            return False
    return True


def _is_high_signal_secret_value(val: str) -> bool:
    if "<" in val or ">" in val or val.startswith("${") or val.startswith("{{"):
        return False
    low = val.lower()
    if any(p in low for p in PLACEHOLDER_SUBSTRINGS):
        return False
    if _shannon_entropy(val) >= 3.5:
        return True
    classes = sum([
        any(c.islower() for c in val),
        any(c.isupper() for c in val),
        any(c.isdigit() for c in val),
        any(not c.isalnum() for c in val),
    ])
    return classes >= 3


def _normalize_for_scan(text: str) -> str:
    if not text:
        return text
    cleaned = ZERO_WIDTH_RE.sub("", text)
    if "\\u" in cleaned:
        cleaned = JSON_UNICODE_ESCAPE_RE.sub(
            lambda m: chr(int(m.group(1), 16)), cleaned
        )
    return cleaned


def _check_deadline(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise GuardrailError(
            "Secret scan timed out before completing (fail-closed).",
            error_code="SCAN_TIMEOUT",
        )


def _scan_text_for_hits(
    text: str,
    hits: List[str],
    *,
    rules: Tuple[Tuple[str, re.Pattern[str]], ...] = SECRET_RULES,
    deadline: Optional[float] = None,
) -> None:
    if not text:
        return
    _check_deadline(deadline)
    normalized = _normalize_for_scan(text)
    low = normalized.lower()
    if not any(anchor.lower() in low for anchor in _SCAN_LITERAL_ANCHORS):
        return
    for rule_name, rx in rules:
        if rule_name in hits:
            continue
        if rule_name == "JWT":
            for m in rx.finditer(normalized):
                if _is_valid_jwt_candidate(m.group(0)):
                    hits.append(rule_name)
                    break
        elif rx.search(normalized):
            hits.append(rule_name)
    if "GENERIC_SECRET_ASSIGNMENT" not in hits:
        for m in GENERIC_ASSIGNMENT_RE.finditer(normalized):
            if _is_high_signal_secret_value(m.group(1)):
                hits.append("GENERIC_SECRET_ASSIGNMENT")
                break


def _scan_binary_runs(
    raw_buf: bytes,
    hits: List[str],
    *,
    include_ascii: bool,
    deadline: Optional[float] = None,
) -> None:
    """Extract ASCII, UTF-16LE/BE, and UTF-32LE/BE printable runs from raw bytes and scan."""
    _check_deadline(deadline)
    if include_ascii:
        ascii_runs = [m.group(0).decode("ascii") for m in ASCII_PRINTABLE_RUN_RE.finditer(raw_buf)]
        if ascii_runs:
            _scan_text_for_hits("\n".join(ascii_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)
    if b"\x00" in raw_buf:
        for pat, dec in (
            (UTF16LE_PRINTABLE_RUN_RE, "utf-16-le"),
            (UTF16BE_PRINTABLE_RUN_RE, "utf-16-be"),
            (UTF32LE_PRINTABLE_RUN_RE, "utf-32-le"),
            (UTF32BE_PRINTABLE_RUN_RE, "utf-32-be"),
        ):
            runs = [m.group(0).decode(dec) for m in pat.finditer(raw_buf)]
            if runs:
                _scan_text_for_hits("\n".join(runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)


def _scan_bytes_streaming(
    fh,
    hits: List[str],
    *,
    max_bytes: int,
    total_budget_used: int,
    max_total_bytes: int,
    deadline: Optional[float],
    label: str,
) -> int:
    """Read an arbitrary stream in overlapping 1 MiB chunks without writing to disk."""
    raw_tail = b""
    read_file_bytes = 0
    while True:
        _check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            break
        read_file_bytes += len(chunk)
        total_budget_used += len(chunk)
        if read_file_bytes > max_bytes:
            raise GuardrailError(
                f"Blocked oversized archive member ({label}): exceeded single-entry byte ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        if total_budget_used > max_total_bytes:
            raise GuardrailError(
                f"Blocked archive scan ({label}): total uncompressed bytes exceeded ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        buf = raw_tail + chunk
        _scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
        try:
            _scan_text_for_hits(buf.decode("utf-8", errors="ignore"), hits, deadline=deadline)
        except Exception:
            pass
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
    return total_budget_used


def scan_file_for_secrets(fp: Path, *, deadline: Optional[float] = None) -> List[str]:
    """Scan a file in overlapping 1 MiB chunks and return matched rule names only.

    Binary/NUL-padded files are never skipped outright: printable ASCII, UTF-16LE/BE,
    and UTF-32LE/BE strings are extracted streaming-style and scanned with all rules.
    Text files with mixed wide/ASCII tails also undergo raw run scanning.
    """
    hits: List[str] = []
    with open(fp, "rb") as fh:
        head = fh.read(8192)
        enc = detect_text_encoding(head)
        fh.seek(0)
        if enc is None:
            raw_tail = b""
            while True:
                _check_deadline(deadline)
                chunk = fh.read(CHUNK_BYTES)
                if not chunk:
                    break
                buf = raw_tail + chunk
                _scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
                raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
            return hits

        decoder = codecs.getincrementaldecoder(enc)(errors="ignore")
        tail = ""
        raw_tail = b""
        is_wide = enc.startswith(("utf-16", "utf-32"))
        while True:
            _check_deadline(deadline)
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                text = tail + decoder.decode(b"", final=True)
                _scan_text_for_hits(text, hits, deadline=deadline)
                break
            text = tail + decoder.decode(chunk, final=False)
            _scan_text_for_hits(text, hits, deadline=deadline)
            buf = raw_tail + chunk
            if is_wide:
                _scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
            elif b"\x00" in buf:
                _scan_binary_runs(buf, hits, include_ascii=False, deadline=deadline)
            raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
            tail = text[-CHUNK_OVERLAP:]
    return hits


def _preflight_zip_entry_count(zip_path: Path, max_zip_entries: int, zip_disp: str) -> None:
    """Parse EOCD / ZIP64 EOCD record before invoking zipfile.ZipFile()."""
    size = zip_path.stat().st_size
    if size < 22:
        return
    tail_len = min(size, 65536 + 22)
    with open(zip_path, "rb") as fh:
        fh.seek(size - tail_len)
        tail = fh.read(tail_len)
        eocd_pos = tail.rfind(b"PK\x05\x06")
        if eocd_pos == -1 or eocd_pos + 22 > len(tail):
            return
        total_entries = struct.unpack_from("<H", tail, eocd_pos + 10)[0]
        if total_entries == 0xFFFF or eocd_pos >= 20:
            loc_pos = eocd_pos - 20
            if loc_pos >= 0 and tail[loc_pos : loc_pos + 4] == b"PK\x06\x07":
                eocd64_off = struct.unpack_from("<Q", tail, loc_pos + 8)[0]
                if 0 <= eocd64_off <= size - 56:
                    fh.seek(eocd64_off)
                    rec = fh.read(56)
                    if len(rec) == 56 and rec[:4] == b"PK\x06\x06":
                        total_entries = struct.unpack_from("<Q", rec, 32)[0]
    if total_entries > max_zip_entries:
        raise GuardrailError(
            f"Blocked zip archive ({zip_disp}): EOCD entry count ({total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
            error_code="ZIP_FILE_COUNT_EXCEEDED",
        )


def _has_tar_magic(head: bytes) -> bool:
    return len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar ")


def _is_tar_suffix(name: str) -> bool:
    return name.lower().endswith(TAR_SUFFIXES)


def _has_permanent_protected_part(parts: Iterable[str]) -> bool:
    low_parts = [part.lower() for part in parts]
    if any(p in PERMANENT_PROTECTED_NAMES for p in low_parts):
        return True
    if low_parts and low_parts[-1].endswith(".code-workspace"):
        return True
    for idx in range(len(low_parts) - 1):
        if low_parts[idx] == ".pip" and low_parts[idx + 1] == "pip.conf":
            return True
    return False


def _is_agent_config_path(parts: Tuple[str, ...]) -> bool:
    if not parts:
        return False
    if any(part.lower() in AGENT_CONFIG_DIRS for part in parts):
        return True
    return parts[-1].lower() in AGENT_CONFIG_FILES


def _is_build_config_path(parts: Tuple[str, ...]) -> bool:
    if not parts:
        return False
    low_parts = [part.lower() for part in parts]
    if low_parts[-1] in BUILD_CONFIG_FILES:
        return True
    for idx in range(len(low_parts) - 1):
        if low_parts[idx] == ".cargo" and low_parts[idx + 1] == "config.toml":
            return True
    return False


def _find_windows_unsafe_reason(parts: Iterable[str]) -> Optional[str]:
    for part in parts:
        if any(
            ord(ch) < 0x20 or ord(ch) == 0x7F or (0x80 <= ord(ch) <= 0x9F) or ch in BIDI_CONTROL_CHARS or ch in WINDOWS_FORBIDDEN_CHARS
            for ch in part
        ):
            return "contains forbidden Windows/control/bidi character"
        if part.endswith(" ") or part.endswith("."):
            return "ends with trailing space or dot"
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in WINDOWS_RESERVED_NAMES:
            return f"uses reserved Windows device name ({stem})"
    return None


def _dir_prefixes(rel_posix: str) -> List[str]:
    parts = PurePosixPath(rel_posix).parts[:-1]
    prefixes: List[str] = []
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}" if cur else part
        prefixes.append(cur)
    return prefixes


def _ensure_parent_dirs(
    target: Path,
    stage_root: Path,
    rel_posix: str,
    show_names: bool,
) -> None:
    """Create parent dirs while blocking file-vs-directory collisions."""
    cur = target.parent
    to_check: List[Path] = []
    while cur != stage_root and stage_root in cur.parents:
        to_check.append(cur)
        cur = cur.parent
    for anc in reversed(to_check):
        if anc.exists() and not anc.is_dir():
            rel_disp = _format_display_path(rel_posix, show_names)
            anc_disp = _format_display_path(anc.relative_to(stage_root).as_posix(), show_names)
            raise GuardrailError(
                f"[PATH_COLLISION] {rel_disp} conflicts with existing file at parent path {anc_disp}",
                error_code="PATH_COLLISION",
            )
    target.parent.mkdir(parents=True, exist_ok=True)


def _register_staged_path(
    rel_posix: str,
    source_label: str,
    staged_exact: dict[str, str],
    staged_lower: dict[str, Tuple[str, str]],
    staged_dirs_lower: dict[str, str],
    target: Path,
    show_names: bool,
) -> None:
    """Block exact overwrites, file/dir case collisions, and destination clashes."""
    rel_disp = _format_display_path(rel_posix, show_names)
    src_disp = _format_display_path(source_label, show_names)

    for d_prefix in _dir_prefixes(rel_posix):
        d_key = _collision_key(d_prefix)
        if d_key in staged_dirs_lower and staged_dirs_lower[d_key] != d_prefix:
            prev_dir_disp = _format_display_path(staged_dirs_lower[d_key], show_names)
            d_disp = _format_display_path(d_prefix, show_names)
            raise GuardrailError(
                f"[DIR_CASE_COLLISION] directory {d_disp} ({src_disp}) conflicts with {prev_dir_disp}",
                error_code="CASE_COLLISION",
            )
        staged_dirs_lower[d_key] = d_prefix

    if rel_posix in staged_exact:
        prev_src_disp = _format_display_path(staged_exact[rel_posix], show_names)
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_disp} from {src_disp} would overwrite existing staged file from {prev_src_disp}",
            error_code="PATH_COLLISION",
        )
    rel_key = _collision_key(rel_posix)
    if rel_key in staged_lower and staged_lower[rel_key][0] != rel_posix:
        prev_path, prev_src = staged_lower[rel_key]
        prev_disp = _format_display_path(prev_path, show_names)
        prev_src_disp = _format_display_path(prev_src, show_names)
        raise GuardrailError(
            f"[CASE_COLLISION] {rel_disp} ({src_disp}) conflicts with {prev_disp} ({prev_src_disp})",
            error_code="CASE_COLLISION",
        )
    if target.exists():
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_disp} from {src_disp} conflicts with an existing destination entry",
            error_code="PATH_COLLISION",
        )
    staged_exact[rel_posix] = source_label
    staged_lower[rel_key] = (rel_posix, source_label)


def _scan_office_zip_readonly(
    zip_path: Path,
    rel_disp: str,
    *,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: Optional[float],
) -> List[str]:
    """Bounded read-only scan of ZIP-based office containers (.docx/.xlsx/.pptx/etc.) without disk extraction."""
    _preflight_zip_entry_count(zip_path, max_zip_entries, rel_disp)
    hits: List[str] = []
    budget = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_zip_entries:
                raise GuardrailError(
                    f"Blocked office container ({rel_disp}): entry count ({len(infos)}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
                    error_code="ZIP_FILE_COUNT_EXCEEDED",
                )
            for info in infos:
                _check_deadline(deadline)
                member_name = decode_zip_name(info)
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    raise GuardrailError(
                        f"Blocked encrypted office container: {rel_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized member inside office container: {rel_disp}",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                if any(srx.search(PurePosixPath(member_name).name) for srx in SENSITIVE_REGEXES) or any(
                    srx.search(member_name) for srx in SENSITIVE_PATH_REGEXES
                ):
                    if "SENSITIVE_EMBEDDED_NAME" not in hits:
                        hits.append("SENSITIVE_EMBEDDED_NAME")
                try:
                    with zf.open(info, "r") as src:
                        budget = _scan_bytes_streaming(
                            src,
                            hits,
                            max_bytes=max_single_bytes,
                            total_budget_used=budget,
                            max_total_bytes=max_unzip_total,
                            deadline=deadline,
                            label=rel_disp,
                        )
                except NotImplementedError as exc:
                    if (info.flag_bits & 0x1) or info.compress_type == 99:
                        raise GuardrailError(
                            f"Blocked encrypted office container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise GuardrailError(
                        f"Blocked unsupported compression inside office container: {rel_disp}",
                        error_code="CORRUPT_ZIP",
                    ) from exc
                except RuntimeError as exc:
                    if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                        raise GuardrailError(
                            f"Blocked encrypted office container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise GuardrailError(
            f"Blocked corrupt office container: {rel_disp}",
            error_code="CORRUPT_ZIP",
        ) from exc
    return hits


def _scan_tar_or_gzip_readonly(
    fp: Path,
    rel_disp: str,
    *,
    is_tar: bool,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: Optional[float],
) -> List[str]:
    """Bounded read-only scan of tar/tgz/tar.*/gz streams without extracting to disk."""
    hits: List[str] = []
    budget = 0
    if is_tar:
        try:
            with tarfile.open(fp, mode="r:*") as tf:
                entry_count = 0
                for member in tf:
                    _check_deadline(deadline)
                    entry_count += 1
                    if entry_count > max_zip_entries:
                        raise GuardrailError(
                            f"Blocked tar archive ({rel_disp}): entry count exceeded MAX_ZIP_ENTRIES ({max_zip_entries}).",
                            error_code="ZIP_FILE_COUNT_EXCEEDED",
                        )
                    mname = member.name.replace("\\", "/")
                    if "\x00" in mname or mname.startswith("/") or re.match(r"^[A-Za-z]:", mname) or ".." in PurePosixPath(mname).parts:
                        raise GuardrailError(
                            f"Blocked unsafe tar member path in {rel_disp}",
                            error_code="PROTECTED_PATH_BLOCKED",
                        )
                    if member.issym() or member.islnk() or member.isdev():
                        raise GuardrailError(
                            f"Blocked symlink/device member inside tar archive: {rel_disp}",
                            error_code="PROTECTED_PATH_BLOCKED",
                        )
                    if not member.isfile():
                        continue
                    mparts = PurePosixPath(mname).parts
                    if _has_permanent_protected_part(mparts):
                        raise GuardrailError(
                            f"Blocked protected path inside tar archive: {rel_disp}",
                            error_code="PROTECTED_PATH_BLOCKED",
                        )
                    if any(srx.search(PurePosixPath(mname).name) for srx in SENSITIVE_REGEXES) or any(
                        srx.search(mname) for srx in SENSITIVE_PATH_REGEXES
                    ):
                        if "SENSITIVE_EMBEDDED_NAME" not in hits:
                            hits.append("SENSITIVE_EMBEDDED_NAME")
                    if member.size > max_single_bytes:
                        raise GuardrailError(
                            f"Blocked oversized tar member in {rel_disp}",
                            error_code="SIZE_CEILING_EXCEEDED",
                        )
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        with extracted:
                            budget = _scan_bytes_streaming(
                                extracted,
                                hits,
                                max_bytes=max_single_bytes,
                                total_budget_used=budget,
                                max_total_bytes=max_unzip_total,
                                deadline=deadline,
                                label=rel_disp,
                            )
        except (tarfile.TarError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt tar archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    else:
        try:
            with gzip.open(fp, "rb") as gz:
                _scan_bytes_streaming(
                    gz,
                    hits,
                    max_bytes=max_single_bytes,
                    total_budget_used=0,
                    max_total_bytes=max_unzip_total,
                    deadline=deadline,
                    label=rel_disp,
                )
        except (gzip.BadGzipFile, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt gzip archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    return hits


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    stage_root: Path,
    staged_exact: dict[str, str],
    staged_lower: dict[str, Tuple[str, str]],
    staged_dirs_lower: dict[str, str],
    *,
    max_staged_files: int,
    max_zip_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_single_bytes: int,
    max_unzip_total: int,
    skip_nested_zips: bool,
    allow_agent_config_files: bool,
    allow_build_config_files: bool = False,
    show_names: bool,
    extracted_total: int,
) -> Tuple[int, int, int, int]:
    """Safely extract a ZIP archive with preflight EOCD check, streaming limits, and security checks."""
    dest_resolved = dest_dir.resolve()
    stage_resolved = stage_root.resolve()
    skipped_nested = 0
    agent_cfg_count = 0
    build_cfg_count = 0
    zip_disp = _format_display_path(zip_path.name, show_names)
    _preflight_zip_entry_count(zip_path, max_zip_entries, zip_disp)

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            seen_entries = 0
            for info in zf.infolist():
                seen_entries += 1
                if seen_entries > max_zip_entries:
                    raise GuardrailError(
                        f"Blocked zip extraction ({zip_disp}): total entry count exceeded MAX_ZIP_ENTRIES ({max_zip_entries}).",
                        error_code="ZIP_FILE_COUNT_EXCEEDED",
                    )
                if info.is_dir():
                    continue
                if len(staged_exact) >= max_staged_files:
                    raise GuardrailError(
                        f"Blocked zip extraction ({zip_disp}): staged file count exceeded MAX_STAGED_FILES ({max_staged_files}).",
                        error_code="ZIP_FILE_COUNT_EXCEEDED",
                    )

                decoded_name = decode_zip_name(info)
                member_disp = _format_display_path(decoded_name, show_names)
                if "\x00" in decoded_name:
                    raise GuardrailError(
                        f"Blocked unsafe zip entry containing NUL byte: {zip_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if decoded_name.startswith("/") or re.match(r"^[A-Za-z]:", decoded_name):
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                member_path = PurePosixPath(decoded_name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if not member_path.parts or member_path == PurePosixPath("."):
                    raise GuardrailError(
                        f"Blocked empty/invalid zip member path in {zip_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise GuardrailError(
                        f"Blocked symlink entry inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if _has_permanent_protected_part(member_path.parts):
                    raise GuardrailError(
                        f"Blocked protected directory/file inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if _is_agent_config_path(member_path.parts):
                    if not allow_agent_config_files:
                        raise GuardrailError(
                            f"[AGENT_CONFIG_BLOCKED] Blocked AI agent instruction/MCP config inside zip: {zip_disp} -> {member_disp}",
                            error_code="AGENT_CONFIG_BLOCKED",
                        )
                    agent_cfg_count += 1
                if _is_build_config_path(member_path.parts):
                    if not allow_build_config_files:
                        raise GuardrailError(
                            f"[BUILD_CONFIG_BLOCKED] Blocked build execution config inside zip: {zip_disp} -> {member_disp}",
                            error_code="BUILD_CONFIG_BLOCKED",
                        )
                    build_cfg_count += 1
                win_reason = _find_windows_unsafe_reason(member_path.parts)
                if win_reason:
                    raise GuardrailError(
                        f"[WINDOWS_UNSAFE_FILENAME] Blocked unsafe zip entry ({win_reason}): {zip_disp} -> {member_disp}",
                        error_code="WINDOWS_UNSAFE_FILENAME",
                    )
                if info.flag_bits & 0x1:
                    raise GuardrailError(
                        f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                member_ext = member_path.suffix.lower()
                if member_ext == ".zip":
                    if skip_nested_zips:
                        skipped_nested += 1
                        print(
                            f"::warning::Skipped nested zip archive inside {zip_disp} (skip_nested_zips=true)."
                        )
                        continue
                    raise GuardrailError(
                        f"Blocked nested zip archive inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized file inside zip (>limit): {member_disp} ({info.file_size} B)",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )

                target = (dest_dir / Path(*member_path.parts)).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    raise GuardrailError(
                        f"Blocked zip target escape: {member_disp}",
                        error_code="PATH_COLLISION",
                    )
                dest_rel = dest_resolved.relative_to(stage_resolved)
                rel_posix = (
                    member_path.as_posix()
                    if dest_rel == Path(".")
                    else (PurePosixPath(dest_rel.as_posix()) / member_path).as_posix()
                )
                _ensure_parent_dirs(target, stage_resolved, rel_posix, show_names)
                _register_staged_path(
                    rel_posix,
                    f"zip:{zip_path.name}:{decoded_name}",
                    staged_exact,
                    staged_lower,
                    staged_dirs_lower,
                    target,
                    show_names,
                )

                written = 0
                first_magic = b""
                try:
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        while True:
                            buf = src.read(STREAM_CHUNK)
                            if not buf:
                                break
                            if len(first_magic) < 8:
                                first_magic += buf[: 8 - len(first_magic)]
                            written += len(buf)
                            extracted_total += len(buf)
                            if written > max_single_bytes:
                                raise GuardrailError(
                                    f"Blocked oversized streamed zip entry: {member_disp}",
                                    error_code="SIZE_CEILING_EXCEEDED",
                                )
                            if extracted_total > max_unzip_total:
                                raise GuardrailError(
                                    "Blocked zip extraction: total uncompressed bytes exceeded ceiling.",
                                    error_code="SIZE_CEILING_EXCEEDED",
                                )
                            dst.write(buf)
                except GuardrailError:
                    if target.exists():
                        target.unlink()
                    raise
                except NotImplementedError as exc:
                    if target.exists():
                        target.unlink()
                    if (info.flag_bits & 0x1) or info.compress_type == 99:
                        raise GuardrailError(
                            f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise GuardrailError(
                        f"Blocked unsupported/corrupt zip compression method: {zip_disp} -> {member_disp}",
                        error_code="CORRUPT_ZIP",
                    ) from exc
                except RuntimeError as exc:
                    if target.exists():
                        target.unlink()
                    err_lower = str(exc).lower()
                    if "encrypted" in err_lower or "password" in err_lower:
                        raise GuardrailError(
                            f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise
                except Exception:
                    if target.exists():
                        target.unlink()
                    raise

                # Catch disguised nested ZIP containers (e.g. inner.jar, fake.bin) by magic bytes.
                if member_ext not in OFFICE_ZIP_EXTS and first_magic.startswith(ZIP_MAGICS):
                    target.unlink(missing_ok=True)
                    staged_exact.pop(rel_posix, None)
                    staged_lower.pop(_collision_key(rel_posix), None)
                    if skip_nested_zips:
                        skipped_nested += 1
                        print(
                            f"::warning::Skipped disguised nested zip archive inside {zip_disp} (skip_nested_zips=true)."
                        )
                    else:
                        raise GuardrailError(
                            f"Blocked disguised nested zip archive inside zip: {zip_disp} -> {member_disp}",
                            error_code="DISGUISED_ARCHIVE",
                        )
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive: {zip_disp}",
            error_code="CORRUPT_ZIP",
        ) from exc

    return extracted_total, skipped_nested, agent_cfg_count, build_cfg_count


def _write_outputs(output_path: Optional[Path], result: GuardrailResult) -> None:
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write(f"staged_count={result.staged_count}\n")
        fh.write(f"staged_bytes={result.staged_bytes}\n")
        fh.write(f"unzipped_count={result.unzipped_count}\n")
        fh.write(f"skipped_nested_count={result.skipped_nested_count}\n")


def _write_error_code(output_path: Optional[Path], code: str) -> None:
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write(f"error_code={code}\n")


def _pick_error_code(codes: Set[str]) -> str:
    for candidate in ERROR_CODE_PRIORITY:
        if candidate in codes:
            return candidate
    return "GUARDRAIL_BLOCKED"


def _check_target_ancestors(repo_root: Path, target_root: Path, show_names: bool) -> None:
    """Walk target_root's ancestor segments under repo_root via os.scandir (O(depth))."""
    repo_res = repo_root.resolve()
    target_abs = Path(os.path.normpath(os.path.abspath(target_root)))
    rel: Optional[Path] = None
    for candidate_base in (
        Path(os.path.normpath(os.path.abspath(repo_root))),
        Path(os.path.normpath(os.path.abspath(repo_res))),
    ):
        try:
            rel = target_abs.relative_to(candidate_base)
            break
        except ValueError:
            continue
    if rel is None or rel == Path("."):
        return

    cur = repo_res
    for idx, segment in enumerate(rel.parts):
        if not cur.exists() or not cur.is_dir():
            break
        is_last = idx == len(rel.parts) - 1
        seg_key = _collision_key(segment)
        try:
            with os.scandir(cur) as entries:
                for entry in entries:
                    if _collision_key(entry.name) != seg_key:
                        continue
                    rel_so_far = (cur / segment).relative_to(repo_res).as_posix()
                    existing_rel = (cur / entry.name).relative_to(repo_res).as_posix()
                    rel_disp = _format_display_path(rel_so_far, show_names)
                    ex_disp = _format_display_path(existing_rel, show_names)
                    if entry.is_symlink():
                        raise GuardrailError(
                            f"[PROTECTED_PATH_BLOCKED] target_subdir segment {rel_disp} traverses symlink {ex_disp}",
                            error_code="PROTECTED_PATH_BLOCKED",
                        )
                    if entry.name != segment:
                        raise GuardrailError(
                            f"[CASE_COLLISION_WITH_REPO] target_subdir segment {rel_disp} conflicts with existing {ex_disp}",
                            error_code="CASE_COLLISION",
                        )
                    if not entry.is_dir(follow_symlinks=False):
                        kind = "target directory" if is_last else "parent directory"
                        raise GuardrailError(
                            f"[PATH_COLLISION] {kind} {rel_disp} conflicts with existing file {ex_disp}",
                            error_code="PATH_COLLISION",
                        )
                    break
        except FileNotFoundError:
            break
        cur = cur / segment


def run_guardrails(
    raw_dir: Path,
    stage_dir: Path,
    target_root: Path,
    *,
    repo_root: Optional[Path] = None,
    unzip_archives: bool = True,
    debug_listing: bool = False,
    skip_nested_zips: bool = False,
    allow_agent_config_files: bool = False,
    allow_build_config_files: bool = False,
    is_private_repo: bool = False,
    exempt_gh_sha256: Optional[Set[str]] = None,
    max_raw_files: int = DEFAULT_MAX_RAW_FILES,
    max_staged_files: int = DEFAULT_MAX_STAGED_FILES,
    max_zip_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES,
    max_single_bytes: int = DEFAULT_MAX_SINGLE_BYTES,
    max_unzip_total: int = DEFAULT_MAX_UNZIP_TOTAL,
    scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
    output_file: Optional[Path] = None,
) -> GuardrailResult:
    """Validate downloaded files, safely stage/extract them, and enforce guardrails."""
    phase_start = time.monotonic()
    deadline = phase_start + scan_timeout_sec if scan_timeout_sec > 0 else None
    show_names = bool(is_private_repo or debug_listing)
    exempt_set = {h.strip().lower() for h in (exempt_gh_sha256 or set()) if h.strip()}

    if repo_root is not None:
        _check_target_ancestors(repo_root, target_root, show_names)

    if not raw_dir.exists():
        raise GuardrailError(
            f"Raw download directory does not exist: {safe_log_str(str(raw_dir))}",
            error_code="INVALID_INPUT",
        )

    # Post-download actual-size guard closes export_google_docs=true Drive API size=-1/0 blind spot.
    raw_files: List[Path] = []
    for p in sorted(raw_dir.rglob("*")):
        rel_disp = _format_display_path(p.relative_to(raw_dir).as_posix(), show_names)
        if p.is_symlink():
            raise GuardrailError(
                f"Blocked symlink in source directory: {rel_disp}",
                error_code="PROTECTED_PATH_BLOCKED",
            )
        if p.is_file():
            raw_files.append(p)

    actual_raw_bytes = sum(p.stat().st_size for p in raw_files)
    print(f"[INFO] Post-download actual count={len(raw_files)}, bytes={actual_raw_bytes}")
    if len(raw_files) > max_raw_files:
        raise GuardrailError(
            f"Downloaded file count ({len(raw_files)}) exceeds MAX_RAW_FILES ({max_raw_files}). Archive old files first.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if actual_raw_bytes > max_raw_bytes:
        raise GuardrailError(
            f"Downloaded total size ({actual_raw_bytes} B) exceeds MAX_RAW_BYTES ({max_raw_bytes} B). Archive old files first.",
            error_code="SIZE_CEILING_EXCEEDED",
        )

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    stage_resolved = stage_dir.resolve()

    loose_files: List[Path] = []
    zip_files: List[Path] = []
    allowed_agent_cfg_count = 0
    allowed_build_cfg_count = 0
    for src in raw_files:
        rel = src.relative_to(raw_dir)
        rel_posix = rel.as_posix()
        rel_disp = _format_display_path(rel_posix, show_names)
        if _has_permanent_protected_part(rel.parts):
            raise GuardrailError(
                f"[PROTECTED_PATH_BLOCKED] Blocked protected path in source folder: {rel_disp}",
                error_code="PROTECTED_PATH_BLOCKED",
            )
        if _is_agent_config_path(rel.parts):
            if not allow_agent_config_files:
                raise GuardrailError(
                    f"[AGENT_CONFIG_BLOCKED] Blocked AI agent instruction/MCP config in source folder: {rel_disp}",
                    error_code="AGENT_CONFIG_BLOCKED",
                )
            allowed_agent_cfg_count += 1
        if _is_build_config_path(rel.parts):
            if not allow_build_config_files:
                raise GuardrailError(
                    f"[BUILD_CONFIG_BLOCKED] Blocked build execution config in source folder: {rel_disp}",
                    error_code="BUILD_CONFIG_BLOCKED",
                )
            allowed_build_cfg_count += 1
        win_reason = _find_windows_unsafe_reason(rel.parts)
        if win_reason:
            raise GuardrailError(
                f"[WINDOWS_UNSAFE_FILENAME] Blocked unsafe source path ({win_reason}): {rel_disp}",
                error_code="WINDOWS_UNSAFE_FILENAME",
            )
        ext = src.suffix.lower()
        if unzip_archives and ext == ".zip":
            zip_files.append(src)
        else:
            loose_files.append(src)

    staged_exact: dict[str, str] = {}
    staged_lower: dict[str, Tuple[str, str]] = {}
    staged_dirs_lower: dict[str, str] = {}

    for src in loose_files:
        if len(staged_exact) >= max_staged_files:
            raise GuardrailError(
                f"Staged file count exceeded MAX_STAGED_FILES ({max_staged_files}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )
        rel = src.relative_to(raw_dir)
        rel_posix = rel.as_posix()
        rel_disp = _format_display_path(rel_posix, show_names)
        dst = (stage_resolved / rel).resolve()
        if stage_resolved not in dst.parents:
            raise GuardrailError(
                f"Blocked source path escape: {rel_disp}",
                error_code="PATH_COLLISION",
            )
        _ensure_parent_dirs(dst, stage_resolved, rel_posix, show_names)
        _register_staged_path(
            rel_posix,
            f"file:{rel_posix}",
            staged_exact,
            staged_lower,
            staged_dirs_lower,
            dst,
            show_names,
        )
        shutil.copy2(src, dst)

    unzipped_count = 0
    raw_zip_bytes = 0
    extracted_total = 0
    skipped_nested_count = 0
    for src in zip_files:
        rel = src.relative_to(raw_dir)
        unzipped_count += 1
        raw_zip_bytes += src.stat().st_size
        if debug_listing:
            print(f"[UNZIP] Extracting {safe_log_str(rel.as_posix())} (skipping original .zip)")
        extracted_total, skipped, zip_agent_cfg, zip_build_cfg = safe_extract_zip(
            src,
            stage_resolved / rel.parent,
            stage_resolved,
            staged_exact,
            staged_lower,
            staged_dirs_lower,
            max_staged_files=max_staged_files,
            max_zip_entries=max_zip_entries,
            max_single_bytes=max_single_bytes,
            max_unzip_total=max_unzip_total,
            skip_nested_zips=skip_nested_zips,
            allow_agent_config_files=allow_agent_config_files,
            allow_build_config_files=allow_build_config_files,
            show_names=show_names,
            extracted_total=extracted_total,
        )
        skipped_nested_count += skipped
        allowed_agent_cfg_count += zip_agent_cfg
        allowed_build_cfg_count += zip_build_cfg

    if allow_agent_config_files and allowed_agent_cfg_count > 0:
        print(
            f"::warning::allow_agent_config_files=true — {allowed_agent_cfg_count} AI agent instruction/MCP config file(s) staged. Review diffs carefully."
        )
    if allow_build_config_files and allowed_build_cfg_count > 0:
        print(
            f"::warning::allow_build_config_files=true — {allowed_build_cfg_count} build execution config file(s) staged. Review diffs carefully."
        )

    if unzipped_count >= 5 or raw_zip_bytes > 50 * 1024 * 1024:
        print(
            f"::warning::Source contains {unzipped_count} .zip archive(s) ({raw_zip_bytes} B). Archive old ZIPs or pass max_age to keep Actions fast."
        )

    violations: List[str] = []
    violation_codes: Set[str] = set()
    staged_files = [p for p in sorted(stage_resolved.rglob("*")) if p.is_file()]
    if len(staged_files) > max_staged_files:
        raise GuardrailError(
            f"Staged file count ({len(staged_files)}) exceeds MAX_STAGED_FILES ({max_staged_files}).",
            error_code="ZIP_FILE_COUNT_EXCEEDED",
        )
    if not unzip_archives:
        unscanned_zips = sum(1 for p in staged_files if p.suffix.lower() == ".zip")
        if unscanned_zips > 0:
            print(
                f"::warning::unzip_archives=false — {unscanned_zips} .zip archive(s) were staged without scanning their internal contents."
            )

    total_bytes = 0
    seen_lower: dict[str, str] = {}
    seen_dirs_lower: dict[str, str] = {}

    existing_lower: dict[str, str] = {}
    existing_dirs_lower: dict[str, str] = {}
    if target_root.exists():
        target_root_resolved = target_root.resolve()
        for dirpath, dirnames, filenames in os.walk(target_root_resolved):
            dir_p = Path(dirpath)
            dirnames[:] = [
                d for d in dirnames if d != ".git" and not (dir_p / d).is_symlink()
            ]
            for dname in dirnames:
                dp = dir_p / dname
                drel = dp.relative_to(target_root_resolved).as_posix()
                existing_dirs_lower[_collision_key(drel)] = drel
            for fname in filenames:
                ep = dir_p / fname
                if ep.is_file():
                    erel = ep.relative_to(target_root_resolved).as_posix()
                    existing_lower[_collision_key(erel)] = erel

    for fp in staged_files:
        _check_deadline(deadline)
        rel_path = fp.relative_to(stage_resolved)
        rel_str = rel_path.as_posix()
        rel_key = _collision_key(rel_str)
        rel_disp = _format_display_path(rel_str, show_names)
        ext = fp.suffix.lower()

        if _has_permanent_protected_part(rel_path.parts):
            violations.append(f"[PROTECTED_PATH_BLOCKED] {rel_disp}")
            violation_codes.add("PROTECTED_PATH_BLOCKED")

        if not allow_agent_config_files and _is_agent_config_path(rel_path.parts):
            violations.append(f"[AGENT_CONFIG_BLOCKED] {rel_disp}")
            violation_codes.add("AGENT_CONFIG_BLOCKED")

        if not allow_build_config_files and _is_build_config_path(rel_path.parts):
            violations.append(f"[BUILD_CONFIG_BLOCKED] {rel_disp}")
            violation_codes.add("BUILD_CONFIG_BLOCKED")

        win_reason = _find_windows_unsafe_reason(rel_path.parts)
        if win_reason:
            violations.append(f"[WINDOWS_UNSAFE_FILENAME:{win_reason}] {rel_disp}")
            violation_codes.add("WINDOWS_UNSAFE_FILENAME")

        for d_prefix in _dir_prefixes(rel_str):
            d_key = _collision_key(d_prefix)
            if d_key in seen_dirs_lower and seen_dirs_lower[d_key] != d_prefix:
                prev_d = _format_display_path(seen_dirs_lower[d_key], show_names)
                cur_d = _format_display_path(d_prefix, show_names)
                violations.append(f"[DIR_CASE_COLLISION] {cur_d} conflicts with {prev_d}")
                violation_codes.add("CASE_COLLISION")
            seen_dirs_lower[d_key] = d_prefix
            if d_key in existing_dirs_lower and existing_dirs_lower[d_key] != d_prefix:
                ex_d = _format_display_path(existing_dirs_lower[d_key], show_names)
                cur_d = _format_display_path(d_prefix, show_names)
                violations.append(
                    f"[DIR_CASE_COLLISION_WITH_REPO] {cur_d} conflicts with existing {ex_d}"
                )
                violation_codes.add("CASE_COLLISION")
            if d_key in existing_lower:
                ex_f = _format_display_path(existing_lower[d_key], show_names)
                cur_d = _format_display_path(d_prefix, show_names)
                violations.append(
                    f"[CASE_COLLISION_WITH_REPO] directory {cur_d} conflicts with existing file {ex_f}"
                )
                violation_codes.add("CASE_COLLISION")

        if rel_key in seen_lower and seen_lower[rel_key] != rel_str:
            prev_disp = _format_display_path(seen_lower[rel_key], show_names)
            violations.append(f"[CASE_COLLISION] {rel_disp} conflicts with {prev_disp}")
            violation_codes.add("CASE_COLLISION")
        seen_lower[rel_key] = rel_str

        if rel_key in existing_lower and existing_lower[rel_key] != rel_str:
            ex_disp = _format_display_path(existing_lower[rel_key], show_names)
            violations.append(
                f"[CASE_COLLISION_WITH_REPO] {rel_disp} conflicts with existing {ex_disp}"
            )
            violation_codes.add("CASE_COLLISION")
        if rel_key in existing_dirs_lower:
            ex_d = _format_display_path(existing_dirs_lower[rel_key], show_names)
            violations.append(
                f"[CASE_COLLISION_WITH_REPO] file {rel_disp} conflicts with existing directory {ex_d}"
            )
            violation_codes.add("CASE_COLLISION")

        matched_sens = False
        for srx in SENSITIVE_REGEXES:
            if srx.search(fp.name):
                violations.append(f"[SENSITIVE_NAME:{srx.pattern}] {rel_disp}")
                violation_codes.add("SECRET_DETECTED")
                matched_sens = True
                break
        if not matched_sens:
            for prx in SENSITIVE_PATH_REGEXES:
                if prx.search(rel_str):
                    violations.append(f"[SENSITIVE_PATH:{prx.pattern}] {rel_disp}")
                    violation_codes.add("SECRET_DETECTED")
                    break

        size = fp.stat().st_size
        total_bytes += size
        if size > max_single_bytes:
            violations.append(f"[SIZE>95MB:{size}B] {rel_disp}")
            violation_codes.add("SIZE_CEILING_EXCEEDED")
            continue

        # [M-04] Container inspection by magic bytes & suffix.
        with open(fp, "rb") as hfh:
            magic_head = hfh.read(512)

        if magic_head.startswith((SEVENZ_MAGIC, RAR_MAGIC)):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive format: {rel_disp}",
                error_code="UNSUPPORTED_ARCHIVE",
            )

        is_zip_like = magic_head.startswith(ZIP_MAGICS) or (
            ext not in (".txt", ".md", ".csv", ".tsv", ".json", ".yaml", ".yml", ".xml", ".html")
            and zipfile.is_zipfile(fp)
        )
        if is_zip_like and ext != ".zip":
            if ext in OFFICE_ZIP_EXTS:
                for rule_name in _scan_office_zip_readonly(
                    fp,
                    rel_disp,
                    max_zip_entries=max_zip_entries,
                    max_single_bytes=max_single_bytes,
                    max_unzip_total=max_unzip_total,
                    deadline=deadline,
                ):
                    violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
                    violation_codes.add("SECRET_DETECTED")
                continue
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Blocked ZIP container with non-.zip extension: {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )

        # Always run direct content scan first so fake-magic plaintext polyglots (e.g. gzip_fake.txt)
        # report SUSPECTED_SECRET instead of CORRUPT_ZIP.
        file_sha256: Optional[str] = None
        for rule_name in scan_file_for_secrets(fp, deadline=deadline):
            if rule_name == "GITHUB_TOKEN" and exempt_set:
                if file_sha256 is None:
                    file_sha256 = sha256_file(fp)
                if file_sha256 in exempt_set:
                    print(
                        f"::warning::Allowlist exemption applied (exempt_github_token_sha256 exact SHA256 match): {rel_disp}"
                    )
                    continue
            violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
            violation_codes.add("SECRET_DETECTED")

        # Bounded read-only scan of genuine tar / gzip containers without extracting to disk.
        has_tar = _is_tar_suffix(fp.name) or _has_tar_magic(magic_head)
        has_real_gz = magic_head.startswith(GZIP_MAGIC) and (is_gzip_archive(magic_head) or ext == ".gz")
        if has_tar or has_real_gz:
            for rule_name in _scan_tar_or_gzip_readonly(
                fp,
                rel_disp,
                is_tar=has_tar,
                max_zip_entries=max_zip_entries,
                max_single_bytes=max_single_bytes,
                max_unzip_total=max_unzip_total,
                deadline=deadline,
            ):
                violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
                violation_codes.add("SECRET_DETECTED")

    if violations:
        lines = ["Sync blocked by security/size/case guardrails:"]
        lines.extend(f"  - {v}" for v in violations)
        if not show_names:
            lines.append(
                "[INFO] Filenames are redacted on public repositories when debug_listing=false."
            )
        raise GuardrailError("\n".join(lines), error_code=_pick_error_code(violation_codes))

    elapsed = time.monotonic() - phase_start
    result = GuardrailResult(
        staged_count=len(staged_files),
        staged_bytes=total_bytes,
        unzipped_count=unzipped_count,
        skipped_nested_count=skipped_nested_count,
        elapsed_seconds=elapsed,
    )
    print(
        f"[GUARDRAILS PASS] Staged {result.staged_count} file(s), {result.staged_bytes} B, "
        f"unzipped {result.unzipped_count} archive(s), skipped_nested={result.skipped_nested_count}, 0 violations."
    )
    print(f"[TIMING] Extract & scan phase took {result.elapsed_seconds:.1f}s")
    _write_outputs(output_file, result)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract ZIPs and run security guardrails.")
    parser.add_argument("--raw-dir", type=Path, default=None, help="Source directory (default: $RUNNER_TEMP/gdrive_raw)")
    parser.add_argument("--stage-dir", type=Path, default=None, help="Staging directory (default: $RUNNER_TEMP/gdrive_stage)")
    parser.add_argument("--target-root", type=Path, default=None, help="Target repo directory (default: ./$CLEAN_SUBDIR)")
    parser.add_argument("--output-file", type=Path, default=None, help="Output key=value file (default: $GITHUB_OUTPUT)")
    parser.add_argument("--unzip-archives", default=None, help="true|false (default: $UNZIP_ARCHIVES or true)")
    parser.add_argument("--debug-listing", default=None, help="true|false (default: $DEBUG_LISTING or false)")
    parser.add_argument("--skip-nested-zips", default=None, help="true|false (default: $SKIP_NESTED_ZIPS or false)")
    parser.add_argument("--allow-agent-config-files", default=None, help="true|false (default: $ALLOW_AGENT_CONFIG_FILES or false)")
    parser.add_argument("--allow-build-config-files", default=None, help="true|false (default: $ALLOW_BUILD_CONFIG_FILES or false)")
    parser.add_argument("--is-private-repo", default=None, help="true|false (default: $IS_PRIVATE_REPO or false)")
    parser.add_argument("--exempt-gh-sha256", default=None, help="Comma-separated 64-hex SHA256 allowlist")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    raw_env = os.environ.get("RAW_DIR", "").strip()
    stage_env = os.environ.get("STAGE_DIR", "").strip()

    if not runner_temp and (args.raw_dir is None and not raw_env):
        print("::error::RUNNER_TEMP or --raw-dir must be set.")
        return 1

    raw_dir = args.raw_dir if args.raw_dir is not None else (Path(raw_env) if raw_env else Path(runner_temp) / "gdrive_raw")
    output_env = os.environ.get("GITHUB_OUTPUT", "").strip()
    output_file = args.output_file if args.output_file is not None else (Path(output_env) if output_env else None)

    emit_stage_dir = False
    if args.stage_dir is not None:
        stage_dir = args.stage_dir
    elif stage_env:
        stage_dir = Path(stage_env)
    elif output_file is not None and runner_temp:
        stage_dir = Path(tempfile.mkdtemp(prefix="gdrive-stage.", dir=runner_temp))
        os.chmod(stage_dir, 0o700)
        emit_stage_dir = True
    else:
        stage_dir = Path(runner_temp) / "gdrive_stage"

    clean_subdir = os.environ.get("CLEAN_SUBDIR", "").strip()
    repo_root = Path(".").resolve() if (args.target_root is None and clean_subdir) else None
    target_root = args.target_root if args.target_root is not None else (Path(".") / clean_subdir if clean_subdir else Path("."))

    try:
        unzip_archives = parse_bool(
            args.unzip_archives if args.unzip_archives is not None else os.environ.get("UNZIP_ARCHIVES", "true"),
            default=True,
        )
        debug_listing = parse_bool(
            args.debug_listing if args.debug_listing is not None else os.environ.get("DEBUG_LISTING", "false"),
            default=False,
        )
        skip_nested_zips = parse_bool(
            args.skip_nested_zips if args.skip_nested_zips is not None else os.environ.get("SKIP_NESTED_ZIPS", "false"),
            default=False,
        )
        allow_agent_config_files = parse_bool(
            args.allow_agent_config_files
            if args.allow_agent_config_files is not None
            else os.environ.get("ALLOW_AGENT_CONFIG_FILES", "false"),
            default=False,
        )
        allow_build_config_files = parse_bool(
            args.allow_build_config_files
            if args.allow_build_config_files is not None
            else os.environ.get("ALLOW_BUILD_CONFIG_FILES", "false"),
            default=False,
        )
        is_private_repo = parse_bool(
            args.is_private_repo if args.is_private_repo is not None else os.environ.get("IS_PRIVATE_REPO", "false"),
            default=False,
        )
        exempt_raw = (
            args.exempt_gh_sha256
            if args.exempt_gh_sha256 is not None
            else os.environ.get("EXEMPT_GH_SHA256", "")
        )
        exempt_set = {h.strip().lower() for h in exempt_raw.split(",") if h.strip()}

        max_raw_files = int(os.environ.get("MAX_RAW_FILES_OVERRIDE", str(DEFAULT_MAX_RAW_FILES)))
        max_staged_files = int(os.environ.get("MAX_STAGED_FILES_OVERRIDE", str(DEFAULT_MAX_STAGED_FILES)))
        max_zip_entries = int(os.environ.get("MAX_ZIP_ENTRIES_OVERRIDE", str(DEFAULT_MAX_ZIP_ENTRIES)))
        max_raw_bytes = int(os.environ.get("MAX_RAW_BYTES_OVERRIDE", str(DEFAULT_MAX_RAW_BYTES)))
        max_single_bytes = int(os.environ.get("MAX_SINGLE_BYTES_OVERRIDE", str(DEFAULT_MAX_SINGLE_BYTES)))
        max_unzip_total = int(os.environ.get("MAX_UNZIP_TOTAL_OVERRIDE", str(DEFAULT_MAX_UNZIP_TOTAL)))
        scan_timeout_sec = float(os.environ.get("SCAN_TIMEOUT_SEC_OVERRIDE", str(DEFAULT_SCAN_TIMEOUT_SEC)))

        run_guardrails(
            raw_dir=raw_dir,
            stage_dir=stage_dir,
            target_root=target_root,
            repo_root=repo_root,
            unzip_archives=unzip_archives,
            debug_listing=debug_listing,
            skip_nested_zips=skip_nested_zips,
            allow_agent_config_files=allow_agent_config_files,
            allow_build_config_files=allow_build_config_files,
            is_private_repo=is_private_repo,
            exempt_gh_sha256=exempt_set,
            max_raw_files=max_raw_files,
            max_staged_files=max_staged_files,
            max_zip_entries=max_zip_entries,
            max_raw_bytes=max_raw_bytes,
            max_single_bytes=max_single_bytes,
            max_unzip_total=max_unzip_total,
            scan_timeout_sec=scan_timeout_sec,
            output_file=output_file,
        )
        if emit_stage_dir and output_file is not None:
            with open(output_file, "a", encoding="utf-8") as fh:
                fh.write(f"stage_dir={stage_dir}\n")
    except GuardrailError as exc:
        _write_error_code(output_file, exc.error_code)
        lines = str(exc).splitlines()
        print(f"::error::{safe_log_str(lines[0])}")
        for line in lines[1:]:
            print(safe_log_str(line))
        return 1
    except ValueError as exc:
        _write_error_code(output_file, "INVALID_INPUT")
        print(f"::error::Invalid guardrails configuration: {safe_log_str(str(exc))}")
        return 1
    except OSError as exc:
        _write_error_code(output_file, "GUARDRAIL_BLOCKED")
        print(f"::error::Filesystem error during guardrails: {safe_log_str(str(exc))}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
