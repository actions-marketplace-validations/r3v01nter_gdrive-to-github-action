#!/usr/bin/env python3
"""Safe ZIP extraction and security/size/case/secret guardrails for Google Drive sync.

Can be executed standalone (via CLI flags or environment variables) or imported
directly in Python tests via ``run_guardrails(...)``.
"""

from __future__ import annotations

import argparse
import codecs
import hashlib
import os
import re
import shutil
import stat
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Set, Tuple

DEFAULT_MAX_RAW_FILES = 5000
DEFAULT_MAX_RAW_BYTES = 1073741824  # 1 GiB
DEFAULT_MAX_SINGLE_BYTES = 95 * 1024 * 1024  # 95 MiB
DEFAULT_MAX_UNZIP_TOTAL = 500 * 1024 * 1024  # 500 MiB
STREAM_CHUNK = 64 * 1024  # 64 KiB streaming read/write/hash chunk
CHUNK_BYTES = 1024 * 1024  # 1 MiB chunked secret scan window
CHUNK_OVERLAP = 1024  # overlap prevents cross-boundary misses

PROTECTED_DIRS = frozenset({".git", ".github"})

# High-precision credential filename rules (avoids blocking normal docs such as
# .env.example, token_budget.md, or credentials_guide.md).
SENSITIVE_REGEXES: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^\.env$", re.I),
    re.compile(r"^\.env\.(?!(?:example|sample|template)$).+$", re.I),
    re.compile(r"^auth\.json$", re.I),
    re.compile(r"\.pem$", re.I),
    re.compile(r"\.key$", re.I),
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

SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}")),
    ("API_KEY_SK", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    (
        "GCP_SA_JSON",
        re.compile(
            r'"type"\s*:\s*"service_account"[\s\S]{0,600}"private_key"\s*:\s*"-----BEGIN'
        ),
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    (
        "DB_URL_PASSWORD",
        re.compile(
            r"\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)://[^:\s/]+:[^@\s<>{}]{4,}@"
        ),
    ),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    (
        "SLACK_TOKEN",
        re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{20,}|xapp-[0-9]+-[A-Za-z0-9-]{20,})"),
    ),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{20,}")),
    ("SENDGRID_API_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,}")),
)

# Strictly non-text binary container/executable signatures (all contain NUL,
# control bytes, or invalid UTF-8 sequences). Pure-ASCII-prefix formats
# (GIF8, RIFF, OggS, %PDF-, ftyp, MZ, ID3) are validated structurally AND checked
# for real binary payload evidence below so plaintext polyglots are still scanned.
BINARY_MAGICS: Tuple[bytes, ...] = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x7fELF",
    b"\x00asm",
    b"SQLite format 3\x00",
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


def is_pe_executable(head: bytes) -> bool:
    """Return True only when bytes start with MZ and contain a valid PE header."""
    if len(head) < 64 or head[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    return 64 <= e_lfanew and e_lfanew + 4 <= len(head) and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


def is_id3v2_audio(head: bytes) -> bool:
    """Return True only for genuine ID3v2 headers (version 2/3/4, synchsafe size)."""
    return (
        len(head) >= 10
        and head[:3] == b"ID3"
        and head[3] in (2, 3, 4)
        and head[4] == 0
        and all(b < 0x80 for b in head[6:10])
    )


def _has_real_binary_evidence(head: bytes) -> bool:
    """Return True only when sample bytes are non-UTF-8 or exceed 10% NUL bytes.

    Plain printable ASCII/UTF-8 text (or text with a single injected NUL byte)
    returns False so ASCII-prefix polyglots cannot bypass secret scanning.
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


def is_ascii_magic_binary(head: bytes) -> bool:
    """Structurally validate ASCII-prefix formats and require real binary payload bytes."""
    if not _has_real_binary_evidence(head):
        return False
    if len(head) >= 14 and head[:6] in (b"GIF87a", b"GIF89a"):
        return True
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"WEBP", b"AVI ", b"RMID", b"RMP3"):
        return True
    if len(head) >= 28 and head[:4] == b"OggS" and head[4] == 0:
        return True
    if head.startswith(b"%PDF-"):
        return True
    if len(head) >= 12 and head[4:8] == b"ftyp" and int.from_bytes(head[0:4], "big") >= 16:
        return True
    return False


def is_known_binary_header(head: bytes) -> bool:
    if head.startswith(BINARY_MAGICS):
        return True
    if is_pe_executable(head):
        return True
    if is_id3v2_audio(head):
        return True
    if is_ascii_magic_binary(head):
        return True
    return False


def detect_text_encoding(head: bytes) -> Optional[str]:
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if len(head) >= 4 and len(head) % 2 == 0:
        even_zero = sum(1 for i in range(0, len(head), 2) if head[i] == 0)
        odd_zero = sum(1 for i in range(1, len(head), 2) if head[i] == 0)
        half = len(head) / 2
        if odd_zero > half * 0.6 and even_zero < half * 0.1:
            return "utf-16-le"
        if even_zero > half * 0.6 and odd_zero < half * 0.1:
            return "utf-16-be"
    # Skip only genuine binary headers or >10% NUL ratio (blocks single-\x00 polyglot bypass)
    if is_known_binary_header(head):
        return None
    if head and (head.count(0) / len(head)) > 0.10:
        return None
    return "utf-8"


def scan_file_for_secrets(fp: Path) -> List[str]:
    """Scan a file in overlapping 1 MiB chunks and return matched rule names only."""
    hits: List[str] = []
    with open(fp, "rb") as fh:
        head = fh.read(8192)
        enc = detect_text_encoding(head)
        if enc is None:
            return hits
        fh.seek(0)
        decoder = codecs.getincrementaldecoder(enc)(errors="ignore")
        tail = ""
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                text = tail + decoder.decode(b"", final=True)
            else:
                text = tail + decoder.decode(chunk, final=False)
            for rule_name, rx in SECRET_RULES:
                if rule_name not in hits and rx.search(text):
                    hits.append(rule_name)
            if not chunk:
                break
            tail = text[-CHUNK_OVERLAP:]
    return hits


def _has_protected_part(parts: Iterable[str]) -> bool:
    return any(part.lower() in PROTECTED_DIRS for part in parts)


def _ensure_parent_dirs(target: Path, stage_root: Path, rel_posix: str) -> None:
    """Create parent dirs while blocking file-vs-directory collisions."""
    cur = target.parent
    to_check: List[Path] = []
    while cur != stage_root and stage_root in cur.parents:
        to_check.append(cur)
        cur = cur.parent
    for anc in reversed(to_check):
        if anc.exists() and not anc.is_dir():
            raise GuardrailError(
                f"[PATH_COLLISION] {rel_posix} conflicts with existing file at parent path {anc.relative_to(stage_root).as_posix()}"
            )
    target.parent.mkdir(parents=True, exist_ok=True)


def _register_staged_path(
    rel_posix: str,
    source_label: str,
    staged_exact: dict[str, str],
    staged_lower: dict[str, Tuple[str, str]],
    target: Path,
) -> None:
    """Block exact duplicate overwrites (loose vs ZIP, ZIP vs ZIP) and case collisions."""
    if rel_posix in staged_exact:
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_posix} from {source_label} would overwrite existing staged file from {staged_exact[rel_posix]}"
        )
    rel_key = rel_posix.lower()
    if rel_key in staged_lower and staged_lower[rel_key][0] != rel_posix:
        prev_path, prev_src = staged_lower[rel_key]
        raise GuardrailError(
            f"[CASE_COLLISION] {rel_posix} ({source_label}) conflicts with {prev_path} ({prev_src})"
        )
    if target.exists():
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_posix} from {source_label} conflicts with an existing destination entry"
        )
    staged_exact[rel_posix] = source_label
    staged_lower[rel_key] = (rel_posix, source_label)


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    stage_root: Path,
    staged_exact: dict[str, str],
    staged_lower: dict[str, Tuple[str, str]],
    *,
    max_single_bytes: int,
    max_unzip_total: int,
    skip_nested_zips: bool,
    extracted_total: int,
) -> Tuple[int, int]:
    """Safely extract a ZIP archive with streaming byte limits and collision checks."""
    dest_resolved = dest_dir.resolve()
    stage_resolved = stage_root.resolve()
    skipped_nested = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                decoded_name = decode_zip_name(info)
                if "\x00" in decoded_name:
                    raise GuardrailError(
                        f"Blocked unsafe zip entry containing NUL byte: {zip_path.name}"
                    )
                if decoded_name.startswith("/") or re.match(r"^[A-Za-z]:", decoded_name):
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_path.name} -> {decoded_name}"
                    )
                member_path = PurePosixPath(decoded_name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_path.name} -> {decoded_name}"
                    )
                if not member_path.parts or member_path == PurePosixPath("."):
                    raise GuardrailError(
                        f"Blocked empty/invalid zip member path in {zip_path.name}"
                    )
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise GuardrailError(
                        f"Blocked symlink entry inside zip: {zip_path.name} -> {decoded_name}"
                    )
                if _has_protected_part(member_path.parts):
                    raise GuardrailError(
                        f"Blocked protected directory inside zip: {zip_path.name} -> {decoded_name}"
                    )
                if info.flag_bits & 0x1:
                    raise GuardrailError(
                        f"Blocked encrypted/password-protected zip archive: {zip_path.name} -> {decoded_name}"
                    )
                if member_path.suffix.lower() == ".zip":
                    if skip_nested_zips:
                        skipped_nested += 1
                        print(
                            f"::warning::Skipped nested zip archive inside {zip_path.name} (skip_nested_zips=true)."
                        )
                        continue
                    raise GuardrailError(
                        f"Blocked nested zip archive inside zip: {zip_path.name} -> {decoded_name}"
                    )
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized file inside zip (>limit): {decoded_name} ({info.file_size} B)"
                    )

                target = (dest_dir / Path(*member_path.parts)).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    raise GuardrailError(f"Blocked zip target escape: {decoded_name}")
                # Compute logical path before touching disk so case-insensitive filesystems
                # still report [CASE_COLLISION] instead of resolving to the prior entry's casing.
                dest_rel = dest_resolved.relative_to(stage_resolved)
                rel_posix = (
                    member_path.as_posix()
                    if dest_rel == Path(".")
                    else (PurePosixPath(dest_rel.as_posix()) / member_path).as_posix()
                )
                _ensure_parent_dirs(target, stage_resolved, rel_posix)
                _register_staged_path(
                    rel_posix,
                    f"zip:{zip_path.name}:{decoded_name}",
                    staged_exact,
                    staged_lower,
                    target,
                )

                written = 0
                try:
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        while True:
                            buf = src.read(STREAM_CHUNK)
                            if not buf:
                                break
                            written += len(buf)
                            extracted_total += len(buf)
                            if written > max_single_bytes:
                                raise GuardrailError(
                                    f"Blocked oversized streamed zip entry: {decoded_name}"
                                )
                            if extracted_total > max_unzip_total:
                                raise GuardrailError(
                                    "Blocked zip extraction: total uncompressed bytes exceeded ceiling."
                                )
                            dst.write(buf)
                except GuardrailError:
                    if target.exists():
                        target.unlink()
                    raise
                except RuntimeError as exc:
                    if target.exists():
                        target.unlink()
                    err_lower = str(exc).lower()
                    if "encrypted" in err_lower or "password" in err_lower:
                        raise GuardrailError(
                            f"Blocked encrypted/password-protected zip archive: {zip_path.name} -> {decoded_name}"
                        ) from exc
                    raise
                except Exception:
                    if target.exists():
                        target.unlink()
                    raise
    except zipfile.BadZipFile as exc:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive: {zip_path.name}"
        ) from exc

    return extracted_total, skipped_nested


def _write_outputs(output_path: Optional[Path], result: GuardrailResult) -> None:
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write(f"staged_count={result.staged_count}\n")
        fh.write(f"staged_bytes={result.staged_bytes}\n")
        fh.write(f"unzipped_count={result.unzipped_count}\n")
        fh.write(f"skipped_nested_count={result.skipped_nested_count}\n")


def run_guardrails(
    raw_dir: Path,
    stage_dir: Path,
    target_root: Path,
    *,
    unzip_archives: bool = True,
    debug_listing: bool = False,
    skip_nested_zips: bool = False,
    exempt_gh_sha256: Optional[Set[str]] = None,
    max_raw_files: int = DEFAULT_MAX_RAW_FILES,
    max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES,
    max_single_bytes: int = DEFAULT_MAX_SINGLE_BYTES,
    max_unzip_total: int = DEFAULT_MAX_UNZIP_TOTAL,
    output_file: Optional[Path] = None,
) -> GuardrailResult:
    """Validate downloaded files, safely stage/extract them, and enforce guardrails."""
    phase_start = time.monotonic()
    exempt_set = {h.strip().lower() for h in (exempt_gh_sha256 or set()) if h.strip()}

    if not raw_dir.exists():
        raise GuardrailError(f"Raw download directory does not exist: {raw_dir}")

    # Post-download actual-size guard closes export_google_docs=true Drive API size=-1/0 blind spot
    raw_files: List[Path] = []
    for p in sorted(raw_dir.rglob("*")):
        if p.is_symlink():
            raise GuardrailError(f"Blocked symlink in source directory: {p.relative_to(raw_dir)}")
        if p.is_file():
            raw_files.append(p)

    actual_raw_bytes = sum(p.stat().st_size for p in raw_files)
    print(f"[INFO] Post-download actual count={len(raw_files)}, bytes={actual_raw_bytes}")
    if len(raw_files) > max_raw_files:
        raise GuardrailError(
            f"Downloaded file count ({len(raw_files)}) exceeds MAX_RAW_FILES ({max_raw_files}). Archive old files first."
        )
    if actual_raw_bytes > max_raw_bytes:
        raise GuardrailError(
            f"Downloaded total size ({actual_raw_bytes} B) exceeds MAX_RAW_BYTES ({max_raw_bytes} B). Archive old files first."
        )

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    stage_resolved = stage_dir.resolve()

    loose_files: List[Path] = []
    zip_files: List[Path] = []
    for src in raw_files:
        rel = src.relative_to(raw_dir)
        if _has_protected_part(rel.parts):
            raise GuardrailError(f"Blocked protected path in source folder: {rel.as_posix()}")
        if unzip_archives and src.suffix.lower() == ".zip":
            zip_files.append(src)
        else:
            loose_files.append(src)

    staged_exact: dict[str, str] = {}
    staged_lower: dict[str, Tuple[str, str]] = {}

    # Stage loose files first, then extract ZIP archives so collisions are always deterministic and rejected.
    for src in loose_files:
        rel = src.relative_to(raw_dir)
        rel_posix = rel.as_posix()
        dst = (stage_resolved / rel).resolve()
        if stage_resolved not in dst.parents:
            raise GuardrailError(f"Blocked source path escape: {rel_posix}")
        _ensure_parent_dirs(dst, stage_resolved, rel_posix)
        _register_staged_path(rel_posix, f"file:{rel_posix}", staged_exact, staged_lower, dst)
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
            print(f"[UNZIP] Extracting {rel.as_posix()} (skipping original .zip)")
        extracted_total, skipped = safe_extract_zip(
            src,
            stage_resolved / rel.parent,
            stage_resolved,
            staged_exact,
            staged_lower,
            max_single_bytes=max_single_bytes,
            max_unzip_total=max_unzip_total,
            skip_nested_zips=skip_nested_zips,
            extracted_total=extracted_total,
        )
        skipped_nested_count += skipped

    if unzipped_count >= 5 or raw_zip_bytes > 50 * 1024 * 1024:
        print(
            f"::warning::Source contains {unzipped_count} .zip archive(s) ({raw_zip_bytes} B). Archive old ZIPs or pass max_age to keep Actions fast."
        )

    violations: List[str] = []
    staged_files = [p for p in sorted(stage_resolved.rglob("*")) if p.is_file()]
    if not unzip_archives:
        unscanned_zips = sum(1 for p in staged_files if p.suffix.lower() == ".zip")
        if unscanned_zips > 0:
            print(
                f"::warning::unzip_archives=false — {unscanned_zips} .zip archive(s) were staged without scanning their internal contents."
            )
    total_bytes = 0
    seen_lower: dict[str, str] = {}

    existing_lower: dict[str, str] = {}
    if target_root.exists():
        target_root_resolved = target_root.resolve()
        for dirpath, dirnames, filenames in os.walk(target_root_resolved):
            dir_p = Path(dirpath)
            dirnames[:] = [
                d for d in dirnames if d != ".git" and not (dir_p / d).is_symlink()
            ]
            for fname in filenames:
                ep = dir_p / fname
                if ep.is_file():
                    erel = ep.relative_to(target_root_resolved).as_posix()
                    existing_lower[erel.lower()] = erel

    for fp in staged_files:
        rel_path = fp.relative_to(stage_resolved)
        rel_str = rel_path.as_posix()
        rel_key = rel_str.lower()

        if _has_protected_part(rel_path.parts):
            violations.append(f"[PROTECTED_DIR] {rel_str}")

        if rel_key in seen_lower and seen_lower[rel_key] != rel_str:
            violations.append(f"[CASE_COLLISION] {rel_str} conflicts with {seen_lower[rel_key]}")
        seen_lower[rel_key] = rel_str

        if rel_key in existing_lower and existing_lower[rel_key] != rel_str:
            violations.append(
                f"[CASE_COLLISION_WITH_REPO] {rel_str} conflicts with existing {existing_lower[rel_key]}"
            )

        for srx in SENSITIVE_REGEXES:
            if srx.search(fp.name):
                violations.append(f"[SENSITIVE_NAME:{srx.pattern}] {rel_str}")
                break

        size = fp.stat().st_size
        total_bytes += size
        if size > max_single_bytes:
            violations.append(f"[SIZE>95MB:{size}B] {rel_str}")
        else:
            file_sha256: Optional[str] = None
            for rule_name in scan_file_for_secrets(fp):
                if rule_name == "GITHUB_TOKEN" and exempt_set:
                    if file_sha256 is None:
                        file_sha256 = sha256_file(fp)
                    if file_sha256 in exempt_set:
                        print(
                            f"[INFO] Skipped caller-allowlisted synthetic GITHUB_TOKEN fixture (exact SHA256 match): {rel_str}"
                        )
                        continue
                violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_str}")

    if violations:
        lines = ["Sync blocked by security/size/case guardrails:"]
        lines.extend(f"  - {v}" for v in violations)
        raise GuardrailError("\n".join(lines))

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
    parser.add_argument("--exempt-gh-sha256", default=None, help="Comma-separated 64-hex SHA256 allowlist")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    runner_temp = os.environ.get("RUNNER_TEMP", "")

    raw_dir = args.raw_dir if args.raw_dir is not None else Path(runner_temp) / "gdrive_raw"
    stage_dir = args.stage_dir if args.stage_dir is not None else Path(runner_temp) / "gdrive_stage"
    if not runner_temp and (args.raw_dir is None or args.stage_dir is None):
        print("::error::RUNNER_TEMP must be set when --raw-dir/--stage-dir are omitted.")
        return 1

    clean_subdir = os.environ.get("CLEAN_SUBDIR", "").strip()
    target_root = args.target_root if args.target_root is not None else (Path(".") / clean_subdir if clean_subdir else Path("."))

    output_env = os.environ.get("GITHUB_OUTPUT", "").strip()
    output_file = args.output_file if args.output_file is not None else (Path(output_env) if output_env else None)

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
    exempt_raw = (
        args.exempt_gh_sha256
        if args.exempt_gh_sha256 is not None
        else os.environ.get("EXEMPT_GH_SHA256", "")
    )
    exempt_set = {h.strip().lower() for h in exempt_raw.split(",") if h.strip()}

    max_raw_files = int(os.environ.get("MAX_RAW_FILES_OVERRIDE", str(DEFAULT_MAX_RAW_FILES)))
    max_raw_bytes = int(os.environ.get("MAX_RAW_BYTES_OVERRIDE", str(DEFAULT_MAX_RAW_BYTES)))
    max_single_bytes = int(os.environ.get("MAX_SINGLE_BYTES_OVERRIDE", str(DEFAULT_MAX_SINGLE_BYTES)))
    max_unzip_total = int(os.environ.get("MAX_UNZIP_TOTAL_OVERRIDE", str(DEFAULT_MAX_UNZIP_TOTAL)))

    try:
        run_guardrails(
            raw_dir=raw_dir,
            stage_dir=stage_dir,
            target_root=target_root,
            unzip_archives=unzip_archives,
            debug_listing=debug_listing,
            skip_nested_zips=skip_nested_zips,
            exempt_gh_sha256=exempt_set,
            max_raw_files=max_raw_files,
            max_raw_bytes=max_raw_bytes,
            max_single_bytes=max_single_bytes,
            max_unzip_total=max_unzip_total,
            output_file=output_file,
        )
    except GuardrailError as exc:
        lines = str(exc).splitlines()
        print(f"::error::{lines[0]}")
        for line in lines[1:]:
            print(line)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
