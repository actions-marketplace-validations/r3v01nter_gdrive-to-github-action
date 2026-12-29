"""Streaming secret scanning for text, wide encodings, and binary printable runs."""

from __future__ import annotations

import base64
import codecs
import json
import math
import re
import time
from pathlib import Path
from typing import IO, List, Optional, Tuple

from .constants import (
    ASCII_PRINTABLE_RUN_RE,
    BIN_CHUNK_OVERLAP,
    BINARY_SECRET_RULES,
    CHUNK_BYTES,
    CHUNK_OVERLAP,
    GENERIC_ASSIGNMENT_RE,
    PLACEHOLDER_SUBSTRINGS,
    SCAN_LITERAL_ANCHORS,
    SECRET_RULES,
    UTF16BE_PRINTABLE_RUN_RE,
    UTF16LE_PRINTABLE_RUN_RE,
    UTF32BE_PRINTABLE_RUN_RE,
    UTF32LE_PRINTABLE_RUN_RE,
    GuardrailError,
)
from .encoding import detect_text_encoding, normalize_for_scan, strip_zero_width_bytes


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_valid_jwt_candidate(token: str) -> bool:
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


def is_high_signal_secret_value(val: str) -> bool:
    if "<" in val or ">" in val or val.startswith("${") or val.startswith("{{"):
        return False
    low = val.lower()
    if any(p in low for p in PLACEHOLDER_SUBSTRINGS):
        return False
    if shannon_entropy(val) >= 3.5:
        return True
    classes = sum([
        any(c.islower() for c in val),
        any(c.isupper() for c in val),
        any(c.isdigit() for c in val),
        any(not c.isalnum() for c in val),
    ])
    return classes >= 3


def check_deadline(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise GuardrailError(
            "Secret scan timed out before completing (fail-closed).",
            error_code="SCAN_TIMEOUT",
        )


def scan_text_for_hits(
    text: str,
    hits: List[str],
    *,
    rules: Tuple[Tuple[str, re.Pattern[str]], ...] = SECRET_RULES,
    deadline: Optional[float] = None,
) -> None:
    if not text:
        return
    check_deadline(deadline)
    normalized = normalize_for_scan(text)
    low = normalized.lower()
    if not any(anchor.lower() in low for anchor in SCAN_LITERAL_ANCHORS):
        return
    for rule_name, rx in rules:
        if rule_name in hits:
            continue
        if rule_name == "JWT":
            for m in rx.finditer(normalized):
                if is_valid_jwt_candidate(m.group(0)):
                    hits.append(rule_name)
                    break
        elif rx.search(normalized):
            hits.append(rule_name)
    if "GENERIC_SECRET_ASSIGNMENT" not in hits:
        for m in GENERIC_ASSIGNMENT_RE.finditer(normalized):
            if is_high_signal_secret_value(m.group(1)):
                hits.append("GENERIC_SECRET_ASSIGNMENT")
                break


def scan_binary_runs(
    raw_buf: bytes,
    hits: List[str],
    *,
    include_ascii: bool,
    deadline: Optional[float] = None,
) -> None:
    """Strip zero-width byte sequences, then extract ASCII/UTF-16/UTF-32 printable runs."""
    check_deadline(deadline)
    cleaned_buf = strip_zero_width_bytes(raw_buf)
    if include_ascii:
        ascii_runs = [m.group(0).decode("ascii") for m in ASCII_PRINTABLE_RUN_RE.finditer(cleaned_buf)]
        if ascii_runs:
            scan_text_for_hits("\n".join(ascii_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)
    if b"\x00" in cleaned_buf:
        for pat, dec in (
            (UTF16LE_PRINTABLE_RUN_RE, "utf-16-le"),
            (UTF16BE_PRINTABLE_RUN_RE, "utf-16-be"),
            (UTF32LE_PRINTABLE_RUN_RE, "utf-32-le"),
            (UTF32BE_PRINTABLE_RUN_RE, "utf-32-be"),
        ):
            runs = [m.group(0).decode(dec) for m in pat.finditer(cleaned_buf)]
            if runs:
                scan_text_for_hits("\n".join(runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)


def scan_bytes_streaming(
    fh: IO[bytes],
    hits: List[str],
    *,
    max_bytes: int,
    total_budget_used: int,
    max_total_bytes: int,
    deadline: Optional[float],
    label: str,
) -> int:
    raw_tail = b""
    read_file_bytes = 0
    while True:
        check_deadline(deadline)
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
        scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
        try:
            scan_text_for_hits(buf.decode("utf-8", errors="ignore"), hits, deadline=deadline)
        except Exception:
            pass
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
    return total_budget_used


def scan_fileobj_for_secrets(fh: IO[bytes], hits: List[str], *, deadline: Optional[float] = None) -> List[str]:
    """Scan a seekable binary stream using overlapping 1 MiB chunks."""
    fh.seek(0)
    head = fh.read(8192)
    enc = detect_text_encoding(head)
    fh.seek(0)
    if enc is None:
        raw_tail = b""
        while True:
            check_deadline(deadline)
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            buf = raw_tail + chunk
            scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
            raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
        return hits

    decoder = codecs.getincrementaldecoder(enc)(errors="ignore")
    tail = ""
    raw_tail = b""
    is_wide = enc.startswith(("utf-16", "utf-32"))
    while True:
        check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            text = tail + decoder.decode(b"", final=True)
            scan_text_for_hits(text, hits, deadline=deadline)
            break
        text = tail + decoder.decode(chunk, final=False)
        scan_text_for_hits(text, hits, deadline=deadline)
        buf = raw_tail + chunk
        if is_wide:
            scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
        elif b"\x00" in buf:
            scan_binary_runs(buf, hits, include_ascii=False, deadline=deadline)
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
        tail = text[-CHUNK_OVERLAP:]
    return hits


def scan_file_for_secrets(fp: Path, *, deadline: Optional[float] = None) -> List[str]:
    """Scan a file in overlapping 1 MiB chunks and return matched rule names only."""
    hits: List[str] = []
    with open(fp, "rb") as fh:
        scan_fileobj_for_secrets(fh, hits, deadline=deadline)
    return hits
