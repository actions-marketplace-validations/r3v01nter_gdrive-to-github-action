"""Archive sniffing, EOCD/ZIP64 preflight, bounded recursive container scans, and safe ZIP extraction."""

from __future__ import annotations

import bisect
import gzip
import io
import lzma
import os
import re
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Callable, List, Optional, Tuple

from .constants import (
    BIN_CHUNK_OVERLAP,
    CHUNK_BYTES,
    DEFAULT_MAX_ZIP_ENTRIES,
    GZIP_MAGIC,
    MAGIC_CHUNK_OVERLAP,
    MAX_CONTAINER_DEPTH,
    MAX_EMBEDDED_GZ_PROBES,
    OFFICE_ZIP_EXTS,
    RAR_MAGICS,
    SENSITIVE_PATH_REGEXES,
    SENSITIVE_REGEXES,
    SEVENZ_MAGIC,
    STREAM_CHUNK,
    TAR_SUFFIXES,
    ZIP_MAGICS,
    GuardrailError,
)
from .encoding import (
    collision_key,
    decode_zip_name,
    format_display_path,
    is_gzip_archive,
)
from .paths import (
    ensure_parent_dirs,
    find_windows_unsafe_reason,
    has_permanent_protected_part,
    is_agent_config_path,
    is_build_config_path,
    register_staged_path,
)
from .secrets import check_deadline, scan_binary_runs, scan_fileobj_for_secrets, scan_text_for_hits


@dataclass
class ScanBudget:
    """Shared mutable budget across nested read-only container scans."""

    max_bytes: int
    max_entries: int
    deadline: Optional[float] = None
    bytes_used: int = 0
    entries_used: int = 0

    def consume_entry(self, label: str) -> None:
        self.entries_used += 1
        if self.entries_used > self.max_entries:
            raise GuardrailError(
                f"Blocked container ({label}): total entry count exceeded MAX_ZIP_ENTRIES ({self.max_entries}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )

    def consume_bytes(self, n: int, label: str) -> None:
        self.bytes_used += n
        if self.bytes_used > self.max_bytes:
            raise GuardrailError(
                f"Blocked container scan ({label}): total uncompressed bytes exceeded ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )


def contains_unsupported_archive_magic(buf: bytes) -> bool:
    return SEVENZ_MAGIC in buf or any(m in buf for m in RAR_MAGICS)


def _fileobj_has_unsupported_archive(fh: IO[bytes], *, deadline: Optional[float] = None) -> bool:
    fh.seek(0)
    tail = b""
    while True:
        check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            break
        buf = tail + chunk
        if contains_unsupported_archive_magic(buf):
            return True
        tail = buf[-MAGIC_CHUNK_OVERLAP:] if len(buf) > MAGIC_CHUNK_OVERLAP else buf
    return False


def has_embedded_unsupported_archive(fp: Path, *, deadline: Optional[float] = None) -> bool:
    """Stream-search the entire file (with 16B overlap) for 7z/RAR signatures at any offset."""
    with open(fp, "rb") as fh:
        return _fileobj_has_unsupported_archive(fh, deadline=deadline)


def has_tar_magic(head: bytes) -> bool:
    return len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar ")


def is_tar_suffix(name: str) -> bool:
    return name.lower().endswith(TAR_SUFFIXES)


def _stream_size(fh: IO[bytes]) -> int:
    pos = fh.tell()
    fh.seek(0, os.SEEK_END)
    size = fh.tell()
    fh.seek(pos)
    return size


_VALID_ZIP_METHODS = frozenset({0, 8, 9, 12, 14, 99})
_ZIP_SNIFF_OVERLAP = 64


def _read_at(fh: IO[bytes], offset: int, length: int) -> bytes:
    if offset < 0 or length <= 0:
        return b""
    fh.seek(offset)
    return fh.read(length)


def _is_plausible_local_header(hdr: bytes) -> bool:
    if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
        return False
    ver_needed = struct.unpack_from("<H", hdr, 4)[0]
    comp_method = struct.unpack_from("<H", hdr, 8)[0]
    fname_len = struct.unpack_from("<H", hdr, 26)[0]
    return ver_needed <= 63 and comp_method in _VALID_ZIP_METHODS and 0 < fname_len < 4096


def _is_plausible_cd_header(hdr: bytes) -> bool:
    if len(hdr) < 46 or hdr[:4] != b"PK\x01\x02":
        return False
    ver_needed = struct.unpack_from("<H", hdr, 6)[0]
    comp_method = struct.unpack_from("<H", hdr, 10)[0]
    fname_len = struct.unpack_from("<H", hdr, 28)[0]
    return ver_needed <= 63 and comp_method in _VALID_ZIP_METHODS and 0 < fname_len < 4096


def _stream_contains_any(fh: IO[bytes], end_offset: int, needles: Tuple[bytes, ...], *, deadline: Optional[float] = None) -> bool:
    if end_offset <= 0:
        return False
    fh.seek(0)
    remaining = end_offset
    tail = b""
    while remaining > 0:
        check_deadline(deadline)
        to_read = min(CHUNK_BYTES, remaining)
        chunk = fh.read(to_read)
        if not chunk:
            break
        remaining -= len(chunk)
        buf = tail + chunk
        for nd in needles:
            if nd in buf:
                return True
        tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
    return False


def _parse_extra_tlv(extra: bytes, zip_disp: str) -> List[Tuple[int, bytes]]:
    """Strictly parse ZIP Extra Field TLV records per PKWARE APPNOTE 4.5."""
    records: List[Tuple[int, bytes]] = []
    idx = 0
    end = len(extra)
    while idx < end:
        if idx + 4 > end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): truncated extra field TLV header.",
                error_code="CORRUPT_ZIP",
            )
        hdr_id, data_size = struct.unpack_from("<HH", extra, idx)
        idx += 4
        if idx + data_size > end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): extra field TLV payload overflows bounds.",
                error_code="CORRUPT_ZIP",
            )
        records.append((hdr_id, extra[idx : idx + data_size]))
        idx += data_size
    return records


def _parse_zip64_extra(
    extra: bytes,
    uncomp_size32: int,
    comp_size32: int,
    local_off32: Optional[int] = None,
) -> Tuple[Optional[int], Optional[int], Optional[int], bool]:
    """Parse ZIP64 extra field 0x0001 per PKWARE APPNOTE 4.5.3.

    Returns ``(uncomp_size, comp_size, local_off, found_zip64_or_err)``.
    Malformed/truncated extra fields return ``(None, None, None, True)``.
    """
    idx = 0
    end = len(extra)
    while idx + 4 <= end:
        hdr_id, data_size = struct.unpack_from("<HH", extra, idx)
        idx += 4
        if idx + data_size > end:
            return None, None, None, True
        if hdr_id == 0x0001:
            sub = idx
            sub_end = idx + data_size
            uncomp_val: Optional[int] = uncomp_size32
            comp_val: Optional[int] = comp_size32
            off_val: Optional[int] = local_off32
            if uncomp_size32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                uncomp_val = struct.unpack_from("<Q", extra, sub)[0]
                sub += 8
            if comp_size32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                comp_val = struct.unpack_from("<Q", extra, sub)[0]
                sub += 8
            if local_off32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                off_val = struct.unpack_from("<Q", extra, sub)[0]
            return uncomp_val, comp_val, off_val, True
        idx += data_size
    return uncomp_size32, comp_size32, local_off32, False


def is_zip_like_fileobj(fh: IO[bytes], *, deadline: Optional[float] = None) -> bool:
    """Detect ZIP structure across the entire file (header magic, is_zipfile, EOCD/CD, or header pair)."""
    try:
        fh.seek(0)
        if fh.read(4).startswith(ZIP_MAGICS):
            return True
        try:
            fh.seek(0)
            if zipfile.is_zipfile(fh):
                return True
        except Exception:
            pass

        size = _stream_size(fh)
        if size < 22:
            return False

        has_local = False
        has_cd = False
        next_pos = 0
        tail = b""
        while next_pos < size:
            check_deadline(deadline)
            fh.seek(next_pos)
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            buf_base = next_pos - len(tail)
            buf = tail + chunk
            next_pos += len(chunk)

            # Check every EOCD candidate at any offset (handles >64 KiB trailing padding).
            s_idx = 0
            while True:
                pos = buf.find(b"PK\x05\x06", s_idx)
                if pos == -1:
                    break
                eocd_abs = buf_base + pos
                if eocd_abs + 22 <= size:
                    if eocd_abs >= 20 and _read_at(fh, eocd_abs - 20, 4) == b"PK\x06\x07":
                        return True
                    rec = _read_at(fh, eocd_abs, 22)
                    if len(rec) == 22:
                        total_entries, cd_size, cd_offset = struct.unpack_from("<HII", rec, 10)
                        if total_entries > 0 and cd_size >= 46:
                            for cd_pos in (eocd_abs - cd_size, cd_offset):
                                if 0 <= cd_pos <= eocd_abs - 46:
                                    cd_hdr = _read_at(fh, cd_pos, 46)
                                    if len(cd_hdr) == 46 and cd_hdr[:4] == b"PK\x01\x02":
                                        fn, ex, cm = struct.unpack_from("<HHH", cd_hdr, 28)
                                        if 46 + fn + ex + cm <= cd_size:
                                            return True
                s_idx = pos + 1

            # Also detect corrupted/EOCD-less ZIPs containing both plausible local and CD headers.
            if not has_local:
                l_idx = 0
                while True:
                    pos = buf.find(b"PK\x03\x04", l_idx)
                    if pos == -1:
                        break
                    hdr = _read_at(fh, buf_base + pos, 30)
                    if _is_plausible_local_header(hdr):
                        has_local = True
                        break
                    l_idx = pos + 1

            if not has_cd:
                c_idx = 0
                while True:
                    pos = buf.find(b"PK\x01\x02", c_idx)
                    if pos == -1:
                        break
                    hdr = _read_at(fh, buf_base + pos, 46)
                    if _is_plausible_cd_header(hdr):
                        has_cd = True
                        break
                    c_idx = pos + 1

            if has_local and has_cd:
                return True

            tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
        return False
    finally:
        fh.seek(0)


def is_zip_like_file(fp: Path, *, deadline: Optional[float] = None) -> bool:
    with open(fp, "rb") as fh:
        return is_zip_like_fileobj(fh, deadline=deadline)


def _check_metadata_budget(
    byte_len: int,
    zip_disp: str,
    *,
    max_single_bytes: Optional[int],
    budget: Optional[ScanBudget],
) -> None:
    if byte_len <= 0:
        return
    if max_single_bytes is not None and byte_len > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({zip_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if budget is not None and budget.bytes_used + byte_len > budget.max_bytes:
        raise GuardrailError(
            f"Blocked container scan ({zip_disp}): total uncompressed bytes exceeded ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )


def _spool_file_range(
    fh: IO[bytes],
    start: int,
    length: int,
    rel_disp: str,
    *,
    max_single_bytes: int,
    deadline: Optional[float] = None,
) -> tempfile.SpooledTemporaryFile[bytes]:
    """Copy [start, start + length) in STREAM_CHUNK pieces into a 1 MiB-spooled temp file."""
    if length > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    try:
        remaining = length
        offset = start
        while remaining > 0:
            check_deadline(deadline)
            to_read = min(STREAM_CHUNK, remaining)
            fh.seek(offset)
            buf = fh.read(to_read)
            if not buf:
                break
            offset += len(buf)
            remaining -= len(buf)
            spool.write(buf)
        spool.seek(0)
        return spool
    except Exception:
        spool.close()
        raise


def _try_parse_stream_tlvs(
    fh: IO[bytes],
    start: int,
    length: int,
    *,
    max_entries: int,
    deadline: Optional[float] = None,
) -> Optional[List[Tuple[int, int]]]:
    """Zero-copy probe for APPNOTE 4.4.14 (<HI) or standard (<HH) TLV records filling length exactly."""
    if length <= 0:
        return None
    end = start + length
    for fmt, hdr_size in (("<HI", 6), ("<HH", 4)):
        pos = start
        count = 0
        out: List[Tuple[int, int]] = []
        valid = True
        while pos < end:
            check_deadline(deadline)
            count += 1
            if count > max_entries or pos + hdr_size > end:
                valid = False
                break
            hdr = _read_at(fh, pos, hdr_size)
            if len(hdr) != hdr_size:
                valid = False
                break
            _hdr_id, pay_len = struct.unpack_from(fmt, hdr, 0)
            pay_start = pos + hdr_size
            if pay_start + pay_len > end:
                valid = False
                break
            out.append((pay_start, pay_len))
            pos = pay_start + pay_len
        if valid and pos == end and out:
            return out
    return None


def _range_contains_any(
    fh: IO[bytes],
    start: int,
    length: int,
    needles: Tuple[bytes, ...],
    *,
    deadline: Optional[float] = None,
) -> bool:
    remaining = length
    offset = start
    tail = b""
    while remaining > 0:
        check_deadline(deadline)
        to_read = min(CHUNK_BYTES, remaining)
        fh.seek(offset)
        chunk = fh.read(to_read)
        if not chunk:
            break
        offset += len(chunk)
        remaining -= len(chunk)
        buf = tail + chunk
        for nd in needles:
            if nd in buf:
                return True
        tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
    return False


def _merge_hits(target: List[str], incoming: List[str]) -> None:
    for item in incoming:
        if item not in target:
            target.append(item)


def _scan_embedded_container_range(
    fh: IO[bytes],
    range_start: int,
    range_len: int,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> bool:
    """Spool [range_start, range_start + range_len) and recursively scan if it is a ZIP/GZIP/TAR container."""
    if range_len < 12:
        return False
    spool = _spool_file_range(
        fh,
        range_start,
        range_len,
        rel_disp,
        max_single_bytes=max_single_bytes,
        deadline=budget.deadline,
    )
    try:
        head = spool.read(512)
        spool.seek(0)
        if is_zip_like_fileobj(spool, deadline=budget.deadline):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_office_zip_fileobj(
                    spool,
                    rel_disp,
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        if head.startswith(GZIP_MAGIC) and is_gzip_archive(head):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_tar_or_gzip_fileobj(
                    spool,
                    rel_disp,
                    is_tar=False,
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        if has_tar_magic(head):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_tar_or_gzip_fileobj(
                    spool,
                    rel_disp,
                    is_tar=True,
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        return False
    finally:
        spool.close()


def _probe_embedded_gzip_range(
    fh: IO[bytes],
    gz_abs: int,
    range_end: int,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> bool:
    """Stream-decompress a single RFC 1952 gzip member from gz_abs using zlib, ignoring trailing bytes."""
    gz_len = range_end - gz_abs
    if gz_len < 18:
        return False

    out_spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    written = 0

    def _emit_piece(piece: bytes) -> None:
        nonlocal written
        if not piece:
            return
        written += len(piece)
        if written > max_single_bytes:
            raise GuardrailError(
                f"Blocked oversized archive member ({rel_disp}): exceeded single-entry byte ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        budget.consume_bytes(len(piece), rel_disp)
        out_spool.write(piece)

    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        remaining = gz_len
        offset = gz_abs
        first_probe = True
        while remaining > 0 and not decomp.eof:
            check_deadline(budget.deadline)
            read_size = 4096 if first_probe else STREAM_CHUNK
            to_read = min(read_size, remaining)
            fh.seek(offset)
            chunk = fh.read(to_read)
            if not chunk:
                break
            offset += len(chunk)
            remaining -= len(chunk)
            try:
                piece = decomp.decompress(chunk, STREAM_CHUNK)
            except zlib.error:
                return False
            first_probe = False
            _emit_piece(piece)
            while decomp.unconsumed_tail and not decomp.eof:
                check_deadline(budget.deadline)
                try:
                    piece = decomp.decompress(decomp.unconsumed_tail, STREAM_CHUNK)
                except zlib.error:
                    return False
                _emit_piece(piece)
        if not decomp.eof:
            return False
        try:
            tail_piece = decomp.flush()
        except zlib.error:
            return False
        _emit_piece(tail_piece)
        if written == 0:
            return False
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        budget.consume_entry(rel_disp)
        out_spool.seek(0)
        _inspect_spooled_stream(
            out_spool,
            rel_disp,
            rel_disp,
            hits,
            depth=depth + 1,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
        return True
    finally:
        out_spool.close()


def _merge_spans(spans: List[Tuple[int, int]]) -> Tuple[List[int], List[int]]:
    if not spans:
        return [], []
    ordered = sorted(spans)
    merged: List[Tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return [lo for lo, _ in merged], [hi for _, hi in merged]


def _pos_in_spans(pos: int, starts: List[int], ends: List[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, pos) - 1
    return idx >= 0 and pos < ends[idx]


def _collect_gz_candidates(
    buf: bytes,
    buf_base: int,
    range_start: int,
    seen: set[int],
    out: List[int],
    *,
    label: str = "metadata",
) -> None:
    s_idx = 0
    while True:
        pos = buf.find(b"\x1f\x8b\x08", s_idx)
        if pos == -1:
            break
        if pos + 4 <= len(buf) and (buf[pos + 3] & 0xE0) == 0:
            gz_abs = buf_base + pos
            if gz_abs > range_start and gz_abs not in seen:
                seen.add(gz_abs)
                out.append(gz_abs)
                if len(out) > MAX_EMBEDDED_GZ_PROBES:
                    raise GuardrailError(
                        f"Blocked container metadata ({label}): embedded gzip candidate count exceeded limit ({MAX_EMBEDDED_GZ_PROBES}).",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
        s_idx = pos + 1


def _scan_stream_range(
    fh: IO[bytes],
    start: int,
    length: int,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> None:
    """Stream-scan a bounded byte range in CHUNK_BYTES windows with bounded nested container recursion."""
    if length <= 0:
        return
    if length > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    range_end = start + length
    remaining = length
    offset = start
    tail = b""
    has_zip_sig = False
    seen_gz: set[int] = set()
    gz_candidates: List[int] = []
    while remaining > 0:
        check_deadline(budget.deadline)
        to_read = min(CHUNK_BYTES, remaining)
        fh.seek(offset)
        chunk = fh.read(to_read)
        if not chunk:
            break
        buf_base = offset - len(tail)
        offset += len(chunk)
        remaining -= len(chunk)
        budget.consume_bytes(len(chunk), rel_disp)
        buf = tail + chunk
        if contains_unsupported_archive_magic(buf):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container metadata: {rel_disp}",
                error_code="UNSUPPORTED_ARCHIVE",
            )
        if not has_zip_sig and (b"PK\x03\x04" in buf or b"PK\x05\x06" in buf or b"PK\x06\x07" in buf):
            has_zip_sig = True
        _collect_gz_candidates(buf, buf_base, start, seen_gz, gz_candidates, label=rel_disp)
        scan_binary_runs(buf, hits, include_ascii=True, deadline=budget.deadline)
        scan_text_for_hits(buf.decode("utf-8", errors="ignore"), hits, deadline=budget.deadline)
        tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf

    if length < 12:
        return

    # 1. Whole-range container starting at offset 0 (gzip / tar / ZIP).
    head0 = _read_at(fh, start, min(512, length))
    if (
        head0.startswith(ZIP_MAGICS)
        or (head0.startswith(GZIP_MAGIC) and is_gzip_archive(head0))
        or has_tar_magic(head0)
    ):
        if _scan_embedded_container_range(
            fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        ):
            return

    # 2. Zero-copy APPNOTE 4.4.14 (<HI) or standard (<HH) TLV framing scan.
    scanned_spans: List[Tuple[int, int]] = []
    tlvs = _try_parse_stream_tlvs(fh, start, length, max_entries=budget.max_entries, deadline=budget.deadline)
    if tlvs is not None:
        for pay_start, pay_len in tlvs:
            if pay_len < 12:
                continue
            pay_head = _read_at(fh, pay_start, min(512, pay_len))
            may_be_container = (
                pay_head.startswith(ZIP_MAGICS)
                or (pay_head.startswith(GZIP_MAGIC) and is_gzip_archive(pay_head))
                or has_tar_magic(pay_head)
                or (
                    has_zip_sig
                    and _range_contains_any(
                        fh, pay_start, pay_len, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x07"), deadline=budget.deadline
                    )
                )
            )
            if may_be_container and _scan_embedded_container_range(
                fh,
                pay_start,
                pay_len,
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                scanned_spans.append((pay_start, pay_start + pay_len))
    elif has_zip_sig:
        # 3. Non-TLV range carrying ZIP signatures: fail-closed via full container check.
        if _scan_embedded_container_range(
            fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        ):
            return

    # 4. Probe non-zero-offset gzip candidates not already covered by a scanned container span.
    span_starts, span_ends = _merge_spans(scanned_spans)
    for gz_abs in gz_candidates:
        check_deadline(budget.deadline)
        if _pos_in_spans(gz_abs, span_starts, span_ends):
            continue
        _probe_embedded_gzip_range(
            fh,
            gz_abs,
            range_end,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )


def _preflight_zip_fileobj(
    fh: IO[bytes],
    max_zip_entries: int,
    zip_disp: str,
    *,
    allow_sfx: bool = True,
    deadline: Optional[float] = None,
    budget: Optional[ScanBudget] = None,
    max_single_bytes: Optional[int] = None,
    on_metadata: Optional[Callable[[bytes], None]] = None,
    on_extra: Optional[Callable[[bytes, List[Tuple[int, bytes]]], None]] = None,
    on_metadata_stream: Optional[Callable[[IO[bytes], int, int], None]] = None,
) -> int:
    """Strictly validate EOCD uniqueness, ZIP64 consistency, prefix cleanliness, LFH<->CD parity, and tight span coverage.

    When metadata callbacks are supplied, each metadata record is budget-checked
    before allocation and scanned immediately without accumulating duplicate copies.
    Returns the verified ``expected_entries`` count before ``zipfile.ZipFile`` is invoked.
    """
    size = _stream_size(fh)
    if size < 22:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): file smaller than EOCD record.",
            error_code="CORRUPT_ZIP",
        )

    tail_len = min(size, 65536 + 22)
    tail_start = size - tail_len
    fh.seek(tail_start)
    tail = fh.read(tail_len)

    valid_candidates = []
    search_start = 0
    while True:
        pos = tail.find(b"PK\x05\x06", search_start)
        if pos == -1:
            break
        if pos + 22 <= len(tail):
            eocd_abs = tail_start + pos
            disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len = struct.unpack_from(
                "<HHHHIIH", tail, pos + 4
            )
            if eocd_abs + 22 + comment_len == size:
                valid_candidates.append(
                    (pos, eocd_abs, disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len)
                )
        search_start = pos + 1

    if len(valid_candidates) == 0:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): missing or invalid EOCD record.",
            error_code="CORRUPT_ZIP",
        )
    if len(valid_candidates) > 1:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): ambiguous multiple valid EOCD records.",
            error_code="CORRUPT_ZIP",
        )

    pos, eocd_abs, disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, _comment_len = valid_candidates[0]
    eocd_comment = tail[pos + 22 :]
    if b"PK\x05\x06" in eocd_comment:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): embedded EOCD signature in ZIP comment.",
            error_code="CORRUPT_ZIP",
        )
    if on_metadata is not None and eocd_comment:
        _check_metadata_budget(len(eocd_comment), zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        on_metadata(eocd_comment)

    needs_zip64 = (
        disk_num == 0xFFFF
        or cd_disk == 0xFFFF
        or disk_entries == 0xFFFF
        or total_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    )
    has_loc = pos >= 20 and tail[pos - 20 : pos - 16] == b"PK\x06\x07"
    if needs_zip64 and not has_loc:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): ZIP64 sentinel without locator.",
            error_code="CORRUPT_ZIP",
        )
    if not needs_zip64 and (disk_num != 0 or cd_disk != 0 or disk_entries != total_entries):
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): multi-volume or mismatched disk entry counts.",
            error_code="CORRUPT_ZIP",
        )

    if has_loc:
        eocd64_loc_abs = eocd_abs - 20
        loc_disk, eocd64_off, total_disks = struct.unpack_from("<IQI", tail, pos - 16)
        if loc_disk != 0 or total_disks not in (0, 1):
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): multi-volume ZIP64 archive rejected.",
                error_code="CORRUPT_ZIP",
            )
        rec = b""
        eocd64_abs = -1
        z64_rec_size = 0
        for cand_abs in (eocd64_off, eocd64_loc_abs - 56):
            if 0 <= cand_abs <= eocd64_loc_abs - 56:
                probe = _read_at(fh, cand_abs, 56)
                if len(probe) == 56 and probe[:4] == b"PK\x06\x06":
                    rec_size = struct.unpack_from("<Q", probe, 4)[0]
                    if rec_size >= 44 and cand_abs + 12 + rec_size == eocd64_loc_abs:
                        rec = probe
                        eocd64_abs = cand_abs
                        z64_rec_size = rec_size
                        break
        if not rec:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 EOCD record.",
                error_code="CORRUPT_ZIP",
            )
        z64_disk, z64_cd_disk = struct.unpack_from("<II", rec, 16)
        z64_disk_entries, z64_total_entries, z64_cd_size, z64_cd_offset = struct.unpack_from("<QQQQ", rec, 24)
        if z64_disk != 0 or z64_cd_disk != 0 or z64_disk_entries != z64_total_entries:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): inconsistent ZIP64 disk/entry fields.",
                error_code="CORRUPT_ZIP",
            )
        if z64_total_entries > max_zip_entries:
            raise GuardrailError(
                f"Blocked zip archive ({zip_disp}): EOCD entry count ({z64_total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )
        if z64_rec_size > 44 and (on_metadata is not None or on_metadata_stream is not None):
            z64_ext_start = eocd64_abs + 56
            z64_ext_len = eocd64_loc_abs - z64_ext_start
            if z64_ext_len > 0:
                _check_metadata_budget(z64_ext_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
                if z64_ext_len <= CHUNK_BYTES and on_metadata is not None:
                    z64_ext = _read_at(fh, z64_ext_start, z64_ext_len)
                    if z64_ext:
                        on_metadata(z64_ext)
                elif on_metadata_stream is not None:
                    on_metadata_stream(fh, z64_ext_start, z64_ext_len)
                elif on_metadata is not None:
                    rem = z64_ext_len
                    off = z64_ext_start
                    while rem > 0:
                        check_deadline(deadline)
                        take = min(CHUNK_BYTES, rem)
                        part = _read_at(fh, off, take)
                        if not part:
                            break
                        off += len(part)
                        rem -= len(part)
                        on_metadata(part)
        total_entries = z64_total_entries
        cd_size = z64_cd_size
        cd_offset = z64_cd_offset
        cd_end = eocd64_abs
    else:
        cd_end = eocd_abs

    # Entry-count ceiling check MUST execute before any CD traversal or zipfile.ZipFile call.
    if total_entries > max_zip_entries:
        raise GuardrailError(
            f"Blocked zip archive ({zip_disp}): EOCD entry count ({total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
            error_code="ZIP_FILE_COUNT_EXCEEDED",
        )

    actual_cd_start = cd_end - cd_size
    base_offset = actual_cd_start - cd_offset
    if actual_cd_start < 0 or base_offset < 0 or cd_offset + cd_size > cd_end:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory exceeds file bounds.",
            error_code="CORRUPT_ZIP",
        )

    if total_entries == 0 and (cd_size != 0 or actual_cd_start != base_offset):
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): zero-entry EOCD with non-empty central directory.",
            error_code="CORRUPT_ZIP",
        )
    if total_entries > 0 and cd_size < total_entries * 46:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory smaller than entry count.",
            error_code="CORRUPT_ZIP",
        )

    # Prefix gate: read-only Office/nested containers forbid any prepended bytes;
    # SFX ZIPs forbid any hidden LFH/CD/EOCD structure before base_offset.
    if base_offset > 0:
        if not allow_sfx:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unexpected prepended bytes before archive start.",
                error_code="CORRUPT_ZIP",
            )
        if _stream_contains_any(fh, base_offset, (b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"), deadline=deadline):
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): hidden ZIP structure before declared base offset.",
                error_code="CORRUPT_ZIP",
            )

    # Strictly walk every central directory entry, verify LFH<->CD consistency and Data Descriptors,
    # and collect exact byte spans for tight gap-free/overlap-free coverage validation.
    entries: List[Tuple[int, List[int]]] = []
    cur_pos = actual_cd_start
    walked = 0
    while cur_pos < cd_end:
        check_deadline(deadline)
        if walked >= total_entries or cur_pos + 46 > cd_end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory entry count mismatch.",
                error_code="CORRUPT_ZIP",
            )
        hdr = _read_at(fh, cur_pos, 46)
        if len(hdr) != 46 or hdr[:4] != b"PK\x01\x02":
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid central directory signature.",
                error_code="CORRUPT_ZIP",
            )
        cd_flags, cd_method = struct.unpack_from("<HH", hdr, 8)
        cd_crc, cd_comp32, cd_uncomp32 = struct.unpack_from("<III", hdr, 16)
        fname_len, extra_len, cmt_len = struct.unpack_from("<HHH", hdr, 28)
        local_off32 = struct.unpack_from("<I", hdr, 42)[0]
        next_pos = cur_pos + 46 + fname_len + extra_len + cmt_len
        if next_pos > cd_end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory entry overflows bounds.",
                error_code="CORRUPT_ZIP",
            )
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(fname_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        cd_fname = _read_at(fh, cur_pos + 46, fname_len) if fname_len else b""
        if on_metadata is not None and cd_fname:
            on_metadata(cd_fname)
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(extra_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        cd_extra = _read_at(fh, cur_pos + 46 + fname_len, extra_len) if extra_len else b""
        cd_tlvs = _parse_extra_tlv(cd_extra, zip_disp)
        if cd_extra:
            if on_extra is not None:
                on_extra(cd_extra, cd_tlvs)
            elif on_metadata is not None:
                for _hdr_id, payload in cd_tlvs:
                    if payload:
                        on_metadata(payload)
        if on_metadata is not None and cmt_len:
            _check_metadata_budget(cmt_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
            cd_comment = _read_at(fh, cur_pos + 46 + fname_len + extra_len, cmt_len)
            if cd_comment:
                on_metadata(cd_comment)
        cd_uncomp_size, cd_comp_size, local_off, cd_has_z64 = _parse_zip64_extra(
            cd_extra, cd_uncomp32, cd_comp32, local_off32
        )
        if cd_uncomp_size is None or cd_comp_size is None or local_off is None:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 extra field in central directory.",
                error_code="CORRUPT_ZIP",
            )
        if (cd_uncomp32 == 0xFFFFFFFF or cd_comp32 == 0xFFFFFFFF or local_off32 == 0xFFFFFFFF) and not cd_has_z64:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): missing ZIP64 extra field in central directory.",
                error_code="CORRUPT_ZIP",
            )

        local_abs = base_offset + local_off
        if local_abs < base_offset or local_abs > actual_cd_start - 30:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory points outside local area.",
                error_code="CORRUPT_ZIP",
            )
        lfh = _read_at(fh, local_abs, 30)
        if len(lfh) != 30 or lfh[:4] != b"PK\x03\x04":
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory points to invalid local header.",
                error_code="CORRUPT_ZIP",
            )
        _lfh_ver, lfh_flags, lfh_method = struct.unpack_from("<HHH", lfh, 4)
        lfh_crc, lfh_comp32, lfh_uncomp32 = struct.unpack_from("<III", lfh, 14)
        lfh_fname_len, lfh_extra_len = struct.unpack_from("<HH", lfh, 26)
        if lfh_method != cd_method or lfh_flags != cd_flags:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local header flags/method mismatch central directory.",
                error_code="CORRUPT_ZIP",
            )
        data_start = local_abs + 30 + lfh_fname_len + lfh_extra_len
        data_end = data_start + cd_comp_size
        if data_end > actual_cd_start:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local entry payload overflows central directory.",
                error_code="CORRUPT_ZIP",
            )
        lfh_fname = _read_at(fh, local_abs + 30, lfh_fname_len) if lfh_fname_len else b""
        if lfh_fname != cd_fname:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local header filename mismatch central directory.",
                error_code="CORRUPT_ZIP",
            )
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(lfh_extra_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        lfh_extra = _read_at(fh, local_abs + 30 + lfh_fname_len, lfh_extra_len) if lfh_extra_len else b""
        lfh_tlvs = _parse_extra_tlv(lfh_extra, zip_disp)
        if lfh_extra:
            if on_extra is not None:
                on_extra(lfh_extra, lfh_tlvs)
            elif on_metadata is not None:
                for _hdr_id, payload in lfh_tlvs:
                    if payload:
                        on_metadata(payload)

        if (cd_flags & 0x08) == 0:
            lfh_uncomp_size = lfh_uncomp32
            lfh_comp_size = lfh_comp32
            if lfh_uncomp32 == 0xFFFFFFFF or lfh_comp32 == 0xFFFFFFFF:
                lfh_uncomp_size, lfh_comp_size, _unused, lfh_has_z64 = _parse_zip64_extra(
                    lfh_extra, lfh_uncomp32, lfh_comp32, None
                )
                if not lfh_has_z64 or lfh_uncomp_size is None or lfh_comp_size is None:
                    raise GuardrailError(
                        f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 extra field in local header.",
                        error_code="CORRUPT_ZIP",
                    )
            if lfh_crc != cd_crc or lfh_comp_size != cd_comp_size or lfh_uncomp_size != cd_uncomp_size:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): local header size/CRC mismatch central directory.",
                    error_code="CORRUPT_ZIP",
                )
            candidate_ends = [data_end]
        else:
            dd = _read_at(fh, data_end, min(24, actual_cd_start - data_end))
            candidate_ends = []
            if cd_comp_size < 0xFFFFFFFF and cd_uncomp_size < 0xFFFFFFFF:
                sig16 = b"PK\x07\x08" + struct.pack("<III", cd_crc, cd_comp_size, cd_uncomp_size)
                if len(dd) >= 16 and dd[:16] == sig16:
                    candidate_ends.append(data_end + 16)
                unsig12 = struct.pack("<III", cd_crc, cd_comp_size, cd_uncomp_size)
                if len(dd) >= 12 and dd[:12] == unsig12:
                    candidate_ends.append(data_end + 12)
            sig24 = b"PK\x07\x08" + struct.pack("<IQQ", cd_crc, cd_comp_size, cd_uncomp_size)
            if len(dd) >= 24 and dd[:24] == sig24:
                candidate_ends.append(data_end + 24)
            unsig20 = struct.pack("<IQQ", cd_crc, cd_comp_size, cd_uncomp_size)
            if len(dd) >= 20 and dd[:20] == unsig20:
                candidate_ends.append(data_end + 20)
            if not candidate_ends:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): missing or invalid data descriptor.",
                    error_code="CORRUPT_ZIP",
                )

        entries.append((local_abs, candidate_ends))
        cur_pos = next_pos
        walked += 1

    if cur_pos != cd_end or walked != total_entries:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory walk mismatch.",
            error_code="CORRUPT_ZIP",
        )

    # Tight, gap-free, overlap-free coverage check eliminates orphan LFHs and hidden unindexed data.
    entries.sort(key=lambda item: item[0])
    cursor = base_offset
    for idx, (start_i, candidate_ends_i) in enumerate(entries):
        if start_i != cursor:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unregistered gap or overlapping local entry.",
                error_code="CORRUPT_ZIP",
            )
        target_next = entries[idx + 1][0] if idx + 1 < len(entries) else actual_cd_start
        if target_next not in candidate_ends_i:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unregistered data or overlapping entry boundary.",
                error_code="CORRUPT_ZIP",
            )
        cursor = target_next

    if cursor != actual_cd_start:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): local entries do not tightly fill archive bounds.",
            error_code="CORRUPT_ZIP",
        )

    fh.seek(0)
    return int(total_entries)


def preflight_zip_entry_count(
    zip_path: Path,
    max_zip_entries: int,
    zip_disp: str,
    *,
    allow_sfx: bool = True,
    deadline: Optional[float] = None,
) -> int:
    with open(zip_path, "rb") as fh:
        return _preflight_zip_fileobj(
            fh, max_zip_entries, zip_disp, allow_sfx=allow_sfx, deadline=deadline
        )


def _spool_member_stream(
    src: IO[bytes],
    label: str,
    *,
    max_single_bytes: int,
    budget: ScanBudget,
) -> tempfile.SpooledTemporaryFile[bytes]:
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    written = 0
    try:
        while True:
            check_deadline(budget.deadline)
            buf = src.read(STREAM_CHUNK)
            if not buf:
                break
            written += len(buf)
            if written > max_single_bytes:
                raise GuardrailError(
                    f"Blocked oversized archive member ({label}): exceeded single-entry byte ceiling.",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            budget.consume_bytes(len(buf), label)
            spool.write(buf)
        spool.seek(0)
        return spool
    except Exception:
        spool.close()
        raise


def _inspect_spooled_stream(
    spool: IO[bytes],
    member_name: str,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> None:
    """Inspect an already-spooled, budgeted stream for unsupported magics, secrets, and nested containers."""
    if _fileobj_has_unsupported_archive(spool, deadline=budget.deadline):
        raise GuardrailError(
            f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container: {rel_disp}",
            error_code="UNSUPPORTED_ARCHIVE",
        )
    spool.seek(0)
    head = spool.read(512)
    if is_zip_like_fileobj(spool, deadline=budget.deadline):
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        spool.seek(0)
        nested_hits = _scan_office_zip_fileobj(
            spool,
            rel_disp,
            depth=depth + 1,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
        _merge_hits(hits, nested_hits)
        return

    # Always run direct content scan first so fake-magic plaintext reports SUSPECTED_SECRET.
    scan_fileobj_for_secrets(spool, hits, deadline=budget.deadline)

    tar_like = is_tar_suffix(member_name) or has_tar_magic(head)
    gz_like = head.startswith(GZIP_MAGIC) and (is_gzip_archive(head) or member_name.lower().endswith(".gz"))
    if tar_like or gz_like:
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        spool.seek(0)
        nested_hits = _scan_tar_or_gzip_fileobj(
            spool,
            rel_disp,
            is_tar=tar_like,
            depth=depth + 1,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
        _merge_hits(hits, nested_hits)


def _inspect_member_stream(
    src: IO[bytes],
    member_name: str,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> None:
    spool = _spool_member_stream(src, rel_disp, max_single_bytes=max_single_bytes, budget=budget)
    try:
        _inspect_spooled_stream(
            spool,
            member_name,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
    finally:
        spool.close()


def _scan_metadata_bytes(
    raw: bytes,
    rel_disp: str,
    hits: List[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
    check_containers: bool = True,
    charge_budget: bool = True,
) -> bool:
    """Scan ZIP metadata bytes with full text/binary/unsupported-archive rules and optional container recursion.

    Returns True if ``raw`` was recognized and recursively scanned as an embedded ZIP container.
    """
    if not raw:
        return False
    if len(raw) > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if charge_budget:
        budget.consume_bytes(len(raw), rel_disp)
    if contains_unsupported_archive_magic(raw):
        raise GuardrailError(
            f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container metadata: {rel_disp}",
            error_code="UNSUPPORTED_ARCHIVE",
        )
    scan_binary_runs(raw, hits, include_ascii=True, deadline=budget.deadline)
    scan_text_for_hits(raw.decode("utf-8", errors="ignore"), hits, deadline=budget.deadline)
    if check_containers and len(raw) >= 12:
        bio = io.BytesIO(raw)
        if (
            raw.startswith(ZIP_MAGICS)
            or (raw.startswith(GZIP_MAGIC) and is_gzip_archive(raw))
            or has_tar_magic(raw)
        ):
            if _scan_embedded_container_range(
                bio,
                0,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                return raw.startswith(ZIP_MAGICS)
        scanned_spans: List[Tuple[int, int]] = []
        has_zip_sig = b"PK\x03\x04" in raw or b"PK\x05\x06" in raw or b"PK\x06\x07" in raw
        tlvs = _try_parse_stream_tlvs(bio, 0, len(raw), max_entries=budget.max_entries, deadline=budget.deadline)
        if tlvs is not None:
            for pay_start, pay_len in tlvs:
                if pay_len < 12:
                    continue
                pay_slice = raw[pay_start : pay_start + pay_len]
                may_be_container = (
                    pay_slice.startswith(ZIP_MAGICS)
                    or (pay_slice.startswith(GZIP_MAGIC) and is_gzip_archive(pay_slice))
                    or has_tar_magic(pay_slice)
                    or b"PK\x03\x04" in pay_slice
                    or b"PK\x05\x06" in pay_slice
                    or b"PK\x06\x07" in pay_slice
                )
                if may_be_container and _scan_embedded_container_range(
                    bio,
                    pay_start,
                    pay_len,
                    rel_disp,
                    hits,
                    depth=depth,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ):
                    scanned_spans.append((pay_start, pay_start + pay_len))
        elif has_zip_sig:
            if _scan_embedded_container_range(
                bio,
                0,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                return True
        gz_candidates: List[int] = []
        _collect_gz_candidates(raw, 0, 0, set(), gz_candidates, label=rel_disp)
        span_starts, span_ends = _merge_spans(scanned_spans)
        for gz_abs in gz_candidates:
            check_deadline(budget.deadline)
            if _pos_in_spans(gz_abs, span_starts, span_ends):
                continue
            _probe_embedded_gzip_range(
                bio,
                gz_abs,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            )
    return False


def _scan_office_zip_fileobj(
    fh: IO[bytes],
    rel_disp: str,
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> List[str]:
    if depth > MAX_CONTAINER_DEPTH:
        raise GuardrailError(
            f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
            error_code="DISGUISED_ARCHIVE",
        )
    hits: List[str] = []

    def _on_metadata(blob: bytes) -> None:
        _scan_metadata_bytes(
            blob,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )

    def _on_extra(raw_extra: bytes, tlvs: List[Tuple[int, bytes]]) -> None:
        found_zip_tlv = False
        payload_bytes = 0
        for _hdr_id, payload in tlvs:
            if not payload:
                continue
            payload_bytes += len(payload)
            if _scan_metadata_bytes(
                payload,
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                found_zip_tlv = True
        header_bytes = len(raw_extra) - payload_bytes
        if header_bytes > 0:
            budget.consume_bytes(header_bytes, rel_disp)
        # Skip redundant container check on the TLV wrapper when a TLV payload already passed ZIP recursion;
        # raw cross-TLV magic/secret/binary scans always execute without double-charging payload bytes.
        _scan_metadata_bytes(
            raw_extra,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
            check_containers=not found_zip_tlv,
            charge_budget=False,
        )

    def _on_metadata_stream(stream_fh: IO[bytes], start: int, length: int) -> None:
        _scan_stream_range(
            stream_fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )

    expected_entries = _preflight_zip_fileobj(
        fh,
        budget.max_entries,
        rel_disp,
        allow_sfx=False,
        deadline=budget.deadline,
        budget=budget,
        max_single_bytes=max_single_bytes,
        on_metadata=_on_metadata,
        on_extra=_on_extra,
        on_metadata_stream=_on_metadata_stream,
    )
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) != expected_entries:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({rel_disp}): zipfile entry count mismatch ({len(infos)} != {expected_entries}).",
                    error_code="CORRUPT_ZIP",
                )
            for info in infos:
                check_deadline(budget.deadline)
                budget.consume_entry(rel_disp)
                member_name = decode_zip_name(info)
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    raise GuardrailError(
                        f"Blocked encrypted container: {rel_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized member inside container: {rel_disp}",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                if any(srx.search(PurePosixPath(member_name).name) for srx in SENSITIVE_REGEXES) or any(
                    srx.search(member_name) for srx in SENSITIVE_PATH_REGEXES
                ):
                    if "SENSITIVE_EMBEDDED_NAME" not in hits:
                        hits.append("SENSITIVE_EMBEDDED_NAME")
                try:
                    with zf.open(info, "r") as src:
                        _inspect_member_stream(
                            src,
                            member_name,
                            rel_disp,
                            hits,
                            depth=depth,
                            max_single_bytes=max_single_bytes,
                            budget=budget,
                        )
                except NotImplementedError as exc:
                    if (info.flag_bits & 0x1) or info.compress_type == 99:
                        raise GuardrailError(
                            f"Blocked encrypted container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise GuardrailError(
                        f"Blocked unsupported compression inside container: {rel_disp}",
                        error_code="CORRUPT_ZIP",
                    ) from exc
                except RuntimeError as exc:
                    if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                        raise GuardrailError(
                            f"Blocked encrypted container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise GuardrailError(
            f"Blocked corrupt ZIP/office container: {rel_disp}",
            error_code="CORRUPT_ZIP",
        ) from exc
    return hits


def scan_office_zip_readonly(
    zip_path: Path,
    rel_disp: str,
    *,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: Optional[float],
    depth: int = 1,
    budget: Optional[ScanBudget] = None,
) -> List[str]:
    active_budget = budget or ScanBudget(
        max_bytes=max_unzip_total, max_entries=max_zip_entries, deadline=deadline
    )
    with open(zip_path, "rb") as fh:
        return _scan_office_zip_fileobj(
            fh,
            rel_disp,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=active_budget,
        )


def _scan_tar_or_gzip_fileobj(
    fh: IO[bytes],
    rel_disp: str,
    *,
    is_tar: bool,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> List[str]:
    if depth > MAX_CONTAINER_DEPTH:
        raise GuardrailError(
            f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
            error_code="DISGUISED_ARCHIVE",
        )
    hits: List[str] = []
    if is_tar:
        try:
            fh.seek(0)
            with tarfile.open(fileobj=fh, mode="r:*") as tf:
                for member in tf:
                    check_deadline(budget.deadline)
                    budget.consume_entry(rel_disp)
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
                    if has_permanent_protected_part(mparts):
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
                            _inspect_member_stream(
                                extracted,
                                mname,
                                rel_disp,
                                hits,
                                depth=depth,
                                max_single_bytes=max_single_bytes,
                                budget=budget,
                            )
        except (tarfile.TarError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt tar archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    else:
        try:
            fh.seek(0)
            with gzip.GzipFile(fileobj=fh, mode="rb") as gz:
                budget.consume_entry(rel_disp)
                inner_name = rel_disp[:-3] if rel_disp.lower().endswith(".gz") else rel_disp
                _inspect_member_stream(
                    gz,
                    inner_name,
                    rel_disp,
                    hits,
                    depth=depth,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                )
        except (gzip.BadGzipFile, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt gzip archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    return hits


def scan_tar_or_gzip_readonly(
    fp: Path,
    rel_disp: str,
    *,
    is_tar: bool,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: Optional[float],
    depth: int = 1,
    budget: Optional[ScanBudget] = None,
) -> List[str]:
    active_budget = budget or ScanBudget(
        max_bytes=max_unzip_total, max_entries=max_zip_entries, deadline=deadline
    )
    with open(fp, "rb") as fh:
        return _scan_tar_or_gzip_fileobj(
            fh,
            rel_disp,
            is_tar=is_tar,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=active_budget,
        )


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
    deadline: Optional[float] = None,
) -> Tuple[int, int, int, int]:
    """Safely extract a ZIP archive with preflight EOCD check, streaming limits, and security checks."""
    dest_resolved = dest_dir.resolve()
    stage_resolved = stage_root.resolve()
    skipped_nested = 0
    agent_cfg_count = 0
    build_cfg_count = 0
    zip_disp = format_display_path(zip_path.name, show_names)
    expected_entries = preflight_zip_entry_count(
        zip_path, max_zip_entries, zip_disp, allow_sfx=True, deadline=deadline
    )

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) != expected_entries:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): zipfile entry count mismatch ({len(infos)} != {expected_entries}).",
                    error_code="CORRUPT_ZIP",
                )
            seen_entries = 0
            for info in infos:
                check_deadline(deadline)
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
                member_disp = format_display_path(decoded_name, show_names)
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
                if has_permanent_protected_part(member_path.parts):
                    raise GuardrailError(
                        f"Blocked protected directory/file inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if is_agent_config_path(member_path.parts):
                    if not allow_agent_config_files:
                        raise GuardrailError(
                            f"[AGENT_CONFIG_BLOCKED] Blocked AI agent instruction/MCP config inside zip: {zip_disp} -> {member_disp}",
                            error_code="AGENT_CONFIG_BLOCKED",
                        )
                    agent_cfg_count += 1
                if is_build_config_path(member_path.parts):
                    if not allow_build_config_files:
                        raise GuardrailError(
                            f"[BUILD_CONFIG_BLOCKED] Blocked build execution config inside zip: {zip_disp} -> {member_disp}",
                            error_code="BUILD_CONFIG_BLOCKED",
                        )
                    build_cfg_count += 1
                win_reason = find_windows_unsafe_reason(member_path.parts)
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
                ensure_parent_dirs(target, stage_resolved, rel_posix, show_names)
                register_staged_path(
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
                            check_deadline(deadline)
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

                # Catch disguised nested ZIP containers (including prepended-data SFX ZIPs like inner.jar).
                if member_ext not in OFFICE_ZIP_EXTS and (
                    first_magic.startswith(ZIP_MAGICS) or is_zip_like_file(target, deadline=deadline)
                ):
                    target.unlink(missing_ok=True)
                    staged_exact.pop(rel_posix, None)
                    staged_lower.pop(collision_key(rel_posix), None)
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
