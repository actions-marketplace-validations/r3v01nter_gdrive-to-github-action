"""Archive sniffing, EOCD/ZIP64 preflight, bounded recursive container scans, and safe ZIP extraction."""

from __future__ import annotations

import gzip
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
from typing import IO, List, Optional, Tuple

from .constants import (
    CHUNK_BYTES,
    DEFAULT_MAX_ZIP_ENTRIES,
    GZIP_MAGIC,
    MAGIC_CHUNK_OVERLAP,
    MAX_CONTAINER_DEPTH,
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
from .secrets import check_deadline, scan_fileobj_for_secrets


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


def _has_valid_eocd_or_sfx_cd(fh: IO[bytes], size: int) -> bool:
    if size < 22:
        return False
    tail_len = min(size, 65536 + 22)
    fh.seek(size - tail_len)
    tail = fh.read(tail_len)
    search_end = len(tail)
    while True:
        pos = tail.rfind(b"PK\x05\x06", 0, search_end)
        if pos == -1:
            break
        if pos + 22 <= len(tail):
            eocd_abs = (size - tail_len) + pos
            _disk_ent, total_entries, cd_size, cd_offset, _comment_len = struct.unpack_from("<HHIIH", tail, pos + 8)
            if total_entries == 0xFFFF or cd_offset == 0xFFFFFFFF:
                loc_pos = pos - 20
                if loc_pos >= 0 and tail[loc_pos : loc_pos + 4] == b"PK\x06\x07":
                    return True
            if total_entries > 0 and cd_size >= 46:
                if 0 <= cd_offset <= eocd_abs - 4:
                    fh.seek(cd_offset)
                    if fh.read(4) == b"PK\x01\x02":
                        return True
                sfx_cd_pos = eocd_abs - cd_size
                if 0 <= sfx_cd_pos <= eocd_abs - 4:
                    fh.seek(sfx_cd_pos)
                    if fh.read(4) == b"PK\x01\x02":
                        return True
        search_end = pos
    return False


def is_zip_like_fileobj(fh: IO[bytes]) -> bool:
    """Detect ZIP structure unconditionally (header magic, zipfile.is_zipfile, or EOCD->CD)."""
    fh.seek(0)
    head = fh.read(4)
    if head.startswith(ZIP_MAGICS):
        return True
    try:
        fh.seek(0)
        if zipfile.is_zipfile(fh):
            return True
    except Exception:
        pass
    size = _stream_size(fh)
    try:
        return _has_valid_eocd_or_sfx_cd(fh, size)
    finally:
        fh.seek(0)


def is_zip_like_file(fp: Path) -> bool:
    with open(fp, "rb") as fh:
        return is_zip_like_fileobj(fh)


def _preflight_zip_fileobj(fh: IO[bytes], max_zip_entries: int, zip_disp: str) -> None:
    """Parse EOCD / ZIP64 EOCD record and bounds before invoking zipfile.ZipFile()."""
    size = _stream_size(fh)
    if size < 22:
        return
    tail_len = min(size, 65536 + 22)
    fh.seek(size - tail_len)
    tail = fh.read(tail_len)
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos == -1 or eocd_pos + 22 > len(tail):
        return
    total_entries, cd_size, cd_offset = struct.unpack_from("<HII", tail, eocd_pos + 10)
    is_zip64 = False
    if total_entries == 0xFFFF or cd_offset == 0xFFFFFFFF or eocd_pos >= 20:
        loc_pos = eocd_pos - 20
        if loc_pos >= 0 and tail[loc_pos : loc_pos + 4] == b"PK\x06\x07":
            is_zip64 = True
            eocd64_off = struct.unpack_from("<Q", tail, loc_pos + 8)[0]
            if 0 <= eocd64_off <= size - 56:
                fh.seek(eocd64_off)
                rec = fh.read(56)
                if len(rec) == 56 and rec[:4] == b"PK\x06\x06":
                    total_entries = struct.unpack_from("<Q", rec, 32)[0]
                    cd_size = struct.unpack_from("<Q", rec, 40)[0]
                    cd_offset = struct.unpack_from("<Q", rec, 48)[0]
    if total_entries > max_zip_entries:
        raise GuardrailError(
            f"Blocked zip archive ({zip_disp}): EOCD entry count ({total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
            error_code="ZIP_FILE_COUNT_EXCEEDED",
        )
    if not is_zip64 and cd_offset != 0xFFFFFFFF and (cd_offset + cd_size > size):
        raise GuardrailError(
            f"Blocked corrupt/spoofed zip archive ({zip_disp}): central directory exceeds file bounds.",
            error_code="CORRUPT_ZIP",
        )
    fh.seek(0)


def preflight_zip_entry_count(zip_path: Path, max_zip_entries: int, zip_disp: str) -> None:
    with open(zip_path, "rb") as fh:
        _preflight_zip_fileobj(fh, max_zip_entries, zip_disp)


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
        if _fileobj_has_unsupported_archive(spool, deadline=budget.deadline):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container: {rel_disp}",
                error_code="UNSUPPORTED_ARCHIVE",
            )
        spool.seek(0)
        head = spool.read(512)
        if is_zip_like_fileobj(spool):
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
            for h in nested_hits:
                if h not in hits:
                    hits.append(h)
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
            for h in nested_hits:
                if h not in hits:
                    hits.append(h)
    finally:
        spool.close()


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
    _preflight_zip_fileobj(fh, budget.max_entries, rel_disp)
    hits: List[str] = []
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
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
) -> Tuple[int, int, int, int]:
    """Safely extract a ZIP archive with preflight EOCD check, streaming limits, and security checks."""
    dest_resolved = dest_dir.resolve()
    stage_resolved = stage_root.resolve()
    skipped_nested = 0
    agent_cfg_count = 0
    build_cfg_count = 0
    zip_disp = format_display_path(zip_path.name, show_names)
    preflight_zip_entry_count(zip_path, max_zip_entries, zip_disp)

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
                if member_ext not in OFFICE_ZIP_EXTS and (first_magic.startswith(ZIP_MAGICS) or is_zip_like_file(target)):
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
