#!/usr/bin/env python3
"""Deterministic stdlib-only fuzzing suite for src/guardrails_lib and filter parsing."""

from __future__ import annotations

import gzip
import io
import os
import pathlib
import random
import re
import struct
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
PULL_SH = SRC_DIR / "pull.sh"

sys.path.insert(0, str(SRC_DIR))
import guardrails  # noqa: E402

SYNTH_TOK = "ghp" + "_" + "F" * 24


def _compile_pull_pyflt() -> str:
    src = PULL_SH.read_text(encoding="utf-8")
    m = re.search(r"<< 'PYFLT'\n(.*?)\nPYFLT", src, re.S)
    assert m, "PYFLT block not found in src/pull.sh"
    return m.group(1)


class GuardrailsFuzzSuite(unittest.TestCase):
    def test_deterministic_fuzz_320_cases_no_crash_escape_or_leak(self):
        rng = random.Random(20261229)
        pyflt_code = _compile_pull_pyflt()
        weird_chars = [
            "a", "Z", "0", "_", "-", ".", " ", "\t", "\x00", "\x01", "\x7f",
            "\u200b", "\u202e", "\u00e9", "e\u0301", "\u00df", "中", "¹", ":",
            "?", "*", "<", ">", "|", '"', "/", "\\",
        ]
        exts = [".md", ".txt", ".csv", ".zip", ".docx", ".pptx", ".gz", ".bin", ".jar", ""]
        encodings = ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
        zw_pool = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            target_dir = td_path / "repo"
            target_dir.mkdir()

            for idx in range(320):
                raw_dir = td_path / f"raw_{idx}"
                stage_dir = td_path / f"stage_{idx}"
                raw_dir.mkdir()

                mode = idx % 5
                if mode == 0:
                    # Random path / Unicode / control / reserved names
                    name = "".join(rng.choice(weird_chars) for _ in range(rng.randint(1, 14)))
                    safe_local = f"f_{idx}.zip"
                    with zipfile.ZipFile(raw_dir / safe_local, "w") as zf:
                        zf.writestr(name + rng.choice(exts), rng.randbytes(rng.randint(0, 64)))
                elif mode == 1:
                    # Random mixed encoding + zero-width bytes + optional synthetic token
                    enc = rng.choice(encodings)
                    prefix = rng.randbytes(rng.randint(0, 48))
                    body = "hello " + "".join(rng.choice("abcdef012345 \n") for _ in range(rng.randint(0, 60)))
                    inject = rng.random() < 0.35
                    if inject:
                        tok = SYNTH_TOK
                        if rng.random() < 0.5:
                            pos = rng.randint(1, len(tok) - 1)
                            tok = tok[:pos] + rng.choice(zw_pool) + tok[pos:]
                        body += tok
                    (raw_dir / f"enc_{idx}{rng.choice(['.txt', '.bin', '.md'])}").write_bytes(
                        prefix + body.encode(enc, errors="ignore")
                    )
                elif mode == 2:
                    # Random prepended prefix + ZIP / nested gzip
                    inner = io.BytesIO()
                    with zipfile.ZipFile(inner, "w") as izf:
                        izf.writestr("a.txt", ("x " + SYNTH_TOK if rng.random() < 0.5 else "clean").encode("utf-8"))
                    blob = inner.getvalue()
                    if rng.random() < 0.5:
                        blob = rng.randbytes(rng.randint(1, 32)) + blob
                    if rng.random() < 0.3:
                        blob = gzip.compress(blob)
                        fname = f"nest_{idx}.gz"
                    else:
                        fname = f"sfx_{idx}{rng.choice(['.md', '.txt', '.docx', '.zip', '.jar'])}"
                    (raw_dir / fname).write_bytes(blob)
                elif mode == 3:
                    # Truncated / spoofed EOCD and random binary containers
                    if rng.random() < 0.5:
                        total_ent = rng.choice([0, 1, 50, 12000, 0xFFFF])
                        cd_size = rng.choice([0, 46, 9999999])
                        cd_off = rng.choice([0, 10, 9999999])
                        blob = rng.randbytes(rng.randint(0, 40)) + struct.pack(
                            "<IHHHHIIH", 0x06054B50, 0, 0, total_ent, total_ent, cd_size, cd_off, 0
                        )
                    else:
                        blob = rng.choice([b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07\x00", b"\x1f\x8b\x08\x00", b""]) + rng.randbytes(rng.randint(0, 80))
                    (raw_dir / f"bad_{idx}{rng.choice(['.zip', '.docx', '.gz', '.bin', '.md'])}").write_bytes(blob)
                else:
                    # Random include/exclude filter strings fed to exact PYFLT block from src/pull.sh
                    pat_chars = ["*", "?", "{", "}", "[", "]", ",", "-", "+", "#", ";", "!", "a", "z", ".", "/", "\x01", "\x07", "\x1f", "\x7f", "\n"]
                    p1 = "".join(rng.choice(pat_chars) for _ in range(rng.randint(0, 24)))
                    p2 = "".join(rng.choice(pat_chars) for _ in range(rng.randint(0, 24)))
                    out_flt = td_path / f"flt_{idx}.txt"
                    old_inc = os.environ.get("INCLUDE_PATTERNS")
                    old_exc = os.environ.get("EXCLUDE_PATTERNS")
                    old_argv = sys.argv
                    try:
                        os.environ["INCLUDE_PATTERNS"] = p1
                        os.environ["EXCLUDE_PATTERNS"] = p2
                        sys.argv = ["pyflt", str(out_flt)]
                        with io.StringIO():
                            old_out = sys.stdout
                            sys.stdout = io.StringIO()
                            try:
                                exec(compile(pyflt_code, "src/pull.sh:PYFLT", "exec"), {})
                            except SystemExit as se:
                                self.assertIn(se.code, (0, 2, 3, 4, 5))
                            finally:
                                sys.stdout = old_out
                    finally:
                        sys.argv = old_argv
                        if old_inc is None:
                            os.environ.pop("INCLUDE_PATTERNS", None)
                        else:
                            os.environ["INCLUDE_PATTERNS"] = old_inc
                        if old_exc is None:
                            os.environ.pop("EXCLUDE_PATTERNS", None)
                        else:
                            os.environ["EXCLUDE_PATTERNS"] = old_exc
                    continue

                try:
                    guardrails.run_guardrails(
                        raw_dir,
                        stage_dir,
                        target_dir,
                        max_zip_entries=200,
                        max_staged_files=200,
                        max_single_bytes=1024 * 1024,
                        max_unzip_total=2 * 1024 * 1024,
                        scan_timeout_sec=5.0,
                    )
                except guardrails.GuardrailError as exc:
                    self.assertNotIn(SYNTH_TOK, str(exc))
                    self.assertTrue(bool(exc.error_code))

                # Ensure nothing escaped stage_dir
                if stage_dir.exists():
                    stage_res = stage_dir.resolve()
                    for p in stage_dir.rglob("*"):
                        self.assertIn(stage_res, p.resolve().parents)


if __name__ == "__main__":
    unittest.main()
