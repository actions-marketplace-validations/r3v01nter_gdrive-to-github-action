#!/usr/bin/env python3
"""Unit and integration tests importing and executing src/guardrails.py directly."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
GUARDRAILS_PATH = SRC_DIR / "guardrails.py"

sys.path.insert(0, str(SRC_DIR))
import guardrails  # noqa: E402

# Construct synthetic tokens dynamically so CI secret hygiene never flags test source.
FAKE_PRIV = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB"
FAKE_JWT = "eyJ" + "a" * 16 + ".eyJ" + "b" * 16 + "." + "c" * 16
FAKE_BEARER = "Authorization: " + "Bearer " + "x" * 28
FAKE_DB = "postgres://" + "admin" + ":" + "s3cr3tPass" + "@db.local/app"
FAKE_GH = "ghp" + "_" + "Z" * 24
FAKE_GHO = "gho" + "_" + "W" * 24
FAKE_AWS = "AKIA" + "0123456789ABCDEF"
FAKE_GOOGLE = "AIza" + "A" * 24
FAKE_SK = "sk" + "-" + "B" * 24
FAKE_PGP_PRIV = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG"
FAKE_STRIPE_SK = "sk" + "_live_" + "C" * 24
FAKE_STRIPE_RK = "rk" + "_live_" + "D" * 24
FAKE_SLACK_BOT = "xoxb" + "-" + "1234567890-1234567890-abcdefghijkl"
FAKE_SLACK_APP = "xapp" + "-1-" + "A0123456789-1234567890-abcdef"
FAKE_GITLAB = "glpat" + "-" + "E" * 22
FAKE_HF = "hf" + "_" + "F" * 24
FAKE_NPM = "npm" + "_" + "G" * 24
FAKE_SENDGRID = "SG" + "." + "H" * 22 + "." + "I" * 43


class GuardrailsTestSuite(unittest.TestCase):
    def _run_case(
        self,
        setup_fn,
        *,
        unzip_archives: bool = True,
        debug_listing: bool = False,
        skip_nested_zips: bool = False,
        exempt_gh_sha256: set[str] | None = None,
        max_raw_files: int = guardrails.DEFAULT_MAX_RAW_FILES,
        max_raw_bytes: int = guardrails.DEFAULT_MAX_RAW_BYTES,
        max_single_bytes: int = guardrails.DEFAULT_MAX_SINGLE_BYTES,
        max_unzip_total: int = guardrails.DEFAULT_MAX_UNZIP_TOTAL,
    ):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            setup_fn(raw_dir, target_dir)
            result = guardrails.run_guardrails(
                raw_dir=raw_dir,
                stage_dir=stage_dir,
                target_root=target_dir,
                unzip_archives=unzip_archives,
                debug_listing=debug_listing,
                skip_nested_zips=skip_nested_zips,
                exempt_gh_sha256=exempt_gh_sha256,
                max_raw_files=max_raw_files,
                max_raw_bytes=max_raw_bytes,
                max_single_bytes=max_single_bytes,
                max_unzip_total=max_unzip_total,
            )
            return result

    def test_clean_placeholders_and_safe_doc_names(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "guide.md").write_text(
                "Example header: Authorization: Bearer <PAT>\n"
                "DB format: postgres://user:<password>@host/db\n"
                "Token prefix mention: ghp_\n",
                encoding="utf-8",
            )
            (raw / "token_budget.md").write_text("# Token budget notes", encoding="utf-8")
            (raw / "secret_chapter.md").write_text("# Chapter 1", encoding="utf-8")
            (raw / "credentials_guide.md").write_text("# How credentials work", encoding="utf-8")
            (raw / ".env.example").write_text("API_KEY=your_key_here", encoding="utf-8")
            with zipfile.ZipFile(raw / "ok.zip", "w") as zf:
                zf.writestr("sub/chapter1.md", "# Chapter 1")

        res = self._run_case(setup)
        self.assertEqual(res.staged_count, 6)
        self.assertEqual(res.unzipped_count, 1)

    def test_zip_path_traversal_variants(self):
        for label, bad_name in (
            ("dotdot", "../escape.txt"),
            ("backslash", "..\\evil.txt"),
            ("absolute", "/etc/passwd"),
            ("drive-letter", "C:/Windows/System32/evil.txt"),
        ):
            with self.subTest(label=label):
                def setup(raw: pathlib.Path, target: pathlib.Path, name=bad_name):
                    with zipfile.ZipFile(raw / "evil.zip", "w") as zf:
                        zf.writestr(name, "boom")

                with self.assertRaisesRegex(guardrails.GuardrailError, "path traversal"):
                    self._run_case(setup)

    def test_zip_protected_github_dir(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "wf.zip", "w") as zf:
                zf.writestr(".github/workflows/evil.yml", "name: x")

        with self.assertRaisesRegex(guardrails.GuardrailError, "protected directory"):
            self._run_case(setup)

    def test_zip_symlink_blocked(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "sym.zip", "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")

        with self.assertRaisesRegex(guardrails.GuardrailError, "symlink"):
            self._run_case(setup)

    def test_zip_nested_block_and_skip(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as izf:
                izf.writestr(".env", "SECRET=1")
            with zipfile.ZipFile(raw / "outer.zip", "w") as ozf:
                ozf.writestr("clean.md", "# clean")
                ozf.writestr("nested/inner.zip", inner.getvalue())

        with self.assertRaisesRegex(guardrails.GuardrailError, "nested zip archive"):
            self._run_case(setup)

        res = self._run_case(setup, skip_nested_zips=True)
        self.assertEqual(res.staged_count, 1)
        self.assertEqual(res.skipped_nested_count, 1)

    def test_zip_case_collision_and_repo_case_collision(self):
        def setup_internal(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dup.zip", "w") as zf:
                zf.writestr("Note.md", "a")
                zf.writestr("note.md", "b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION"):
            self._run_case(setup_internal)

        def setup_repo(raw: pathlib.Path, target: pathlib.Path):
            (target / "README.md").write_text("existing", encoding="utf-8")
            (raw / "readme.md").write_text("incoming", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO"):
            self._run_case(setup_repo)

    def test_zip_collision_with_loose_file_and_duplicate_zip_entry(self):
        def setup_loose_vs_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "chapter.md").write_text("loose version", encoding="utf-8")
            with zipfile.ZipFile(raw / "bundle.zip", "w") as zf:
                zf.writestr("chapter.md", "zip version")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_loose_vs_zip)

        def setup_two_zips(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "a.zip", "w") as zf:
                zf.writestr("shared/note.md", "from a")
            with zipfile.ZipFile(raw / "b.zip", "w") as zf:
                zf.writestr("shared/note.md", "from b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_two_zips)

        def setup_dup_in_zip(raw: pathlib.Path, target: pathlib.Path):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(raw / "dup_exact.zip", "w") as zf:
                    zf.writestr("same.md", "first")
                    zf.writestr("same.md", "second")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_dup_in_zip)

    def test_file_vs_dir_collision(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "sub").write_text("loose file", encoding="utf-8")
            with zipfile.ZipFile(raw / "bundle.zip", "w") as zf:
                zf.writestr("sub/inside.md", "nested file")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup)

    def test_sensitive_credential_filenames(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            for name in (
                ".env",
                ".env.local",
                "credentials.json",
                "secrets.yaml",
                "token.json",
                "client_secret_123.json",
                "service-account-prod.json",
                ".npmrc",
                "id_ed25519",
            ):
                (raw / name).write_text("placeholder", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SENSITIVE_NAME"):
            self._run_case(setup)

    def test_zip_gbk_chinese_filename(self):
        # Build a genuine legacy non-UTF-8 (flag_bits & 0x800 == 0) GBK-encoded ZIP archive.
        import struct
        import zlib

        filename_bytes = "中文测试.md".encode("gbk")
        payload = "# 中文".encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, 0, 0, 0, crc, len(payload), len(payload), len(filename_bytes), 0,
        )
        cd_offset = len(local_hdr) + len(filename_bytes) + len(payload)
        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 0, 0, 0, crc, len(payload), len(payload),
            len(filename_bytes), 0, 0, 0, 0, 0, 0,
        )
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 1, 1, len(cd_hdr) + len(filename_bytes), cd_offset, 0,
        )
        raw_zip = local_hdr + filename_bytes + payload + cd_hdr + filename_bytes + eocd

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "zh.zip").write_bytes(raw_zip)
            res = guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
            self.assertEqual(res.staged_count, 1)
            self.assertTrue((stage_dir / "中文测试.md").is_file())
            self.assertEqual((stage_dir / "中文测试.md").read_text(encoding="utf-8"), "# 中文")

    def test_zip_stream_bomb_limit(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "big.zip", "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("inflate.txt", b"A" * 200000)

        with self.assertRaisesRegex(guardrails.GuardrailError, "exceeded ceiling"):
            self._run_case(setup, max_unzip_total=100000)

    def test_corrupt_zip_blocked_with_guardrail_error(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "corrupt.zip").write_text("not a real zip archive", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "invalid/corrupt zip archive"):
            self._run_case(setup)

    def test_encrypted_zip_blocked_with_guardrail_error(self):
        import struct
        import zlib

        filename_bytes = b"secret.md"
        payload = b"# hidden"
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        enc_flag = 0x1
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, enc_flag, 0, 0, 0, crc, len(payload), len(payload), len(filename_bytes), 0,
        )
        cd_offset = len(local_hdr) + len(filename_bytes) + len(payload)
        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, enc_flag, 0, 0, 0, crc, len(payload), len(payload),
            len(filename_bytes), 0, 0, 0, 0, 0, 0,
        )
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 1, 1, len(cd_hdr) + len(filename_bytes), cd_offset, 0,
        )
        encrypted_zip = local_hdr + filename_bytes + payload + cd_hdr + filename_bytes + eocd

        def setup_flag(raw: pathlib.Path, target: pathlib.Path):
            (raw / "encrypted.zip").write_bytes(encrypted_zip)

        with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted"):
            self._run_case(setup_flag)

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "pw.zip", "w") as zf:
                zf.writestr("locked.md", "hidden")
            with mock.patch.object(
                zipfile.ZipFile,
                "open",
                side_effect=RuntimeError("File 'locked.md' is encrypted, password required for extraction"),
            ):
                with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted"):
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir)

    def test_secret_content_rules_and_no_echo(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "a.txt").write_text(FAKE_PRIV, encoding="utf-8")
            (raw / "b.txt").write_text(FAKE_JWT, encoding="utf-8")
            (raw / "c.txt").write_text(FAKE_BEARER, encoding="utf-8")
            (raw / "d.txt").write_text(FAKE_DB, encoding="utf-8")
            (raw / "e.txt").write_text(FAKE_AWS, encoding="utf-8")
            (raw / "f.txt").write_text(FAKE_GOOGLE, encoding="utf-8")
            (raw / "g.txt").write_text(FAKE_SK, encoding="utf-8")
            (raw / "h.txt").write_text("oauth=" + FAKE_GHO, encoding="utf-8")
            (raw / "i.txt").write_text(
                '{"type": "service_account", "private_key": "' + "-----BEGIN " + 'PRIVATE KEY-----\\nMIIB"}',
                encoding="utf-8",
            )
            (raw / "j.txt").write_text(FAKE_PGP_PRIV, encoding="utf-8")
            (raw / "k.txt").write_text(FAKE_STRIPE_SK, encoding="utf-8")
            (raw / "k2.txt").write_text(FAKE_STRIPE_RK, encoding="utf-8")
            (raw / "l.txt").write_text(FAKE_SLACK_BOT, encoding="utf-8")
            (raw / "l2.txt").write_text(FAKE_SLACK_APP, encoding="utf-8")
            (raw / "m.txt").write_text(FAKE_GITLAB, encoding="utf-8")
            (raw / "n.txt").write_text(FAKE_HF, encoding="utf-8")
            (raw / "o.txt").write_text(FAKE_NPM, encoding="utf-8")
            (raw / "p.txt").write_text(FAKE_SENDGRID, encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup)
        msg = str(ctx.exception)
        for marker in (
            "SUSPECTED_SECRET:PRIVATE_KEY",
            "SUSPECTED_SECRET:JWT",
            "SUSPECTED_SECRET:BEARER_TOKEN",
            "SUSPECTED_SECRET:DB_URL_PASSWORD",
            "SUSPECTED_SECRET:AWS_ACCESS_KEY",
            "SUSPECTED_SECRET:GOOGLE_API_KEY",
            "SUSPECTED_SECRET:API_KEY_SK",
            "SUSPECTED_SECRET:GITHUB_TOKEN",
            "SUSPECTED_SECRET:GCP_SA_JSON",
            "SUSPECTED_SECRET:STRIPE_KEY",
            "SUSPECTED_SECRET:SLACK_TOKEN",
            "SUSPECTED_SECRET:GITLAB_TOKEN",
            "SUSPECTED_SECRET:HUGGINGFACE_TOKEN",
            "SUSPECTED_SECRET:NPM_TOKEN",
            "SUSPECTED_SECRET:SENDGRID_API_KEY",
        ):
            self.assertIn(marker, msg)
        for secret_val in (
            FAKE_JWT, FAKE_DB, FAKE_GHO, FAKE_AWS, FAKE_GOOGLE, FAKE_SK, "s3cr3tPass",
            FAKE_STRIPE_SK, FAKE_STRIPE_RK, FAKE_SLACK_BOT, FAKE_SLACK_APP,
            FAKE_GITLAB, FAKE_HF, FAKE_NPM, FAKE_SENDGRID,
        ):
            self.assertNotIn(secret_val, msg)

    def test_utf16_cross_chunk_and_single_nul_polyglot(self):
        def setup_utf16(raw: pathlib.Path, target: pathlib.Path):
            (raw / "u16.txt").write_bytes(("token=" + FAKE_GH).encode("utf-16-le"))

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_utf16)

        def setup_cross_chunk(raw: pathlib.Path, target: pathlib.Path):
            padding = "p" * (1024 * 1024 - 9) + " "
            (raw / "chunk.txt").write_text(padding + FAKE_GH, encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_cross_chunk)

        def setup_single_nul(raw: pathlib.Path, target: pathlib.Path):
            (raw / "poly.txt").write_bytes(b"\x00header\ntoken=" + FAKE_GH.encode("utf-8"))

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_single_nul)

    def test_mz_plaintext_scanned_while_valid_pe_skipped(self):
        # Plain text starting with "MZ" MUST NOT bypass secret scanning.
        def setup_mz_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "mz_notes.txt").write_text("MZ\nGITHUB_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_mz_text)

        # Genuine minimal MZ + PE\x00\x00 header MUST be treated as binary.
        pe_header = bytearray(128)
        pe_header[0:2] = b"MZ"
        pe_header[0x3C:0x40] = (0x40).to_bytes(4, "little")
        pe_header[0x40:0x44] = b"PE\x00\x00"
        self.assertTrue(guardrails.is_pe_executable(bytes(pe_header)))
        self.assertIsNone(guardrails.detect_text_encoding(bytes(pe_header)))
        self.assertFalse(guardrails.is_pe_executable(b"MZ plain text header"))
        self.assertEqual(guardrails.detect_text_encoding(b"MZ plain text header"), "utf-8")

    def test_id3_plaintext_scanned_while_valid_id3v2_skipped(self):
        def setup_id3_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "id3_notes.txt").write_text("ID3_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_id3_text)

        valid_id3 = b"ID3\x03\x00\x00\x00\x00\x00\x21"
        bad_version = b"ID3\x05\x00\x00\x00\x00\x00\x21"
        bad_revision = b"ID3\x03\x01\x00\x00\x00\x00\x21"
        bad_synchsafe = b"ID3\x03\x00\x00\x80\x00\x00\x00"
        self.assertTrue(guardrails.is_id3v2_audio(valid_id3))
        self.assertIsNone(guardrails.detect_text_encoding(valid_id3))
        self.assertFalse(guardrails.is_id3v2_audio(b"ID3 plain text"))
        self.assertEqual(guardrails.detect_text_encoding(b"ID3 plain text"), "utf-8")
        self.assertFalse(guardrails.is_id3v2_audio(bad_version))
        self.assertFalse(guardrails.is_id3v2_audio(bad_revision))
        self.assertFalse(guardrails.is_id3v2_audio(bad_synchsafe))

    def test_ascii_magic_polyglots_scanned_while_real_binaries_skipped(self):
        polyglots = {
            "gif.txt": "GIF89a\n1234567890\ntoken=" + FAKE_GH + "\n",
            "gif_single_nul.txt": "GIF89a\x001234567890\ntoken=" + FAKE_GH + "\n",
            "riff.txt": "RIFF1234WAVEfmt \ntoken=" + FAKE_GH + "\n",
            "ogg.txt": "OggS0123456789012345678901234\ntoken=" + FAKE_GH + "\n",
            "pdf.txt": "%PDF-1.7\n%comment\ntoken=" + FAKE_GH + "\n",
            "ftyp.txt": "0000ftypisom\ntoken=" + FAKE_GH + "\n",
            "sqlite.txt": "SQLite format 3\ntoken=" + FAKE_GH + "\n",
        }
        for name, content in polyglots.items():
            with self.subTest(polyglot=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, n=name, c=content):
                    (raw / n).write_bytes(c.encode("utf-8"))

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup)

        real_headers = {
            "gif": b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00",
            "wav": b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00",
            "ogg": b"OggS\x00\x02" + b"\x00" * 22 + b"\x01\x1e",
            "pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n",
            "mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
            "sqlite": b"SQLite format 3\x00\x10\x00\x01\x01",
        }
        for kind, hdr in real_headers.items():
            with self.subTest(real_binary=kind):
                self.assertIsNone(guardrails.detect_text_encoding(hdr))

    def test_unzip_disabled_warns_about_unscanned_zip(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "archive.zip", "w") as zf:
                zf.writestr("inside.md", "# inside")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup, unzip_archives=False)
        self.assertEqual(res.staged_count, 1)
        self.assertEqual(res.unzipped_count, 0)
        self.assertIn("::warning::unzip_archives=false", buf.getvalue())

    def test_root_scan_prunes_git_dir(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            (target_dir / ".git" / "objects" / "aa").mkdir(parents=True)
            (target_dir / ".git" / "objects" / "aa" / "bbcc").write_bytes(b"obj")
            (target_dir / "README.md").write_text("# Root", encoding="utf-8")
            (raw_dir / "note.md").write_text("# Incoming", encoding="utf-8")

            visited_dirs: list[str] = []
            real_walk = os.walk

            def spy_walk(top, *args, **kwargs):
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                    visited_dirs.append(dirpath)
                    yield dirpath, dirnames, filenames

            with mock.patch.object(guardrails.os, "walk", side_effect=spy_walk):
                res = guardrails.run_guardrails(raw_dir, stage_dir, target_dir)

            self.assertEqual(res.staged_count, 1)
            for d in visited_dirs:
                self.assertNotIn(".git", pathlib.Path(d).parts)

            # Regular root files are still scanned for Windows case collisions.
            (raw_dir / "readme.md").write_text("collision", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO"):
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir)

    def test_post_download_raw_bytes_ceiling(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "big.txt").write_bytes(b"A" * 2048)

        with self.assertRaisesRegex(guardrails.GuardrailError, "MAX_RAW_BYTES"):
            self._run_case(setup, max_raw_bytes=1024)

    def test_exempt_sha256_exact_match_and_streaming_hash(self):
        fixture_bytes = ("synthetic_fixture=" + FAKE_GH).encode("utf-8")
        fixture_sha = hashlib.sha256(fixture_bytes).hexdigest()

        def setup_exact(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes)

        def setup_tampered(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes + b" ")

        with mock.patch.object(
            pathlib.Path,
            "read_bytes",
            side_effect=AssertionError("read_bytes must not be used for SHA-256 hashing"),
        ):
            res = self._run_case(setup_exact, exempt_gh_sha256={fixture_sha})
        self.assertEqual(res.staged_count, 1)

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_tampered, exempt_gh_sha256={fixture_sha})

    def test_cli_invocation_writes_github_output(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "gdrive_raw"
            target_dir = td_path / "repo"
            out_file = td_path / "gh_output.txt"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "hello.md").write_text("# Hello", encoding="utf-8")

            env = dict(os.environ)
            env["RUNNER_TEMP"] = str(td_path)
            env["GITHUB_OUTPUT"] = str(out_file)
            env["UNZIP_ARCHIVES"] = "true"
            env["DEBUG_LISTING"] = "false"
            env["SKIP_NESTED_ZIPS"] = "false"
            env["EXEMPT_GH_SHA256"] = ""
            env["CLEAN_SUBDIR"] = ""

            proc = subprocess.run(
                [sys.executable, str(GUARDRAILS_PATH)],
                cwd=str(target_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            out_txt = out_file.read_text(encoding="utf-8")
            self.assertIn("staged_count=1", out_txt)
            self.assertIn("staged_bytes=7", out_txt)
            self.assertIn("unzipped_count=0", out_txt)
            self.assertIn("skipped_nested_count=0", out_txt)


if __name__ == "__main__":
    unittest.main()
