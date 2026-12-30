#!/usr/bin/env python3
"""Unit and integration tests importing and executing src/guardrails.py directly."""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
import zlib
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
GUARDRAILS_PATH = SRC_DIR / "guardrails.py"

sys.path.insert(0, str(SRC_DIR))
import guardrails  # noqa: E402

def _make_jwt(header: dict, payload: dict, sig_char: str = "c") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    p = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{h}.{p}.{sig_char * 16}"


# Construct synthetic tokens dynamically so CI secret hygiene never flags test source.
FAKE_PRIV = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB"
FAKE_JWT = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890", "role": "test"})
FAKE_BEARER = "Authorization: " + "Bearer " + "x" * 28
FAKE_DB = "postgres://" + "admin" + ":" + "s3cr3tPass" + "@db.local/app"
FAKE_GH = "ghp" + "_" + "Z" * 24
FAKE_GHO = "gho" + "_" + "W" * 24
FAKE_AWS = "AKIA" + "0123456789ABCDEF"
FAKE_AWS_TEMP = "ASIA" + "0123456789ABCDEF"
FAKE_GOOGLE = "AIza" + "A" * 24
FAKE_GOOGLE_OAUTH_SEC = "GOCSPX" + "-" + "J" * 24
FAKE_GOOGLE_OAUTH_TOK = "ya29" + "." + "K" * 28
FAKE_SK = "sk" + "-" + "B" * 24
FAKE_PGP_PRIV = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG"
FAKE_STRIPE_SK = "sk" + "_live_" + "C" * 24
FAKE_STRIPE_RK = "rk" + "_live_" + "D" * 24
FAKE_SLACK_BOT = "xoxb" + "-" + "1234567890-1234567890-abcdefghijkl"
FAKE_SLACK_APP = "xapp" + "-1-" + "A0123456789-1234567890-abcdef"
FAKE_SLACK_HOOK = "https://hooks.slack.com/services/" + "T12345678/" + "B12345678/" + "L" * 24
FAKE_GITLAB = "glpat" + "-" + "E" * 22
FAKE_HF = "hf" + "_" + "F" * 24
FAKE_NPM = "npm" + "_" + "G" * 24
FAKE_PYPI = "pypi" + "-AgEI" + "M" * 44
FAKE_SENDGRID = "SG" + "." + "H" * 22 + "." + "I" * 43
FAKE_TELEGRAM = "123456789:" + "AA" + "N" * 33


class GuardrailsTestSuite(unittest.TestCase):
    def _run_case(
        self,
        setup_fn,
        *,
        unzip_archives: bool = True,
        debug_listing: bool = False,
        skip_nested_zips: bool = False,
        allow_agent_config_files: bool = False,
        is_private_repo: bool = False,
        exempt_gh_sha256: set[str] | None = None,
        max_raw_files: int = guardrails.DEFAULT_MAX_RAW_FILES,
        max_staged_files: int = guardrails.DEFAULT_MAX_STAGED_FILES,
        max_raw_bytes: int = guardrails.DEFAULT_MAX_RAW_BYTES,
        max_single_bytes: int = guardrails.DEFAULT_MAX_SINGLE_BYTES,
        max_unzip_total: int = guardrails.DEFAULT_MAX_UNZIP_TOTAL,
        allow_build_config_files: bool = False,
        max_zip_entries: int = guardrails.DEFAULT_MAX_ZIP_ENTRIES,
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
                allow_agent_config_files=allow_agent_config_files,
                is_private_repo=is_private_repo,
                exempt_gh_sha256=exempt_gh_sha256,
                max_raw_files=max_raw_files,
                max_staged_files=max_staged_files,
                max_raw_bytes=max_raw_bytes,
                max_single_bytes=max_single_bytes,
                max_unzip_total=max_unzip_total,
                allow_build_config_files=allow_build_config_files,
                max_zip_entries=max_zip_entries,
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

                with self.assertRaisesRegex(guardrails.GuardrailError, "path traversal") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_zip_protected_github_dir(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "wf.zip", "w") as zf:
                zf.writestr(".github/workflows/evil.yml", "name: x")

        with self.assertRaisesRegex(guardrails.GuardrailError, "protected directory") as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_permanent_protected_ide_and_git_paths_cannot_be_overridden(self):
        paths = (
            ".vscode/tasks.json",
            "nested/.devcontainer/devcontainer.json",
            ".idea/workspace.xml",
            ".husky/pre-commit",
            "pkg/.githooks/post-merge",
            ".gitmodules",
            "sub/.gitattributes",
            "sub/.gitignore",
            ".envrc",
            ".direnv/env",
        )
        for bad_path in paths:
            with self.subTest(path=bad_path):
                def setup(raw: pathlib.Path, target: pathlib.Path, bp=bad_path):
                    with zipfile.ZipFile(raw / "rce.zip", "w") as zf:
                        zf.writestr(bp, "malicious")

                with self.assertRaisesRegex(guardrails.GuardrailError, "protected directory/file") as ctx:
                    self._run_case(setup, allow_agent_config_files=True)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_agent_config_files_blocked_by_default_and_opt_in_with_warning(self):
        agent_paths = (
            ".mcp.json",
            "nested/mcp.json",
            ".cursor/rules/evil.mdc",
            ".claude/settings.json",
            ".gemini/GEMINI.md",
            ".windsurf/rules.md",
            ".cline/config.json",
            ".roo/mode.json",
            ".codex/config.toml",
            ".continue/config.json",
            ".junie/guidelines.md",
            ".kiro/settings.json",
            ".amazonq/rules/a.md",
            ".opencode/config.json",
            ".agent/rules.md",
            ".agents/skills/a.md",
            "opencode.json",
            "sub/opencode.jsonc",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "sub/AGENTS.md",
            "sub/AGENTS.override.md",
            "GEMINI.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".roorules",
            ".aider.conf.yml",
        )
        for ap in agent_paths:
            with self.subTest(agent_path=ap):
                def setup(raw: pathlib.Path, target: pathlib.Path, p=ap):
                    with zipfile.ZipFile(raw / "agent.zip", "w") as zf:
                        zf.writestr(p, "# instructions")

                with self.assertRaisesRegex(guardrails.GuardrailError, "AGENT_CONFIG_BLOCKED") as ctx:
                    self._run_case(setup, allow_agent_config_files=False)
                self.assertEqual(ctx.exception.error_code, "AGENT_CONFIG_BLOCKED")

        def setup_single(raw: pathlib.Path, target: pathlib.Path):
            (raw / "AGENTS.md").write_text("# agents", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup_single, allow_agent_config_files=True)
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::allow_agent_config_files=true", buf.getvalue())

    def test_windows_unsafe_filenames_blocked_in_zip(self):
        bad_names = (
            "sub/a:b.md",
            "query?.md",
            "star*.md",
            "lt<.md",
            "gt>.md",
            "pipe|.md",
            'quote".md',
            "trailing_space ",
            "trailing_dot.",
            "CON.txt",
            "nul",
            "dir/aux/file.md",
            "LPT1.md",
            "COM9",
        )
        for bn in bad_names:
            with self.subTest(bad_name=bn):
                def setup(raw: pathlib.Path, target: pathlib.Path, name=bn):
                    with zipfile.ZipFile(raw / "win.zip", "w") as zf:
                        zf.writestr(name, "payload")

                with self.assertRaisesRegex(guardrails.GuardrailError, "WINDOWS_UNSAFE_FILENAME") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "WINDOWS_UNSAFE_FILENAME")

    def test_directory_case_collisions_staged_and_repo(self):
        def setup_staged_dir(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dircase.zip", "w") as zf:
                zf.writestr("Docs/a.md", "a")
                zf.writestr("docs/b.md", "b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "DIR_CASE_COLLISION") as ctx:
            self._run_case(setup_staged_dir)
        self.assertEqual(ctx.exception.error_code, "CASE_COLLISION")

        def setup_repo_dir(raw: pathlib.Path, target: pathlib.Path):
            (target / "Docs").mkdir()
            (target / "Docs" / "existing.md").write_text("old", encoding="utf-8")
            (raw / "docs").mkdir()
            (raw / "docs" / "new.md").write_text("new", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "DIR_CASE_COLLISION_WITH_REPO") as ctx2:
            self._run_case(setup_repo_dir)
        self.assertEqual(ctx2.exception.error_code, "CASE_COLLISION")

        # Ancestor directory case collision on target_subdir itself (e.g. repo has Docs/, target_subdir is docs/inbox).
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            (repo_root / "Docs").mkdir(parents=True)
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO") as ctx3:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx3.exception.error_code, "CASE_COLLISION")

        # Regular file blocking target_subdir ancestor directory -> PATH_COLLISION.
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            repo_root.mkdir()
            (repo_root / "docs").write_text("i am a file", encoding="utf-8")
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION") as ctx4:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx4.exception.error_code, "PATH_COLLISION")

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
                "rclone.conf",
                ".git-credentials",
                "_netrc",
                "terraform.tfstate",
                "terraform.tfstate.backup",
                "prod.tfvars",
                "AuthKey.p8",
                "deploy.ppk",
                "office.ovpn",
            ):
                (raw / name).write_text("placeholder", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SENSITIVE_NAME") as ctx:
            self._run_case(setup, is_private_repo=True)
        self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
        msg = str(ctx.exception)
        for expected in ("rclone.conf", ".git-credentials", "_netrc", "terraform.tfstate", "prod.tfvars", "AuthKey.p8", "deploy.ppk", "office.ovpn"):
            self.assertIn(expected, msg)

    def test_zip_gbk_chinese_filename(self):
        # Build a genuine legacy non-UTF-8 (flag_bits & 0x800 == 0) GBK-encoded ZIP archive.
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

        with self.assertRaisesRegex(guardrails.GuardrailError, "exceeded ceiling") as ctx:
            self._run_case(setup, max_unzip_total=100000)
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_zip_file_count_bomb_blocked_before_full_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "many.zip", "w") as zf:
                for idx in range(20):
                    zf.writestr(f"f_{idx:02d}.txt", "x")

            with self.assertRaisesRegex(guardrails.GuardrailError, "MAX_STAGED_FILES") as ctx:
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir, max_staged_files=10)
            self.assertEqual(ctx.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")
            extracted = [p for p in stage_dir.rglob("*") if p.is_file()]
            self.assertLessEqual(len(extracted), 10)

    def test_corrupt_zip_blocked_with_guardrail_error(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "corrupt.zip").write_text("not a real zip archive", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "invalid/corrupt zip archive") as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "CORRUPT_ZIP")

    def test_encrypted_zip_blocked_with_guardrail_error(self):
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

        with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx:
            self._run_case(setup_flag)
        self.assertEqual(ctx.exception.error_code, "ENCRYPTED_ZIP")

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
                with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx2:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                self.assertEqual(ctx2.exception.error_code, "ENCRYPTED_ZIP")

    def test_secret_content_rules_and_no_echo(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "a.txt").write_text(FAKE_PRIV, encoding="utf-8")
            (raw / "b.txt").write_text(FAKE_JWT, encoding="utf-8")
            (raw / "c.txt").write_text(FAKE_BEARER, encoding="utf-8")
            (raw / "d.txt").write_text(FAKE_DB, encoding="utf-8")
            (raw / "e.txt").write_text(FAKE_AWS, encoding="utf-8")
            (raw / "e2.txt").write_text(FAKE_AWS_TEMP, encoding="utf-8")
            (raw / "f.txt").write_text(FAKE_GOOGLE, encoding="utf-8")
            (raw / "f2.txt").write_text(FAKE_GOOGLE_OAUTH_SEC, encoding="utf-8")
            (raw / "f3.txt").write_text(FAKE_GOOGLE_OAUTH_TOK, encoding="utf-8")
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
            (raw / "l3.txt").write_text(FAKE_SLACK_HOOK, encoding="utf-8")
            (raw / "m.txt").write_text(FAKE_GITLAB, encoding="utf-8")
            (raw / "n.txt").write_text(FAKE_HF, encoding="utf-8")
            (raw / "o.txt").write_text(FAKE_NPM, encoding="utf-8")
            (raw / "o2.txt").write_text(FAKE_PYPI, encoding="utf-8")
            (raw / "p.txt").write_text(FAKE_SENDGRID, encoding="utf-8")
            (raw / "q.txt").write_text(FAKE_TELEGRAM, encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
        msg = str(ctx.exception)
        for marker in (
            "SUSPECTED_SECRET:PRIVATE_KEY",
            "SUSPECTED_SECRET:JWT",
            "SUSPECTED_SECRET:BEARER_TOKEN",
            "SUSPECTED_SECRET:DB_URL_PASSWORD",
            "SUSPECTED_SECRET:AWS_ACCESS_KEY",
            "SUSPECTED_SECRET:GOOGLE_API_KEY",
            "SUSPECTED_SECRET:GOOGLE_OAUTH_CLIENT_SECRET",
            "SUSPECTED_SECRET:GOOGLE_OAUTH_ACCESS_TOKEN",
            "SUSPECTED_SECRET:API_KEY_SK",
            "SUSPECTED_SECRET:GITHUB_TOKEN",
            "SUSPECTED_SECRET:GCP_SA_JSON",
            "SUSPECTED_SECRET:STRIPE_KEY",
            "SUSPECTED_SECRET:SLACK_TOKEN",
            "SUSPECTED_SECRET:SLACK_WEBHOOK",
            "SUSPECTED_SECRET:GITLAB_TOKEN",
            "SUSPECTED_SECRET:HUGGINGFACE_TOKEN",
            "SUSPECTED_SECRET:NPM_TOKEN",
            "SUSPECTED_SECRET:PYPI_TOKEN",
            "SUSPECTED_SECRET:SENDGRID_API_KEY",
            "SUSPECTED_SECRET:TELEGRAM_BOT_TOKEN",
        ):
            self.assertIn(marker, msg)
        for secret_val in (
            FAKE_JWT, FAKE_DB, FAKE_GHO, FAKE_AWS, FAKE_AWS_TEMP, FAKE_GOOGLE,
            FAKE_GOOGLE_OAUTH_SEC, FAKE_GOOGLE_OAUTH_TOK, FAKE_SK, "s3cr3tPass",
            FAKE_STRIPE_SK, FAKE_STRIPE_RK, FAKE_SLACK_BOT, FAKE_SLACK_APP,
            FAKE_SLACK_HOOK, FAKE_GITLAB, FAKE_HF, FAKE_NPM, FAKE_PYPI,
            FAKE_SENDGRID, FAKE_TELEGRAM,
        ):
            self.assertNotIn(secret_val, msg)

    def test_utf16_utf32_cross_chunk_and_single_nul_polyglot(self):
        for enc_name in ("utf-16-le", "utf-32-le", "utf-32-be"):
            with self.subTest(encoding=enc_name):
                def setup_enc(raw: pathlib.Path, target: pathlib.Path, enc=enc_name):
                    (raw / f"{enc}.txt").write_bytes(("token=" + FAKE_GH).encode(enc))

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup_enc)

        # BOM-less UTF-32 LE/BE detection must NOT be skipped as >10% NUL binary.
        raw_u32_le = ("token=" + FAKE_GH).encode("utf-32-le")[4:]
        raw_u32_be = ("token=" + FAKE_GH).encode("utf-32-be")[4:]
        self.assertEqual(guardrails.detect_text_encoding(raw_u32_le), "utf-32-le")
        self.assertEqual(guardrails.detect_text_encoding(raw_u32_be), "utf-32-be")

        # Odd-length BOM-less UTF-16 LE/BE (e.g. trailing 1 byte) MUST still be detected and scanned.
        odd_u16_le = ("token=" + FAKE_GH).encode("utf-16-le")[2:] + b"!"
        odd_u16_be = ("token=" + FAKE_GH).encode("utf-16-be")[2:] + b"!"
        self.assertEqual(len(odd_u16_le) % 2, 1)
        self.assertEqual(guardrails.detect_text_encoding(odd_u16_le), "utf-16-le")
        self.assertEqual(guardrails.detect_text_encoding(odd_u16_be), "utf-16-be")
        for label, payload in (("odd_u16_le", odd_u16_le), ("odd_u16_be", odd_u16_be)):
            with self.subTest(odd_utf16=label):
                def setup_odd(raw: pathlib.Path, target: pathlib.Path, b=payload):
                    (raw / "odd.txt").write_bytes(b)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup_odd)

        def setup_cross_chunk(raw: pathlib.Path, target: pathlib.Path):
            padding = "p" * (1024 * 1024 - 9) + " "
            (raw / "chunk.txt").write_text(padding + FAKE_GH, encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_cross_chunk)

        def setup_single_nul(raw: pathlib.Path, target: pathlib.Path):
            (raw / "poly.txt").write_bytes(b"\x00header\ntoken=" + FAKE_GH.encode("utf-8"))

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_single_nul)

    def test_not_implemented_zip_compression_mapped_to_guardrail_error(self):
        # Case 1: compress_type == 99 (WinZip AES-256) -> ENCRYPTED_ZIP
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "aes.zip", "w") as zf:
                zf.writestr("aes.md", "hidden")
            real_infolist = zipfile.ZipFile.infolist

            def fake_aes_infolist(self):
                infos = real_infolist(self)
                for i in infos:
                    i.compress_type = 99
                return infos

            with mock.patch.object(zipfile.ZipFile, "infolist", fake_aes_infolist):
                with mock.patch.object(zipfile.ZipFile, "open", side_effect=NotImplementedError("compression type 99 (AES)")):
                    with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx:
                        guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                    self.assertEqual(ctx.exception.error_code, "ENCRYPTED_ZIP")

        # Case 2: unsupported non-encrypted compression (e.g. Deflate64) -> CORRUPT_ZIP
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "d64.zip", "w") as zf:
                zf.writestr("d64.md", "data")
            with mock.patch.object(zipfile.ZipFile, "open", side_effect=NotImplementedError("compression type 9 (deflate64)")):
                with self.assertRaisesRegex(guardrails.GuardrailError, "unsupported/corrupt zip compression") as ctx2:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                self.assertEqual(ctx2.exception.error_code, "CORRUPT_ZIP")

    def test_mz_plaintext_scanned_while_valid_pe_skipped(self):
        def setup_mz_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "mz_notes.txt").write_text("MZ\nGITHUB_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_mz_text)

        # Spoofed MZ + PE\x00\x00 header with pure plaintext secret after PE signature MUST be scanned.
        fake_pe = bytearray(0x44)
        fake_pe[0:2] = b"MZ"
        fake_pe[0x3C:0x40] = (0x40).to_bytes(4, "little")
        fake_pe[0x40:0x44] = b"PE\x00\x00"
        fake_pe_bytes = bytes(fake_pe) + ("GITHUB_TOKEN=" + FAKE_GH + "\n").encode("utf-8")
        self.assertFalse(guardrails.is_pe_executable(fake_pe_bytes))
        self.assertEqual(guardrails.detect_text_encoding(fake_pe_bytes), "utf-8")

        def setup_fake_pe(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof.bin").write_bytes(fake_pe_bytes)

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_fake_pe)

        # Genuine minimal MZ + PE\x00\x00 header with binary payload after it MUST be skipped.
        pe_header = bytearray(128)
        pe_header[0:2] = b"MZ"
        pe_header[0x3C:0x40] = (0x40).to_bytes(4, "little")
        pe_header[0x40:0x44] = b"PE\x00\x00"
        self.assertTrue(guardrails.is_pe_executable(bytes(pe_header)))
        self.assertIsNone(guardrails.detect_text_encoding(bytes(pe_header)))
        self.assertFalse(guardrails.is_pe_executable(b"MZ plain text header"))
        self.assertEqual(guardrails.detect_text_encoding(b"MZ plain text header"), "utf-8")

        # Real binary with many 32-bit zero high bytes must be skipped BEFORE BOM-less UTF-32 heuristics.
        bin_with_u32_zeros = b"\x00\x00\x00\x18ftypmp42" + (b"a\x00\x00\x00" * 20)
        self.assertIsNone(guardrails.detect_text_encoding(bin_with_u32_zeros))

    def test_id3_plaintext_scanned_while_valid_id3v2_skipped(self):
        def setup_id3_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "id3_notes.txt").write_text("ID3_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_id3_text)

        # Valid ID3v2 header WITHOUT real binary evidence must still be scanned.
        fake_id3_utf8 = b"ID3\x03\x00\x00\x00\x00\x00\x21token=" + FAKE_GH.encode("utf-8")
        self.assertFalse(guardrails.is_id3v2_audio(fake_id3_utf8))
        self.assertEqual(guardrails.detect_text_encoding(fake_id3_utf8), "utf-8")

        valid_id3 = b"ID3\x03\x00\x00\x00\x00\x00\x21\xff\xfb\x90\x00\x00\x00"
        bad_version = b"ID3\x05\x00\x00\x00\x00\x00\x21\xff\xfb"
        bad_revision = b"ID3\x03\x01\x00\x00\x00\x00\x21\xff\xfb"
        bad_synchsafe = b"ID3\x03\x00\x00\x80\x00\x00\x00\xff\xfb"
        self.assertTrue(guardrails.is_id3v2_audio(valid_id3))
        self.assertIsNone(guardrails.detect_text_encoding(valid_id3))
        self.assertFalse(guardrails.is_id3v2_audio(b"ID3 plain text"))
        self.assertEqual(guardrails.detect_text_encoding(b"ID3 plain text"), "utf-8")
        self.assertFalse(guardrails.is_id3v2_audio(bad_version))
        self.assertFalse(guardrails.is_id3v2_audio(bad_revision))
        self.assertFalse(guardrails.is_id3v2_audio(bad_synchsafe))

    def test_ascii_and_short_magic_polyglots_scanned_while_real_binaries_skipped(self):
        polyglots = {
            "gif.txt": b"GIF89a\n1234567890\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "gif_single_nul.txt": b"GIF89a\x001234567890\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "riff.txt": b"RIFF1234WAVEfmt \ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "ogg.txt": b"OggS0123456789012345678901234\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "pdf.txt": b"%PDF-1.7\n%comment\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "ftyp.txt": b"0000ftypisom\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "sqlite.txt": b"SQLite format 3\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "gzip_fake.txt": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03token=" + FAKE_GH.encode("utf-8"),
            "jpeg_fake.txt": b"\xff\xd8\xff\x00token=" + FAKE_GH.encode("utf-8"),
        }
        for name, content in polyglots.items():
            with self.subTest(polyglot=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, n=name, c=content):
                    (raw / n).write_bytes(c)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup)

        real_headers = {
            "gif": b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00",
            "wav": b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00",
            "ogg": b"OggS\x00\x02" + b"\x00" * 22 + b"\x01\x1e\x01vorbis\x00\x00\x00\x00",
            "pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n",
            "mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
            "sqlite": b"SQLite format 3\x00\x10\x00\x01\x01",
            "gzip": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\xc1\x01\x0d\x00\x00\x00\xc2\xa0",
            "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xdb",
        }
        for kind, hdr in real_headers.items():
            with self.subTest(real_binary=kind):
                self.assertIsNone(guardrails.detect_text_encoding(hdr))

    def test_public_repo_redaction_and_safe_log_str(self):
        self.assertEqual(guardrails.safe_log_str("::error::spoof\nline2"), r"\::error::spoof\x0aline2")

        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "private_diary.md").write_text("tok=" + FAKE_GH, encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as pub_ctx:
            self._run_case(setup, is_private_repo=False, debug_listing=False)
        self.assertNotIn("private_diary.md", str(pub_ctx.exception))
        self.assertIn("<redacted:", str(pub_ctx.exception))

        with self.assertRaises(guardrails.GuardrailError) as priv_ctx:
            self._run_case(setup, is_private_repo=True, debug_listing=False)
        self.assertIn("private_diary.md", str(priv_ctx.exception))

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

        with self.assertRaisesRegex(guardrails.GuardrailError, "MAX_RAW_BYTES") as ctx:
            self._run_case(setup, max_raw_bytes=1024)
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_exempt_sha256_exact_match_and_streaming_hash(self):
        fixture_bytes = ("synthetic_fixture=" + FAKE_GH).encode("utf-8")
        fixture_sha = hashlib.sha256(fixture_bytes).hexdigest()

        def setup_exact(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes)

        def setup_tampered(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes + b" ")

        buf = io.StringIO()
        with mock.patch.object(
            pathlib.Path,
            "read_bytes",
            side_effect=AssertionError("read_bytes must not be used for SHA-256 hashing"),
        ), contextlib.redirect_stdout(buf):
            res = self._run_case(setup_exact, exempt_gh_sha256={fixture_sha})
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::Allowlist exemption applied", buf.getvalue())
        self.assertIn("exempt_github_token_sha256 exact SHA256 match", buf.getvalue())

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_tampered, exempt_gh_sha256={fixture_sha})

    def test_cli_invocation_writes_github_output_and_error_code(self):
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
            env["ALLOW_AGENT_CONFIG_FILES"] = "false"
            env["IS_PRIVATE_REPO"] = "false"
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

            # Corrupt ZIP via CLI must emit error_code=CORRUPT_ZIP
            out_file.write_text("", encoding="utf-8")
            (raw_dir / "broken.zip").write_text("not a zip", encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, str(GUARDRAILS_PATH)],
                cwd=str(target_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("error_code=CORRUPT_ZIP", out_file.read_text(encoding="utf-8"))
            self.assertNotIn("broken.zip", proc2.stdout + proc2.stderr)

    def test_f01_binary_magic_and_nul_padded_secrets_blocked(self):
        # Genuine binary headers stay classified as None by detect_text_encoding,
        # yet scan_file_for_secrets extracts printable ASCII & UTF-16LE/BE runs and blocks embedded tokens.
        cases = {
            "png_ascii.bin": b"\x89PNG\r\n\x1a\n" + b"\x00\x01\x02\x03" + ("token=" + FAKE_GH).encode("ascii"),
            "elf_ascii.bin": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16 + ("AWS=" + FAKE_AWS).encode("ascii"),
            "nul_1000_ascii.bin": (b"\x00" * 1000) + ("token=" + FAKE_GH).encode("ascii"),
            "header_8192_utf16le.txt": (b"A" * 8192) + ("token=" + FAKE_GH).encode("utf-16-le"),
            "png_utf16be.bin": b"\x89PNG\r\n\x1a\n" + b"\x00" * 12 + ("token=" + FAKE_GH).encode("utf-16-be"),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, n=name, p=payload):
                    (raw / n).write_bytes(p)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))
                self.assertNotIn(FAKE_AWS, str(ctx.exception))

        # Clean real PNG/ELF bytes without secrets still pass cleanly.
        def setup_clean_bins(raw: pathlib.Path, target: pathlib.Path):
            (raw / "clean.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01")
            (raw / "clean.elf").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

        res = self._run_case(setup_clean_bins)
        self.assertEqual(res.staged_count, 2)

    def test_m01_symlink_ancestor_blocked_in_guardrails(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unsupported on platform")
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            (repo_root / "real_docs").mkdir(parents=True)
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            try:
                os.symlink(repo_root / "real_docs", repo_root / "alias_docs")
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaises(guardrails.GuardrailError) as ctx:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "alias_docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_m04_container_magic_office_tar_gzip_and_unsupported(self):
        # Disguised ZIP (.md) -> DISGUISED_ARCHIVE
        def setup_disguised_md(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "bundle.md", "w") as zf:
                zf.writestr("hello.txt", "hi")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup_disguised_md)
        self.assertEqual(ctx.exception.error_code, "DISGUISED_ARCHIVE")

        # Nested disguised ZIP (inner.jar inside outer.zip) -> DISGUISED_ARCHIVE
        def setup_nested_jar(raw: pathlib.Path, target: pathlib.Path):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as izf:
                izf.writestr("payload.txt", "x")
            with zipfile.ZipFile(raw / "outer.zip", "w") as ozf:
                ozf.writestr("lib/inner.jar", inner.getvalue())

        with self.assertRaises(guardrails.GuardrailError) as ctx_jar:
            self._run_case(setup_nested_jar)
        self.assertEqual(ctx_jar.exception.error_code, "DISGUISED_ARCHIVE")

        # Clean .pptx passes; secret-bearing .docx and .pptx fail closed
        def setup_clean_pptx(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "deck.pptx", "w") as zf:
                zf.writestr("ppt/slides/slide1.xml", "<a:t>Hello slides</a:t>")

        self.assertEqual(self._run_case(setup_clean_pptx).staged_count, 1)

        for ext, inner_path in ((".docx", "word/document.xml"), (".pptx", "ppt/slides/slide1.xml")):
            with self.subTest(office_ext=ext):
                def setup_secret_office(raw: pathlib.Path, target: pathlib.Path, e=ext, ip=inner_path):
                    with zipfile.ZipFile(raw / f"secret{e}", "w") as zf:
                        zf.writestr(ip, f"<t>{FAKE_GH}</t>")

                with self.assertRaises(guardrails.GuardrailError) as ctx_off:
                    self._run_case(setup_secret_office)
                self.assertEqual(ctx_off.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_off.exception))

        # .tar.gz and .gz containing secret -> SECRET_DETECTED
        def setup_targz(raw: pathlib.Path, target: pathlib.Path):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                data = ("tok=" + FAKE_GH).encode("utf-8")
                ti = tarfile.TarInfo("dir/secret.txt")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            (raw / "pack.tar.gz").write_bytes(buf.getvalue())

        with self.assertRaises(guardrails.GuardrailError) as ctx_tg:
            self._run_case(setup_targz)
        self.assertEqual(ctx_tg.exception.error_code, "SECRET_DETECTED")

        def setup_gz(raw: pathlib.Path, target: pathlib.Path):
            (raw / "blob.gz").write_bytes(gzip.compress(("tok=" + FAKE_GH).encode("utf-8")))

        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")

        # 7z and RAR magics -> UNSUPPORTED_ARCHIVE
        for fname, magic in (("a.7z", b"7z\xbc\xaf\x27\x1c\x00\x04"), ("b.rar", b"Rar!\x1a\x07\x01\x00")):
            with self.subTest(archive=fname):
                def setup_unsup(raw: pathlib.Path, target: pathlib.Path, fn=fname, m=magic):
                    (raw / fn).write_bytes(m + b"\x00" * 16)

                with self.assertRaises(guardrails.GuardrailError) as ctx_un:
                    self._run_case(setup_unsup)
                self.assertEqual(ctx_un.exception.error_code, "UNSUPPORTED_ARCHIVE")

    def test_m05_deep_utf32_glued_jwt_overlap_zerowidth_and_gcp_gap(self):
        # Build genuine non-eyJ JWTs starting with eyI and ewog
        jwt_eyi_hdr = base64.urlsafe_b64encode(b'{" alg":"HS256"}').rstrip(b"=").decode("ascii")
        jwt_eyi_pay = base64.urlsafe_b64encode(b'{"sub":"u123"}').rstrip(b"=").decode("ascii")
        jwt_eyi = f"{jwt_eyi_hdr}.{jwt_eyi_pay}." + "c" * 16
        self.assertTrue(jwt_eyi.startswith("eyI"), msg=jwt_eyi)
        jwt_ewog_hdr = base64.urlsafe_b64encode(b'{\n "alg":"HS256"}').rstrip(b"=").decode("ascii")
        jwt_ewog_pay = base64.urlsafe_b64encode(b'{"sub":"u456"}').rstrip(b"=").decode("ascii")
        jwt_ewog = f"{jwt_ewog_hdr}.{jwt_ewog_pay}." + "s" * 16
        self.assertTrue(jwt_ewog.startswith("ewog"), msg=jwt_ewog)

        # Long 2500-char JWT crossing the 1 MiB chunk boundary
        long_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"pad": "x" * 1800}, sig_char="z")
        self.assertGreater(len(long_jwt), 2400)

        # Zero-width obfuscated token & \uXXXX JSON escape
        zw_tok = FAKE_GH[:3] + "\u200b" + FAKE_GH[3:]
        u_esc_tok = "\\u0067" + FAKE_GH[1:]

        # Large-gap GCP SA JSON (> 600 chars between type and private_key)
        big_gap_sa = '{"type":"service_account","note":"' + ("a" * 2000) + '","private_key":"-----BEGIN ' + 'PRIVATE KEY-----\\nMIIB"}'

        cases = {
            "png_utf32le.bin": (b"\x89PNG\r\n\x1a\n" + b"\x00" * 12 + ("tok=" + FAKE_GH).encode("utf-32-le"), "GITHUB_TOKEN"),
            "hdr8192_utf32le.txt": (b"A" * 8192 + ("tok=" + FAKE_GH).encode("utf-32-le"), "GITHUB_TOKEN"),
            "utf16_ascii_tail.bin": (("header text\n" * 40).encode("utf-16-le") + ("tok=" + FAKE_GH).encode("ascii"), "GITHUB_TOKEN"),
            "elf_glued_ghp.bin": (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"ELF" + FAKE_GH.encode("ascii"), "GITHUB_TOKEN"),
            "nul_aaaa_glued.bin": (b"\x00" * 1000 + b"AAAA" + FAKE_GH.encode("ascii"), "GITHUB_TOKEN"),
            "jwt_eyi.txt": (jwt_eyi.encode("utf-8"), "JWT"),
            "jwt_ewog.txt": (jwt_ewog.encode("utf-8"), "JWT"),
            "jwt_cross_chunk.txt": (("p" * (1024 * 1024 - 101) + " ").encode("utf-8") + long_jwt.encode("utf-8"), "JWT"),
            "zerowidth.txt": (zw_tok.encode("utf-8"), "GITHUB_TOKEN"),
            "json_uescape.txt": (u_esc_tok.encode("utf-8"), "GITHUB_TOKEN"),
            "gcp_large_gap.txt": (big_gap_sa.encode("utf-8"), "GCP_SA_JSON"),
        }
        for name, (payload, expected_rule) in cases.items():
            with self.subTest(case=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, fn=name, p=payload):
                    (raw / fn).write_bytes(p)

                with self.assertRaisesRegex(guardrails.GuardrailError, f"SUSPECTED_SECRET:{expected_rule}") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

    def test_m06_path_sensitive_rules_and_generic_high_entropy(self):
        sensitive_paths = (
            ".aws/credentials",
            ".docker/config.json",
            ".kube/config",
            "gcp/application_default_credentials.json",
            ".ssh/config",
            ".ssh/authorized_keys",
            "gcloud/credentials.db",
        )
        for sp in sensitive_paths:
            with self.subTest(sensitive_path=sp):
                def setup(raw: pathlib.Path, target: pathlib.Path, p=sp):
                    fp = raw / p
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("stub", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

        # High-entropy generic password / api_key assignments blocked
        for label, line in (
            ("password", "password=" + "Tr0ub4dor&X9!mK2qZ8w"),
            ("api_key", 'api_key: "' + "aB3dE5fG7hJ9kL1mN3pQ" + '"'),
        ):
            with self.subTest(generic=label):
                def setup_gen(raw: pathlib.Path, target: pathlib.Path, ln=line):
                    (raw / "cfg.yaml").write_text(ln + "\n", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_g:
                    self._run_case(setup_gen)
                self.assertEqual(ctx_g.exception.error_code, "SECRET_DETECTED")

        # Placeholders still allowed
        def setup_ph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "docs.md").write_text(
                "password=<your_strong_password_here>\n"
                "api_key=example_placeholder_value_1234\n"
                "client_secret=synthetic_dummy_secret_value\n",
                encoding="utf-8",
            )

        self.assertEqual(self._run_case(setup_ph).staged_count, 1)

    def test_m07_tiered_protection_and_allow_build_config_files(self):
        for p in (".gitconfig", "proj.code-workspace", ".pip/pip.conf", ".circleci/config.yml", ".zed/settings.json", "Jenkinsfile"):
            with self.subTest(permanent=p):
                def setup(raw: pathlib.Path, target: pathlib.Path, path=p):
                    with zipfile.ZipFile(raw / "perm.zip", "w") as zf:
                        zf.writestr(path, "x")

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup, allow_agent_config_files=True, allow_build_config_files=True)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

        for ap in (".trae/rules.md", ".muserules", ".goosehints"):
            with self.subTest(agent=ap):
                def setup_a(raw: pathlib.Path, target: pathlib.Path, path=ap):
                    with zipfile.ZipFile(raw / "ag.zip", "w") as zf:
                        zf.writestr(path, "rules")

                with self.assertRaises(guardrails.GuardrailError) as ctx_a:
                    self._run_case(setup_a, allow_agent_config_files=False)
                self.assertEqual(ctx_a.exception.error_code, "AGENT_CONFIG_BLOCKED")

        for bp in ("Makefile", "pyproject.toml", "setup.py", "build.rs", ".cargo/config.toml", ".yarnrc.yml"):
            with self.subTest(build=bp):
                def setup_b(raw: pathlib.Path, target: pathlib.Path, path=bp):
                    with zipfile.ZipFile(raw / "bld.zip", "w") as zf:
                        zf.writestr(path, "all:\n\techo ok\n")

                with self.assertRaises(guardrails.GuardrailError) as ctx_b:
                    self._run_case(setup_b, allow_build_config_files=False)
                self.assertEqual(ctx_b.exception.error_code, "BUILD_CONFIG_BLOCKED")

        def setup_mk(raw: pathlib.Path, target: pathlib.Path):
            (raw / "Makefile").write_text("all:\n\techo ok\n", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup_mk, allow_build_config_files=True)
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::allow_build_config_files=true", buf.getvalue())

    def test_m12_zip_preflight_eocd_and_20000_dir_bomb(self):
        # Synthetic EOCD claiming 15,000 entries rejected BEFORE zipfile.ZipFile()
        fake_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 15000, 15000, 0, 0, 0)

        def setup_eocd(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_eocd.zip").write_bytes(fake_eocd)

        with mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError("ZipFile must not be opened before EOCD preflight")):
            with self.assertRaises(guardrails.GuardrailError) as ctx:
                self._run_case(setup_eocd, max_zip_entries=10000)
            self.assertEqual(ctx.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")

        # Real 20,000-directory-entry ZIP bomb blocked by preflight EOCD check
        def setup_dir_bomb(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dirbomb.zip", "w", zipfile.ZIP_STORED) as zf:
                for idx in range(20000):
                    zf.writestr(f"d{idx}/", b"")

        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_dir_bomb, max_zip_entries=10000)
        self.assertEqual(ctx2.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")

    def test_m13_unicode_nfc_casefold_and_windows_bidi(self):
        def setup_nfc_nfd(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "u.zip", "w") as zf:
                zf.writestr("caf\u00e9.md", "nfc")
                zf.writestr("cafe\u0301.md", "nfd")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup_nfc_nfd)
        self.assertEqual(ctx.exception.error_code, "CASE_COLLISION")

        def setup_sharp_s(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "de.zip", "w") as zf:
                zf.writestr("STRASSE.txt", "a")
                zf.writestr("stra\u00dfe.txt", "b")

        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_sharp_s)
        self.assertEqual(ctx2.exception.error_code, "CASE_COLLISION")

        for bn in ("COM\u00b9.txt", "CONIN$", "bidi_\u202etxt.md"):
            with self.subTest(bad=bn):
                def setup_w(raw: pathlib.Path, target: pathlib.Path, name=bn):
                    with zipfile.ZipFile(raw / "wb.zip", "w") as zf:
                        zf.writestr(name, "x")

                with self.assertRaises(guardrails.GuardrailError) as ctx3:
                    self._run_case(setup_w)
                self.assertEqual(ctx3.exception.error_code, "WINDOWS_UNSAFE_FILENAME")

    def test_task21_sfx_zip_all_exts_recursive_containers_and_offset_magics(self):
        def _zip_bytes(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            return buf.getvalue()

        plain_zip = _zip_bytes({"hello.txt": b"clean"})
        secret_zip = _zip_bytes({"leak.txt": ("tok=" + FAKE_GH).encode("utf-8")})

        # Disguised ZIPs including prepended text/binary SFX ZIPs across text & jar extensions
        sfx_cases = (
            ("bundle.md", plain_zip),
            ("bundle_sfx.md", b"# Markdown intro\nSome prose before zip\n" + plain_zip),
            ("bundle_sfx.txt", b"\x00\x01\x02\x03BINARY_PREFIX" + plain_zip),
            ("inner_sfx.jar", b"#!/bin/sh\necho sfx\n" + plain_zip),
        )
        for fname, blob in sfx_cases:
            with self.subTest(disguised=fname):
                def setup_disg(raw: pathlib.Path, target: pathlib.Path, fn=fname, b=blob):
                    (raw / fn).write_bytes(b)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_disg)
                self.assertEqual(ctx.exception.error_code, "DISGUISED_ARCHIVE")

        # Clean .docx passes deep read-only scan
        clean_docx = _zip_bytes({"word/document.xml": b"<w:t>Hello world</w:t>"})
        def setup_clean_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "clean.docx").write_bytes(clean_docx)
        self.assertEqual(self._run_case(setup_clean_docx).staged_count, 1)

        # Spoofed/corrupt EOCD where cd_offset + cd_size exceeds file size -> CORRUPT_ZIP
        bad_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 500, 500, 0)
        def setup_bad_eocd(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof.zip").write_bytes(bad_eocd)
        with self.assertRaises(guardrails.GuardrailError) as ctx_eocd:
            self._run_case(setup_bad_eocd)
        self.assertEqual(ctx_eocd.exception.error_code, "CORRUPT_ZIP")

        # Depth 2/3 recursive container secret detection
        docx_with_zip = _zip_bytes({
            "word/document.xml": b"<w:t>innocent</w:t>",
            "word/embeddings/inner.zip": secret_zip,
        })
        def setup_docx_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested.docx").write_bytes(docx_with_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx_dz:
            self._run_case(setup_docx_zip)
        self.assertEqual(ctx_dz.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_dz.exception))

        secret_docx = _zip_bytes({"word/document.xml": f"<w:t>{FAKE_GH}</w:t>".encode("utf-8")})
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("docs/secret.docx")
            ti.size = len(secret_docx)
            tf.addfile(ti, io.BytesIO(secret_docx))
        def setup_targz_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "pack.tar.gz").write_bytes(tar_buf.getvalue())
        with self.assertRaises(guardrails.GuardrailError) as ctx_tgd:
            self._run_case(setup_targz_docx)
        self.assertEqual(ctx_tgd.exception.error_code, "SECRET_DETECTED")

        def setup_gz_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "wrapped.gz").write_bytes(gzip.compress(secret_zip))
        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz_zip)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")

        # Depth 4 nesting (a.gz -> b.gz -> c.gz -> d.gz) fails closed with DISGUISED_ARCHIVE
        deep = b"harmless"
        for _ in range(4):
            deep = gzip.compress(deep)
        def setup_deep_gz(raw: pathlib.Path, target: pathlib.Path):
            (raw / "a.gz").write_bytes(deep)
        with self.assertRaises(guardrails.GuardrailError) as ctx_deep:
            self._run_case(setup_deep_gz)
        self.assertEqual(ctx_deep.exception.error_code, "DISGUISED_ARCHIVE")

        # Non-zero offset 7z and RAR magics -> UNSUPPORTED_ARCHIVE
        for fname, blob in (
            ("offset7z.bin", b"HEADER_PREFIX_1234" + b"7z\xbc\xaf\x27\x1c\x00\x04"),
            ("offsetrar.bin", b"PREFIX_BYTES_" + b"Rar!\x1a\x07\x01\x00\xaa"),
        ):
            with self.subTest(offset_magic=fname):
                def setup_off(raw: pathlib.Path, target: pathlib.Path, fn=fname, b=blob):
                    (raw / fn).write_bytes(b)

                with self.assertRaises(guardrails.GuardrailError) as ctx_off:
                    self._run_case(setup_off)
                self.assertEqual(ctx_off.exception.error_code, "UNSUPPORTED_ARCHIVE")

    def test_task21_p2_glued_text_binary_zw_json_keys_paths_and_ci_dirs(self):
        # Glued plaintext prefixes & binary zero-width obfuscation
        glued_cases = {
            "xbearer.txt": ("XBearer " + "x" * 28).encode("utf-8"),
            "xpostgres.txt": ("x" + FAKE_DB).encode("utf-8"),
            "wordghp.txt": ("word" + FAKE_GH).encode("utf-8"),
            "png_zw_utf8.bin": b"\x89PNG\r\n\x1a\n\x00\x00" + (FAKE_GH[:3] + "\u200b" + FAKE_GH[3:]).encode("utf-8"),
            "png_zw_u16.bin": b"\x89PNG\r\n\x1a\n\x00\x00" + (FAKE_GH[:4] + "\u200b" + FAKE_GH[4:]).encode("utf-16-le"),
        }
        for name, payload in glued_cases.items():
            with self.subTest(glued=name):
                def setup_glued(raw: pathlib.Path, target: pathlib.Path, fn=name, p=payload):
                    (raw / fn).write_bytes(p)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_glued)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

        # JSON quoted/hyphenated keys & AWS secret key assignment
        high_ent = "Tr0ub4dor&X9!mK2qZ8w"
        for label, body in (
            ("json_password", json.dumps({"password": high_ent})),
            ("json_api_key_dash", json.dumps({"api-key": high_ent})),
            ("aws_secret", f"aws_secret_access_key={high_ent}"),
        ):
            with self.subTest(key_case=label):
                def setup_jk(raw: pathlib.Path, target: pathlib.Path, b=body):
                    (raw / "cfg.json").write_text(b, encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_jk:
                    self._run_case(setup_jk)
                self.assertEqual(ctx_jk.exception.error_code, "SECRET_DETECTED")

        # Placeholder JSON token stays allowed
        def setup_tok_ph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "example.json").write_text('{"token": "your_token_here_please"}', encoding="utf-8")
        self.assertEqual(self._run_case(setup_tok_ph).staged_count, 1)

        # Extended sensitive paths
        for sp in (".gnupg/secring.gpg", ".azure/accessTokens.json", ".composer/auth.json", ".m2/settings.xml"):
            with self.subTest(sens_path=sp):
                def setup_sp(raw: pathlib.Path, target: pathlib.Path, p=sp):
                    fp = raw / p
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("stub", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_sp:
                    self._run_case(setup_sp)
                self.assertEqual(ctx_sp.exception.error_code, "SECRET_DETECTED")

        # Extended CI permanent protection & build task scripts
        for cp in (".gitea/workflows/a.yml", ".forgejo/workflows/a.yml", ".buildkite/pipeline.yml"):
            with self.subTest(ci_dir=cp):
                def setup_ci(raw: pathlib.Path, target: pathlib.Path, p=cp):
                    with zipfile.ZipFile(raw / "ci.zip", "w") as zf:
                        zf.writestr(p, "steps: []")

                with self.assertRaises(guardrails.GuardrailError) as ctx_ci:
                    self._run_case(setup_ci, allow_build_config_files=True, allow_agent_config_files=True)
                self.assertEqual(ctx_ci.exception.error_code, "PROTECTED_PATH_BLOCKED")

        for bp in ("justfile", "Taskfile.yml"):
            with self.subTest(build_task=bp):
                def setup_bt(raw: pathlib.Path, target: pathlib.Path, p=bp):
                    with zipfile.ZipFile(raw / "bt.zip", "w") as zf:
                        zf.writestr(p, "default:\n\techo hi\n")

                with self.assertRaises(guardrails.GuardrailError) as ctx_bt:
                    self._run_case(setup_bt, allow_build_config_files=False)
                self.assertEqual(ctx_bt.exception.error_code, "BUILD_CONFIG_BLOCKED")

        def setup_jf(raw: pathlib.Path, target: pathlib.Path):
            (raw / "justfile").write_text("default:\n\techo ok\n", encoding="utf-8")
        self.assertEqual(self._run_case(setup_jf, allow_build_config_files=True).staged_count, 1)

    def test_task22_strict_eocd_confusion_muse_70k_sfx_and_3layer_nested(self):
        def _zip_bytes(entries: dict[str, bytes], *, comment: bytes = b"", force_zip64: bool = False) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, allowZip64=force_zip64) as zf:
                for k, v in entries.items():
                    zi = zipfile.ZipInfo(k)
                    if force_zip64:
                        zf.writestr(zi, v, compress_type=zipfile.ZIP_DEFLATED, compresslevel=None)
                    else:
                        zf.writestr(zi, v)
                zf.comment = comment
            return buf.getvalue()

        def _with_comment(zip_blob: bytes, new_comment: bytes) -> bytes:
            pos = zip_blob.rfind(b"PK\x05\x06")
            assert pos != -1
            return zip_blob[: pos + 20] + struct.pack("<H", len(new_comment)) + new_comment

        def _build_zip64_single_file(name: str, payload: bytes, comment: bytes = b"") -> bytes:
            fn = name.encode("utf-8")
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            local_hdr = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(payload), len(payload), len(fn), 0,
            )
            cd_start = len(local_hdr) + len(fn) + len(payload)
            cd_hdr = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(payload), len(payload),
                len(fn), 0, 0, 0, 0, 0, 0,
            )
            cd_size = len(cd_hdr) + len(fn)
            eocd64_off = cd_start + cd_size
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, 44, 45, 45, 0, 0, 1, 1, cd_size, cd_start,
            )
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment),
            )
            return local_hdr + fn + payload + cd_hdr + fn + eocd64 + loc64 + eocd + comment

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        fake_empty_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0)
        fake_low_count_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 46, 0, 0)
        fake_offset_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, 999, 12345, 0)

        # 1. Normal Office ZIPs (.docx / .xlsx / .pptx): clean passes, secret blocks
        for ext, xml_path in (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        ):
            with self.subTest(office_clean=ext):
                def setup_oc(raw: pathlib.Path, target: pathlib.Path, e=ext, xp=xml_path):
                    (raw / f"clean{e}").write_bytes(_zip_bytes({xp: b"<t>safe</t>"}))
                self.assertEqual(self._run_case(setup_oc).staged_count, 1)
            with self.subTest(office_secret=ext):
                def setup_os(raw: pathlib.Path, target: pathlib.Path, e=ext, xp=xml_path):
                    (raw / f"sec{e}").write_bytes(_zip_bytes({xp: secret_bytes}))
                with self.assertRaises(guardrails.GuardrailError) as ctx_os:
                    self._run_case(setup_os)
                self.assertEqual(ctx_os.exception.error_code, "SECRET_DETECTED")

        # 2. Normal text ZIP comment: clean passes, comment with secret blocks
        def setup_cmt_ok(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ok.docx").write_bytes(_zip_bytes({"word/document.xml": b"<t>ok</t>"}, comment=b"benign comment"))
        self.assertEqual(self._run_case(setup_cmt_ok).staged_count, 1)

        def setup_cmt_sec(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bad.docx").write_bytes(_zip_bytes({"word/document.xml": b"<t>ok</t>"}, comment=secret_bytes))
        with self.assertRaises(guardrails.GuardrailError) as ctx_cmt:
            self._run_case(setup_cmt_sec)
        self.assertEqual(ctx_cmt.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_cmt.exception))

        # 3. GPT PoC: fake empty EOCD inside comment on .docx / .xlsx / .pptx -> CORRUPT_ZIP
        for ext, xml_path in (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        ):
            with self.subTest(fake_empty_eocd_comment=ext):
                blob = _with_comment(_zip_bytes({xml_path: secret_bytes}), fake_empty_eocd)
                def setup_fe(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"malicious{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_fe:
                    self._run_case(setup_fe)
                self.assertEqual(ctx_fe.exception.error_code, "CORRUPT_ZIP")

        # 4. Fake low entry count EOCD in comment (2 real files, fake 1-file EOCD) -> CORRUPT_ZIP
        two_file_zip = _zip_bytes({"a.txt": b"clean", "b.txt": secret_bytes})
        def setup_low(raw: pathlib.Path, target: pathlib.Path):
            (raw / "low.zip").write_bytes(_with_comment(two_file_zip, fake_low_count_eocd))
        with self.assertRaises(guardrails.GuardrailError) as ctx_low:
            self._run_case(setup_low)
        self.assertEqual(ctx_low.exception.error_code, "CORRUPT_ZIP")

        # 5. Fake CD offset EOCD in comment -> CORRUPT_ZIP
        def setup_off(raw: pathlib.Path, target: pathlib.Path):
            (raw / "off.zip").write_bytes(_with_comment(two_file_zip, fake_offset_eocd))
        with self.assertRaises(guardrails.GuardrailError) as ctx_off:
            self._run_case(setup_off)
        self.assertEqual(ctx_off.exception.error_code, "CORRUPT_ZIP")

        # 6. SFX ZIP + normal comment: .md -> DISGUISED_ARCHIVE; legal .zip extracts cleanly
        sfx_clean = b"SFX_TEXT_HEADER\n" + _zip_bytes({"hello.md": b"# hi"}, comment=b"sfx note")
        def setup_sfx_md(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.md").write_bytes(sfx_clean)
        with self.assertRaises(guardrails.GuardrailError) as ctx_sm:
            self._run_case(setup_sfx_md)
        self.assertEqual(ctx_sm.exception.error_code, "DISGUISED_ARCHIVE")

        def setup_sfx_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.zip").write_bytes(sfx_clean)
        self.assertEqual(self._run_case(setup_sfx_zip).staged_count, 1)

        # 7. SFX ZIP + fake EOCD in comment -> CORRUPT_ZIP
        sfx_spoof = b"SFX_TEXT_HEADER\n" + _with_comment(_zip_bytes({"secret.txt": secret_bytes}), fake_empty_eocd)
        def setup_sfx_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_sfx.zip").write_bytes(sfx_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_ss:
            self._run_case(setup_sfx_sp)
        self.assertEqual(ctx_ss.exception.error_code, "CORRUPT_ZIP")

        # 8. Nested ZIP inside .docx carrying fake EOCD comment -> CORRUPT_ZIP
        spoof_inner = _with_comment(_zip_bytes({"leak.txt": secret_bytes}), fake_empty_eocd)
        docx_nested_spoof = _zip_bytes({
            "word/document.xml": b"<t>ok</t>",
            "word/embeddings/inner.zip": spoof_inner,
        })
        def setup_nested_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested_spoof.docx").write_bytes(docx_nested_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_ns:
            self._run_case(setup_nested_sp)
        self.assertEqual(ctx_ns.exception.error_code, "CORRUPT_ZIP")

        # 9. Genuine empty ZIP (22 bytes) passes cleanly
        empty_zip = _zip_bytes({})
        self.assertEqual(len(empty_zip), 22)
        def setup_empty(raw: pathlib.Path, target: pathlib.Path):
            (raw / "empty.zip").write_bytes(empty_zip)
        self.assertEqual(self._run_case(setup_empty).staged_count, 0)

        # 10. ZIP64 + fake EOCD in comment -> CORRUPT_ZIP (and genuine ZIP64 clean passes)
        z64_ok = _build_zip64_single_file("note.txt", b"clean")
        def setup_z64_ok(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ok64.zip").write_bytes(z64_ok)
        self.assertEqual(self._run_case(setup_z64_ok).staged_count, 1)

        z64_spoof = _build_zip64_single_file("secret.txt", secret_bytes, comment=fake_empty_eocd)
        def setup_z64_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof64.zip").write_bytes(z64_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_z64:
            self._run_case(setup_z64_sp)
        self.assertEqual(ctx_z64.exception.error_code, "CORRUPT_ZIP")

        # 11. Spliced fake 0-entry EOCD appended without updating original comment_len -> CORRUPT_ZIP
        def setup_spliced(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spliced.docx").write_bytes(_zip_bytes({"word/document.xml": secret_bytes}) + fake_empty_eocd)
        with self.assertRaises(guardrails.GuardrailError) as ctx_spl:
            self._run_case(setup_spliced)
        self.assertEqual(ctx_spl.exception.error_code, "CORRUPT_ZIP")

        # 12. Muse PoC: SFX ZIP + >64 KiB trailing padding (70,000 bytes)
        muse_blob = b"# markdown prefix\n" + _zip_bytes({"secret.txt": secret_bytes}) + b"\n" + b"X" * 70000
        def setup_muse_md(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.md").write_bytes(muse_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_mm:
            self._run_case(setup_muse_md)
        self.assertEqual(ctx_mm.exception.error_code, "DISGUISED_ARCHIVE")

        def setup_muse_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.docx").write_bytes(muse_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_md:
            self._run_case(setup_muse_docx)
        self.assertEqual(ctx_md.exception.error_code, "CORRUPT_ZIP")

        # 13. GPT explicit 3-layer positive secret detection: tar.gz -> nested.docx -> inner.zip -> secret.txt
        inner_zip = _zip_bytes({"secret.txt": secret_bytes})
        nested_docx = _zip_bytes({"word/document.xml": b"<t>safe</t>", "word/embeddings/inner.zip": inner_zip})
        tar3_buf = io.BytesIO()
        with tarfile.open(fileobj=tar3_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("nested.docx")
            ti.size = len(nested_docx)
            tf.addfile(ti, io.BytesIO(nested_docx))
        def setup_3layer(raw: pathlib.Path, target: pathlib.Path):
            (raw / "deep3.tar.gz").write_bytes(tar3_buf.getvalue())
        with self.assertRaises(guardrails.GuardrailError) as ctx_3l:
            self._run_case(setup_3layer)
        self.assertEqual(ctx_3l.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_3l.exception))

    def test_task23_unregistered_orphan_lfh_and_data_descriptor_validation(self):
        def _raw_deflate(data: bytes) -> bytes:
            comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            return comp.compress(data) + comp.flush()

        def _make_entry(
            name: str,
            raw_data: bytes,
            *,
            compress: bool = True,
            use_dd: bool = False,
            dd_mode: str = "sig16",
            zip64_ver: bool = False,
            cd_fname_override: bytes | None = None,
        ) -> tuple[bytes, bytes, int, int, int]:
            fn = name.encode("utf-8")
            crc = zlib.crc32(raw_data) & 0xFFFFFFFF
            if compress:
                method = 8
                payload = _raw_deflate(raw_data)
            else:
                method = 0
                payload = raw_data
            ver = 45 if zip64_ver else 20
            flags = 0x800 | (0x08 if use_dd else 0)
            lfh_crc = 0 if use_dd else crc
            lfh_comp = 0 if use_dd else len(payload)
            lfh_uncomp = 0 if use_dd else len(raw_data)
            lfh = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, ver, flags, method, 0, 0, lfh_crc, lfh_comp, lfh_uncomp, len(fn), 0,
            ) + fn + payload
            if use_dd:
                if dd_mode == "sig16":
                    lfh += b"PK\x07\x08" + struct.pack("<III", crc, len(payload), len(raw_data))
                elif dd_mode == "unsig12":
                    lfh += struct.pack("<III", crc, len(payload), len(raw_data))
                elif dd_mode == "sig24":
                    lfh += b"PK\x07\x08" + struct.pack("<IQQ", crc, len(payload), len(raw_data))
                elif dd_mode == "unsig20":
                    lfh += struct.pack("<IQQ", crc, len(payload), len(raw_data))
            cd_fn = cd_fname_override if cd_fname_override is not None else fn
            cd_fields = (ver, ver, flags, method, crc, len(payload), len(raw_data), cd_fn)
            return lfh, cd_fields, crc, len(payload), len(raw_data)  # type: ignore[return-value]

        def _assemble_zip(
            local_parts: list[bytes],
            registered_cd: list[tuple[int, tuple]],
            *,
            prefix: bytes = b"",
            zip64: bool = False,
        ) -> bytes:
            cd_buf = bytearray()
            for rel_off, fields in registered_cd:
                ver_m, ver_n, flags, method, crc, csz, usz, cd_fn = fields
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver_m, ver_n, flags, method, 0, 0, crc, csz, usz,
                    len(cd_fn), 0, 0, 0, 0, 0, rel_off,
                ) + cd_fn
            body = b"".join(local_parts)
            cd_start = len(body)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, 44, 45, 45, 0, 0,
                    len(registered_cd), len(registered_cd), len(cd_bytes), cd_start,
                )
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                )
                return prefix + body + cd_bytes + eocd64 + loc64 + eocd
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(registered_cd), len(registered_cd), len(cd_bytes), cd_start, 0,
            )
            return prefix + body + cd_bytes + eocd

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        safe_lfh, safe_cd, *_ = _make_entry("safe.txt", b"harmless")
        xml_lfh, xml_cd, *_ = _make_entry("word/document.xml", b"<w:t>safe</w:t>")
        b_lfh, b_cd, *_ = _make_entry("b.txt", b"also safe")
        orphan_lfh, _orphan_cd, *_ = _make_entry("orphan.txt", secret_bytes, compress=True)

        # 1. Plain ZIP with unregistered orphan DEFLATE secret LFH -> CORRUPT_ZIP
        plain_orphan = _assemble_zip([safe_lfh, orphan_lfh], [(0, safe_cd)])
        def setup_plain(raw: pathlib.Path, target: pathlib.Path):
            (raw / "plain.zip").write_bytes(plain_orphan)
        with self.assertRaises(guardrails.GuardrailError) as ctx1:
            self._run_case(setup_plain)
        self.assertEqual(ctx1.exception.error_code, "CORRUPT_ZIP")

        # 2. Office ZIPs (.docx / .xlsx / .pptx) with unregistered orphan LFH (GPT PoC) -> CORRUPT_ZIP
        office_orphan = _assemble_zip([xml_lfh, orphan_lfh], [(0, xml_cd)])
        for ext in (".docx", ".xlsx", ".pptx"):
            with self.subTest(office_orphan=ext):
                def setup_off(raw: pathlib.Path, target: pathlib.Path, e=ext):
                    (raw / f"evil{e}").write_bytes(office_orphan)
                with self.assertRaises(guardrails.GuardrailError) as ctx_o:
                    self._run_case(setup_off)
                self.assertEqual(ctx_o.exception.error_code, "CORRUPT_ZIP")

        # 3. SFX ZIP with orphan LFH after normal entry AND before base_offset -> both CORRUPT_ZIP
        sfx_after = _assemble_zip([safe_lfh, orphan_lfh], [(0, safe_cd)], prefix=b"SFX_PREFIX\n")
        sfx_before = _assemble_zip([safe_lfh], [(0, safe_cd)], prefix=b"SFX_PREFIX\n" + orphan_lfh)
        for label, blob in (("after", sfx_after), ("before", sfx_before)):
            with self.subTest(sfx_orphan=label):
                def setup_sfx(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "sfx.zip").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_s:
                    self._run_case(setup_sfx)
                self.assertEqual(ctx_s.exception.error_code, "CORRUPT_ZIP")

        # 4. ZIP64 with unregistered orphan LFH -> CORRUPT_ZIP
        z64_safe_lfh, z64_safe_cd, *_ = _make_entry("safe.txt", b"ok", zip64_ver=True)
        z64_orphan = _assemble_zip([z64_safe_lfh, orphan_lfh], [(0, z64_safe_cd)], zip64=True)
        def setup_z64(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64.zip").write_bytes(z64_orphan)
        with self.assertRaises(guardrails.GuardrailError) as ctx4:
            self._run_case(setup_z64)
        self.assertEqual(ctx4.exception.error_code, "CORRUPT_ZIP")

        # 5. Sandwiched orphan: a.txt (registered) + orphan.txt (unregistered) + b.txt (registered) -> CORRUPT_ZIP
        sandwich = _assemble_zip(
            [safe_lfh, orphan_lfh, b_lfh],
            [(0, safe_cd), (len(safe_lfh) + len(orphan_lfh), b_cd)],
        )
        def setup_sand(raw: pathlib.Path, target: pathlib.Path):
            (raw / "sandwich.zip").write_bytes(sandwich)
        with self.assertRaises(guardrails.GuardrailError) as ctx5:
            self._run_case(setup_sand)
        self.assertEqual(ctx5.exception.error_code, "CORRUPT_ZIP")

        # 6. Orphan LFH carrying a nested ZIP with secret -> CORRUPT_ZIP
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_DEFLATED) as izf:
            izf.writestr("leak.txt", secret_bytes)
        nested_orphan_lfh, _unused, *_ = _make_entry("hidden.zip", inner_buf.getvalue(), compress=False)
        nested_orphan_zip = _assemble_zip([safe_lfh, nested_orphan_lfh], [(0, safe_cd)])
        def setup_nest_orph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested_orphan.docx").write_bytes(nested_orphan_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx6:
            self._run_case(setup_nest_orph)
        self.assertEqual(ctx6.exception.error_code, "CORRUPT_ZIP")

        # 7. Legitimate Data Descriptor ZIPs (16B signed, 12B unsigned, 24B ZIP64 signed, 20B ZIP64 unsigned) pass on both .zip and .docx
        for dd_mode, use_z64 in (("sig16", False), ("unsig12", False), ("sig24", True), ("unsig20", True)):
            clean_lfh, clean_cd, *_ = _make_entry(
                "word/document.xml", b"<w:t>valid dd</w:t>", use_dd=True, dd_mode=dd_mode, zip64_ver=use_z64
            )
            sec_lfh, sec_cd, *_ = _make_entry(
                "word/document.xml", secret_bytes, use_dd=True, dd_mode=dd_mode, zip64_ver=use_z64
            )
            clean_dd_blob = _assemble_zip([clean_lfh], [(0, clean_cd)], zip64=use_z64)
            sec_dd_blob = _assemble_zip([sec_lfh], [(0, sec_cd)], zip64=use_z64)
            for ext in (".zip", ".docx"):
                with self.subTest(dd_mode=dd_mode, ext=ext, kind="clean"):
                    def setup_ddc(raw: pathlib.Path, target: pathlib.Path, e=ext, b=clean_dd_blob):
                        (raw / f"dd_ok{e}").write_bytes(b)
                    self.assertEqual(self._run_case(setup_ddc).staged_count, 1)
                with self.subTest(dd_mode=dd_mode, ext=ext, kind="secret"):
                    def setup_dds(raw: pathlib.Path, target: pathlib.Path, e=ext, b=sec_dd_blob):
                        (raw / f"dd_sec{e}").write_bytes(b)
                    with self.assertRaises(guardrails.GuardrailError) as ctx_dd:
                        self._run_case(setup_dds)
                    self.assertEqual(ctx_dd.exception.error_code, "SECRET_DETECTED")
                    self.assertNotIn(FAKE_GH, str(ctx_dd.exception))

        # 8a. Office .docx with non-empty prefix (base_offset > 0) -> CORRUPT_ZIP
        prefixed_docx = _assemble_zip([xml_lfh], [(0, xml_cd)], prefix=b"HIDDEN_PREFIX\n")
        def setup_pref_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "prefixed.docx").write_bytes(prefixed_docx)
        with self.assertRaises(guardrails.GuardrailError) as ctx8a:
            self._run_case(setup_pref_docx)
        self.assertEqual(ctx8a.exception.error_code, "CORRUPT_ZIP")

        # 8b. LFH filename != CD filename spoofing -> CORRUPT_ZIP
        spoof_lfh, spoof_cd, *_ = _make_entry("real.txt", b"data", cd_fname_override=b"fake.txt")
        spoof_name_zip = _assemble_zip([spoof_lfh], [(0, spoof_cd)])
        def setup_spoof_fn(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_fn.zip").write_bytes(spoof_name_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx8b:
            self._run_case(setup_spoof_fn)
        self.assertEqual(ctx8b.exception.error_code, "CORRUPT_ZIP")

    def test_task24_zip_file_metadata_tlv_and_comment_secret_scanning(self):
        def _tlv(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HH", hdr_id, len(payload)) + payload

        def _build_meta_zip(
            entries: list[tuple[str, bytes, bytes, bytes, bytes]],
            *,
            zip64: bool = False,
            z64_ext_data: bytes = b"",
            archive_comment: bytes = b"",
        ) -> bytes:
            """Build a ZIP where each entry is (name, data, lfh_extra, cd_extra, cd_comment)."""
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, data, lfh_extra, cd_extra, cd_comment in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(data) & 0xFFFFFFFF
                ver = 45 if zip64 else 20
                flags = 0x800
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, ver, flags, 0, 0, 0, crc, len(data), len(data), len(fn), len(lfh_extra),
                ) + fn + lfh_extra + data
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver, ver, flags, 0, 0, 0, crc, len(data), len(data),
                    len(fn), len(cd_extra), len(cd_comment), 0, 0, 0, rel_off,
                ) + fn + cd_extra + cd_comment
            cd_start = len(local_buf)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                rec_size = 44 + len(z64_ext_data)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, rec_size, 45, 45, 0, 0,
                    len(entries), len(entries), len(cd_bytes), cd_start,
                ) + z64_ext_data
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(archive_comment),
                )
                return bytes(local_buf) + cd_bytes + eocd64 + loc64 + eocd + archive_comment
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_start, len(archive_comment),
            )
            return bytes(local_buf) + cd_bytes + eocd + archive_comment

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        xml_by_ext = (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        )

        # 1. Clean body + FAKE_GH in ZipInfo.comment (member comment) across .docx/.xlsx/.pptx
        for ext, xml_path in xml_by_ext:
            with self.subTest(member_comment_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", b"", b"", secret_bytes)])
                def setup_mc(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"mc{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_mc:
                    self._run_case(setup_mc)
                self.assertEqual(ctx_mc.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_mc.exception))

        # 2. Clean body + FAKE_GH in ZipInfo.extra (unknown TLV 0x9999) across .docx/.xlsx/.pptx
        cd_secret_tlv = _tlv(0x9999, secret_bytes)
        for ext, xml_path in xml_by_ext:
            with self.subTest(cd_extra_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", b"", cd_secret_tlv, b"")])
                def setup_ce(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"ce{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_ce:
                    self._run_case(setup_ce)
                self.assertEqual(ctx_ce.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_ce.exception))

        # 3. Clean body, empty cd_extra & cd_comment, FAKE_GH ONLY in LFH Extra Field (TLV 0x8888)
        lfh_secret_tlv = _tlv(0x8888, secret_bytes)
        for ext, xml_path in xml_by_ext:
            with self.subTest(lfh_only_extra_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", lfh_secret_tlv, b"", b"")])
                def setup_le(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"le{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_le:
                    self._run_case(setup_le)
                self.assertEqual(ctx_le.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_le.exception))

        # 4. Clean body + FAKE_GH in ZIP64 EOCD extensible data sector (rec_size > 44)
        z64_ext_blob = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=secret_bytes,
        )
        def setup_z64_ext(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_ext.docx").write_bytes(z64_ext_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_z64e:
            self._run_case(setup_z64_ext)
        self.assertEqual(ctx_z64e.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_z64e.exception))

        # 5. Clean body + FAKE_GH in member filename
        fname_blob = _build_meta_zip([(f"word/{FAKE_GH}.xml", b"<t>safe</t>", b"", b"", b"")])
        def setup_fname(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fname_sec.docx").write_bytes(fname_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_fn:
            self._run_case(setup_fname)
        self.assertEqual(ctx_fn.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_fn.exception))

        # 6. gzip.compress(secret_bytes) inside ZipInfo.extra TLV 0x9999 -> SECRET_DETECTED
        gz_secret_tlv = _tlv(0x9999, gzip.compress(secret_bytes))
        gz_blob = _build_meta_zip([("word/document.xml", b"<t>safe</t>", b"", gz_secret_tlv, b"")])
        def setup_gz_tlv(raw: pathlib.Path, target: pathlib.Path):
            (raw / "gz_tlv.docx").write_bytes(gz_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz_tlv)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_gz.exception))

        # 6b. Embedded valid secret ZIP inside ZipInfo.extra TLV 0x9999 -> SECRET_DETECTED (not masked by CORRUPT_ZIP)
        inner_zip_buf = io.BytesIO()
        with zipfile.ZipFile(inner_zip_buf, "w", zipfile.ZIP_DEFLATED) as izf:
            izf.writestr("leak.txt", secret_bytes)
        zip_tlv_blob = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", _tlv(0x9999, inner_zip_buf.getvalue()), b"")]
        )
        def setup_zip_tlv(raw: pathlib.Path, target: pathlib.Path):
            (raw / "zip_tlv.docx").write_bytes(zip_tlv_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_zt:
            self._run_case(setup_zip_tlv)
        self.assertEqual(ctx_zt.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_zt.exception))

        # 7. UTF-16LE + zero-width obfuscated token AND JSON high-entropy password in member comment / LFH extra
        zw_utf16_tok = ("tok=" + FAKE_GH[:4] + "\u200b" + FAKE_GH[4:]).encode("utf-16-le")
        synth_pw = "".join(["Kx9!", "mQ2#", "vL7$", "pR4@", "nT8"])
        json_pw = json.dumps({"password": synth_pw}).encode("utf-8")
        for label, entry in (
            ("comment_utf16_zw", ("word/document.xml", b"<t>safe</t>", b"", b"", zw_utf16_tok)),
            ("lfh_utf16_zw", ("word/document.xml", b"<t>safe</t>", _tlv(0x8888, zw_utf16_tok), b"", b"")),
            ("comment_json_pw", ("word/document.xml", b"<t>safe</t>", b"", b"", json_pw)),
            ("lfh_json_pw", ("word/document.xml", b"<t>safe</t>", _tlv(0x8888, json_pw), b"", b"")),
        ):
            with self.subTest(meta_rule_parity=label):
                blob = _build_meta_zip([entry])
                def setup_mrp(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "mrp.docx").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_mrp:
                    self._run_case(setup_mrp)
                self.assertEqual(ctx_mrp.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_mrp.exception))
                self.assertNotIn(synth_pw, str(ctx_mrp.exception))

        # 8. Truncated/malformed Extra Field TLV -> CORRUPT_ZIP (both CD and LFH, payload overflow and <4B stub)
        trunc_payload_tlv = struct.pack("<HH", 0x9999, 20) + b"12345"
        trunc_hdr_tlv = b"\x99\x99"
        for label, lfh_ex, cd_ex in (
            ("cd_payload_overflow", b"", trunc_payload_tlv),
            ("lfh_payload_overflow", trunc_payload_tlv, b""),
            ("cd_short_header", b"", trunc_hdr_tlv),
            ("lfh_short_header", trunc_hdr_tlv, b""),
        ):
            with self.subTest(malformed_tlv=label):
                blob = _build_meta_zip([("word/document.xml", b"<t>safe</t>", lfh_ex, cd_ex, b"")])
                def setup_bad_tlv(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "bad_tlv.docx").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_bt:
                    self._run_case(setup_bad_tlv)
                self.assertEqual(ctx_bt.exception.error_code, "CORRUPT_ZIP")

        # 9. Benign unknown TLV 0x9999 + benign LFH extra 0x5455 timestamp + benign member comment -> clean pass
        benign_cd_extra = _tlv(0x9999, b"benign-meta-v1")
        benign_lfh_extra = _tlv(0x5455, struct.pack("<BI", 1, 1700000000))
        benign_comment = b"Author note: draft 1"
        for ext, xml_path in xml_by_ext:
            with self.subTest(benign_meta=ext):
                blob = _build_meta_zip(
                    [(xml_path, b"<t>safe</t>", benign_lfh_extra, benign_cd_extra, benign_comment)]
                )
                def setup_ok_meta(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"ok_meta{e}").write_bytes(b)
                self.assertEqual(self._run_case(setup_ok_meta).staged_count, 1)

    def test_zip_metadata_prebudget_and_streaming_z64_ext(self):
        from guardrails_lib import archives as ga

        def _tlv(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HH", hdr_id, len(payload)) + payload

        def _build_meta_zip(
            entries: list[tuple[str, bytes, bytes, bytes, bytes]],
            *,
            zip64: bool = False,
            z64_ext_data: bytes = b"",
        ) -> bytes:
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, data, lfh_extra, cd_extra, cd_comment in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(data) & 0xFFFFFFFF
                ver = 45 if zip64 else 20
                flags = 0x800
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, ver, flags, 0, 0, 0, crc, len(data), len(data), len(fn), len(lfh_extra),
                ) + fn + lfh_extra + data
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver, ver, flags, 0, 0, 0, crc, len(data), len(data),
                    len(fn), len(cd_extra), len(cd_comment), 0, 0, 0, rel_off,
                ) + fn + cd_extra + cd_comment
            cd_start = len(local_buf)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                rec_size = 44 + len(z64_ext_data)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, rec_size, 45, 45, 0, 0,
                    len(entries), len(entries), len(cd_bytes), cd_start,
                ) + z64_ext_data
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                )
                return bytes(local_buf) + cd_bytes + eocd64 + loc64 + eocd
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_start, 0,
            )
            return bytes(local_buf) + cd_bytes + eocd

        # 1. Single metadata chunk exceeding max_single_bytes fails before reading payload
        big_extra = _tlv(0x9999, b"A" * 300)
        blob_big = _build_meta_zip([("word/document.xml", b"<t>ok</t>", b"", big_extra, b"")])
        def setup_single(raw: pathlib.Path, target: pathlib.Path):
            (raw / "big_extra.docx").write_bytes(blob_big)
        orig_read_at = ga._read_at
        read_lengths: list[int] = []
        def spy_read_at(fh, offset: int, length: int) -> bytes:
            read_lengths.append(length)
            return orig_read_at(fh, offset, length)
        with mock.patch.object(ga, "_read_at", side_effect=spy_read_at):
            with self.assertRaises(guardrails.GuardrailError) as ctx_s:
                self._run_case(setup_single, max_single_bytes=120, max_unzip_total=10000)
        self.assertEqual(ctx_s.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertNotIn(len(big_extra), read_lengths)

        # 2. Direct _scan_metadata_bytes enforces max_single_bytes
        hits: list[str] = []
        budget = ga.ScanBudget(max_bytes=10000, max_entries=100)
        with self.assertRaises(guardrails.GuardrailError) as ctx_dir:
            ga._scan_metadata_bytes(
                b"X" * 64, "direct.docx", hits, depth=1, max_single_bytes=32, budget=budget
            )
        self.assertEqual(ctx_dir.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 3. Cumulative metadata exceeding max_unzip_total aborts preflight before reading second entry
        mid_extra = _tlv(0x9999, b"B" * 120)
        blob_cum = _build_meta_zip([
            ("word/a.xml", b"<t>a</t>", b"", mid_extra, b""),
            ("word/b.xml", b"<t>b</t>", b"", mid_extra, b""),
        ])
        def setup_cum(raw: pathlib.Path, target: pathlib.Path):
            (raw / "cum.docx").write_bytes(blob_cum)
        with self.assertRaises(guardrails.GuardrailError) as ctx_c:
            self._run_case(setup_cum, max_single_bytes=500, max_unzip_total=200)
        self.assertEqual(ctx_c.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 4. >1 MiB ZIP64 EOCD extensible data sector streaming: cross-chunk token caught, clean passes, cap enforced
        boundary = 1024 * 1024
        tok_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        ext_with_cross_tok = b"Z" * (boundary - 10) + tok_bytes + b"Z" * 4096
        z64_cross = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=ext_with_cross_tok,
        )
        def setup_z64_cross(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_cross.docx").write_bytes(z64_cross)
        with self.assertRaises(guardrails.GuardrailError) as ctx_zc:
            self._run_case(setup_z64_cross, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx_zc.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_zc.exception))

        z64_clean = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=b"C" * (boundary + 2048),
        )
        def setup_z64_clean(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_clean.docx").write_bytes(z64_clean)
        self.assertEqual(
            self._run_case(setup_z64_clean, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )
        with self.assertRaises(guardrails.GuardrailError) as ctx_zcap:
            self._run_case(setup_z64_clean, max_single_bytes=512 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx_zcap.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_large_zip64_ext_recursive_nested_containers(self):
        def _tlv_hi(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HI", hdr_id, len(payload)) + payload

        def _build_z64_docx(z64_ext_data: bytes) -> bytes:
            fn = b"word/document.xml"
            data = b"<t>safe</t>"
            crc = zlib.crc32(data) & 0xFFFFFFFF
            local_buf = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(data), len(data), len(fn), 0,
            ) + fn + data
            cd_bytes = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(data), len(data),
                len(fn), 0, 0, 0, 0, 0, 0,
            ) + fn
            cd_start = len(local_buf)
            eocd64_off = cd_start + len(cd_bytes)
            rec_size = 44 + len(z64_ext_data)
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, rec_size, 45, 45, 0, 0, 1, 1, len(cd_bytes), cd_start,
            ) + z64_ext_data
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
            )
            return local_buf + cd_bytes + eocd64 + loc64 + eocd

        def _zip_blob(name: str, payload: bytes) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(name, payload)
            return buf.getvalue()

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        pad_hi_big = _tlv_hi(0x9999, b"P" * (1050 * 1024))
        gz_secret = gzip.compress(secret_bytes)
        zip_secret = _zip_blob("leak.txt", secret_bytes)

        # 1. >1 MiB ZIP64 ext + <HI padding + <HI record holding gzip(secret) -> SECRET_DETECTED
        def setup_1(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_gz.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, gz_secret)))
        with self.assertRaises(guardrails.GuardrailError) as ctx1:
            self._run_case(setup_1, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx1.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx1.exception))

        # 2. >1 MiB ZIP64 ext + <HI padding + <HI record holding DEFLATE ZIP(secret) -> SECRET_DETECTED
        def setup_2(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_zip.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x7777, zip_secret)))
        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_2, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx2.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx2.exception))

        # 3a. >1 MiB ZIP64 ext starting at offset 0 with >1 MiB gzip(deflated secret) -> SECRET_DETECTED
        import random as _rnd
        rand_pad = _rnd.Random(28).randbytes(1100 * 1024)
        gz_big_secret = gzip.compress(rand_pad, compresslevel=1) + gzip.compress(secret_bytes, compresslevel=6)
        self.assertGreater(len(gz_big_secret), 1024 * 1024)
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_big_secret)
        def setup_3a(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext0_gz.docx").write_bytes(_build_z64_docx(gz_big_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx3a:
            self._run_case(setup_3a, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx3a.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx3a.exception))

        # 3b. >1 MiB ZIP64 ext starting at offset 0 with >1 MiB ZIP(stored pad + deflated secret) -> SECRET_DETECTED
        zip_big_buf = io.BytesIO()
        with zipfile.ZipFile(zip_big_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("pad.bin", rand_pad, compress_type=zipfile.ZIP_STORED)
            zf.writestr("leak.txt", secret_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zip_big_secret = zip_big_buf.getvalue()
        self.assertGreater(len(zip_big_secret), 1024 * 1024)
        self.assertNotIn(FAKE_GH.encode("utf-8"), zip_big_secret)
        def setup_3b(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext0_zip.docx").write_bytes(_build_z64_docx(zip_big_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx3b:
            self._run_case(setup_3b, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx3b.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx3b.exception))

        # 4. >1 MiB non-TLV arbitrary padding followed by gzip(secret) -> SECRET_DETECTED
        def setup_4(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_raw_gz.docx").write_bytes(_build_z64_docx(b"R" * (1050 * 1024) + gz_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx4:
            self._run_case(setup_4, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx4.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx4.exception))

        # 5. Benign >1 MiB ZIP64 ext with <HI gzip(clean) and <HI ZIP(clean) passes cleanly
        benign_ext = (
            pad_hi_big
            + _tlv_hi(0x8888, gzip.compress(b"clean notes"))
            + _tlv_hi(0x7777, _zip_blob("note.txt", b"harmless text"))
        )
        def setup_5(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_ok.docx").write_bytes(_build_z64_docx(benign_ext))
        self.assertEqual(
            self._run_case(setup_5, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

        # 6. >1 MiB ZIP64 ext nesting depth > MAX_CONTAINER_DEPTH (3): docx(1) -> a.gz(2) -> b.gz(3) -> c.gz(blocked)
        deep_gz = gzip.compress(gzip.compress(gzip.compress(b"deep clean")))
        def setup_6(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_deep.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, deep_gz)))
        with self.assertRaises(guardrails.GuardrailError) as ctx6:
            self._run_case(setup_6, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx6.exception.error_code, "DISGUISED_ARCHIVE")

        # 7. >1 MiB ZIP64 ext embedded gzip expanding past shared ScanBudget (max_unzip_total) -> SIZE_CEILING_EXCEEDED
        gz_expand = gzip.compress(b"0" * (2 * 1024 * 1024))
        self.assertLess(len(gz_expand), 20 * 1024)
        def setup_7(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_budget.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, gz_expand)))
        with self.assertRaises(guardrails.GuardrailError) as ctx7:
            self._run_case(setup_7, max_single_bytes=4 * 1024 * 1024, max_unzip_total=1500 * 1024)
        self.assertEqual(ctx7.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 8. >1 MiB non-TLV padding + gzip(secret) + trailing garbage -> SECRET_DETECTED
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_secret)
        def setup_8(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_tail_gz.docx").write_bytes(
                _build_z64_docx(b"R" * (1050 * 1024) + gz_secret + b"TRAILING_GARBAGE_BYTES")
            )
        with self.assertRaises(guardrails.GuardrailError) as ctx8:
            self._run_case(setup_8, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx8.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx8.exception))

        # 9. >1 MiB <HI padding + <HI(b"hdr:" + gzip(secret) + b":end") + trailing <HI record -> SECRET_DETECTED
        wrapped_gz_hi = (
            pad_hi_big
            + _tlv_hi(0x8888, b"hdr:" + gz_secret + b":end")
            + _tlv_hi(0x7777, b"next_record_payload")
        )
        def setup_9(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_wrapped_gz.docx").write_bytes(_build_z64_docx(wrapped_gz_hi))
        with self.assertRaises(guardrails.GuardrailError) as ctx9:
            self._run_case(setup_9, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx9.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx9.exception))

        # 10. >1 MiB non-TLV padding + gzip(zip_secret) + trailing garbage -> SECRET_DETECTED
        gz_zip_secret = gzip.compress(zip_secret)
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_zip_secret)
        def setup_10(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_tail_gzzip.docx").write_bytes(
                _build_z64_docx(b"R" * (1050 * 1024) + gz_zip_secret + b"TAIL")
            )
        with self.assertRaises(guardrails.GuardrailError) as ctx10:
            self._run_case(setup_10, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx10.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx10.exception))

        # 11. Benign >1 MiB binary containing spurious gzip magic b"\x1f\x8b\x08\x00" passes cleanly
        fake_gz_noise = b"R" * (1050 * 1024) + b"\x1f\x8b\x08\x00" + _rnd.Random(29).randbytes(4096)
        def setup_11(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_fake_gz_noise.docx").write_bytes(_build_z64_docx(fake_gz_noise))
        self.assertEqual(
            self._run_case(setup_11, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

    def test_embedded_gz_candidate_flood_fails_fast_and_benign_passes(self):
        import random as _rnd
        import time as _time
        from guardrails_lib import archives as ga

        def _build_z64_docx(z64_ext_data: bytes) -> bytes:
            fn = b"word/document.xml"
            data = b"<t>safe</t>"
            crc = zlib.crc32(data) & 0xFFFFFFFF
            local_buf = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(data), len(data), len(fn), 0,
            ) + fn + data
            cd_bytes = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(data), len(data),
                len(fn), 0, 0, 0, 0, 0, 0,
            ) + fn
            cd_start = len(local_buf)
            eocd64_off = cd_start + len(cd_bytes)
            rec_size = 44 + len(z64_ext_data)
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, rec_size, 45, 45, 0, 0, 1, 1, len(cd_bytes), cd_start,
            ) + z64_ext_data
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
            )
            return local_buf + cd_bytes + eocd64 + loc64 + eocd

        # Bisect interval helper sanity check
        starts, ends = ga._merge_spans([(20, 30), (5, 15), (10, 22), (40, 50)])
        self.assertEqual((starts, ends), ([5, 40], [30, 50]))
        self.assertTrue(ga._pos_in_spans(5, starts, ends))
        self.assertTrue(ga._pos_in_spans(29, starts, ends))
        self.assertFalse(ga._pos_in_spans(30, starts, ends))
        self.assertFalse(ga._pos_in_spans(35, starts, ends))
        self.assertTrue(ga._pos_in_spans(45, starts, ends))

        # 65 fake gzip headers followed by a real gzip(secret) inside a >1 MiB ZIP64 ext
        # must fail closed quickly (no silent truncation bypass) with SIZE_CEILING_EXCEEDED.
        gz_secret = gzip.compress(("tok=" + FAKE_GH).encode("utf-8"))
        flood_ext = (
            b"A" * 16
            + (b"\x1f\x8b\x08\x00" + b"X" * 12) * 80
            + b"B" * (1050 * 1024)
            + gz_secret
        )
        def setup_flood(raw: pathlib.Path, target: pathlib.Path):
            (raw / "flood.docx").write_bytes(_build_z64_docx(flood_ext))
        t0 = _time.monotonic()
        with self.assertRaises(guardrails.GuardrailError) as ctx_flood:
            self._run_case(setup_flood, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        elapsed = _time.monotonic() - t0
        self.assertEqual(ctx_flood.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertLess(elapsed, 2.0)

        # Benign 1 MiB file containing 5 spurious gzip magics passes cleanly.
        rng = _rnd.Random(31)
        benign_ext = b"P" * 16 + (b"\x1f\x8b\x08\x00" + rng.randbytes(4096)) * 5 + b"Q" * (1030 * 1024)
        def setup_benign(raw: pathlib.Path, target: pathlib.Path):
            (raw / "benign5.docx").write_bytes(_build_z64_docx(benign_ext))
        self.assertEqual(
            self._run_case(setup_benign, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

    def test_validate_stage_dir_safe_blocks_dangerous_paths(self):
        from guardrails_lib import scanner as gs

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "note.md").write_text("safe\n", encoding="utf-8")
            sentinel_parent = td_path / "sentinel.txt"
            sentinel_parent.write_text("KEEP_PARENT", encoding="utf-8")
            sentinel_target = target_dir / "keep_target.txt"
            sentinel_target.write_text("KEEP_TARGET", encoding="utf-8")

            # stage_dir == raw_dir parent, raw_dir itself, target_dir, cwd, home, system dir
            for bad_stage in (td_path, raw_dir, target_dir, pathlib.Path.cwd(), pathlib.Path.home(), pathlib.Path("/etc")):
                with self.subTest(bad_stage=str(bad_stage)):
                    with self.assertRaises(guardrails.GuardrailError) as ctx:
                        gs._validate_stage_dir_safe(bad_stage, raw_dir, target_dir)
                    self.assertEqual(ctx.exception.error_code, "INVALID_INPUT")

            # Confirm run_guardrails refuses to wipe raw_dir.parent and preserves sentinel files
            with self.assertRaises(guardrails.GuardrailError) as ctx_run:
                guardrails.run_guardrails(raw_dir, td_path, target_dir)
            self.assertEqual(ctx_run.exception.error_code, "INVALID_INPUT")
            self.assertTrue(sentinel_parent.is_file())
            self.assertTrue((raw_dir / "note.md").is_file())
            self.assertTrue(sentinel_target.is_file())

            # Symlink stage_dir refused without touching symlink target
            real_stage_target = td_path / "real_stage_target"
            real_stage_target.mkdir()
            sentinel_sym = real_stage_target / "keep_sym.txt"
            sentinel_sym.write_text("KEEP_SYM", encoding="utf-8")
            sym_stage = td_path / "sym_stage"
            try:
                os.symlink(real_stage_target, sym_stage)
            except (OSError, NotImplementedError):
                return
            with self.assertRaises(guardrails.GuardrailError) as ctx_sym:
                guardrails.run_guardrails(raw_dir, sym_stage, target_dir)
            self.assertEqual(ctx_sym.exception.error_code, "INVALID_INPUT")
            self.assertTrue(sentinel_sym.is_file())

    def test_deadline_enforced_during_extract_copy_and_cleans_stage(self):
        import time as _time
        from guardrails_lib import archives as ga
        from guardrails_lib import scanner as gs

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()

            # 1. Expired deadline inside safe_extract_zip fails with SCAN_TIMEOUT and writes zero files
            zpath = raw_dir / "sample.zip"
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", b"A" * (200 * 1024))
            stage_dir.mkdir()
            with self.assertRaises(guardrails.GuardrailError) as ctx_exp:
                ga.safe_extract_zip(
                    zpath,
                    stage_dir,
                    stage_dir,
                    {},
                    {},
                    {},
                    max_staged_files=100,
                    max_single_bytes=1024 * 1024,
                    max_unzip_total=2 * 1024 * 1024,
                    skip_nested_zips=False,
                    allow_agent_config_files=False,
                    show_names=True,
                    extracted_total=0,
                    deadline=_time.monotonic() - 1.0,
                )
            self.assertEqual(ctx_exp.exception.error_code, "SCAN_TIMEOUT")
            self.assertEqual(list(stage_dir.rglob("*")), [])

            # 2. Mid-stream timeout inside safe_extract_zip unlinks partial file
            calls = {"n": 0}
            def fail_on_4th(deadline):
                calls["n"] += 1
                if calls["n"] >= 4:
                    raise guardrails.GuardrailError("timeout", error_code="SCAN_TIMEOUT")
            with mock.patch.object(ga, "check_deadline", side_effect=fail_on_4th):
                with self.assertRaises(guardrails.GuardrailError) as ctx_mid_z:
                    ga.safe_extract_zip(
                        zpath,
                        stage_dir,
                        stage_dir,
                        {},
                        {},
                        {},
                        max_staged_files=100,
                        max_single_bytes=1024 * 1024,
                        max_unzip_total=2 * 1024 * 1024,
                        skip_nested_zips=False,
                        allow_agent_config_files=False,
                        show_names=True,
                        extracted_total=0,
                        deadline=_time.monotonic() + 60.0,
                    )
            self.assertEqual(ctx_mid_z.exception.error_code, "SCAN_TIMEOUT")
            self.assertEqual(list(stage_dir.rglob("*")), [])

            # 3. Mid-copy timeout inside run_guardrails cleans stage_dir completely
            zpath.unlink()
            (raw_dir / "big_loose.bin").write_bytes(b"B" * (200 * 1024))
            copy_calls = {"n": 0}
            def fail_copy_midway(deadline):
                copy_calls["n"] += 1
                if copy_calls["n"] >= 5:
                    raise guardrails.GuardrailError("copy timeout", error_code="SCAN_TIMEOUT")
            with mock.patch.object(gs, "check_deadline", side_effect=fail_copy_midway):
                with self.assertRaises(guardrails.GuardrailError) as ctx_mid_c:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir, scan_timeout_sec=60.0)
            self.assertEqual(ctx_mid_c.exception.error_code, "SCAN_TIMEOUT")
            self.assertFalse(stage_dir.exists())

            # 4. Tiny wall-clock deadline fails closed with SCAN_TIMEOUT and leaves no partial stage
            with self.assertRaises(guardrails.GuardrailError) as ctx_real:
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir, scan_timeout_sec=1e-9)
            self.assertEqual(ctx_real.exception.error_code, "SCAN_TIMEOUT")
            self.assertFalse(stage_dir.exists())


if __name__ == "__main__":
    unittest.main()
