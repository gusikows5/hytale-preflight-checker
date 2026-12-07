#!/usr/bin/env python3
"""Automated unit & integration tests for hytale_preflight.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import hytale_preflight as hp  # noqa: E402


class HytalePreflightTests(unittest.TestCase):
    def _create_valid_zip(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("manifest.json", '{"ok": true}')

    def test_java_version_parser(self) -> None:
        self.assertEqual(hp.parse_java_major('openjdk version "25.0.1" 2025-10-14'), 25)
        self.assertEqual(hp.parse_java_major('openjdk version "21.0.4" 2024-07-16'), 21)
        self.assertEqual(hp.parse_java_major('java version "1.8.0_391"'), 8)

    def test_corrupt_assets_zip_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Write truncated payload lacking PK\x05\x06 EOCD signature
            (root / "Assets.zip").write_bytes(b"corrupted_partial_download_without_eocd_header" * 3)
            res = hp.check_assets_zip(root)
            self.assertEqual(res.status, "FAIL")
            self.assertIn("EOCD", res.summary)

    def test_healthy_assets_and_json_and_hyfixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_valid_zip(root / "Assets.zip")
            self._create_valid_zip(root / "mods" / "hyfixes-1.2.0.jar")
            (root / "config.json").write_text('{"serverName": "OrbisHub"}', encoding="utf-8")
            (root / "permissions.json").write_text('{"groups": {"default": []}}', encoding="utf-8")
            world_cfg = root / "universe" / "worlds" / "Orbis" / "config.json"
            world_cfg.parent.mkdir(parents=True, exist_ok=True)
            world_cfg.write_text('{"seed": 12345}', encoding="utf-8")

            self.assertEqual(hp.check_assets_zip(root).status, "PASS")
            self.assertEqual(hp.check_mods_and_npe_guard(root).status, "PASS")
            self.assertIn(hp.check_json_and_udp(root, udp_port=55209).status, ("PASS", "WARN"))

    def test_malformed_json_pinpoints_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "permissions.json").write_text('{\n  "admin": true,\n}', encoding="utf-8")
            res = hp.check_json_and_udp(root, udp_port=55209)
            self.assertEqual(res.status, "FAIL")
            self.assertIn("permissions.json", res.summary)
            self.assertIn("line 3", res.summary)

    def test_shop_economy_inversion_detected_in_json_and_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shop_yml = root / "mods" / "TaleShops" / "shop_config.yml"
            shop_yml.parent.mkdir(parents=True, exist_ok=True)
            shop_yml.write_text(
                "items:\n  cobalt_ingot:\n    buy: 50\n    sell: 75\n  oak_log:\n    buy: 10\n    sell: 4\n",
                encoding="utf-8",
            )
            res = hp.check_shop_economy(root)
            self.assertEqual(res.status, "FAIL")
            self.assertIn("cobalt_ingot", res.summary)

    def test_safe_prep_scrubs_secrets_and_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.json").write_text('{"motd": "Orbis"}', encoding="utf-8")
            (root / "auth.key").write_text("PRIVATE_DEVICE_TOKEN", encoding="utf-8")
            (root / "HytaleServer.jar").write_bytes(b"binary")
            (root / "mods" / "Coinage").mkdir(parents=True)
            (root / "mods" / "Coinage" / "shop_catalog.json").write_text('{"items": []}', encoding="utf-8")
            (root / "mods" / "Coinage.jar").write_bytes(b"jar_binary")

            out_dir = root / "backups"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "hytale_preflight.py"),
                    "safe-prep",
                    "--server-dir",
                    str(root),
                    "--output-dir",
                    str(out_dir),
                    "--force",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "safe_prep_complete")
            self.assertTrue(payload["secrets_and_binaries_scrubbed"])
            with zipfile.ZipFile(payload["backup_archive"], "r") as zf:
                names = set(zf.namelist())
            self.assertIn("config.json", names)
            self.assertNotIn("auth.key", names)
            self.assertNotIn("HytaleServer.jar", names)

    def test_pack_audit_blocks_auth_key_and_jars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            export_dir = Path(tmp)
            (export_dir / "config.json").write_text("{}", encoding="utf-8")
            (export_dir / "auth.key").write_text("secret", encoding="utf-8")
            (export_dir / "mods").mkdir()
            (export_dir / "mods" / "hyfixes.jar").write_bytes(b"jar")

            class Args:
                target_dir = str(export_dir)

            rc = hp.cmd_pack_audit(Args())  # type: ignore[arg-type]
            self.assertEqual(rc, 1)

            (export_dir / "auth.key").unlink()
            (export_dir / "mods" / "hyfixes.jar").unlink()
            rc_clean = hp.cmd_pack_audit(Args())  # type: ignore[arg-type]
            self.assertEqual(rc_clean, 0)


if __name__ == "__main__":
    unittest.main()
