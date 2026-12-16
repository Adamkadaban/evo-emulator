# SPDX-License-Identifier: GPL-2.0-or-later
"""Private desktop config and firmware-state binding regressions."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import _paths
import desktop_settings as settings


class DesktopSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / "config/settings.json"

    def test_roundtrip_and_private_atomic_file(self):
        value = settings.Settings(qemu="/worker/qemu", flash="/capture/main.bin",
                                  security="/capture/security.bin", sfdp="/capture/sfdp.bin",
                                  shortcuts={"F12": "ON"})
        settings.save(self.path, value)
        self.assertEqual(settings.load(self.path), value)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(os.listdir(self.path.parent), [self.path.name])

    def test_failed_replace_preserves_previous_config_and_cleans_temporary_file(self):
        settings.save(self.path, settings.Settings())
        original = self.path.read_bytes()
        with mock.patch.object(settings.os, "replace", side_effect=OSError("storage error")):
            with self.assertRaisesRegex(OSError, "storage error"):
                settings.save(self.path, settings.Settings(scale=3))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(os.listdir(self.path.parent), [self.path.name])

    def test_missing_config_returns_setup_defaults_without_writing(self):
        loaded = settings.load(self.path)
        self.assertIsInstance(loaded, settings.Settings)
        self.assertEqual(loaded.flash, "")
        self.assertFalse(self.path.exists())

    def test_malformed_existing_configuration_is_not_silently_reset(self):
        self.path.parent.mkdir()
        for data in ("not-json", "[]", '{"version":999}', "{}"):
            with self.subTest(data=data):
                self.path.write_text(data)
                with self.assertRaises(ValueError):
                    settings.load(self.path)
                self.assertEqual(self.path.read_text(), data)

    def test_invalid_types_and_oversized_settings_are_rejected(self):
        self.path.parent.mkdir()
        for field, value in (("scale", True), ("scale", 0), ("persist_flash", 1),
                             ("qemu", 1), ("flash", "bad\0path"),
                             ("shortcuts", []), ("shortcuts", {"a": False})):
            with self.subTest(field=field):
                document = {"version": 1, **asdict(settings.Settings()), field: value}
                self.path.write_text(json.dumps(document))
                with self.assertRaises(ValueError):
                    settings.load(self.path)
        self.path.write_text(" " * 32769)
        with self.assertRaisesRegex(ValueError, "32 KiB"):
            settings.load(self.path)

    @unittest.skipIf(os.name == "nt", "creating Windows symlinks requires extra privileges")
    def test_symlink_is_not_followed_for_read_or_write(self):
        target = self.root / "target"
        target.write_text("unchanged")
        self.path.parent.mkdir()
        self.path.symlink_to(target)
        with self.assertRaises(ValueError):
            settings.load(self.path)
        with self.assertRaises(ValueError):
            settings.save(self.path, settings.Settings())
        self.assertEqual(target.read_text(), "unchanged")
        target.unlink()
        with self.assertRaises(ValueError):
            settings.load(self.path)

    def test_invalid_save_does_not_create_configuration(self):
        with self.assertRaises(ValueError):
            settings.save(self.path, settings.Settings(scale=9))
        self.assertFalse(self.path.exists())
        self.assertFalse(self.path.parent.exists())

    def test_state_paths_depend_on_all_seed_hashes_not_basename(self):
        initial = {"flash": "a" * 64, "security": "b" * 64, "sfdp": "c" * 64}
        path = settings.private_state_path(self.root, initial)
        self.assertEqual(path.parent, self.root / "states")
        for key in initial:
            self.assertNotEqual(path, settings.private_state_path(
                self.root, initial | {key: "d" * 64}))
        self.assertFalse(path.exists())

    @unittest.skipUnless(os.name == "nt", "Windows user profile")
    def test_windows_settings_and_state_use_local_app_data(self):
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(self.root)}):
            self.assertEqual(settings.config_path(), self.root / "evo/settings.json")
            self.assertEqual(settings.data_path(), self.root / "evo")

    @unittest.skipUnless(os.name == "posix", "XDG user profile")
    def test_xdg_locations_are_respected(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.root / "prefs"),
                                          "XDG_DATA_HOME": str(self.root / "data")}):
            self.assertEqual(settings.config_path(), self.root / "prefs/evo/settings.json")
            self.assertEqual(settings.data_path(), self.root / "data/evo")

    @unittest.skipUnless(os.name == "posix", "POSIX launcher symlink")
    def test_install_is_idempotent_but_does_not_replace_another_command(self):
        source = self.root / "source"
        source.write_text("launcher")
        directory = self.root / "bin"
        target = settings.install_launcher(source, directory)
        self.assertEqual(target.resolve(), source)
        self.assertEqual(settings.install_launcher(source, directory), target)
        target.unlink()
        target.write_text("other program")
        with self.assertRaises(FileExistsError):
            settings.install_launcher(source, directory)
        self.assertEqual(target.read_text(), "other program")
        target.unlink()
        target.symlink_to(self.root / "missing")
        with self.assertRaises(FileExistsError):
            settings.install_launcher(source, directory)


if __name__ == "__main__":
    unittest.main()
