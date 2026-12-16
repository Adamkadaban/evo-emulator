# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare both paused QEMU flash views against all private composed images."""

import argparse
import json
from pathlib import Path
import unittest

import _paths
import compose_firmware as composer
from firmware_catalog import RELEASES, installed_release
import test_machine as board


BOARDS = None


class FirmwareMemoryTests(unittest.TestCase):
    def test_complete_physical_offsets_and_secure_alias(self):
        if BOARDS is None:
            self.skipTest("requires a prepared firmware matrix")
        for release in RELEASES:
            with self.subTest(board=release.board):
                folder = BOARDS / release.board
                flash = folder / "flash.bin"
                report = json.loads((folder / "composition.json").read_text())
                image = composer.read_source(flash, composer.FLASH_SIZE).data
                composer.validate_seed(image)
                self.assertEqual(report["bundle_sha256"], release.bundle_sha256)
                self.assertEqual(installed_release(flash), release)
                self.assertTrue(composer.sha256(image) == report["output_sha256"],
                                "Image changed after composition")
                with board.Machine(flash, process_timeout=45) as machine:
                    self.assertEqual(machine.command("query-status")["status"], "prelaunch")
                    for offset in range(0, len(image), 0x10000):
                        expected = image[offset:offset + 0x10000]
                        for base in (0, 0x10000000):
                            address = base + offset
                            reply = machine.io(f"read {address:#x} {len(expected)}")
                            # A failed comparison must not print retained storage.
                            if bytes.fromhex(reply[2:]) != expected:
                                self.fail(f"Flash mismatch in 64 KiB at {address:#x}")
                    self.assertEqual(machine.command("query-status")["status"], "prelaunch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--boards", type=Path, required=True)
    args = parser.parse_args()
    BOARDS = args.boards.resolve(strict=True)
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=[__file__])
