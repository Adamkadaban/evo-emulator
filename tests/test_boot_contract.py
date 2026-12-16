# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify the declared BL2 entry, not the absent ASIC ROM."""

import argparse
from pathlib import Path
import tempfile
import unittest
import struct

import _paths
from guest_observation import parse_hmp_registers
import test_machine as board
from test_clcd import SecureDebugBus

NATIVE_FLASH = None


class BootContractTests(unittest.TestCase):
    def test_two_cold_entries_and_architectural_defaults(self):
        states = []
        with tempfile.TemporaryDirectory(prefix="boot-contract-") as name:
            flash = Path(name) / "flash.bin"
            if NATIVE_FLASH is None:
                board.flash_image(flash)
            else:
                flash = NATIVE_FLASH
            with flash.open("rb") as stream:
                stream.seek(8)
                vector = struct.unpack("<H", stream.read(2))[0]
                stream.seek(vector)
                expected_sp, reset_vector = struct.unpack("<II", stream.read(8))
            for _ in range(2):
                with board.Machine(flash, gdb=True) as machine:
                    self.assertEqual(machine.command("query-status")["status"],
                                     "prelaunch")
                    raw = machine.command("human-monitor-command",
                                          {"command-line": "info registers"})
                    state = parse_hmp_registers(raw)
                    self.assertEqual(state["pc"], reset_vector & ~1)
                    self.assertIn(f"R13={expected_sp:08x}", raw)
                    self.assertEqual(state["security"], "secure")
                    self.assertEqual(state["mode"], "priv-thread")
                    self.assertEqual(state["xpsr"], 0x41000000)
                    bus = SecureDebugBus(machine)
                    registers = {name: bus.read(address) for name, address in {
                        "vtor_s": 0xe000ed08, "vtor_ns": 0xe002ed08,
                        "sau_ctrl": 0xe000edd0, "sau_type": 0xe000edd4,
                        "mpu_type_s": 0xe000ed90, "mpu_ctrl_s": 0xe000ed94,
                        "mpu_type_ns": 0xe002ed90, "mpu_ctrl_ns": 0xe002ed94,
                    }.items()}
                    self.assertEqual(registers, {
                        "vtor_s": vector, "vtor_ns": 0,
                        "sau_ctrl": 0, "sau_type": 8,
                        "mpu_type_s": 0x1000, "mpu_ctrl_s": 0,
                        "mpu_type_ns": 0x1000, "mpu_ctrl_ns": 0})
                    states.append((state, registers))
        self.assertEqual(states[0], states[1])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--flash", type=Path,
                        help="optional read-only native input; otherwise use a synthetic image")
    args, extra = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    if args.flash is not None:
        NATIVE_FLASH = args.flash.resolve(strict=True)
    unittest.main(argv=[__file__, *extra])
