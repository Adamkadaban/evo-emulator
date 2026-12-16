# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded virtual keypad regressions."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import GUESTS_DIR, PROFILES_DIR, PYTHON_DIR
import test_machine as board
from test_clcd import SecureDebugBus


BASE = 0x40103000
CONTROL = 0x5B680C33
FRAME_NS = 760000


class KeypadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="keypad-",
                                                dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        with self.flash.open("r+b") as image:
            image.seek(0x200)
            image.write(struct.pack("<H", 0xE7FE))
        self.profile = self.root / "profile.json"
        self.profile.write_text(
            (PROFILES_DIR / "keypad-virtual.json").read_text())

    def tearDown(self):
        self.temp.cleanup()

    def machine(self, **kwargs):
        return board.Machine(self.flash, keypad_profile=self.profile, **kwargs)

    def read(self, machine, offset, width="l"):
        return int(machine.io(f"read{width} {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def key(self, machine, index, pressed):
        machine.io(f"set_irq_in /machine/keypad matrix {index} {int(pressed)}")

    def on(self, machine, pressed):
        machine.io(f"set_irq_in /machine/keypad on 0 {int(pressed)}")

    def step(self, machine, ns=FRAME_NS):
        machine.io(f"clock_step {ns}")

    def host_key(self, machine, qcode, pressed):
        machine.command("input-send-event", {"events": [{
            "type": "key",
            "data": {"key": {"type": "qcode", "data": qcode},
                     "down": pressed},
        }]})

    def assert_scans(self, machine, scans):
        expected = [0] * 8
        for scan in scans:
            expected[(scan - 1) // 8] |= 1 << ((scan - 1) % 8)
        for row, value in enumerate(expected):
            self.assertEqual(self.read(machine, 0x1E - 2 * row, "w"), value)

    def test_qmp_host_key_mapping_all_calculator_buttons(self):
        keys = {
            "down": 1, "left": 2, "right": 3, "up": 4,
            "ret": 9, "g": 10, "kp_add": 11, "minus": 12,
            "kp_multiply": 13, "slash": 14, "esc": 15,
            "3": 18, "6": 19, "9": 20, "t": 22, "v": 23,
            "dot": 25, "2": 26, "5": 27, "8": 28,
            "c": 30, "p": 31, "f12": 32, "0": 33, "1": 34,
            "4": 35, "7": 36, "comma": 37, "s": 38, "f11": 39,
            "x": 40, "r": 42, "n": 43, "l": 44, "q": 45,
            "f10": 47, "f7": 48, "f5": 49, "f4": 50,
            "f3": 51, "f2": 52, "f1": 53, "f6": 54, "f8": 55,
            "backspace": 56,
        }
        self.assertEqual(len(set(keys.values()) | {16, 17, 21, 29, 46}), 50)
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 0, CONTROL)
            for qcode, scan in keys.items():
                with self.subTest(qcode=qcode):
                    self.host_key(m, qcode, True)
                    self.step(m)
                    self.assert_scans(m, [scan])
                    self.host_key(m, qcode, False)
                    self.step(m)
                    self.assert_scans(m, [])
            self.host_key(m, "shift", True)
            for qcode, scan in (("equal", 11), ("minus", 17), ("0", 21),
                                ("9", 29), ("6", 46), ("8", 13)):
                self.host_key(m, qcode, True)
                self.step(m)
                self.assert_scans(m, [scan])
                self.host_key(m, qcode, False)
            self.host_key(m, "shift", False)
            m.io("irq_intercept_in /machine/armv7m")
            self.host_key(m, "f9", True)
            self.step(m)
            self.assert_scans(m, [])
            self.assertTrue(m.irq_levels[0])
            self.host_key(m, "f9", False)
            self.read(m, 8)
            self.assertFalse(m.irq_levels[0])

    def test_legacy_french_operators_preserve_raw_matrix_and_press_time_mapping(self):
        profile = json.loads(self.profile.read_text())
        self.profile.write_text(json.dumps(profile | {"host-layout": "83fr-legacy"}))
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 0, CONTROL)
            self.key(m, 10, True)
            for key, shift, scan in (
                    ("g", False, 46), ("kp_add", False, 10), ("equal", True, 10),
                    ("kp_subtract", False, 11), ("kp_multiply", False, 12),
                    ("8", True, 12), ("slash", False, 13), ("6", True, 14),
                    ("minus", True, 17)):
                with self.subTest(key=key):
                    self.host_key(m, "shift", shift)
                    self.host_key(m, key, True)
                    self.host_key(m, "shift", False)
                    self.step(m)
                    self.assert_scans(m, [11, scan])
                    self.host_key(m, key, False)
                    self.step(m)
                    self.assert_scans(m, [11])

    def test_qmp_shift_press_mapping_repeats_and_modifier_release(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 0, CONTROL)
            self.host_key(m, "shift", True)
            self.host_key(m, "shift_r", True)
            self.host_key(m, "shift", False)
            self.host_key(m, "equal", True)
            self.host_key(m, "shift_r", False)
            self.host_key(m, "equal", True)
            self.step(m)
            self.assert_scans(m, [11])
            self.host_key(m, "equal", False)
            self.host_key(m, "equal", True)
            self.host_key(m, "shift", True)
            self.step(m)
            self.assert_scans(m, [9])
            self.host_key(m, "equal", False)
            self.host_key(m, "shift", False)
            self.step(m)
            self.assert_scans(m, [])

    def test_qmp_aliases_qdev_inputs_and_reset_preserve_holds(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 0, CONTROL)
            self.key(m, 8, True)
            self.host_key(m, "ret", True)
            self.host_key(m, "kp_enter", True)
            self.host_key(m, "ret", False)
            self.key(m, 8, False)
            self.step(m)
            self.assert_scans(m, [9])
            m.command("system_reset")
            self.write(m, 0, CONTROL)
            self.step(m)
            self.assert_scans(m, [9])
            self.key(m, 8, True)
            self.host_key(m, "kp_enter", False)
            self.step(m)
            self.assert_scans(m, [9])
            self.key(m, 8, False)
            self.step(m)
            self.assert_scans(m, [])

    def test_qmp_unassigned_keys_do_not_change_matrix_or_on(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            m.io("irq_intercept_in /machine/armv7m")
            self.write(m, 0, CONTROL)
            for qcode in ("ctrl", "alt", "a", "z", "tab", "spc"):
                self.host_key(m, qcode, True)
                self.host_key(m, qcode, False)
            self.step(m)
            self.assert_scans(m, [])
            self.assertFalse(m.irq_levels.get(0, False))
            self.assertEqual(self.read(m, 8), 1)

    def test_qmp_on_sources_and_real_nvic_pending(self):
        with self.machine(gdb=True) as m:
            bus = SecureDebugBus(m)
            m.command("cont")
            self.host_key(m, "home", True)
            self.host_key(m, "f9", True)
            self.on(m, True)
            self.host_key(m, "home", False)
            self.on(m, False)
            m.command("stop")
            bus.write(0xE000E280, 1)
            self.assertEqual(bus.read(0xE000E200) & 1, 1)
            m.command("system_reset")
            bus.write(0xE000E280, 1)
            self.assertEqual(bus.read(0xE000E200) & 1, 1)
            m.command("cont")
            self.host_key(m, "f9", False)
            m.command("stop")
            bus.write(0xE000E280, 1)
            self.assertEqual(bus.read(0xE000E200) & 1, 0)

    def test_snapshot_polarity_reverse_rows_packed_words_and_repeat_reads(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.assertEqual(self.read(m, 4), 0x808)
            self.write(m, 0, CONTROL)
            for index in (0, 7, 8, 55, 56, 63):
                self.key(m, index, True)
            self.step(m, FRAME_NS - 1)
            self.assertEqual(self.read(m, 0x1E, "w"), 0)
            self.step(m, 1)
            for _ in range(2):
                self.assertEqual(self.read(m, 0x1E, "w"), 0x81)
                self.assertEqual(self.read(m, 0x1C), 0x00810001)
                self.assertEqual(self.read(m, 0x10), 0x00800081)
            self.assertEqual(self.read(m, 8), 3)

    def test_changed_status_only_once_mask_and_w1c(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            m.io("irq_intercept_in /machine/armv7m")
            self.write(m, 0, CONTROL)
            self.key(m, 0, True)
            self.step(m)
            self.assertEqual(self.read(m, 8), 3)
            self.assertFalse(m.irq_levels.get(13, False))
            self.write(m, 12, 2)
            self.read(m, 8)
            self.assertTrue(m.irq_levels[13])
            self.write(m, 8, 2)
            self.assertEqual(self.read(m, 8), 1)
            self.assertFalse(m.irq_levels[13])
            self.write(m, 8, 1)
            for _ in range(6):
                self.step(m)
                self.assertEqual(self.read(m, 8), 1)
                self.write(m, 8, 1)
            self.key(m, 0, False)
            self.step(m)
            self.assertEqual(self.read(m, 8), 3)
            self.assertEqual(self.read(m, 0x1E, "w"), 0)

    def test_disabled_one_shot_and_reset_preserve_host_keys(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.key(m, 63, True)
            self.step(m)
            self.assertEqual(self.read(m, 8), 0)
            self.write(m, 0, CONTROL & ~1)
            self.step(m)
            self.assertEqual(self.read(m, 8), 3)
            self.write(m, 8, 3)
            self.step(m, 10 * FRAME_NS)
            self.assertEqual(self.read(m, 8), 0)
            m.command("system_reset")
            self.assertEqual(self.read(m, 0), 0)
            self.assertEqual(self.read(m, 8), 0)
            self.assertEqual(self.read(m, 12), 0)
            self.assertEqual(self.read(m, 0x10), 0)
            self.write(m, 0, CONTROL)
            self.step(m)
            self.assertEqual(self.read(m, 0x10, "w"), 0x80)
            self.write(m, 0, 0)
            self.write(m, 8, 3)
            self.step(m)
            self.assertEqual(self.read(m, 8), 0)

    def test_on_held_survives_disabled_icpr_and_warm_reset(self):
        with self.machine(gdb=True) as m:
            bus = SecureDebugBus(m)
            self.assertEqual(bus.read(0xE000E200) & 1, 0)
            self.on(m, True)
            bus.write(0xE000E180, 1)
            for _ in range(3):
                bus.write(0xE000E280, 1)
                self.assertEqual(bus.read(0xE000E200) & 1, 1)
            m.command("system_reset")
            bus.write(0xE000E280, 1)
            self.assertEqual(bus.read(0xE000E200) & 1, 1)
            self.on(m, False)
            bus.write(0xE000E280, 1)
            self.assertEqual(bus.read(0xE000E200) & 1, 0)

    def test_real_nvic_six_scan_synthetic_guest(self):
        obj = self.root / "guest.o"
        guest = self.root / "guest.bin"
        subprocess.run(["arm-none-eabi-as", "-mcpu=cortex-m33", "-mthumb",
                        "-o", str(obj),
                        str(GUESTS_DIR / "keypad-test.S")],
                       check=True, timeout=10)
        elf = self.root / "guest.elf"
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x200", "-o", str(elf),
                        str(obj)], check=True, timeout=10)
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", str(elf),
                        str(guest)], check=True, timeout=10)
        with self.flash.open("r+b") as image:
            image.seek(0x100 + (16 + 13) * 4)
            image.write(struct.pack("<I", 0x301))
            image.seek(0x200)
            image.write(guest.read_bytes())
        with self.machine(gdb=True) as m:
            bus = SecureDebugBus(m)
            m.command("cont")
            self.host_key(m, "down", True)
            self.key(m, 7, True)
            m.command("stop")
            deadline = time.monotonic() + 5
            while bus.read(0x30001004) != 0x81:
                self.assertLess(time.monotonic(), deadline, m.stderr())
                m.command("cont")
                time.sleep(0.005)
                m.command("stop")
            self.assertEqual(bus.read(0x30001000), 6)

    def test_invalid_width_bounds_control_and_readonly_data_fail(self):
        cases = [("readb", 0x10, None), ("readq", 0x10, None),
                 ("readw", 0x1F, None), ("readl", 0x20, None),
                 ("writel", 0x10, 0), ("writel", 0, 2),
                 ("writel", 4, 0), ("writel", 8, 4),
                 ("writel", 12, 4)]
        for operation, offset, value in cases:
            with self.subTest(operation=operation, offset=offset, value=value):
                with self.machine(accelerator="qtest") as m:
                    command = f"{operation} {BASE + offset:#x}"
                    if value is not None:
                        command += f" {value:#x}"
                    m.qtest.write((command + "\n").encode())
                    self.assertEqual(m.process.wait(timeout=5), 1, m.stderr())
                    self.assertIn("keypad-", m.stderr())

    def test_profile_rejects_implicit_or_invalid_state(self):
        original = json.loads(self.profile.read_text())
        for key, value in (("clock-hz", 0), ("size", 0), ("control", CONTROL),
                           ("semantics", "guess"), ("access", "all"),
                           ("mask", 1), ("status", 1), ("extra", 0),
                           ("host-layout", "unknown"), ("host-layout", None)):
            with self.subTest(key=key):
                self.profile.write_text(json.dumps(original | {key: value}))
                result = subprocess.run([
                    str(board.BINARY), "-machine", f"ti84-evo,x-keypad-profile={self.profile}",
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("keypad", result.stderr.lower())

    def test_profile_size_nul_and_fifo_are_rejected_without_blocking(self):
        original = self.profile.read_bytes()
        for contents in (original + b" " * 4097, original + b"\0"):
            self.profile.write_bytes(contents)
            result = subprocess.run([
                str(board.BINARY), "-machine", f"ti84-evo,x-keypad-profile={self.profile}",
                "-bios", str(self.flash), "-display", "none",
                "-serial", "none", "-monitor", "none",
            ], capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("profile", result.stderr)
        self.profile.unlink()
        os.mkfifo(self.profile)
        result = subprocess.run([
            str(board.BINARY), "-machine", f"ti84-evo,x-keypad-profile={self.profile}",
            "-bios", str(self.flash), "-display", "none", "-serial", "none", "-monitor", "none",
        ], capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("profile", result.stderr)

    def test_cpu_access_policy_is_not_inferred_from_qtest_attributes(self):
        original = json.loads(self.profile.read_text())
        for shared, unprivileged in ((False, False), (True, False), (True, True)):
            with self.subTest(shared=shared, unprivileged=unprivileged):
                policy = ("secure-and-nonsecure-privileged" if shared
                          else "secure-privileged")
                self.profile.write_text(json.dumps(original | {"access": policy}))
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    control_address=BASE, unprivileged_probe=unprivileged)
                with self.machine() as m:
                    if not shared or unprivileged:
                        self.assertEqual(m.run_until_exit(), 1)
                        self.assertIn("keypad-access-policy", m.stderr())
                    else:
                        m.command("cont")
                        deadline = time.monotonic() + 5
                        while int(m.io("readl 0x30003000"), 0) == 0:
                            self.assertLess(time.monotonic(), deadline, m.stderr())
                            time.sleep(0.01)
                        m.command("stop")
                        self.assertEqual(int(m.io("readl 0x30003000"), 0), 42)

    def test_profile_lifetime_and_migration_are_guarded(self):
        with self.machine() as m:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                m.command("qom-set", {"path": "/machine",
                          "property": "x-keypad-profile", "value": "other.json"})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                m.command("migrate", {"uri": f"file:{self.root / 'state'}"})

    def test_observer_records_explicit_keypad_profile(self):
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--keypad-profile", str(self.profile), "--seconds", "1",
            "--output", str(output),
        ], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_keypad_profile"]["sha256"],
                         hashlib.sha256(self.profile.read_bytes()).hexdigest())
        self.assertTrue(report["flash_unchanged"])
        self.assertTrue(any(model["device"] == "keypad" and not model["hardware_verified"]
                            for model in report["experimental_device_models"]))
        self.assertTrue(any(model.get("host_input") == "qemu-us-keyboard-v1"
                            for model in report["experimental_device_models"]))

    def test_default_off_does_not_install_keypad(self):
        with board.Machine(self.flash, accelerator="qtest") as m:
            m.command("cont")
            with self.assertRaisesRegex(AssertionError, "Input handler not found"):
                self.host_key(m, "ret", True)
            m.qtest.write(f"readl {BASE:#x}\n".encode())
            self.assertEqual(m.process.wait(timeout=5), 1, m.stderr())
            self.assertIn("EVO_UNSUPPORTED", m.stderr())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", type=Path, required=True)
    args, rest = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=[__file__, *rest])
