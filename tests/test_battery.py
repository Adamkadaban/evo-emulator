# SPDX-License-Identifier: GPL-2.0-or-later
"""Output-driven comparator tests."""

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


GPIO = 0x40105000
SENSE = 0x800
REFERENCES = 0x10A0
SETTLE = 1_000_000


def reference_bits(reference):
    return (((reference & 4) << 3) | ((reference & 2) << 6) |
            ((reference & 1) << 12))


def battery_events(machine):
    return [json.loads(line.split(" ", 1)[1])
            for line in machine.stderr().splitlines()
            if line.startswith("EVO_BATTERY ")]


class BatteryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-battery-",
                                                dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        with self.flash.open("r+b") as image:
            image.seek(0x200)
            image.write(b"\xfe\xe7")
        directory = PROFILES_DIR
        self.gpio = self.root / "gpio.json"
        self.gpio_data = json.loads(
            (directory / "gpio-virtual-inputs.json").read_text())
        self.gpio_data["registers"]["0x40105004"] = SENSE
        self.gpio.write_text(json.dumps(self.gpio_data))
        self.battery = self.root / "battery.json"
        self.battery_data = json.loads(
            (directory / "battery-virtual.json").read_text())
        self.battery.write_text(json.dumps(self.battery_data))

    def tearDown(self):
        self.temp.cleanup()

    def machine(self, enabled=True, **kwargs):
        return board.Machine(
            self.flash, gpio_profile=self.gpio,
            battery_profile=self.battery if enabled else None,
            process_timeout=20, **kwargs)

    def read(self, machine, offset=4):
        return int(machine.io(f"readl {GPIO + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {GPIO + offset:#x} {value:#x}")

    def band(self, machine, value):
        machine.command("qom-set", {"path": "/machine",
                                    "property": "x-battery-band",
                                    "value": str(value)})

    def get_band(self, machine):
        return machine.command("qom-get", {"path": "/machine",
                                           "property": "x-battery-band"})

    def external(self, machine, value):
        machine.command("qom-set", {"path": "/machine",
                                    "property": "x-gpio-input-levels",
                                    "value": hex(value)})

    def step(self, machine, ns=SETTLE):
        machine.io(f"clock_step {ns}")

    def test_all_bands_and_reference_encodings_at_exact_deadline(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 8, REFERENCES)
            for band in range(8):
                self.band(m, band)
                self.step(m)
                for reference in range(8):
                    before = self.read(m) & SENSE
                    self.write(m, 0, reference_bits(reference))
                    self.assertEqual(self.read(m, 0) & REFERENCES,
                                     reference_bits(reference))
                    self.step(m, SETTLE - 1)
                    self.assertEqual(self.read(m) & SENSE, before)
                    self.step(m, 1)
                    self.assertEqual(bool(self.read(m) & SENSE),
                                     reference >= band)

    def test_effective_pads_follow_direction_and_explicit_external_levels(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.band(m, 6)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)
            self.write(m, 0, REFERENCES)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)
            self.external(m, reference_bits(7))
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.write(m, 0, 0)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.write(m, 8, REFERENCES)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)
            self.write(m, 0x10, REFERENCES)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.write(m, 0x14, REFERENCES)
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)

    def test_inertial_cancellation_and_unrelated_writes_do_not_restart(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 8, REFERENCES)
            self.band(m, 6)
            self.step(m)
            self.write(m, 0, reference_bits(7))
            self.step(m, SETTLE // 2)
            self.write(m, 0, reference_bits(3))
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)
            self.write(m, 0, reference_bits(7))
            self.step(m, SETTLE // 2)
            self.write(m, 0, reference_bits(7) | 1)
            self.band(m, 6)
            self.write(m, 0x30, SENSE)
            self.step(m, SETTLE // 2)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            before = m.stderr().count('"event":"settled"')
            self.step(m, 60_000_000_000)
            self.assertEqual(m.stderr().count('"event":"settled"'), before)

    def test_sequential_reference_changes_restart_settling(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 8, REFERENCES)
            self.write(m, 0, REFERENCES)
            self.band(m, 6)
            self.write(m, 0x14, 1 << 5)
            self.step(m, SETTLE // 2)
            self.write(m, 0x14, 1 << 7)
            self.step(m, SETTLE // 2)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.step(m, SETTLE // 2)
            self.assertEqual(self.read(m) & SENSE, 0)
            settled = [event for event in battery_events(m)
                       if event["event"] == "settled"]
            self.assertEqual([event["reference"] for event in settled], [1])

    def test_cold_sample_settles_from_explicit_profile(self):
        self.battery.write_text(json.dumps(self.battery_data | {"band": 6}))
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.step(m, SETTLE - 1)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.step(m, 1)
            self.assertEqual(self.read(m) & SENSE, 0)

    def test_existing_gpio_irq_mask_ack_and_enable_unchanged(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            m.io("irq_intercept_in /machine/armv7m")
            self.write(m, 8, REFERENCES)
            self.write(m, 0x3C, SENSE)
            self.write(m, 0x20, SENSE)
            self.write(m, 0x2C, SENSE)
            self.band(m, 6)
            self.step(m)
            self.assertEqual(self.read(m, 0x24), SENSE)
            self.assertEqual(self.read(m, 0x28), 0)
            self.assertFalse(m.irq_levels.get(24, False))
            self.write(m, 0x2C, 0)
            self.read(m)
            self.assertTrue(m.irq_levels[24])
            self.write(m, 0x30, SENSE)
            self.assertEqual(self.read(m, 0x24), 0)
            self.write(m, 0x20, 0)
            self.write(m, 0, REFERENCES)
            self.step(m)
            self.write(m, 0, 0)
            self.step(m)
            self.write(m, 0x20, SENSE)
            self.assertEqual(self.read(m, 0x24), 0)

    def test_reset_preserves_band_and_sense_but_cancels_old_reference(self):
        with self.machine(accelerator="qtest") as m:
            m.command("cont")
            self.write(m, 8, REFERENCES)
            self.band(m, 6)
            self.step(m)
            self.write(m, 0, REFERENCES)
            self.step(m, SETTLE // 2)
            m.command("system_reset")
            self.assertEqual(self.get_band(m), "6")
            self.step(m)
            self.assertEqual(self.read(m) & SENSE, 0)
            self.write(m, 8, REFERENCES)
            self.write(m, 0, REFERENCES)
            self.step(m)
            m.command("system_reset")
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.step(m, SETTLE - 1)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.step(m, 1)
            self.assertEqual(self.read(m) & SENSE, 0)

    def test_sense_ownership_range_lifetime_and_migration_errors(self):
        with self.machine(accelerator="qtest") as m:
            invalid = ("8", "-1", "1.5", "6junk", "", "18446744073709551616")
            for value in invalid:
                with self.assertRaisesRegex(AssertionError, "0..7"):
                    self.band(m, value)
                self.assertEqual(self.get_band(m), "0")
            with self.assertRaisesRegex(AssertionError, "owned"):
                self.external(m, 0)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            self.external(m, SENSE | 0x200)
            self.assertEqual(self.read(m) & 0x200, 0x200)
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                m.command("qom-set", {"path": "/machine",
                                     "property": "x-battery-profile",
                                     "value": "other.json"})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                m.command("migrate", {"uri": f"file:{self.root / 'migration'}"})
        with self.machine(enabled=False) as m:
            with self.assertRaisesRegex(AssertionError, "explicit"):
                self.get_band(m)
            with self.assertRaisesRegex(AssertionError, "initialized"):
                self.band(m, 1)
            self.external(m, 0)
            self.write(m, 8, REFERENCES | SENSE)

    def test_output_direction_cannot_override_comparator_sense(self):
        with self.machine(accelerator="qtest") as m:
            m.qtest.write(f"writel {GPIO + 8:#x} {SENSE}\n".encode())
            self.assertEqual(m.process.wait(timeout=5), 1)
            self.assertIn("battery-sense-must-be-input", m.stderr())

    def test_profile_requires_exact_explicit_fields_and_cold_gpio_match(self):
        changes = [("band", -1), ("band", 8), ("band", True), ("band", 1.5),
                   ("settle-ns", 0), ("settle-ns", 9_979_248),
                   ("initial-sense", 2), ("initial-sense", 0),
                   ("kind", "hardware-capture"), ("curve", "guess"),
                   ("reset", "forget"), ("extra", 0)]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.battery.write_text(
                    json.dumps(self.battery_data | {key: value}))
                with self.assertRaises(AssertionError):
                    with self.machine():
                        pass
        for key in self.battery_data:
            data = dict(self.battery_data)
            del data[key]
            self.battery.write_text(json.dumps(data))
            with self.subTest(missing=key), self.assertRaises(AssertionError):
                with self.machine():
                    pass
        self.battery.write_text(json.dumps(self.battery_data))
        with self.assertRaisesRegex(AssertionError, "complete GPIO"):
            with board.Machine(self.flash, battery_profile=self.battery,
                               process_timeout=10):
                pass
        self.gpio_data["registers"]["0x40105008"] = SENSE
        self.gpio.write_text(json.dumps(self.gpio_data))
        with self.assertRaisesRegex(AssertionError, "GPIO11 input"):
            with self.machine():
                pass

    def test_profile_rejects_oversize_embedded_nul_and_nonregular_files(self):
        for content in (b" " * 4097,
                        json.dumps(self.battery_data).encode() + b"\0junk"):
            self.battery.write_bytes(content)
            with self.assertRaisesRegex(AssertionError, "4096"):
                with self.machine():
                    pass
        self.battery.unlink()
        os.mkfifo(self.battery)
        with self.assertRaisesRegex(AssertionError, "regular JSON"):
            with self.machine():
                pass

    def test_cpu_access_uses_existing_explicit_gpio_security_policy(self):
        policies = ((False, False), (True, False), (True, True))
        for shared, unprivileged in policies:
            with self.subTest(shared=shared, unprivileged=unprivileged):
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    unprivileged_probe=unprivileged, control_address=GPIO + 4)
                with self.machine(nonsecure_peripherals=shared) as m:
                    if not shared or unprivileged:
                        self.assertEqual(m.run_until_exit(), 1)
                        self.assertIn("unverified-gpio-access", m.stderr())
                    else:
                        m.command("cont")
                        deadline = time.monotonic() + 5
                        while int(m.io("readl 0x30003000"), 0) == 0:
                            self.assertLess(time.monotonic(), deadline,
                                            m.stderr())
                            time.sleep(0.01)
                        m.command("stop")
                        self.assertEqual(int(m.io("readl 0x30003000"), 0), 42)

    def test_synthetic_guest_handles_six_causal_falling_irqs(self):
        obj, elf, binary = (self.root / f"guest.{suffix}"
                            for suffix in ("o", "elf", "bin"))
        subprocess.run(["arm-none-eabi-as", "-mcpu=cortex-m33", "-mthumb",
                        "-o", str(obj),
                        str(GUESTS_DIR / "battery-test.S")],
                       check=True, capture_output=True, timeout=10)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x200",
                        "-o", str(elf), str(obj)],
                       check=True, capture_output=True, timeout=10)
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary",
                        str(elf), str(binary)],
                       check=True, capture_output=True, timeout=10)
        with self.flash.open("r+b") as image:
            image.seek(0x100 + (16 + 24) * 4)
            image.write(struct.pack("<I", 0x301))
            image.seek(0x200)
            image.write(binary.read_bytes())
        with self.machine(gdb=True) as m:
            bus = SecureDebugBus(m)
            deadline = time.monotonic() + 10

            def advance():
                self.assertLess(time.monotonic(), deadline, m.stderr())
                m.command("cont")
                time.sleep(0.01)
                m.command("stop")

            while bus.read(0x30001008) != 1:
                advance()
            self.band(m, 6)
            while (bus.read(0x30001000) < 6 or
                   self.read(m, 0) != reference_bits(6)):
                advance()
            for _ in range(3):
                advance()
            self.assertEqual(bus.read(0x30001000), 6)
            self.assertEqual(self.read(m) & SENSE, SENSE)
            events = battery_events(m)
            lows = [event for event in events
                    if event["event"] == "settled" and event["sense"] == 0]
            self.assertEqual([event["reference"] for event in lows],
                             list(range(6)))
            self.assertEqual(
                sum(event["event"] == "host-band" for event in events), 1)

    def test_observer_records_optional_profile_without_physical_claim(self):
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--gpio-profile", str(self.gpio),
            "--battery-profile", str(self.battery),
            "--seconds", "1", "--output", str(output),
        ], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_battery_profile"]["sha256"],
                         hashlib.sha256(self.battery.read_bytes()).hexdigest())
        self.assertTrue(report["flash_unchanged"])
        self.assertTrue(any(model["device"] == "battery-comparator"
                            and not model["hardware_verified"]
                            for model in report["experimental_device_models"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining])
