# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded FOTG210/native-EHCI regressions."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import GUESTS_DIR, PROFILES_DIR, PYTHON_DIR, QEMU_DIR
import test_machine as board


BASE = 0x40003000
RESET_NS = 1000


def source_unit(compile_commands):
    rows = json.loads(compile_commands.read_text())
    row = next(r for r in rows if r["file"].endswith("evo-ftrtc011.c"))
    command = []
    skip = False
    for arg in shlex.split(row["command"]):
        if skip:
            skip = False
        elif arg in ("-o", "-MF", "-MQ", "-MT"):
            skip = True
        elif arg in ("-c", "-MD", "-MMD") or arg == row["file"]:
            continue
        else:
            command.append(arg)
    sources = QEMU_DIR
    with tempfile.TemporaryDirectory(
            prefix="fotg-unit-", dir=Path.cwd()) as name:
        root = Path(name)
        env = os.environ | {"TMPDIR": str(root)}
        subprocess.run(command + [
            "-iquote", str(sources), "-c", str(sources / "evo-fotg210.c"),
            "-o", str(root / "fotg.o"),
        ], cwd=row["directory"], env=env, check=True, timeout=60)
        binary = root / "fotg-unit"
        subprocess.run(command + [
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-Wno-unused-function", "-iquote", str(sources),
            str(GUESTS_DIR / "fotg-test.c"), "-o", str(binary),
        ], cwd=row["directory"], env=env, check=True, timeout=60)
        subprocess.run([binary], check=True, timeout=5)
    print("FOTG actual-source compile/transaction/IRQ/reset unit: PASS")


class FOTGTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="evo-fotg-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.previous_tempdir = tempfile.tempdir
        tempfile.tempdir = str(self.root)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        profile = PROFILES_DIR / "fotg-virtual-disconnected.json"
        self.defaults = json.loads(profile.read_text())

    def tearDown(self):
        tempfile.tempdir = self.previous_tempdir
        self.temp.cleanup()

    def profile(self, **changes):
        path = self.root / "fotg.json"
        path.write_text(json.dumps(self.defaults | changes))
        return path

    @contextmanager
    def machine(self, **changes):
        with board.Machine(self.flash, accelerator="qtest",
                           fotg_profile=self.profile(**changes)) as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            yield machine

    def read(self, machine, offset):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def irq(self, machine):
        self.read(machine, 0xC4)
        return machine.irq_levels.get(16, False)

    def assert_stops(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def test_revision_features_match_explicit_virtual_register_slots(self):
        with self.machine() as machine:
            self.assertEqual(self.read(machine, 0xE0), 0x10000)
            features = self.read(machine, 0xE4)
            self.assertEqual(features, 0x900)
            self.assertFalse(features & 0x8000)
            self.assertEqual((features >> 9) & 31, 4)
            self.assertEqual((features >> 5) & 15, 8)
            for offset in range(0x160, 0x1A0, 4):
                self.write(machine, offset, 0x1200)
                self.assertEqual(self.read(machine, offset), 0x200)
            for offset in range(0x1B0, 0x1C0, 4):
                self.write(machine, offset, 0x1000)
                self.assertEqual(self.read(machine, offset), 0)
            self.assertEqual(self.read(machine, 0x120), 0xF20)
            self.assertFalse(self.irq(machine))

    def test_reset_busy_uses_virtual_time_not_reads_or_repeated_request(self):
        with self.machine() as machine:
            self.write(machine, 0x104, 0x12)
            self.write(machine, 0x100, 0x10)
            for _ in range(16):
                self.assertEqual(self.read(machine, 0x100), 0x10)
            machine.io(f"clock_step {RESET_NS // 2}")
            self.write(machine, 0x100, 0x10)
            self.write(machine, 0x100, 0)
            machine.io(f"clock_step {RESET_NS // 2 - 1}")
            self.assertEqual(self.read(machine, 0x100), 0x10)
            machine.io("clock_step 1")
            self.assertEqual(self.read(machine, 0x100), 0)
            self.assertEqual(self.read(machine, 0x104), 0)
            self.assertEqual(self.read(machine, 0x130), 7)
            self.assertFalse(self.irq(machine))

    def test_signed_initialization_writes_without_peer_or_transfer(self):
        with self.machine() as machine:
            self.write(machine, 0x88, 0)
            self.write(machine, 0xC4, self.read(machine, 0xC4) | 3)
            self.write(machine, 0x100, 0x10)
            machine.io(f"clock_step {RESET_NS}")
            self.write(machine, 0x100, 0x220)
            for offset, value in (
                (0x134, (self.read(machine, 0x134) & 8) + 0x37),
                (0x138, 0xF00FF), (0x32C, 0x1F001F), (0x33C, 1),
                (0x104, 0), (0x1C0, 0), (0x330, 0), (0x120, 8),
                (0x1B0, 0x1000), (0x1B4, 0x1000), (0x1B8, 0x1000),
                (0x1BC, 0x1000), (0x1A8, 0x0F0F0F0F), (0x1AC, 0),
                (0x1A0, 0x33333333), (0x1A4, 0x33333333),
                (0x13C, (self.read(machine, 0x13C) & 0x800) + 0x200),
                (0x130, 0),
            ):
                self.write(machine, offset, value)
            self.assertEqual(self.read(machine, 0x100), 0x220)
            self.assertEqual(self.read(machine, 0x32C), 0x1F001F)
            self.assertEqual(self.read(machine, 0x33C), 1)
            self.write(machine, 0x100, 0x224)
            self.write(machine, 0x88, 0x40)
            self.write(machine, 0xC4, 0)
            self.write(machine, 0x114, 0)
            machine.io("clock_step 10000000")
            self.assertEqual(self.read(machine, 0x80), 0x300000)
            for offset in (0x84, 0x10C, 0x140, 0x144, 0x148, 0x14C, 0x150):
                self.assertEqual(self.read(machine, offset), 0)
            self.assertFalse(self.irq(machine))
            self.assertFalse(machine.irq_levels.get(28, False))

    def test_native_ehci_geometry_reset_halt_and_disconnected_port(self):
        for role in ("host", "device"):
            with self.subTest(role=role), \
                    self.machine(**{"usb-role": role}) as machine:
                self.assertEqual(self.read(machine, 0), 0x1000010)
                self.assertEqual(self.read(machine, 4) & 15, 1)
                self.assertFalse(self.read(machine, 8) & 7)
                self.write(machine, 0x104, 7)
                self.write(machine, 0x10, 2)
                self.assertFalse(self.read(machine, 0x10) & 2)
                self.assertTrue(self.read(machine, 0x14) & 0x1000)
                self.assertEqual(self.read(machine, 0x30), 0)
                self.assertEqual(self.read(machine, 0x104), 7)
                self.assertFalse(self.irq(machine))

    def test_native_frame_rollover_irq_is_gmir_masked_and_w1c(self):
        with self.machine(**{"usb-role": "host"}) as machine:
            self.write(machine, 0x10, 2)
            self.write(machine, 0x1C, 0x3FF0)
            self.write(machine, 0x18, 8)
            self.write(machine, 0x10, 0x10001)
            for _ in range(10):
                machine.io("clock_step 1000000")
                if self.read(machine, 0x14) & 8:
                    break
            self.assertTrue(self.read(machine, 0x14) & 8)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0xC4, 3)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0xC4, 7)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0xC4, 3)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x14, 8)
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x30) & 15, 0)
            self.assertFalse(self.read(machine, 0x14) & 0x1000)
            self.write(machine, 0x10, 0)
            self.assertTrue(self.read(machine, 0x14) & 0x1000)

    def test_halted_schedule_configuration_cannot_start_dma(self):
        for role in ("host", "device"):
            for enables in (0x10, 0x20, 0x30):
                with self.subTest(role=role, enables=enables), \
                        self.machine(**{"usb-role": role}) as machine:
                    self.write(machine, 0x24, 0xF0000000)
                    self.write(machine, 0x28, 0xF0000000)
                    self.write(machine, 0x10, 0x80000 | enables)
                    machine.io("clock_step 20000000")
                    self.assertEqual(self.read(machine, 0x10), 0x80000 | enables)
                    self.assertEqual(self.read(machine, 0x1C), 0)
                    self.assertEqual(self.read(machine, 0x14), 0x1000)
                    self.assertEqual(self.read(machine, 0x30), 0)
                    self.assertFalse(self.irq(machine))
                    self.assert_stops(
                        machine, f"writel {BASE + 0x10:#x} {0x80001 | enables:#x}",
                        "fotg-host-schedule-or-command-unsupported")

    def test_machine_reset_cancels_device_timer_and_native_host_state(self):
        with self.machine(**{"usb-role": "host"}) as machine:
            for _ in range(3):
                self.write(machine, 0x100, 0x10)
                self.write(machine, 0x10, 0x10001)
                self.write(machine, 0x33C, 1)
                machine.command("system_reset")
                machine.io(f"clock_step {RESET_NS * 2}")
                self.assertEqual(self.read(machine, 0x100), 0)
                self.assertEqual(self.read(machine, 0x33C), 0)
                self.assertEqual(self.read(machine, 0xC4), 7)
                self.assertTrue(self.read(machine, 0x14) & 0x1000)
                self.assertFalse(self.irq(machine))

    def test_otg_request_drop_preserve_status_without_power_or_connection(self):
        for role in ("host", "device"):
            with self.subTest(role=role), \
                    self.machine(**{"usb-role": role}) as machine:
                status = 0 if role == "host" else 0x300000
                self.write(machine, 0x10, 0x80020)
                self.write(machine, 0x88, 0x40)
                self.write(machine, 0xC4, 0)
                for value in (0x10, status | 0x20, 0x00FF0010, 0x20, 0):
                    self.write(machine, 0x80, value)
                    machine.io("clock_step 10000000")
                    self.assertEqual(self.read(machine, 0x80),
                                     status | (value & 0x30))
                    self.assertEqual(self.read(machine, 0x84), 0)
                    self.assertEqual(self.read(machine, 0x30), 0)
                    self.assertEqual(self.read(machine, 0x10), 0x80020)
                    self.assertEqual(self.read(machine, 0x1C), 0)
                    self.assertFalse(self.irq(machine))
                self.write(machine, 0x80, 0x10)
                self.write(machine, 0x100, 0x10)
                machine.io(f"clock_step {RESET_NS}")
                self.assertEqual(self.read(machine, 0x80), status | 0x10)
                self.write(machine, 0x10, 2)
                self.assertEqual(self.read(machine, 0x80), status | 0x10)
                machine.command("system_reset")
                self.assertEqual(self.read(machine, 0x80), status)

    def test_unsupported_width_bits_fifo_ack_transfers_and_roles_stop(self):
        cases = [
            ("readw", 0xE0, None, "width-or-alignment"),
            ("readq", 0x100, None, "width-or-alignment"),
            ("readl", 0xE1, None, "width-or-alignment"),
            ("readl", 0xE8, None, "register-read"),
            ("writel", 0xE0, 0x10000, "register-write"),
            ("writel", 0x148, 1, "register-write"),
            ("writel", 0x14C, 1, "group2-ack-unresolved"),
            ("writel", 0x1AC, 0x20, "active-fifo-unsupported"),
            ("writel", 0x1C0, 1, "device-dma-unsupported"),
            ("writel", 0x100, 0x80000010, "unmodeled-write-bits"),
            ("writel", 0x32C, 0x80000000, "unmodeled-write-bits"),
            ("writel", 0x1A0, 0x43333333, "endpoint-map-resource"),
            ("writel", 0x1A8, 0x390F0F0F, "fifo-map-resource"),
            ("writel", 0x10, 1, "host-run-requires-host-role"),
            ("writel", 0x10, 0x21, "host-schedule-or-command-unsupported"),
            ("writel", 0x10, 0x40, "host-doorbell-unsupported"),
            ("writel", 0x80, 0x30, "conflicting-bus-request"),
            ("writel", 0x80, 0x40, "unmodeled-write-bits"),
            ("writel", 0x80, 0x1000, "unmodeled-write-bits"),
        ]
        for op, offset, value, reason in cases:
            with self.subTest(op=op, offset=offset), self.machine() as machine:
                command = f"{op} {BASE + offset:#x}"
                if value is not None:
                    command += f" {value:#x}"
                self.assert_stops(machine, command, "fotg-" + reason)

    def test_default_off_migration_profile_immutability_and_no_hotplug(self):
        with board.Machine(self.flash, accelerator="qtest") as machine:
            self.assert_stops(machine, f"readl {BASE + 0xE0:#x}", "unmapped")
        with self.machine() as machine:
            with self.assertRaisesRegex(
                    AssertionError, "FOTG210.*cannot be migrated"):
                machine.command("migrate", {
                    "uri": f"file:{self.root / 'state'}",
                })
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                    "property": "x-fotg-profile", "value": "other"})
            tree = machine.command("human-monitor-command", {
                "command-line": "info qtree",
            })
            self.assertIn("evo-fotg210-ehci", tree)
            with self.assertRaises(AssertionError):
                machine.command("device_add", {"driver": "evo-fotg210-ehci"})
            with self.assertRaisesRegex(AssertionError, "full|usb-bus"):
                machine.command("device_add", {"driver": "usb-mouse"})

    def test_disconnected_policy_rejects_external_usb_devices(self):
        for machine_extra, device_args, reason in (
            (",usb=on", ["-usbdevice", "mouse"], "disconnected FOTG"),
            ("", ["-device", "usb-mouse"], "full|usb-bus"),
        ):
            with self.subTest(device_args=device_args):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-fotg-profile=" + str(self.profile()) + machine_extra,
                    "-bios", str(self.flash), "-S", "-display", "none",
                    "-serial", "none", "-monitor", "stdio", *device_args,
                ], input="info usb\nquit\n", capture_output=True, text=True,
                   timeout=5)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertRegex(result.stderr, reason)

    def test_nonsecure_privileged_probe_and_restricted_cpu_access(self):
        for restricted in (False, True):
            with self.subTest(restricted=restricted):
                board.MachineTests.security_fixture(
                    self, True, control_probe=True, control_address=BASE + 0xE0)
                policy = ("secure-privileged" if restricted
                          else "secure-and-nonsecure-privileged")
                with board.Machine(self.flash, fotg_profile=self.profile(**{
                        "access-policy": policy})) as machine:
                    if restricted:
                        self.assertEqual(machine.run_until_exit(), 1)
                        self.assertIn("fotg-access-policy", machine.stderr())
                    else:
                        machine.command("cont")
                        deadline = time.monotonic() + 5
                        while int(machine.io("readl 0x30003000"), 0) != 42:
                            self.assertLess(time.monotonic(), deadline,
                                            machine.stderr())
                            time.sleep(0.01)
                        machine.command("stop")
                        self.assertEqual(
                            int(machine.io("readl 0x30003040"), 0), 0x10000)

    def test_strict_profile_resources_schema_and_types(self):
        for changes in ({"extra": 0}, {"device-reset-ns": 0},
                        {"device-reset-ns": 100000001},
                        {"virtual-features": -1}, {"virtual-revision": True},
                        {"virtual-revision": 0x13000},
                        {"fifo-slots": 8}, {"noncontrol-endpoint-slots": 4},
                        {"connector-policy": "attached"}, {"usb-role": "auto"},
                        {"feature-policy": "measured"},
                        {"clock-source": "host"},
                        {"transfer-policy": "always-nack"}):
            with self.subTest(changes=changes):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-fotg-profile=" + str(self.profile(**changes)),
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("FOTG", result.stderr)

    def test_observer_preserves_virtual_resource_policy_and_source_hash(self):
        profile = self.profile()
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--fotg-profile", str(profile),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_fotg_profile"]["sha256"],
                         hashlib.sha256(profile.read_bytes()).hexdigest())
        model = next(m for m in report["experimental_device_models"]
                     if m["device"] == "fotg")
        self.assertEqual(model["virtual_features"], 0x900)
        self.assertEqual(model["host_core"], "native-QEMU-EHCI")
        self.assertFalse(model["hardware_acceptance_eligible"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--compile-commands", type=Path)
    args, remaining = parser.parse_known_args()
    if not args.qemu and not args.compile_commands:
        parser.error("provide --qemu and/or --compile-commands")
    if args.compile_commands:
        source_unit(args.compile_commands.resolve(strict=True))
    if args.qemu:
        board.BINARY = args.qemu.resolve(strict=True)
        unittest.main(argv=["test_fotg210", *remaining], verbosity=2)
