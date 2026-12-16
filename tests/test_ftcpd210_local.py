# SPDX-License-Identifier: GPL-2.0-or-later
"""Local-software TCPCI startup/resource tests."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest

from _paths import GUESTS_DIR, PROFILES_DIR, PYTHON_DIR
import test_ftcpd210 as legacy
import test_machine as board


BASE = legacy.BASE
DELAY = 1_000_000


class LocalTCPCTests(unittest.TestCase):
    setUp = legacy.TCPCTests.setUp
    tearDown = legacy.TCPCTests.tearDown
    machine = legacy.TCPCTests.machine
    read = legacy.TCPCTests.read
    write = legacy.TCPCTests.write
    step = legacy.TCPCTests.step
    irq = legacy.TCPCTests.irq
    assert_stops = legacy.TCPCTests.assert_stops

    def profile(self, **changes):
        document = json.loads(
            (PROFILES_DIR / "tcpc-local-software.json").read_text())
        path = self.root / "tcpc-local.json"
        path.write_text(json.dumps(document | changes))
        return path

    def initialize_alerts(self, machine):
        self.write(machine, 0x15, 0, "b")
        self.write(machine, 0x1F, 0xFF, "b")
        self.write(machine, 0x17, 0, "b")
        self.write(machine, 0x21, self.read(machine, 0x21, "b"), "b")
        self.write(machine, 0x12, 0)
        self.write(machine, 0x10, self.read(machine, 0x10))
        for offset, value in ((0x14, 0x4C), (0x15, 0x8F),
                              (0x16, 1), (0x17, 0)):
            self.write(machine, offset, value, "b")
        self.write(machine, 0x12, 0x620A)

    def unattached(self, machine, sink, drp):
        self.write(machine, 0x2F, 0, "b")
        self.write(machine, 0x23, 0x66, "b")
        self.write(machine, 0x1C, 0, "b")
        if sink:
            self.write(machine, 0x2E, 4, "b")
        self.write(machine, 0x1A,
                   (10 if sink else 5) | (0x40 if drp else 0), "b")
        self.write(machine, 0x14, 0x45, "b")
        self.write(machine, 0x12, 0x2203)
        self.write(machine, 0x10, 3)
        if not sink:
            self.write(machine, 0x2E, 4, "b")
        self.write(machine, 0x23, 0x99, "b")
        self.assertEqual(self.read(machine, 0x1D, "b") &
                         (0x2F if drp else 0x3F),
                         0x30 if sink and not drp else 0x20)
        self.assertEqual(self.read(machine, 0x1E, "b"), 8)

    def ready_source(self, machine):
        self.step(machine)
        self.initialize_alerts(machine)
        self.unattached(machine, False, False)

    def test_complete_identity_probe_and_both_unattached_scripts(self):
        expected = [0x4556, 0x5443, 0x100, 0x13, 0x3012, 0x2011,
                    0xCCD, 0, 0, 0]
        offsets = [0, 2, 4, 6, 8, 10, 0x24, 0x26, 0x28, 0x29]
        with self.machine() as machine:
            self.assertEqual(self.read(machine, 0x1E), 0x8048)
            self.step(machine, DELAY - 1)
            self.assertEqual(self.read(machine, 0x1E, "b"), 0x48)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x1E, "b"), 8)
            for index, (offset, value) in enumerate(zip(offsets, expected)):
                self.assertEqual(
                    self.read(machine, offset, "w" if index < 8 else "b"),
                    value)
            self.assertEqual(self.read(machine, 0, "l"), 0x54434556)
            self.assertEqual(self.read(machine, 1, "b"), 0x45)
            self.initialize_alerts(machine)
            self.assertFalse(self.irq(machine))
            for sink, drp in ((False, False), (True, False),
                              (False, True), (True, True)):
                self.unattached(machine, sink, drp)
                self.step(machine, 1_000_000_000)
                self.assertEqual(self.read(machine, 0x20, "b"), 1)
                self.assertFalse(self.irq(machine))
                self.assertFalse(machine.irq_levels.get(16, False))

    def test_masked_init_falling_edge_survives_unmask(self):
        with self.machine() as machine:
            self.step(machine)
            self.assertEqual(self.read(machine, 0x10), 0x2202)
            self.write(machine, 0x12, 2)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x14, 0x40, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x14, 0, "b")
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x14, 0x40, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 2)
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x1E, "b") & 0x40, 0)

    def test_extended_status_falling_edge_is_not_current_level_gated(self):
        with self.machine() as machine:
            self.step(machine)
            self.initialize_alerts(machine)
            self.write(machine, 0x16, 0, "b")
            self.write(machine, 0x23, 0x22, "b")
            self.assertEqual(self.read(machine, 0x20, "b"), 0)
            self.assertEqual(self.read(machine, 0x1E, "b"), 0)
            self.write(machine, 0x12, 0x2000)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x16, 1, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 0x2000)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x23, 0x33, "b")
            self.assertEqual(self.read(machine, 0x20, "b"), 1)
            self.assertTrue(self.irq(machine))

    def test_fault_mask_and_w1c_do_not_fabricate_faults(self):
        with self.machine() as machine:
            self.write(machine, 0x12, 0x200)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x15, 0, "b")
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x1F, "b"), 0x80)
            self.write(machine, 0x15, 0x8F, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x1F, 0xFF, "b")
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x1F, "b"), 0)
            self.write(machine, 0x10, 0x200)
            self.assertEqual(self.read(machine, 0x10), 0)

    def test_search_status_alert_is_opt_in_not_connection(self):
        with self.machine() as machine:
            self.ready_source(machine)
            self.write(machine, 0x19, 0x40, "b")
            self.write(machine, 0x1A, 0x45, "b")
            self.assertTrue(self.irq(machine))
            self.assertEqual(self.read(machine, 0x1D, "b") & 0xF, 0)
            self.write(machine, 0x10, 1)
            self.write(machine, 0x23, 0x99, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 1)
            self.step(machine, 10_000_000_000)
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x1D, "b"), 0x20)

    def test_source_hold_force_discharge_and_reenable(self):
        with self.machine() as machine:
            self.ready_source(machine)
            self.write(machine, 0x23, 0x77, "b")
            self.assertEqual(self.read(machine, 0x1E, "b"), 0x18)
            self.step(machine, DELAY // 2)
            self.write(machine, 0x23, 0x77, "b")
            self.step(machine, DELAY // 2 - 1)
            self.assertEqual(self.read(machine, 0x70), 0)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x70), 200)
            self.assertEqual(self.read(machine, 0x1E, "b"), 0x1C)
            self.write(machine, 0x23, 0x66, "b")
            self.step(machine, 10 * DELAY)
            self.assertEqual(self.read(machine, 0x70), 200)
            self.assertEqual(self.read(machine, 0x1E, "b"), 12)
            self.write(machine, 0x1C, 4, "b")
            self.step(machine, DELAY - 1)
            self.assertEqual(self.read(machine, 0x70), 200)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x70), 0)
            self.assertEqual(self.read(machine, 0x1C, "b"), 4)
            self.write(machine, 0x23, 0x77, "b")
            self.step(machine)
            self.assertEqual(self.read(machine, 0x70), 200)
            self.assertEqual(self.read(machine, 0x1D, "b") & 15, 0)

    def test_automatic_disconnect_discharge_inhibits_new_search(self):
        for role in (0x0F, 0x0A, 0x05, 0x4A, 0x45):
            with self.subTest(role=role), self.machine() as machine:
                self.step(machine)
                self.initialize_alerts(machine)
                self.write(machine, 0x1C, 0x10, "b")
                self.write(machine, 0x1A, role, "b")
                self.write(machine, 0x19, 0x40, "b")
                self.write(machine, 0x12, 1)
                self.write(machine, 0x10, self.read(machine, 0x10))
                self.write(machine, 0x23, 0x99, "b")
                self.step(machine, 10 * DELAY)
                self.assertFalse(self.read(machine, 0x1D, "b") & 0x20)
                self.assertFalse(self.read(machine, 0x10) & 1)
                self.assertFalse(self.irq(machine))
                if role != 0x0F:
                    self.write(machine, 0x1C, 0, "b")
                    self.write(machine, 0x23, 0x99, "b")
                    self.assertTrue(self.read(machine, 0x1D, "b") & 0x20)
                    self.assertTrue(self.irq(machine))
                    self.write(machine, 0x1C, 0x10, "b")
                    self.write(machine, 0x10, self.read(machine, 0x10))
                    self.write(machine, 0x23, 0x99, "b")
                    self.assertTrue(self.read(machine, 0x1D, "b") & 0x20)
                    self.assertFalse(self.irq(machine))

    def test_sink_load_and_independent_vconn_transition(self):
        with self.machine() as machine:
            self.ready_source(machine)
            self.write(machine, 0x23, 0x77, "b")
            self.step(machine)
            self.write(machine, 0x23, 0x66, "b")
            self.write(machine, 0x1A, 10, "b")
            self.write(machine, 0x1C, 0x11, "b")
            self.write(machine, 0x23, 0x55, "b")
            self.assertEqual(self.read(machine, 0x1E, "b"), 13)
            self.step(machine, DELAY - 1)
            self.assertEqual(self.read(machine, 0x70), 200)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x1E, "b"), 10)
            self.assertEqual(self.read(machine, 0x70), 0)
            self.assertTrue(self.read(machine, 0x10) & 0x800)
            self.write(machine, 0x1C, 0, "b")
            self.step(machine)
            self.assertEqual(self.read(machine, 0x1E, "b"), 8)

    def test_level_alarms_reassert_until_disabled_or_condition_removed(self):
        with self.machine() as machine:
            self.ready_source(machine)
            self.write(machine, 0x12, 0x180)
            self.write(machine, 0x78, 1)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 0x100)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x1C, 0x20, "b")
            self.write(machine, 0x10, 0x100)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x78, 0)
            self.write(machine, 0x76, 199)
            self.write(machine, 0x1C, 0, "b")
            self.write(machine, 0x23, 0x77, "b")
            self.step(machine)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 0x80)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x76, 200)
            self.write(machine, 0x10, 0x80)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x1C, 0x40, "b")
            self.assertEqual(self.read(machine, 0x70), 0)
            self.assertEqual(self.read(machine, 0x1E, "b") & 4, 4)

    def test_reset_cancels_power_timers_and_restores_identity(self):
        with self.machine() as machine:
            self.ready_source(machine)
            self.write(machine, 0x23, 0x77, "b")
            self.write(machine, 0x1C, 1, "b")
            self.step(machine, DELAY // 2)
            machine.command("system_reset")
            self.step(machine, DELAY // 2)
            self.assertEqual(self.read(machine, 0x1E, "b"), 0x48)
            self.step(machine, DELAY // 2)
            self.assertEqual(self.read(machine, 0x1E, "b"), 8)
            self.assertEqual(self.read(machine, 0), 0x4556)
            self.assertEqual(self.read(machine, 0x70), 0)
            self.assertFalse(self.irq(machine))

    def test_identity_reserved_requests_and_protocol_remain_strict(self):
        cases = [
            ("writel", 0, 0, "immutable-identity"),
            ("writew", 0x28, 0, "immutable-identity"),
            ("readl", 0x20, None, "register-read"),
            ("readw", 1, None, "width-or-alignment"),
            ("readq", 0, None, "width-or-alignment"),
            ("writeb", 0x1C, 8, "register-bits"),
            ("writeb", 0x1C, 0x80, "register-bits"),
            ("writeb", 0x1A, 0x55, "role-unsupported"),
            ("writeb", 0x19, 2, "register-bits"),
            ("writeb", 0x23, 0x88, "command-unsupported"),
            ("writeb", 0x23, 0xDD, "command-unsupported"),
            ("writeb", 0x50, 0, "register-write"),
            ("readb", 0x30, None, "register-read"),
            ("writew", 0x76, 0x400, "register-bits"),
            ("writew", 0x2E, 0x0804, "register-bits"),
        ]
        for operation, offset, value, reason in cases:
            with self.subTest(operation=operation, offset=offset), \
                    self.machine() as machine:
                command = f"{operation} {BASE + offset:#x}"
                if value is not None:
                    command += f" {value:#x}"
                self.assert_stops(machine, command, "tcpc-" + reason)

    def test_profile_rejects_identity_and_resource_overclaims(self):
        base = json.loads(self.profile().read_text())
        cases = [{"kind": "physical"},
                 {"transition-ns": 0},
                 {"compliance-policy": "certified"},
                 {"buffer-policy": "complete"},
                 {"alarm-high-reset": 1024}]
        for key, value in (("local-vendor-token", 0),
                           ("local-product-token", 65535),
                           ("software-release", 0x0101),
                           ("type-c-release", 0x0103),
                           ("pd-revision", 0x2010),
                           ("interface-revision", 0x200F),
                           ("capabilities-1", 0xC0),
                           ("capabilities-2", 0x1000),
                           ("output-capabilities", 1)):
            cases.append({"identity": base["identity"] | {key: value}})
        for changes in cases:
            with self.subTest(changes=changes):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-tcpc-profile=" + str(self.profile(**changes)),
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("TCPC", result.stderr)

    def test_nonsecure_guest_identity_and_local_observer_provenance(self):
        board.MachineTests.security_fixture(
            self, True, control_probe=True, control_address=BASE)
        profile = self.profile()
        with board.Machine(self.flash, tcpc_profile=profile) as machine:
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) != 42:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003040"), 0),
                             0x54434556)
        board.flash_image(self.flash)
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--tcpc-profile", str(profile),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_tcpc_profile"]["sha256"],
                         hashlib.sha256(profile.read_bytes()).hexdigest())
        self.assertEqual(
            report["experimental_tcpc_profile"]["identity_policy"],
            "local-unassigned-software-only")
        model = next(m for m in report["experimental_device_models"]
                     if m["device"] == "tcpc")
        self.assertFalse(model["usb_if_certified"])
        self.assertFalse(model["external_peer"])
        self.assertEqual(model["identity"][6], 0xCCD)
        self.assertEqual(model["buffer_policy"], "unimplemented-no-packet-io")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--compile-commands", type=Path)
    args, remaining = parser.parse_known_args()
    if not args.qemu and not args.compile_commands:
        parser.error("provide --qemu and/or --compile-commands")
    if args.compile_commands:
        legacy.transaction_unit(
            args.compile_commands.resolve(strict=True),
            (GUESTS_DIR / "test_ftcpd210_local.c").read_text())
    if args.qemu:
        board.BINARY = args.qemu.resolve(strict=True)
        unittest.main(argv=["test_ftcpd210_local", *remaining], verbosity=2)
