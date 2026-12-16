"""Synthetic RTC regressions."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import PROFILES_DIR, PYTHON_DIR
import test_machine as board


BASE = 0x40102000
SYNC = 30518
SECOND = 1_000_000_000


class RTCTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-rtc-")
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        self.defaults = json.loads(
            (PROFILES_DIR / "rtc-virtual.json").read_text())

    def tearDown(self):
        self.temp.cleanup()

    def profile(self, **changes):
        document = self.defaults | changes
        path = self.root / "rtc.json"
        path.write_text(json.dumps(document))
        return path

    @contextmanager
    def machine(self, **changes):
        with board.Machine(self.flash, accelerator="qtest",
                           rtc_profile=self.profile(**changes)) as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            yield machine

    def read(self, machine, offset):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def step(self, machine, ns):
        machine.io(f"clock_step {ns}")

    def irq(self, machine):
        self.read(machine, 0x34)
        return machine.irq_levels.get(15, False)

    def control(self, machine, value):
        self.write(machine, 0x20, value)
        self.step(machine, SYNC)

    def fail(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def test_initial_sync_finishes_without_polling(self):
        with self.machine() as machine:
            for _ in range(8):
                self.assertEqual(self.read(machine, 0x40), 0x100)
            self.step(machine, SYNC - 1)
            self.assertEqual(self.read(machine, 0x40), 0x100)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x40), 0)

    def test_control_rmw_during_busy_preserves_enable_and_readback(self):
        with self.machine() as machine:
            self.step(machine, SYNC)
            self.write(machine, 0x20, 0x80)
            self.assertEqual(self.read(machine, 0x20), 0x80)
            self.step(machine, SYNC // 2)
            self.write(machine, 0x20, self.read(machine, 0x20) | 1)
            self.assertEqual(self.read(machine, 0x20), 0x81)
            self.step(machine, SYNC - 1)
            self.assertEqual(self.read(machine, 0x40), 8)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x40), 0)
            self.step(machine, SECOND)
            self.assertEqual(self.read(machine, 0), 1)
            self.assertEqual(self.read(machine, 0x20), 0x81)

    def test_alarm_busy_bits_have_independent_deadlines_and_readback(self):
        with self.machine(**{"initial-sync-cycles": 0}) as machine:
            self.write(machine, 0x10, 12)
            self.step(machine, 10000)
            self.write(machine, 0x14, 34)
            self.step(machine, 10000)
            self.write(machine, 0x18, 5)
            self.assertEqual(self.read(machine, 0x40), 7)
            self.assertEqual([self.read(machine, x) for x in (0x10, 0x14, 0x18)],
                             [12, 34, 5])
            self.step(machine, SYNC - 20000)
            self.assertEqual(self.read(machine, 0x40), 6)
            self.step(machine, 10000)
            self.assertEqual(self.read(machine, 0x40), 4)
            self.step(machine, 10000)
            self.assertEqual(self.read(machine, 0x40), 0)

    def test_late_completion_counts_only_time_after_enable_commit(self):
        with self.machine(**{"initial-sync-cycles": 0}) as machine:
            self.write(machine, 0x20, 1)
            self.step(machine, 2 * SECOND)
            self.assertEqual(self.read(machine, 0), 1)
            self.assertEqual(self.read(machine, 0x40), 0)
            self.step(machine, SYNC)
            self.assertEqual(self.read(machine, 0), 2)

    def test_counter_rollovers_and_packed_current(self):
        for epoch in (58, 3598, 86398, 32768 * 86400 - 2):
            with self.subTest(epoch=epoch), self.machine(**{
                "epoch-seconds": epoch, "reset-control": 1,
                "initial-sync-cycles": 0,
            }) as machine:
                self.step(machine, 2 * SECOND)
                now = (epoch + 2) % (32768 * 86400)
                fields = [now % 60, now // 60 % 60,
                          now // 3600 % 24, now // 86400]
                self.assertEqual([self.read(machine, x) for x in (0, 4, 8, 12)],
                                 fields)
                self.assertEqual(self.read(machine, 0x44),
                                 fields[0] | fields[1] << 6 |
                                 fields[2] << 12 | fields[3] << 17)

    def test_large_clock_jump_accumulates_in_constant_work(self):
        with self.machine(**{"reset-control": 1,
                             "initial-sync-cycles": 0}) as machine:
            self.step(machine, 12345 * 86400 * SECOND + 123 * SECOND)
            self.assertEqual(self.read(machine, 0x0C), 12345)
            self.assertEqual(self.read(machine, 0x44), 12345 << 17 | 2 << 6 | 3)

    def test_control_writes_do_not_rephase_enabled_clock(self):
        with self.machine(**{"reset-control": 1,
                             "initial-sync-cycles": 0}) as machine:
            self.step(machine, SECOND // 2)
            self.write(machine, 0x20, 0x81)
            self.step(machine, SECOND // 4)
            self.write(machine, 0x20, 0x81)
            self.step(machine, SECOND // 4 - 1)
            self.assertEqual(self.read(machine, 0), 0)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0), 1)

    def test_disable_freezes_fractional_phase_until_reenabled(self):
        with self.machine(**{"reset-control": 1,
                             "initial-sync-cycles": 0}) as machine:
            self.step(machine, SECOND // 2 - SYNC)
            self.control(machine, 0)
            self.step(machine, 10 * SECOND)
            self.assertEqual(self.read(machine, 0), 0)
            self.control(machine, 1)
            self.step(machine, SECOND // 2)
            self.assertEqual(self.read(machine, 0), 1)

    def test_alarm_irq15_w1c_and_identical_target_next_day(self):
        with self.machine(**{"reset-control": 0x21,
                             "initial-sync-cycles": 0}) as machine:
            self.assertFalse(self.irq(machine))
            self.step(machine, 86399 * SECOND)
            self.assertFalse(self.irq(machine))
            self.step(machine, SECOND)
            self.assertEqual(self.read(machine, 0x34), 0x10)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x34, 0x10)
            self.assertFalse(self.irq(machine))
            self.step(machine, SECOND)
            self.assertEqual(self.read(machine, 0x34), 0)

    def test_alarm_crosses_day_and_periodic_flags_do_not_invent_bit5(self):
        with self.machine(**{"epoch-seconds": 86399, "reset-control": 0x3F,
                             "initial-sync-cycles": 0}) as machine:
            self.step(machine, SECOND)
            self.assertEqual(self.read(machine, 0x34), 0x1F)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x34, 0x1F)
            self.assertFalse(self.irq(machine))
            self.step(machine, SECOND)
            self.assertEqual(self.read(machine, 0x34), 1)

    def test_masking_preserves_latched_cause_and_unmask_reasserts(self):
        with self.machine(**{"reset-control": 3,
                             "initial-sync-cycles": 0}) as machine:
            self.step(machine, SECOND)
            self.assertTrue(self.irq(machine))
            self.control(machine, 1)
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x34), 1)
            self.control(machine, 3)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x34, 1)
            self.assertFalse(self.irq(machine))

    def test_alarm_programming_while_enabled_and_reset_cancels_all_events(self):
        with self.machine(**{"initial-sync-cycles": 0}) as machine:
            self.control(machine, 0x21)
            for offset, value in ((0x10, 1), (0x14, 0), (0x18, 0)):
                self.write(machine, offset, value)
            self.step(machine, SYNC)
            self.step(machine, SECOND)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x20, 0x3F)
            self.write(machine, 0x10, 2)
            machine.command("system_reset")
            self.assertEqual(self.read(machine, 0x20), 0)
            self.assertEqual(self.read(machine, 0x40), 0)
            self.assertEqual(self.read(machine, 0x10), 0)
            self.assertFalse(self.irq(machine))
            self.step(machine, 2 * SECOND)
            self.assertEqual(self.read(machine, 0x34), 0)
            self.assertEqual(self.read(machine, 0x44), 0)

    def test_reset_restarts_configured_initial_sync(self):
        with self.machine() as machine:
            self.step(machine, SYNC // 2)
            machine.command("system_reset")
            self.step(machine, SYNC - 1)
            self.assertEqual(self.read(machine, 0x40), 0x100)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x40), 0)

    def test_profile_pending_irq_is_restored_after_nvic_reset(self):
        board.MachineTests.nvic_pending_fixture(self)
        profile = self.profile(**{"reset-control": 0x21, "reset-isr": 0x10})
        with board.Machine(self.flash, rtc_profile=profile) as machine:
            board.MachineTests.assert_pending_irq_on_resets(self, machine, 1 << 15)

    def test_unknown_widths_registers_directions_and_bits_fail(self):
        cases = [
            ("readb", 0x40, None, "width-or-alignment"),
            ("readw", 0x40, None, "width-or-alignment"),
            ("readq", 0x40, None, "width-or-alignment"),
            ("writeb", 0x20, 1, "width-or-alignment"),
            ("writew", 0x20, 1, "width-or-alignment"),
            ("writeq", 0x20, 1, "width-or-alignment"),
            ("readl", 0x41, None, "width-or-alignment"),
            ("writel", 0x21, 1, "width-or-alignment"),
            ("readl", 0x3C, None, "register-read"),
            ("readl", 0x48, None, "register-read"),
            ("writel", 0x40, 0, "register-write"),
            ("writel", 0x44, 0, "register-write"),
            ("writel", 0x24, 0, "register-write"),
            ("writel", 0x20, 0x40, "control-bits"),
            ("writel", 0x20, 0x100, "control-bits"),
            ("writel", 0x34, 0x20, "isr-bits"),
            ("writel", 0x10, 60, "alarm-range"),
            ("writel", 0x14, 60, "alarm-range"),
            ("writel", 0x18, 24, "alarm-range"),
        ]
        for op, offset, value, reason in cases:
            with self.subTest(op=op, offset=offset, value=value), \
                    self.machine() as machine:
                command = f"{op} {BASE + offset:#x}"
                if value is not None:
                    command += f" {value:#x}"
                self.fail(machine, command, "rtc-" + reason)

    def test_default_off_and_migration_and_runtime_profile_rejected(self):
        with board.Machine(self.flash, accelerator="qtest") as machine:
            self.fail(machine, f"readl {BASE + 0x40:#x}", "unmapped")
        with self.machine() as machine:
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state'}"})
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-rtc-profile", "value": "other",
                })

    def test_nonsecure_privileged_cpu_can_read_real_rtc_path(self):
        board.MachineTests.security_fixture(
            self, True, control_probe=True, control_address=BASE + 0x20)
        with board.Machine(self.flash, rtc_profile=self.profile(**{
            "reset-control": 0x81,
        })) as machine:
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) != 42:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003040"), 0), 0x81)
            self.assertNotIn("EVO_UNSUPPORTED", machine.stderr())

    def test_nonsecure_restricted_policy_and_unprivileged_cpu_rejected(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    unprivileged_probe=unprivileged, control_address=BASE + 0x40)
                policy = ("secure-and-nonsecure-privileged" if unprivileged
                          else "secure-privileged")
                with board.Machine(self.flash, rtc_profile=self.profile(**{
                    "access-policy": policy,
                })) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn("rtc-access-policy", machine.stderr())
                    if not unprivileged:
                        self.assertIn('"secure":false', machine.stderr())

    def test_invalid_profiles_rejected_without_fallback(self):
        for changes in ({"extra": 0}, {"clock-source": "host"},
                        {"sync-cycles": 0}, {"sync-cycles": 32769},
                        {"epoch-seconds": 32768 * 86400},
                        {"reset-control": 0x40}, {"reset-isr": 0x20},
                        {"day-modulus": 65536}, {"alarm-seconds": -1},
                        {"clock-hz": True}, {"refresh-policy": "guess"}):
            with self.subTest(changes=changes):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-rtc-profile=" + str(self.profile(**changes)),
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("RTC profile", result.stderr)

    def test_observer_records_profile_hash_and_virtual_policy(self):
        profile = self.profile()
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--rtc-profile", str(profile),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_rtc_profile"]["sha256"],
                         hashlib.sha256(profile.read_bytes()).hexdigest())
        model = next(m for m in report["experimental_device_models"]
                     if m["device"] == "rtc")
        self.assertEqual(model["clock_source"], "qemu-virtual")
        self.assertEqual(model["sync_cycles"], 1)
        self.assertEqual(model["irq"], 15)
        self.assertFalse(model["hardware_verified"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_ftrtc011", *remaining], verbosity=2)
