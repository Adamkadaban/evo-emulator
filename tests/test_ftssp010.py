"""Finite virtual SSP/panel regressions."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import PYTHON_DIR
import test_machine as board

BASE = 0x40107000
FRAME_NS = 8770
# Signed BL2 list 300006A4: 20 configuration records, 70 nine-bit frames.
INIT = [
    (0x01, "", 120), (0x11, "", 120), (0x36, "28", 0),
    (0x3A, "66", 0), (0xB0, "11f0", 0), (0xB1, "010816", 0),
    (0xB2, "0c0c003333", 0), (0xB7, "75", 0), (0xBB, "00", 0),
    (0xC0, "22", 0), (0xC2, "01", 0), (0xC3, "13", 0),
    (0xC4, "20", 0), (0xC6, "0f", 0), (0xD0, "a4a1", 0),
    (0xD6, "a1", 0), (0xE0, "d00d1614142f3854480a1c191a1d", 0),
    (0xE1, "d0040c080923395448301414191c", 0),
    (0x29, "", 0), (0x2C, "", 120),
]


class SSPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-ssp-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)

    def tearDown(self):
        self.temp.cleanup()

    def profile(self, depth=16, identity=(0, 4, 0), access="secure-privileged",
                overrides=None):
        data = {
            "kind": "synthetic-hypothesis",
            "registers": {"0x40107000": 0, "0x40107004": 0,
                          "0x40107008": 0, "0x4010701c": 0,
                          "0x40107064": ((depth - 1) << 16) | ((depth - 1) << 8)},
            "input-clock-hz": 39000000, "access": access,
            "virtual-panel": {f"id{i}": value for i, value in enumerate(identity)},
        }
        data.update(overrides or {})
        path = self.root / "ssp.json"
        path.write_text(json.dumps(data))
        return path

    def machine(self, **profile):
        machine = board.Machine(self.flash, accelerator="qtest",
                                ssp_profile=self.profile(**profile))
        try:
            machine.command("cont")
        except BaseException:
            machine.close()
            raise
        return machine

    def read(self, machine, offset=0xC):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def configure(self, machine):
        self.write(machine, 8, self.read(machine, 8) & ~1)
        self.write(machine, 8, self.read(machine, 8) | 0x40)
        self.write(machine, 8, self.read(machine, 8) & ~0x180)
        self.write(machine, 8, self.read(machine, 8) & ~2)
        self.write(machine, 0, 0x3100F)
        self.write(machine, 4, 0x80012)
        self.write(machine, 8, 0xC)
        self.write(machine, 0x1C, 0)

    def enable(self, machine):
        for bits in (0x180, 2, 1):
            self.write(machine, 8, self.read(machine, 8) | bits)

    def step(self, machine, frames=1):
        machine.io(f"clock_step {FRAME_NS * frames}")

    def fail(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def record(self, machine, command, data=b""):
        words = [command] + [0x100 | byte for byte in data]
        for word in words:
            self.assertTrue(self.read(machine) & 2)
            self.write(machine, 0x18, word)
            self.assertTrue(self.read(machine) & 4)
            self.step(machine)
            self.assertFalse(self.read(machine) & 4)
        self.assertEqual((self.read(machine) >> 4) & 63, len(words))
        self.assertEqual([self.read(machine, 0x18) for _ in words],
                         [0] * len(words))
        self.assertEqual(self.read(machine), 2)

    def test_disabled_prefill_exact_id_and_no_read_clocks(self):
        for identity in ((0, 4, 0), (0x12, 4, 0x80),
                         (0xFF, 0x13, 0xFF), (0, 0xFF, 0)):
            with self.subTest(identity=identity), \
                    self.machine(identity=identity) as machine:
                self.configure(machine)
                for word in (4, 0, 0, 0):
                    self.write(machine, 0x18, word)
                self.assertEqual(self.read(machine), 0x4002)
                self.step(machine, 20)
                self.assertEqual(self.read(machine), 0x4002)
                self.enable(machine)
                for _ in range(8):
                    self.assertTrue(self.read(machine) & 4)
                    self.assertEqual((self.read(machine) >> 4) & 63, 0)
                machine.io(f"clock_step {FRAME_NS - 1}")
                self.assertEqual((self.read(machine) >> 4) & 63, 0)
                machine.io("clock_step 1")
                self.assertEqual((self.read(machine) >> 4) & 63, 1)
                self.step(machine, 3)
                self.assertEqual(self.read(machine), 0x42)
                rx = [self.read(machine, 0x18) for _ in range(4)]
                self.assertEqual([rx[1] & 255, rx[2] >> 1,
                                  ((rx[2] << 7) | (rx[3] >> 2)) & 255],
                                 list(identity))
                self.step(machine, 20)
                self.assertEqual(self.read(machine), 2)

    def test_exact_firmware_list_20_records_70_frames(self):
        self.assertEqual(len(INIT), 20)
        self.assertEqual(sum(1 + len(bytes.fromhex(p)) for _, p, _ in INIT), 70)
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            for command, data, delay in INIT:
                self.record(machine, command, bytes.fromhex(data))
                if delay:
                    machine.io(f"clock_step {delay * 1000000}")
            events = [json.loads(line.split(" ", 1)[1])
                      for line in machine.stderr().splitlines()
                      if line.startswith("EVO_PANEL ")]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["ramctrl"], [0x11, 0xF0])
            self.assertEqual(events[0]["rgbctrl"], [1, 8, 0x16])
            self.assertEqual(events[0]["madctl"], 0x28)
            self.assertEqual(events[0]["pixel_format"], 0x66)
            self.assertEqual(events[0]["lcmctrl"], 0x22)
            self.assertTrue(events[0]["awake"])
            self.assertFalse(events[0]["framebuffer_injected"])

    def test_ninth_bit_is_data_not_command_and_rx_can_fill(self):
        with self.machine(depth=15) as machine:
            self.configure(machine)
            self.enable(machine)
            for word in [0xE0] + [0x1FF] * 14:
                self.write(machine, 0x18, word)
                self.step(machine)
            self.assertEqual(self.read(machine), (15 << 4) | 3)
            for _ in range(15):
                self.assertEqual(self.read(machine, 0x18), 0)
            self.assertEqual(self.read(machine), 2)

    def test_small_rx_fifo_cannot_fake_gamma_success(self):
        with self.machine(depth=4) as machine:
            self.configure(machine)
            self.enable(machine)
            for word in [0xE0] + [0x100] * 3:
                self.write(machine, 0x18, word)
                self.step(machine)
            self.write(machine, 0x18, 0x100)
            self.fail(machine, f"clock_step {FRAME_NS}", "ssp-rx-overflow")

    def test_reset_strobes_self_clear_preserve_config_and_cancel_timer(self):
        with self.machine() as machine:
            self.configure(machine)
            self.write(machine, 0x18, 4)
            self.enable(machine)
            self.write(machine, 8, self.read(machine, 8) | 0x40)
            self.assertEqual(self.read(machine, 8), 0x183)
            self.assertEqual(self.read(machine, 0), 0x3100F)
            self.assertEqual(self.read(machine, 4), 0x80012)
            self.step(machine, 4)
            self.assertEqual(self.read(machine), 2)
            self.record(machine, 0x11)
            self.write(machine, 8, self.read(machine, 8) | 0x40)
            self.record(machine, 0x29)
            self.assertIn('"awake":true', machine.stderr())

    def test_fifo_clear_strobes_are_independent(self):
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            self.write(machine, 0x18, 0x11)
            self.step(machine)
            self.write(machine, 8, 0)
            self.write(machine, 0x18, 0x29)
            self.write(machine, 8, 4)
            self.assertEqual(self.read(machine), 0x1002)
            self.assertEqual(self.read(machine, 8), 0)
            self.write(machine, 8, 8)
            self.assertEqual(self.read(machine), 2)
            self.enable(machine)
            self.write(machine, 0x18, 0x29)
            self.step(machine)
            self.write(machine, 8, self.read(machine, 8) | 8)
            self.assertEqual((self.read(machine) >> 4) & 63, 1)

    def test_enables_and_feature_depth_are_not_ready_shortcuts(self):
        for control in (0, 1, 0x102, 0x180):
            with self.subTest(control=control), self.machine(depth=1) as machine:
                self.configure(machine)
                self.write(machine, 8, control)
                self.write(machine, 0x18, 0x11)
                self.step(machine, 5)
                self.assertEqual(self.read(machine), 0x1000)
                self.assertEqual(self.read(machine, 0x64), 0)
                self.fail(machine, f"writel {BASE + 0x18:#x} 0x29",
                          "ssp-tx-overflow")

    def test_rx_disable_cannot_create_receive_entries(self):
        with self.machine() as machine:
            self.configure(machine)
            self.write(machine, 8, 0x103)
            self.write(machine, 0x18, 0x11)
            self.step(machine)
            self.assertEqual(self.read(machine), 2)
            self.fail(machine, f"readl {BASE + 0x18:#x}", "ssp-rx-underflow")

    def test_unknown_commands_reads_and_pixel_uploads_fail(self):
        for command in (0x09, 0xDA, 0xFF):
            with self.subTest(command=command), self.machine() as machine:
                self.configure(machine)
                self.enable(machine)
                self.write(machine, 0x18, command)
                self.fail(machine, f"clock_step {FRAME_NS}",
                          "ssp-panel-unsupported-command-or-read")
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            self.record(machine, 0x2C)
            self.write(machine, 0x18, 0x100)
            self.fail(machine, f"clock_step {FRAME_NS}", "pixel-upload")

    def test_access_width_frame_width_busy_reconfiguration_and_offsets(self):
        for command, reason in (
            (f"readb {BASE:#x}", "width-or-alignment"),
            (f"readl {BASE + 1:#x}", "width-or-alignment"),
            (f"readl {BASE + 0x60:#x}", "unknown-register"),
            (f"writel {BASE + 0x64:#x} 0", "readonly-or-unknown"),
            (f"writel {BASE + 0x18:#x} 0x200", "frame-width"),
        ):
            with self.subTest(command=command), self.machine() as machine:
                self.fail(machine, command, reason)
        with self.machine() as machine:
            self.configure(machine)
            self.write(machine, 4, 0x70012)
            self.enable(machine)
            self.fail(machine, f"writel {BASE + 0x18:#x} 4", "frame-format")
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            self.write(machine, 0x18, 0x11)
            self.fail(machine, f"writel {BASE + 4:#x} 0x80013",
                      "busy-reconfiguration")

    def test_system_reset_cancels_pending_frame_resets_panel_and_preserves_id(self):
        with self.machine(identity=(0x55, 4, 0xAA)) as machine:
            self.configure(machine)
            self.enable(machine)
            self.record(machine, 0x11)
            self.write(machine, 0x18, 4)
            machine.command("system_reset")
            self.step(machine, 10)
            self.assertEqual(self.read(machine), 2)
            self.assertEqual(self.read(machine, 0), 0)
            self.configure(machine)
            self.enable(machine)
            self.record(machine, 0x29)
            self.assertIn('"awake":false', machine.stderr())
            for word in (4, 0, 0, 0):
                self.write(machine, 0x18, word)
            self.step(machine, 4)
            self.assertEqual([self.read(machine, 0x18) for _ in range(4)],
                             [0, 0x55, 9, 0xA8])

    def test_cpu_nonsecure_and_unprivileged_access_policy(self):
        for access in ("secure-privileged", "secure-or-nonsecure-privileged"):
            for unprivileged in (False, True):
                with self.subTest(access=access, unprivileged=unprivileged):
                    board.MachineTests.security_fixture(
                        self, True, control_probe=not unprivileged,
                        control_address=BASE + 0xC,
                        unprivileged_probe=unprivileged)
                    with board.Machine(self.flash,
                            ssp_profile=self.profile(access=access)) as machine:
                        if access == "secure-privileged" or unprivileged:
                            self.assertEqual(machine.run_until_exit(), 1)
                            self.assertIn("ssp-security-policy", machine.stderr())
                        else:
                            machine.command("cont")
                            deadline = time.monotonic() + 5
                            while int(machine.io("readl 0x30003000"), 0) == 0:
                                self.assertLess(time.monotonic(), deadline,
                                                machine.stderr())
                                time.sleep(0.01)
                            machine.command("stop")
                            self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
                            self.assertEqual(int(machine.io("readl 0x30003040"), 0), 2)

    def test_feature_depth_bounds_and_full_prefill(self):
        for depth in (1, 15, 16, 32):
            with self.subTest(depth=depth), self.machine(depth=depth) as machine:
                self.configure(machine)
                for _ in range(depth):
                    self.write(machine, 0x18, 0x11)
                self.assertEqual(self.read(machine), depth << 12)
                self.assertEqual((self.read(machine, 0x64) >> 16) + 1, depth)
                self.write(machine, 8, 8)
                self.assertEqual(self.read(machine), 2)

    def test_tx_clear_keeps_the_active_shifter(self):
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            self.write(machine, 0x18, 0x11)
            self.write(machine, 0x18, 0x29)
            self.write(machine, 8, 0x183 | 8)
            self.assertEqual(self.read(machine), 6)
            self.step(machine)
            self.assertEqual(self.read(machine), 0x12)
            self.assertEqual(self.read(machine, 0x18), 0)
            self.assertNotIn("EVO_PANEL ", machine.stderr())
            self.record(machine, 0x29)
            self.assertIn('"awake":true', machine.stderr())

    def test_incomplete_commands_and_id_dummy_values_fail(self):
        for first, second, reason in (
                (0x36, 0x29, "incomplete-command"),
                (0x04, 0x100, "id-dummy-frame")):
            with self.subTest(reason=reason), self.machine() as machine:
                self.configure(machine)
                self.enable(machine)
                self.write(machine, 0x18, first)
                self.step(machine)
                self.write(machine, 0x18, second)
                self.fail(machine, f"clock_step {FRAME_NS}", reason)

    def test_software_panel_reset_clears_received_configuration(self):
        with self.machine() as machine:
            self.configure(machine)
            self.enable(machine)
            self.record(machine, 0x11)
            self.record(machine, 0x36, b"\x28")
            self.record(machine, 0x01)
            self.record(machine, 0x29)
            event = next(json.loads(line.split(" ", 1)[1])
                         for line in machine.stderr().splitlines()
                         if line.startswith("EVO_PANEL "))
            self.assertFalse(event["awake"])
            self.assertEqual(event["madctl"], 0)

    def test_default_disabled_startup_only_and_migration_blocked(self):
        with board.Machine(self.flash, accelerator="qtest") as machine:
            self.fail(machine, f"readl {BASE:#x}", "EVO_UNSUPPORTED")
        with self.machine() as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                    "property": "x-ssp-profile", "value": str(self.profile())})
            with self.assertRaisesRegex(AssertionError, "migrat"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state'}"})
            self.assertFalse((self.root / "state").exists())

    def test_invalid_profiles_are_rejected(self):
        for change in ({"kind": "hardware"}, {"virtual-panel": {}},
                       {"input-clock-hz": 0}, {"input-clock-hz": True},
                       {"access": "everybody"}):
            with self.subTest(change=change):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    f"ti84-evo,x-ssp-profile={self.profile(overrides=change)}",
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("FTSSP010", result.stderr)

    def test_observer_records_hypothesis_and_unchanged_flash(self):
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--ssp-profile", str(self.profile()),
            "--seconds", "1",
        ], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertTrue(report["flash_unchanged"])
        self.assertFalse(report["experimental_ssp_profile"]["physical_identity_verified"])
        model = next(item for item in report["experimental_device_models"]
                     if item["device"] == "ftssp010")
        self.assertEqual(model["virtual_panel_id"], [0, 4, 0])
        self.assertFalse(model["gpio_reset_wired"])
        self.assertFalse(model["clcd_gated"])
        self.assertFalse(model["panel_mv_exported"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_ftssp010", *remaining], verbosity=2)
