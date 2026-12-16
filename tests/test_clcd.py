"""Synthetic PL111/MPC scanout regressions."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import PYTHON_DIR
import test_machine as board
import test_ftssp010 as ssp


CLCD = 0x40004000
FRAME = 0x20048000
FRAME_NS = 16_666_666
CONTROL = 0x392D
MPC = 0x50204000
WIDTH, HEIGHT = 240, 320


class SecureDebugBus:
    """Use the reset CPU's secure attributes for MPC configuration, not pixels."""

    def __init__(self, machine):
        self.socket = machine.connect(machine.gdb_path)

    def packet(self, command):
        data = command.encode()
        self.socket.sendall(b"$" + data + b"#" +
                            f"{sum(data) & 255:02x}".encode())
        if self.socket.recv(1) != b"+":
            raise AssertionError("GDB did not acknowledge request")
        if self.socket.recv(1) != b"$":
            raise AssertionError("GDB response has no packet marker")
        response = bytearray()
        while True:
            char = self.socket.recv(1)
            if not char:
                raise AssertionError("GDB disconnected")
            if char == b"#":
                break
            response += char
        checksum = bytearray()
        while len(checksum) < 2:
            part = self.socket.recv(2 - len(checksum))
            if not part:
                raise AssertionError("GDB disconnected during checksum")
            checksum += part
        if int(checksum, 16) != sum(response) & 255:
            raise AssertionError("GDB response checksum mismatch")
        self.socket.sendall(b"+")
        return response.decode()

    def write(self, address, value):
        answer = self.packet(f"M{address:x},4:{struct.pack('<I', value).hex()}")
        if answer != "OK":
            raise AssertionError(f"secure bus write {address:#x}: {answer}")

    def read(self, address):
        answer = self.packet(f"m{address:x},4")
        if len(answer) != 8 or answer.startswith("E"):
            raise AssertionError(f"secure bus read {address:#x}: {answer}")
        return int.from_bytes(bytes.fromhex(answer), "little")


class CLCDTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-clcd-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        with self.flash.open("r+b") as image:
            image.seek(0x200)
            image.write(struct.pack("<H", 0xE7FE))

    def tearDown(self):
        self.temp.cleanup()

    @contextmanager
    def machine(self, security="secure", panel=False):
        profile = ssp.SSPTests.profile(self) if panel else None
        with board.Machine(self.flash, accelerator="tcg",
                           clcd_dma_security=security, gdb=True,
                           ssp_profile=profile,
                           panel_presentation=panel) as machine:
            machine.secure = SecureDebugBus(machine)
            for bank in range(3):
                base = MPC + bank * 0x1000
                # Real MPC IRQ routing is unresolved. Mask its output, not capture.
                machine.secure.write(base + 0x28, 0)
                machine.secure.write(base, 0x10)
                self.assertEqual(machine.secure.read(base), 0x10)
            self.start_reference_clock(machine)
            if panel:
                self.configure_panel_bus(machine)
            yield machine

    def configure_panel_bus(self, machine):
        for offset, value in ((0, 0x3100F), (4, 0x80012), (8, 0x183)):
            machine.io(f"writel {ssp.BASE + offset:#x} {value:#x}")

    def panel_command(self, machine, command, data=()):
        frames = [command] + [0x100 | byte for byte in data]
        for frame in frames:
            machine.io(f"writel {ssp.BASE + 0x18:#x} {frame:#x}")
        self.tick(machine)
        status = int(machine.io(f"readl {ssp.BASE + 12:#x}"), 0)
        self.assertEqual((status >> 4) & 63, len(frames))
        for _ in frames:
            self.assertEqual(int(machine.io(f"readl {ssp.BASE + 0x18:#x}"), 0), 0)

    def enable_panel(self, machine, madctl=0x28):
        self.panel_command(machine, 0x36, [madctl])
        self.panel_command(machine, 0x11)
        self.panel_command(machine, 0x29)

    def write(self, machine, offset, value):
        machine.io(f"writel {CLCD + offset:#x} {value:#x}")

    def read(self, machine, offset):
        return int(machine.io(f"readl {CLCD + offset:#x}"), 0)

    def tick(self, machine, count=1):
        start = machine.secure.read(0xE000E018)
        # The synthetic board's CPU clock is 100 MHz; no SysTick IRQ is enabled.
        ticks = (FRAME_NS * count + 9) // 10
        self.assertLess(ticks, 0x1000000)
        deadline = time.monotonic() + 5
        while ((start - machine.secure.read(0xE000E018)) & 0xFFFFFF) < ticks:
            self.assertLess(time.monotonic(), deadline, machine.stderr())
            machine.command("cont")
            time.sleep(0.005)
            machine.command("stop")

    def start_reference_clock(self, machine):
        machine.secure.write(0xE000E014, 0xFFFFFF)
        machine.secure.write(0xE000E018, 0)
        machine.secure.write(0xE000E010, 5)

    def pattern(self, machine, base=FRAME):
        row = struct.pack("<80H", *([0xF800] * 80))
        row += struct.pack("<80H", *([0x07E0] * 80))
        row += struct.pack("<80H", *([0x001F] * 80))
        data = row * 160 + struct.pack("<H", 0xFFFF) * (WIDTH * 160)
        for offset in range(0, len(data), 4096):
            block = data[offset:offset + 4096]
            machine.io(f"write {base + offset:#x} {len(block):#x} 0x{block.hex()}")

    def configure(self, machine, base=FRAME, control=CONTROL):
        for offset, value in enumerate((0x0A0A0A38, 0x042D093F, 0x00EF7801, 0)):
            self.write(machine, offset * 4, value)
        self.write(machine, 0x10, base)
        self.write(machine, 0x14, base)
        self.write(machine, 0x18, control)

    def policy(self, machine, bank, nonsecure):
        base = MPC + bank * 0x1000
        words = machine.secure.read(base + 0x10) + 1
        self.assertLessEqual(words, 512)
        for index in range(words):
            machine.secure.write(base + 0x18, index)
            machine.secure.write(base + 0x1C, 0xFFFFFFFF if nonsecure else 0)
        machine.secure.write(base + 0x24, 1)

    def screenshot(self, machine):
        path = self.root / "screen.ppm"
        machine.command("screendump", {"filename": str(path), "format": "ppm"})
        with path.open("rb") as image:
            self.assertEqual(image.readline(), b"P6\n")
            width, height = map(int, image.readline().split())
            self.assertEqual(image.readline(), b"255\n")
            pixels = image.read()
        self.assertEqual(len(pixels), width * height * 3)
        return width, height, pixels

    def assert_pattern(self, machine):
        width, height, pixels = self.screenshot(machine)
        self.assertEqual((width, height), (WIDTH, HEIGHT))
        for x, y, expected in ((0, 0, (248, 0, 0)), (79, 159, (248, 0, 0)),
                               (80, 0, (0, 252, 0)), (160, 0, (0, 0, 248)),
                               (239, 319, (248, 252, 248))):
            offset = (y * width + x) * 3
            self.assertEqual(tuple(pixels[offset:offset + 3]), expected)

    def assert_blank(self, machine):
        self.assertFalse(any(self.screenshot(machine)[2]))

    def assert_transposed_pattern(self, machine):
        width, height, pixels = self.screenshot(machine)
        self.assertEqual((width, height), (HEIGHT, WIDTH))
        for y in range(height):
            color = ((248, 0, 0) if y < 80 else
                     (0, 252, 0) if y < 160 else (0, 0, 248))
            expected = bytes(color) * 160 + bytes((248, 252, 248)) * 160
            self.assertEqual(pixels[y * width * 3:(y + 1) * width * 3], expected)

    def test_panel_command_mv_transposes_every_pixel_and_changes_dimensions(self):
        with self.machine(panel=True) as machine:
            self.pattern(machine)
            self.configure(machine)
            self.tick(machine)
            self.assert_blank(machine)
            self.panel_command(machine, 0x29)
            self.assert_blank(machine)
            self.panel_command(machine, 0x11)
            self.assert_pattern(machine)
            self.panel_command(machine, 0x36, [0x28])
            self.assert_transposed_pattern(machine)
            self.panel_command(machine, 0x36, [0x08])
            self.assert_pattern(machine)
            self.assertEqual(self.read(machine, 0x10), FRAME)
            self.assertEqual(self.read(machine, 0), 0x0A0A0A38)

    def test_panel_sleep_display_and_controller_reset_are_distinct(self):
        with self.machine(panel=True) as machine:
            self.pattern(machine)
            self.configure(machine)
            self.enable_panel(machine)
            self.assert_transposed_pattern(machine)
            self.panel_command(machine, 0x10)
            self.assert_blank(machine)
            self.panel_command(machine, 0x11)
            self.assert_transposed_pattern(machine)
            self.panel_command(machine, 0x28)
            self.assert_blank(machine)
            self.panel_command(machine, 0x29)
            self.assert_transposed_pattern(machine)
            machine.io(f"writel {ssp.BASE + 8:#x} 0x1c3")
            self.tick(machine)
            self.assert_transposed_pattern(machine)
            self.configure_panel_bus(machine)
            self.panel_command(machine, 0x01)
            self.assert_blank(machine)
            self.enable_panel(machine, 0)
            self.assert_pattern(machine)
            machine.command("system_reset")
            self.assert_blank(machine)
            self.start_reference_clock(machine)
            self.configure_panel_bus(machine)
            self.configure(machine)
            self.tick(machine)
            self.assert_blank(machine)
            self.enable_panel(machine, 0)
            self.assert_pattern(machine)

    def test_transposed_dma_still_faults_and_razwi_cannot_retain_pixels(self):
        for razwi in (False, True):
            with self.subTest(razwi=razwi), self.machine(panel=True) as machine:
                self.pattern(machine)
                self.configure(machine)
                self.enable_panel(machine)
                self.assert_transposed_pattern(machine)
                machine.secure.write(MPC, 0 if razwi else 0x10)
                self.policy(machine, 0, True)
                self.tick(machine)
                self.assert_blank(machine)
                self.assertEqual(machine.secure.read(MPC + 0x20), 1)
                self.assertEqual(bool(self.read(machine, 0x20) & 0x10), not razwi)
                self.policy(machine, 0, False)
                self.write(machine, 0x28, 0x1F)
                self.tick(machine)
                self.assert_transposed_pattern(machine)

    def test_panel_unimplemented_madctl_stops_without_silent_geometry_guess(self):
        with self.machine(panel=True) as machine:
            self.pattern(machine)
            self.configure(machine)
            for frame in (0x36, 0x140):
                machine.io(f"writel {ssp.BASE + 0x18:#x} {frame:#x}")
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn("ssp-panel-presentation-unsupported-madctl",
                          machine.stderr())

    def test_panel_requires_both_models_and_cannot_change_at_runtime(self):
        profile = ssp.SSPTests.profile(self)
        for extra in ("", ",x-clcd-dma-security=secure",
                      f",x-ssp-profile={profile}"):
            with self.subTest(extra=extra):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-panel-presentation=on" + extra,
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1)
                self.assertIn("requires CLCD DMA and SSP", result.stderr)
        with self.machine(panel=True) as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-panel-presentation",
                    "value": False,
                })
            with self.assertRaisesRegex(AssertionError, "cannot (be migrated|migrate)"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state'}"})

    def test_observer_records_virtual_panel_policy_not_hardware_acceptance(self):
        output = self.root / "panel-observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--seconds", "1",
            "--ssp-profile", str(ssp.SSPTests.profile(self)),
            "--clcd-dma-security", "secure",
            "--experimental-panel-presentation",
        ], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertTrue(report["experimental_panel_presentation"])
        model = next(m for m in report["experimental_device_models"]
                     if m["device"] == "clcd")
        self.assertEqual(model["console_role"], "virtual-panel-presentation")
        self.assertFalse(model["hardware_verified"])
        self.assertFalse(model["ui_acceptance"])
        transport = next(m for m in report["experimental_device_models"]
                         if m["device"] == "ftssp010")
        self.assertTrue(transport["clcd_gated"])
        self.assertTrue(transport["panel_mv_exported"])
        self.assertFalse(transport["physical_panel_wiring_verified"])
        self.assertFalse(transport["dma_modeled"])
        self.assertFalse(transport["irq_wired"])

    def test_secure_and_nonsecure_dma_use_real_mpc_and_firmware_geometry(self):
        for security in ("secure", "nonsecure"):
            with self.subTest(security=security), self.machine(security) as machine:
                self.pattern(machine)
                if security == "nonsecure":
                    self.policy(machine, 0, True)
                self.configure(machine)
                self.tick(machine)
                self.assert_pattern(machine)
                self.assertEqual(machine.secure.read(MPC + 0x20), 0)

    def test_fault_without_viewer_records_declared_attribute_and_blanks_cache(self):
        for security in ("secure", "nonsecure"):
            with self.subTest(security=security), self.machine(security) as machine:
                self.pattern(machine)
                self.policy(machine, 0, security == "nonsecure")
                self.configure(machine)
                self.tick(machine)
                self.assert_pattern(machine)
                self.policy(machine, 0, security != "nonsecure")
                self.tick(machine)
                # Fault must exist before requesting the next UI refresh.
                self.assertEqual(machine.secure.read(MPC + 0x20), 1)
                self.assertEqual(machine.secure.read(MPC + 0x2C), FRAME - 0x20000000)
                info = machine.secure.read(MPC + 0x30)
                self.assertEqual((info >> 16) & 1, security == "nonsecure")
                self.assertEqual((info >> 17) & 1, security != "nonsecure")
                self.assertEqual(self.read(machine, 0x20) & 0x10, 0x10)
                self.assert_blank(machine)
                self.policy(machine, 0, security == "nonsecure")
                self.write(machine, 0x28, 0x1F)
                self.tick(machine)
                self.assert_pattern(machine)
                self.assertEqual(self.read(machine, 0x20) & 0x10, 0)

    def test_policy_denial_raz_wi_zeroes_instead_of_retaining_previous_frame(self):
        with self.machine() as machine:
            self.pattern(machine)
            self.configure(machine)
            self.tick(machine)
            self.assert_pattern(machine)
            machine.secure.write(MPC, 0)
            self.policy(machine, 0, True)
            self.tick(machine)
            self.assertEqual(machine.secure.read(MPC + 0x20), 1)
            self.assertEqual(self.read(machine, 0x20) & 0x10, 0)
            self.assert_blank(machine)

    def test_cross_bank_partial_failure_discards_entire_frame(self):
        base = 0x2007FF00
        with self.machine() as machine:
            self.pattern(machine, base)
            self.configure(machine, base)
            self.tick(machine)
            self.assert_pattern(machine)
            self.policy(machine, 1, True)
            self.tick(machine)
            self.assertEqual(machine.secure.read(MPC + 0x1020), 1)
            self.assertEqual(machine.secure.read(MPC + 0x102C), 0)
            self.assertEqual(self.read(machine, 0x20) & 0x10, 0x10)
            self.assert_blank(machine)

    def test_enable_and_power_bits_both_gate_dma(self):
        with self.machine("nonsecure") as machine:
            self.configure(machine, control=0x312D)
            self.tick(machine, 3)
            self.assertEqual(machine.secure.read(MPC + 0x20), 0)
            self.write(machine, 0x18, CONTROL & ~1)
            self.tick(machine, 3)
            self.assertEqual(machine.secure.read(MPC + 0x20), 0)
            self.write(machine, 0x18, CONTROL)
            self.tick(machine)
            self.assertEqual(machine.secure.read(MPC + 0x20), 1)

    def test_irq14_mask_write_one_clear_and_error(self):
        with self.machine() as machine:
            machine.io("irq_intercept_in /machine/armv7m")
            self.configure(machine)
            self.tick(machine)
            self.assertEqual(self.read(machine, 0x20), 0xC)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.assertFalse(machine.irq_levels.get(14, False))
            self.write(machine, 0x1C, 0xC)
            self.assertTrue(machine.irq_levels[14])
            self.write(machine, 0x28, 4)
            self.assertEqual(self.read(machine, 0x24), 8)
            self.write(machine, 0x28, 8)
            self.assertFalse(machine.irq_levels[14])
            self.policy(machine, 0, True)
            self.write(machine, 0x1C, 0x10)
            self.tick(machine)
            self.assertEqual(self.read(machine, 0x24), 0x10)
            self.assertTrue(machine.irq_levels[14])
            self.write(machine, 0x28, 0x10)
            self.assertFalse(machine.irq_levels[14])

    def test_source_dimensions_format_and_reset_never_reuse_cached_pixels(self):
        with self.machine() as machine:
            self.pattern(machine)
            self.configure(machine)
            self.tick(machine)
            self.assert_pattern(machine)
            self.write(machine, 0x10, 0x20000000)
            self.assert_blank(machine)
            self.tick(machine)
            self.assert_blank(machine)
            self.write(machine, 0x10, FRAME)
            self.tick(machine)
            self.assert_pattern(machine)
            self.write(machine, 0, 0)
            self.assert_blank(machine)
            self.tick(machine)
            self.assertEqual(self.screenshot(machine)[:2], (16, HEIGHT))
            self.configure(machine)
            self.tick(machine)
            self.assert_pattern(machine)
            machine.io("irq_intercept_in /machine/armv7m")
            self.write(machine, 0x1C, 0x1F)
            self.assertTrue(machine.irq_levels[14])
            machine.command("system_reset")
            for offset in range(0, 0x28, 4):
                self.assertEqual(self.read(machine, offset), 0)
            self.assertFalse(machine.irq_levels[14])
            self.assert_blank(machine)
            self.start_reference_clock(machine)
            self.tick(machine, 3)
            self.assertEqual(self.read(machine, 0x20), 0)
            for bank in range(3):
                self.assertEqual(machine.secure.read(MPC + bank * 0x1000 + 0x20), 0)

    def test_zero_geometry_unsupported_format_and_address_overflow_are_bounded(self):
        with self.machine() as machine:
            self.write(machine, 0x18, CONTROL)
            self.tick(machine)
            self.assertEqual(self.read(machine, 0x20) & 0x10, 0x10)
            for control, address in ((CONTROL & ~0xE, FRAME),
                                     (CONTROL | 0x80, FRAME),
                                     (CONTROL, 0xFFFFFFFC),
                                     (CONTROL, FRAME + 1)):
                with self.subTest(control=control, address=address):
                    self.write(machine, 0x28, 0x1F)
                    self.configure(machine, address, control)
                    self.tick(machine)
                    self.assertEqual(self.read(machine, 0x20) & 0x10, 0x10)
                    self.assert_blank(machine)
            self.write(machine, 0, 0xFFFFFFFF)
            self.write(machine, 4, 0xFFFFFFFF)
            self.write(machine, 0x10, 0xFFFFFFFC)
            self.write(machine, 0x18, CONTROL)
            self.tick(machine)
            self.assertEqual(self.screenshot(machine)[:2], (1024, 1024))
            self.assert_blank(machine)

    def test_unmapped_dma_addresses_report_bus_error_without_stopping_cpu(self):
        for address in (0x60000000, 0x2017FF00):
            with self.subTest(address=address), self.machine() as machine:
                self.configure(machine, base=address)
                self.tick(machine)
                self.assertIsNone(machine.process.poll(), machine.stderr())
                self.assertEqual(self.read(machine, 0x20) & 0x10, 0x10)
                self.assert_blank(machine)
                self.assertNotIn("EVO_UNSUPPORTED", machine.stderr())

    def test_attributed_device_on_other_machine_blocks_migration(self):
        result = subprocess.run([
            str(board.BINARY), "-machine", "vexpress-a9",
            "-global", "pl111.x-attributed-dma=on", "-only-migratable",
            "-display", "none", "-serial", "none", "-monitor", "none", "-S",
        ], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PL111 attributed DMA state cannot be migrated", result.stderr)

    def test_optin_is_explicit_startup_only_and_migration_blocked(self):
        with self.machine() as machine:
            models = [json.loads(line.removeprefix("EVO_MODEL "))
                      for line in machine.stderr().splitlines()
                      if line.startswith("EVO_MODEL ")]
            clcd = next(model for model in models if model["device"] == "clcd")
            self.assertFalse(clcd["dma_attribute_verified"])
            self.assertFalse(clcd["panel_commands_modeled"])
            self.assertEqual(clcd["physical_panel_wiring"], "unverified")
            self.assertEqual(clcd["console_role"], "controller-framebuffer-diagnostic")
            self.assertFalse(clcd["ui_acceptance"])
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                                "property": "x-clcd-dma-security", "value": "nonsecure"})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state'}"})
        with self.assertRaisesRegex(AssertionError, "must be secure or nonsecure"):
            with board.Machine(self.flash, clcd_dma_security="auto"):
                pass
        with board.Machine(self.flash, accelerator="qtest") as machine:
            machine.qtest.write(f"readl {CLCD:#x}\n".encode())
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmapped"', machine.stderr())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *remaining])
