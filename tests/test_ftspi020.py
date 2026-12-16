"""Synthetic, bounded FTSPI020/NOR tests."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest

from _paths import GUESTS_DIR
import test_machine as board


BASE = 0x50001000
PROGRAM_NS = 100_000


class FlashControllerFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-nor-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(setattr, tempfile, "tempdir", tempfile.tempdir)
        tempfile.tempdir = str(self.root)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        self.initial_hash = hashlib.sha256(self.flash.read_bytes()).digest()

    def tearDown(self):
        self.assertEqual(hashlib.sha256(self.flash.read_bytes()).digest(),
                         self.initial_hash)

    def fixture_patch(self, address, data):
        with self.flash.open("r+b") as output:
            output.seek(address)
            output.write(data)
        self.initial_hash = hashlib.sha256(self.flash.read_bytes()).digest()

    def profile(self, chunk=16, sr1=0, sr2=0, sr3=0, security=False,
                controller_only=False, registers=None,
                part="virtual-w25q128jv-dtr", sfdp=None):
        state = {"0x50001010": 0, "0x50001020": 0x1100,
                 "0x50001024": 0, "0x50001030": 0,
                 "0x50001034": 0, "0x50001054": chunk << 8}
        state.update(registers or {})
        data = {"kind": "synthetic-hypothesis", "registers": state}
        if not controller_only:
            data["nor"] = {"part": part,
                           "sr1": sr1, "sr2": sr2, "sr3": sr3}
            if security:
                path = self.root / ("synthetic-patterned-security.bin"
                                    if isinstance(security, bytes) else
                                    "explicit-erased-test-security.bin")
                path.write_bytes(security if isinstance(security, bytes) else
                                 b"\xff" * 768)
                data["nor"]["security-file"] = str(path)
            if sfdp is not None:
                data["nor"]["sfdp-file"] = str(sfdp)
        path = self.root / "spi.json"
        path.write_text(json.dumps(data))
        return path

    def machine(self, **profile):
        return board.Machine(self.flash, accelerator="qtest",
                             spi_profile=self.profile(**profile))

    def read(self, machine, offset):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def submit(self, machine, opcode, address=0, count=0, flags=None,
               format=None):
        if flags is None:
            flags = 6 if opcode in (0x20, 0x52, 0xD8, 0x44, 0xC7, 0x60) else (
                2 if opcode in (1, 2, 4, 6, 0x11, 0x31, 0x42, 0xFF) else
                0x42 if opcode == 0x32 else 0x40 if opcode == 0x6B else 0)
        if format is None:
            format = 0x01000000
            if opcode in (2, 3, 0x0B, 0x20, 0x32, 0x42, 0x44, 0x48,
                          0x52, 0x5A, 0x6B, 0xD8):
                format |= 3
            if opcode in (0x0B, 0x48, 0x5A, 0x6B):
                format |= 8 << 16
        self.write(machine, 0x24, 1)
        self.write(machine, 0, address)
        self.write(machine, 4, format)
        self.write(machine, 8, count)
        self.write(machine, 12, opcode << 24 | flags)

    def receive(self, machine, count):
        result = bytearray()
        chunk = (self.read(machine, 0x54) >> 8) & 255
        while count:
            self.assertEqual(self.read(machine, 0x18), 2)
            todo = min(count, chunk)
            count -= todo
            while todo:
                width = 4 if todo >= 4 else 1
                value = int(machine.io(
                    f"{'readl' if width == 4 else 'readb'} {BASE + 0x100:#x}"), 0)
                result.extend(value.to_bytes(width, "little"))
                todo -= width
        return bytes(result)

    def transmit(self, machine, data):
        chunk = (self.read(machine, 0x54) >> 8) & 255
        for start in range(0, len(data), chunk):
            self.assertEqual(self.read(machine, 0x18), 1)
            part = data[start:start + chunk]
            while part:
                width = 4 if len(part) >= 4 else 1
                value = int.from_bytes(part[:width], "little")
                machine.io(f"{'writel' if width == 4 else 'writeb'} "
                           f"{BASE + 0x100:#x} {value:#x}")
                part = part[width:]

    def status(self, machine, opcode=5):
        self.submit(machine, opcode, count=1)
        self.assertEqual(self.read(machine, 0x24), 1)
        self.write(machine, 0x24, 1)
        self.write(machine, 0x20, 0x1100)
        return self.receive(machine, 1)[0]

    def program(self, machine, address, data, opcode=2):
        self.submit(machine, 6)
        self.submit(machine, opcode, address, len(data))
        self.assertEqual(self.read(machine, 0x24), 0)
        self.transmit(machine, data)
        self.assertEqual(self.read(machine, 0x24), 1)

    def wait_ready(self, machine, duration=PROGRAM_NS):
        machine.io(f"clock_step {duration}")

    def assert_array_views(self, machine, address, expected, opcodes=(3,)):
        for alias in (0, 0x10000000):
            actual = machine.io(f"read {alias + address:#x} {len(expected)}")
            self.assertEqual(actual, "0x" + expected.hex())
        for opcode in opcodes:
            self.submit(machine, opcode, address, len(expected))
            self.assertEqual(self.receive(machine, len(expected)), expected)

    def fails(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def failure_submit(self, machine, opcode, reason, address=0, count=0,
                       flags=0, format=0x01000000):
        self.write(machine, 0x24, 1)
        self.write(machine, 0, address)
        self.write(machine, 4, format)
        self.write(machine, 8, count)
        self.fails(machine, f"writel {BASE + 12:#x} {opcode << 24 | flags:#x}",
                   reason)

    def sfdp_fixture(self):
        data = bytearray((index * 37 + 19) & 255 for index in range(256))
        data[:8] = b"SFDP\x05\x01\x00\xff"
        data[8:16] = b"\x00\x05\x01\x10\x80\x00\x00\xff"
        path = self.root / "synthetic-sfdp.bin"
        path.write_bytes(data)
        return path, bytes(data)


class FlashControllerTests(FlashControllerFixture):
    def test_array_read_boundaries_match_both_aliases_for_all_read_modes(self):
        windows = ((0, 16), (0xF8, 16), (0xFF8, 19), (0x7FF8, 19),
                   (0xFFF8, 19), (0x3FFF8, 19), (0xB03F8, 19),
                   (0x1003F8, 19), (0x3801F8, 19), (0xFFFFE1, 31))
        for index, (address, count) in enumerate(windows[2:]):
            self.fixture_patch(address, bytes(
                (index * 29 + offset * 17) & 255 for offset in range(count)))
        seed = self.flash.read_bytes()
        with self.machine(sr2=2, chunk=4) as machine:
            for address, count in windows:
                with self.subTest(address=address):
                    self.assert_array_views(machine, address,
                                            seed[address:address + count],
                                            (3, 0x0B, 0x6B))
            self.assertEqual(self.status(machine), 0)

    def test_last_array_page_wrap_is_not_chip_or_alias_wrap(self):
        self.fixture_patch(0xFFFF00, b"\xf7" * 256)
        seed = self.flash.read_bytes()
        with self.machine(sr2=2) as machine:
            self.program(machine, 0xFFFFFF, b"\x7f\x3f", 0x32)
            self.assertEqual(self.status(machine), 3)
            self.assertEqual(machine.io("read 0xffffff 1"), "0x77")
            self.assertEqual(machine.io("read 0x10ffffff 1"), "0x77")
            self.wait_ready(machine)
            self.assert_array_views(machine, 0xFFFF00,
                                    b"\x37" + b"\xf7" * 254 + b"\x77")
            self.assert_array_views(machine, 0, seed[:16])
            self.assert_array_views(machine, 0xFFFEF0, seed[0xFFFEF0:0xFFFF00])
        for opcode in (3, 0x0B, 0x6B):
            for address, count in ((0xFFFFFF, 2), (0x1000000, 1),
                                   (0x10008000, 1)):
                with self.subTest(opcode=opcode, address=address), \
                        self.machine(sr2=2) as machine:
                    flags = 0x40 if opcode == 0x6B else 0
                    format = 0x01000003 if opcode == 3 else 0x01080003
                    self.failure_submit(machine, opcode, "nor-array-bounds",
                                        address, count, flags, format)

    def test_short_rx_completes_before_drain_and_survives_ack_mask(self):
        with self.machine() as machine:
            machine.io("irq_intercept_in /machine/armv7m")
            self.assertEqual(self.read(machine, 0x18), 0)
            self.submit(machine, 0x9F, count=3)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.write(machine, 0x20, 0x1102)
            self.assertTrue(machine.irq_levels[22])
            self.write(machine, 0x20, 0x1100)
            self.assertFalse(machine.irq_levels[22])
            self.write(machine, 0x20, 0x1102)
            self.assertTrue(machine.irq_levels[22])
            self.write(machine, 0x24, 0)
            self.assertTrue(machine.irq_levels[22])
            self.write(machine, 0x24, 1)
            self.assertFalse(machine.irq_levels[22])
            self.write(machine, 0x20, 0x1100)
            self.assertEqual(self.receive(machine, 3), b"\xef\x70\x18")
            self.assertEqual(self.read(machine, 0x18), 0)
            self.assertEqual(self.status(machine), 0)

    def test_ef4018_identity_and_explicit_status_are_not_dtr_defaults(self):
        with self.machine(part="winbond-ef4018", sr1=0x24, sr2=2, sr3=0x60) as machine:
            self.assertIn('"nor":"winbond-ef4018"', machine.stderr())
            self.assertIn('"hardware_verified":false', machine.stderr())
            self.submit(machine, 0x9F, count=3)
            self.assertEqual(self.receive(machine, 3), b"\xef\x40\x18")
            self.assertEqual([self.status(machine, op) for op in (5, 0x35, 0x15)],
                             [0x24, 2, 0x60])
            machine.command("system_reset")
            self.submit(machine, 0x9F, count=3)
            self.assertEqual(self.receive(machine, 3), b"\xef\x40\x18")
            self.submit(machine, 6)
            self.failure_submit(machine, 2, "nor-array-protected",
                                address=0x100, count=1,
                                flags=2, format=0x01000003)

    def test_sfdp_reads_exact_input_across_fifo_chunks_and_reset(self):
        path, data = self.sfdp_fixture()
        for chunk in (4, 16, 252):
            with self.subTest(chunk=chunk), self.machine(
                    sfdp=path, chunk=chunk, security=True,
                    part="winbond-ef4018") as machine:
                self.assertIn('"sfdp_input_provided":true', machine.stderr())
                self.submit(machine, 0x5A, count=256)
                self.assertEqual(self.receive(machine, 256), data)
                self.submit(machine, 0x5A, address=127, count=65)
                self.write(machine, 0, 0xffffff)
                self.write(machine, 8, 0xffffffff)
                self.assertEqual(self.receive(machine, 65), data[127:192])
                machine.command("system_reset")
                self.submit(machine, 0x5A, address=255, count=1)
                self.assertEqual(self.read(machine, 0x24), 1)
                self.write(machine, 0x24, 1)
                self.write(machine, 0x20, 0x1100)
                self.assertEqual(self.receive(machine, 1), data[255:])
                self.assertEqual(self.status(machine), 0)
            self.assertEqual(path.read_bytes(), data)

    def test_sfdp_is_separate_from_flash_security_and_wel(self):
        path, data = self.sfdp_fixture()
        with self.machine(sfdp=path, security=True) as machine:
            machine.command("cont")
            self.submit(machine, 6)
            self.submit(machine, 0x5A, count=16)
            self.assertEqual(self.receive(machine, 16), data[:16])
            self.assertEqual(self.status(machine), 2)
            self.submit(machine, 0x48, address=0x1000, count=16)
            self.assertEqual(self.receive(machine, 16), b"\xff" * 16)
            self.program(machine, 0x8000, b"\x12\x34")
            self.wait_ready(machine)
            self.submit(machine, 0x5A, count=16)
            self.assertEqual(self.receive(machine, 16), data[:16])
            self.assertEqual(path.read_bytes(), data)

    def test_sfdp_missing_input_and_uncaptured_addresses_fail(self):
        with self.machine() as machine:
            self.failure_submit(machine, 0x5A, "nor-sfdp-input-missing",
                                count=1, format=0x01080003)
        path, _ = self.sfdp_fixture()
        for address, count in ((255, 2), (256, 1), (0xffffff, 1), (0, 257)):
            with self.subTest(address=address, count=count), \
                    self.machine(sfdp=path) as machine:
                self.failure_submit(machine, 0x5A, "nor-sfdp-capture-bounds",
                                    address=address, count=count, format=0x01080003)
        for count, flags, format in ((0, 0, 0x01080003),
                                     (1, 2, 0x01080003),
                                     (1, 0x40, 0x01080003),
                                     (1, 0, 0x01000003),
                                     (1, 0, 0x01080004)):
            with self.subTest(count=count, flags=flags, format=format), \
                    self.machine(sfdp=path) as machine:
                self.failure_submit(machine, 0x5A, "unsupported-descriptor",
                                    count=count, flags=flags, format=format)

    def test_sfdp_profile_rejects_incomplete_or_invalid_captures(self):
        path, valid = self.sfdp_fixture()
        variants = [b"", valid[:-1], valid + b"\xff", b"\0" * 256]
        for offset, value in ((6, 31), (11, 0), (11, 33), (14, 1)):
            data = bytearray(valid)
            data[offset] = value
            variants.append(bytes(data))
        for index, data in enumerate(variants):
            path.write_bytes(data)
            profile = self.profile(sfdp=path)
            with self.subTest(case=index):
                result = subprocess.run([
                    str(board.BINARY), "-machine", f"ti84-evo,x-spi-profile={profile}",
                    "-bios", str(self.flash), "-display", "none", "-serial", "none",
                    "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, "SFDP|sfdp-file")
        path.unlink()
        os.mkfifo(path)
        profile = self.profile(sfdp=path)
        result = subprocess.run([
            str(board.BINARY), "-machine", f"ti84-evo,x-spi-profile={profile}",
            "-bios", str(self.flash), "-display", "none", "-serial", "none",
            "-monitor", "none",
        ], capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sfdp-file", result.stderr)

    def test_multichunk_rx_snapshot_and_final_chunk_completion(self):
        data = bytes(range(80))
        self.fixture_patch(0x8000, data)
        for chunk in (4, 16, 252):
            with self.subTest(chunk=chunk), self.machine(chunk=chunk) as machine:
                self.submit(machine, 3, 0x8000, 67)
                self.write(machine, 0, 0xFFFFFF)
                self.write(machine, 4, 0)
                self.write(machine, 8, 0xFFFFFFFF)
                if chunk < 67:
                    self.assertEqual(self.read(machine, 0x24), 0)
                    prefix = self.receive(machine, 64)
                    self.assertEqual(self.read(machine, 0x24), 1)
                    self.write(machine, 0x24, 1)
                    result = prefix + self.receive(machine, 3)
                else:
                    self.assertEqual(self.read(machine, 0x24), 1)
                    result = self.receive(machine, 67)
                self.assertEqual(result, data[:67])

    def test_program_multichunk_little_endian_and_separate_busy(self):
        for chunk in (4, 16, 252):
            with self.subTest(chunk=chunk), self.machine(chunk=chunk) as machine:
                machine.command("cont")
                data = bytes(range(67))
                self.program(machine, 0x8000, data)
                self.assertEqual(self.status(machine), 3)
                self.assertEqual(machine.io("read 0x8000 67"), "0x" + data.hex())
                self.assertEqual(machine.io("read 0x10008000 67"), "0x" + data.hex())
                self.wait_ready(machine, PROGRAM_NS - 1)
                self.assertEqual(self.status(machine), 3)
                self.wait_ready(machine, 1)
                self.assertEqual(self.status(machine), 0)

    def test_tx_descriptor_snapshot_is_independent_of_staging(self):
        with self.machine(chunk=4) as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x80FE, 7)
            self.write(machine, 0, 0x9000)
            self.write(machine, 8, 0)
            self.transmit(machine, bytes(range(7)))
            self.assertEqual(machine.io("read 0x80fe 2"), "0x0001")
            self.assertEqual(machine.io("read 0x8000 5"), "0x0203040506")
            self.assertEqual(int(machine.io("readl 0x9000"), 0), 0xFFFFFFFF)

    def test_page_wrap_uses_last_latch_byte_before_final_nor_and(self):
        self.fixture_patch(0x8000, b"\xf7" * 256)
        with self.machine() as machine:
            self.program(machine, 0x80FE, b"\x00" * 256 + b"\x7f\x3f")
            self.assertEqual(int(machine.io("readw 0x80fe"), 0), 0x3777)
            self.assertEqual(int(machine.io("readb 0x80fd"), 0), 0)
            self.assertEqual(int(machine.io("readb 0x8100"), 0), 255)

    def test_program_existing_zeroes_cannot_be_set(self):
        self.fixture_patch(0x8000, b"\x0f")
        with self.machine() as machine:
            self.program(machine, 0x8000, b"\xf0")
            self.assertEqual(int(machine.io("readb 0x8000"), 0), 0)

    def test_wren_wrdi_and_ff_preserve_identity_status_security(self):
        with self.machine(sr2=0x0A, security=True) as machine:
            self.submit(machine, 6)
            self.assertEqual(self.status(machine), 2)
            self.submit(machine, 0xFF)
            self.assertEqual(self.status(machine), 2)
            self.assertEqual(self.status(machine, 0x35), 0x0A)
            self.submit(machine, 4)
            self.assertEqual(self.status(machine), 0)
            self.submit(machine, 0x48, 0x1000, 1)
            self.assertEqual(self.receive(machine, 1), b"\xff")

    def test_erase_alignment_sizes_autopoll_and_masked_irq(self):
        self.fixture_patch(0x10000, bytes(0x10000))
        for opcode, size, duration in ((0x20, 4096, 1_000_000),
                                      (0x52, 32768, 2_000_000),
                                      (0xD8, 65536, 4_000_000)):
            with self.subTest(opcode=opcode), self.machine() as machine:
                machine.command("cont")
                machine.io("irq_intercept_in /machine/armv7m")
                self.submit(machine, 6)
                self.submit(machine, opcode, 0x10003)
                self.write(machine, 0x20, 0x1102)
                self.assertEqual(self.read(machine, 0x24), 0)
                self.assertFalse(machine.irq_levels.get(22, False))
                self.assertEqual(int(machine.io("readb 0x10000"), 0), 255)
                self.assertEqual(int(machine.io(f"readb {0x10000 + size - 1:#x}"), 0), 255)
                if size < 65536:
                    self.assertEqual(int(machine.io(f"readb {0x10000 + size:#x}"), 0), 0)
                self.wait_ready(machine, duration - 1)
                self.assertEqual(self.read(machine, 0x24), 0)
                self.wait_ready(machine, 1)
                self.assertEqual(self.read(machine, 0x24), 1)
                self.assertTrue(machine.irq_levels[22])
                self.write(machine, 0x24, 1)
                self.assertFalse(machine.irq_levels[22])
                self.assertEqual(self.status(machine), 0)

    def test_chip_erase_both_opcodes_and_non_autopoll_completion(self):
        for opcode in (0xC7, 0x60):
            with self.subTest(opcode=opcode), self.machine() as machine:
                machine.command("cont")
                self.submit(machine, 6)
                self.submit(machine, opcode, flags=2)
                self.assertEqual(self.read(machine, 0x24), 1)
                self.assertEqual(self.status(machine), 3)
                self.assertEqual(int(machine.io("readl 0x100"), 0), 0xFFFFFFFF)
                self.wait_ready(machine, 10_000_000)
                self.assertEqual(self.status(machine), 0)

    def test_status_writes_apply_bp_qe_srl_and_drive_bits(self):
        with self.machine() as machine:
            machine.command("cont")
            for opcode, value, readback in ((1, 0x24, 5), (0x11, 0x60, 0x15),
                                           (0x31, 3, 0x35)):
                self.submit(machine, 6)
                self.submit(machine, opcode, count=1)
                self.transmit(machine, bytes([value]))
                self.wait_ready(machine)
                self.assertEqual(self.status(machine, readback), value)
            self.submit(machine, 6)
            self.failure_submit(machine, 1, "nor-status-SRL-locked", count=1, flags=2)

    def test_status_writes_hold_wel_until_ready_and_ignore_sr1_low_bits(self):
        cases = [(1, low, 5, 0) for low in range(4)]
        cases += [(1, 0x27, 5, 0x24), (0x31, 2, 0x35, 2),
                  (0x11, 0x60, 0x15, 0x60)]
        for opcode, value, readback, expected in cases:
            with self.subTest(opcode=opcode, value=value), \
                    self.machine() as machine:
                machine.command("cont")
                self.submit(machine, 6)
                self.assertEqual(self.status(machine), 2)
                self.submit(machine, opcode, count=1)
                self.transmit(machine, bytes([value]))
                sr1 = expected if opcode == 1 else 0
                self.assertEqual(self.status(machine), sr1 | 3)
                self.wait_ready(machine, PROGRAM_NS - 1)
                self.assertEqual(self.status(machine), sr1 | 3)
                self.wait_ready(machine, 1)
                self.assertEqual(self.status(machine), sr1)
                self.assertEqual(self.status(machine, readback), expected)

    def test_block_sector_complement_protection_ranges(self):
        cases = ((0x04, 0, 0xFBFFFF, 0xFC0000),
                 (0x24, 0, 0x040000, 0),
                 (0x44, 0, 0xFFEFFF, 0xFFF000),
                 (0x64, 0, 0x001000, 0),
                 (0x04, 0x40, 0xFC0000, 0xFBFFFF),
                 (0x24, 0x40, 0, 0x040000),
                 (0x54, 0, 0xFF7FFF, 0xFF8000),
                 (0x1C, 0x40, 0x8000, None),
                 (0, 0x40, None, 0x8000))
        for sr1, sr2, allowed, blocked in cases:
            with self.subTest(sr1=sr1, sr2=sr2), self.machine(sr1=sr1, sr2=sr2) as machine:
                machine.command("cont")
                if allowed is not None:
                    self.program(machine, allowed, b"\x00")
                    self.wait_ready(machine)
                if blocked is not None:
                    self.submit(machine, 6)
                    self.failure_submit(machine, 2, "nor-array-protected",
                                        blocked, 1, 2, 0x01000003)

    def test_erase_overlapping_protection_fails_including_chip(self):
        for opcode, address, format in ((0x20, 0xFFF001, 0x01000003),
                                        (0x52, 0xFFE000, 0x01000003),
                                        (0xC7, 0, 0x01000000)):
            with self.subTest(opcode=opcode), self.machine(sr1=0x44) as machine:
                self.submit(machine, 6)
                self.failure_submit(machine, opcode, "nor-array-protected",
                                    address, flags=6, format=format)

    def test_security_three_explicit_banks_program_read_erase_and_readonly_input(self):
        with self.machine(security=True) as machine:
            machine.command("cont")
            source = self.root / "explicit-erased-test-security.bin"
            for bank in range(1, 4):
                address = bank * 0x1000 + 0xF8
                self.program(machine, address, bytes(range(8)), 0x42)
                self.wait_ready(machine)
                self.submit(machine, 0x48, address, 8)
                self.assertEqual(self.receive(machine, 8), bytes(range(8)))
                self.submit(machine, 6)
                self.submit(machine, 0x44, bank * 0x1000)
                self.wait_ready(machine, 1_000_000)
                self.submit(machine, 0x48, address, 8)
                self.assertEqual(self.receive(machine, 8), b"\xff" * 8)
            self.assertEqual(source.read_bytes(), b"\xff" * 768)

    def test_distinct_security_banks_never_alias_main_or_neighbor_banks(self):
        banks = [bytes((bank * 53 + offset * 7) & 255 for offset in range(256))
                 for bank in (1, 2, 3)]
        seed = b"".join(banks)
        with self.machine(security=seed, chunk=4) as machine:
            for bank in (1, 2, 3):
                address = bank << 12
                self.assert_array_views(machine, address, b"\xff" * 256)
                self.submit(machine, 0x48, address, 256)
                self.assertEqual(self.receive(machine, 256), banks[bank - 1])
            self.program(machine, 0x20FC, b"\xf0\x0f\xaa\x55", 0x42)
            self.wait_ready(machine)
            banks[1] = banks[1][:-4] + bytes(
                old & new for old, new in
                zip(banks[1][-4:], b"\xf0\x0f\xaa\x55"))
            self.program(machine, 0x2000, b"\x12\x34")
            self.wait_ready(machine)
            self.submit(machine, 6)
            self.submit(machine, 0x44, 0x3000)
            self.wait_ready(machine, 1_000_000)
            banks[2] = b"\xff" * 256
            machine.command("system_reset")
            for bank in (1, 2, 3):
                self.submit(machine, 0x48, bank << 12, 256)
                self.assertEqual(self.receive(machine, 256), banks[bank - 1])
                main = b"\x12\x34" if bank == 2 else b"\xff\xff"
                self.assert_array_views(machine, bank << 12, main)
            source = self.root / "synthetic-patterned-security.bin"
            self.assertEqual(source.read_bytes(), seed)

    def test_each_security_lock_is_bank_specific_not_array_protection(self):
        for locked in (1, 2, 3):
            for opcode in (0x42, 0x44):
                with self.subTest(locked=locked, opcode=opcode), \
                        self.machine(sr1=0x24, sr2=1 << (locked + 2),
                                     security=True) as machine:
                    for bank in (1, 2, 3):
                        if bank != locked:
                            self.program(machine, bank << 12,
                                         bytes([bank]), 0x42)
                            self.wait_ready(machine)
                            self.submit(machine, 0x48, bank << 12, 1)
                            self.assertEqual(self.receive(machine, 1),
                                             bytes([bank]))
                            self.submit(machine, 6)
                            self.submit(machine, 0x44, bank << 12)
                            self.wait_ready(machine, 1_000_000)
                            self.submit(machine, 0x48, bank << 12, 1)
                            self.assertEqual(self.receive(machine, 1), b"\xff")
                    self.program(machine, 0x40000, b"\x56")
                    self.wait_ready(machine)
                    self.assert_array_views(machine, 0x40000, b"\x56")
                    machine.command("system_reset")
                    self.assertEqual(self.status(machine, 0x35),
                                     1 << (locked + 2))
                    self.submit(machine, 0x48, locked << 12, 256)
                    self.assertEqual(self.receive(machine, 256), b"\xff" * 256)
                    self.submit(machine, 6)
                    self.failure_submit(
                        machine, opcode, "nor-security-OTP-locked",
                        locked << 12, int(opcode == 0x42), 2, 0x01000003)

    def test_security_missing_input_always_fails_not_erased_default(self):
        for opcode, count, flags, format in ((0x48, 4, 0, 0x01080003),
                                            (0x42, 4, 2, 0x01000003),
                                            (0x44, 0, 6, 0x01000003)):
            with self.subTest(opcode=opcode), self.machine() as machine:
                self.submit(machine, 6)
                self.failure_submit(machine, opcode, "nor-security-input-missing",
                                    0x1000, count, flags, format)

    def test_security_locks_are_one_way_and_block_mutation_not_read(self):
        with self.machine(security=True) as machine:
            machine.command("cont")
            self.submit(machine, 6)
            self.submit(machine, 0x31, count=1)
            self.transmit(machine, b"\x08")
            self.wait_ready(machine)
            self.submit(machine, 0x48, 0x1000, 1)
            self.assertEqual(self.receive(machine, 1), b"\xff")
            self.submit(machine, 6)
            self.failure_submit(machine, 0x42, "nor-security-OTP-locked",
                                0x1000, 1, 2, 0x01000003)
        with self.machine(sr2=0x38, security=True) as machine:
            self.submit(machine, 6)
            self.submit(machine, 0x31, count=1)
            self.fails(machine, f"writeb {BASE + 0x100:#x} 0",
                       "nor-security-OTP-lock-clear")

    def test_security_bounds_reject_aliases_cross_bank_and_unaligned_erase(self):
        for opcode, address, count, flags, format in (
                (0x48, 0x1100, 1, 0, 0x01080003),
                (0x48, 0x1FFF, 1, 0, 0x01080003),
                (0x48, 0x4000, 1, 0, 0x01080003),
                (0x48, 0x10FF, 2, 0, 0x01080003),
                (0x42, 0x20FF, 2, 2, 0x01000003),
                (0x44, 0x3001, 0, 6, 0x01000003)):
            with self.subTest(opcode=opcode, address=address), self.machine(security=True) as machine:
                self.submit(machine, 6)
                self.failure_submit(machine, opcode, "nor-security-bounds",
                                    address, count, flags, format)

    def test_single_fast_quad_array_reads_and_quad_program(self):
        self.fixture_patch(0x8000, b"\x12\x34\x56")
        for opcode in (3, 0x0B, 0x6B):
            with self.subTest(opcode=opcode), self.machine(sr2=2) as machine:
                self.submit(machine, opcode, 0x8000, 3)
                self.assertEqual(self.receive(machine, 3), b"\x12\x34\x56")
        with self.machine(sr2=2) as machine:
            self.program(machine, 0x9000, b"\x76", 0x32)
            self.assertEqual(int(machine.io("readb 0x9000"), 0), 0x76)
        with self.machine() as machine:
            self.failure_submit(machine, 0x6B, "nor-quad-requires-QE",
                                0x8000, 1, 0x40, 0x01080003)

    def test_reset_keeps_array_status_security_and_busy_but_cancels_controller(self):
        with self.machine(security=True) as machine:
            machine.command("cont")
            self.program(machine, 0x8000, b"\x55")
            machine.command("system_reset")
            self.assertEqual(self.read(machine, 0x24), 0)
            self.assertEqual(self.read(machine, 0x18), 0)
            self.assertEqual(int(machine.io("readb 0x8000"), 0), 0x55)
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine)
            self.program(machine, 0x2000, b"\x66", 0x42)
            self.wait_ready(machine)
            machine.command("system_reset")
            self.submit(machine, 0x48, 0x2000, 1)
            self.assertEqual(self.receive(machine, 1), b"\x66")
            self.submit(machine, 6)
            self.submit(machine, 2, 0x9000, 8)
            self.transmit(machine, b"\x00" * 4)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x9000"), 0), 0xFFFFFFFF)
            self.assertEqual(self.status(machine), 2)

    def test_reset_cancels_autopoll_not_nor_operation_or_future_irq(self):
        with self.machine() as machine:
            machine.command("cont")
            self.submit(machine, 6)
            self.submit(machine, 0x20, 0x8000)
            machine.command("system_reset")
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine, 1_000_000)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.assertEqual(self.status(machine), 0)

    def test_configuration_preserves_explicit_bits_and_invalidation_self_clears(self):
        with self.machine(registers={"0x50001010": 0x80,
                                    "0x50001030": 0xA5A00000,
                                    "0x50001034": 8}) as machine:
            self.write(machine, 0x10, 0x93)
            self.assertEqual(self.read(machine, 0x10), 0x93)
            self.write(machine, 0x30, 0xB5AEB404)
            self.assertEqual(self.read(machine, 0x30), 0xB5AEB404)
            self.write(machine, 0x34, 0x408)
            self.assertEqual(self.read(machine, 0x34), 8)
            self.assertEqual(self.status(machine, 0x35), 0)

    def test_controller_only_does_not_invent_part_identity(self):
        with self.machine(controller_only=True) as machine:
            self.assertEqual(self.read(machine, 0x54), 4096)
            self.failure_submit(machine, 0x9F, "nor-identity-status-unknown", count=3)

    def test_width_register_overrun_underflow_and_control_guards(self):
        cases = (
            ("readb 0x50001010", "access-width"),
            ("readq 0x50001010", "access-width"),
            ("readl 0x50001011", "access-width"),
            ("readw 0x50001100", "access-width"),
            ("readl 0x50001014", "unknown-register"),
            ("writel 0x50001054 0", "unknown-register"),
            ("writeb 0x50001100 0", "TX-overrun"),
            ("readb 0x50001100", "RX-underflow"),
            ("writel 0x50001010 0x100", "unsupported-control"),
            ("writel 0x50001020 1", "unsupported-IRQ-control"),
            ("writel 0x50001024 2", "unsupported-ACK"),
            ("writel 0x50001030 0", "unsupported-XIP-options"),
            ("writel 0x50001034 1", "unsupported-cache-options"),
            ("writeb 0x8000 0", "read-only-flash-offset"),
            ("writeb 0x10008000 0", "read-only-flash-offset"))
        for command, reason in cases:
            with self.subTest(command=command), self.machine() as machine:
                self.fails(machine, command, reason)
        with self.machine() as machine:
            self.submit(machine, 0x9F, count=3)
            self.fails(machine, "readl 0x50001100", "RX-underflow")
        with self.machine() as machine:
            self.submit(machine, 0x9F, count=3)
            self.write(machine, 0x24, 1)
            self.fails(machine, "writel 0x5000100c 0x9f000000", "command-overrun")
        with self.machine() as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 3)
            self.fails(machine, "writel 0x50001100 0", "TX-overrun")

    def test_malformed_descriptors_are_bounded_and_fail_visibly(self):
        cases = ((0x5A, 0, 4, 0, 0x01080003, "sfdp-input-missing"),
                 (3, 0, 0xFFFFFFFF, 0, 0x01000003, "unsupported-descriptor"),
                 (3, 0, 0, 0, 0x01000003, "unsupported-descriptor"),
                 (3, 0xFFFFFF, 2, 0, 0x01000003, "array-bounds"),
                 (2, 0x1000000, 1, 2, 0x01000003, "array-bounds"),
                 (0x20, 0x1000000, 0, 6, 0x01000003, "array-bounds"),
                 (0x9F, 0, 4, 0, 0x01000000, "unsupported-descriptor"),
                 (0x9F, 0, 3, 0x10000, 0x01000000, "unsupported-descriptor"),
                 (0x9F, 0, 3, 0, 0x02000000, "unsupported-descriptor"),
                 (0x9F, 1, 3, 0, 0x01000000, "unsupported-descriptor"),
                 (0x48, 0x1000, 1, 0, 0x01000003, "unsupported-descriptor"))
        for opcode, address, count, flags, format, reason in cases:
            with self.subTest(opcode=opcode, count=count), self.machine() as machine:
                self.submit(machine, 6)
                self.failure_submit(machine, opcode, reason, address, count, flags, format)

    def test_busy_wren_is_ignored_without_rearming_wel_or_extending_busy(self):
        with self.machine() as machine:
            machine.command("cont")
            self.program(machine, 0x8000, b"\x00")
            self.wait_ready(machine, PROGRAM_NS - 1)
            self.submit(machine, 6)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine, 1)
            self.assertEqual(self.status(machine), 0)
            self.submit(machine, 0x20, 0x8000)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(self.status(machine), 0)
            self.assertEqual(int(machine.io("readb 0x8000"), 0), 0)
            self.submit(machine, 6)
            self.submit(machine, 0x20, 0x8000)
            self.wait_ready(machine, 1_000_000)
            self.assertEqual(int(machine.io("readb 0x8000"), 0), 255)
            self.assertIn("EVO_NOR_IGNORED_COMMAND", machine.stderr())

    def test_security_program_ignored_wren_then_disabled_erase(self):
        with self.machine(security=True) as machine:
            machine.command("cont")
            data = b"\x12" * 32
            self.program(machine, 0x2000, data, 0x42)
            self.wait_ready(machine, PROGRAM_NS - 1)
            self.submit(machine, 6)
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine, 1)
            self.submit(machine, 0x44, 0x2000)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(self.status(machine), 0)
            self.submit(machine, 0x48, 0x2000, len(data))
            self.assertEqual(self.receive(machine, len(data)), data)
            self.submit(machine, 6)
            self.submit(machine, 0x44, 0x2000)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine, 1_000_000)
            self.assertEqual(self.status(machine), 0)
            self.submit(machine, 0x48, 0x2000, len(data))
            self.assertEqual(self.receive(machine, len(data)),
                             b"\xff" * len(data))
            self.assertIn('"reason":"busy"', machine.stderr())
            self.assertIn('"reason":"write-disabled"', machine.stderr())

    def test_disabled_program_drains_without_publishing_or_arming_busy(self):
        with self.machine(chunk=4) as machine:
            machine.command("cont")
            self.submit(machine, 2, 0x8000, 8)
            self.transmit(machine, b"\x12" * 4)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine)
            self.transmit(machine, b"\x34" * 4)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(self.status(machine), 0)
            self.assertEqual(machine.io("read 0x8000 8"), "0x" + "ff" * 8)
            self.program(machine, 0x8000, b"\x56")
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine)
            self.assertEqual(int(machine.io("readb 0x8000"), 0), 0x56)

    def test_busy_tx_is_drained_and_stays_ignored_after_ready(self):
        with self.machine(chunk=4) as machine:
            machine.command("cont")
            self.program(machine, 0x8000, b"\x00")
            self.submit(machine, 2, 0x9000, 8)
            self.transmit(machine, b"\x12" * 4)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine)
            self.transmit(machine, b"\x34" * 4)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(machine.io("read 0x9000 8"), "0x" + "ff" * 8)
            self.assertEqual(self.status(machine), 0)

    def test_busy_status_tx_does_not_change_status(self):
        with self.machine() as machine:
            machine.command("cont")
            self.program(machine, 0x8000, b"\x00")
            self.submit(machine, 1, count=1)
            self.transmit(machine, b"\x24")
            self.assertEqual(self.status(machine), 3)
            self.wait_ready(machine)
            self.assertEqual(self.status(machine), 0)

    def test_busy_erase_autopolls_prior_operation_without_erasing(self):
        self.fixture_patch(0x9000, b"\x12")
        with self.machine() as machine:
            machine.command("cont")
            self.program(machine, 0x8000, b"\x00")
            self.submit(machine, 0x20, 0x9000)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine, PROGRAM_NS - 1)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine, 1)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(int(machine.io("readb 0x9000"), 0), 0x12)
            self.assertEqual(self.status(machine), 0)

    def test_unsupported_opcodes_stay_strict_when_busy_or_write_disabled(self):
        for busy in (False, True):
            with self.subTest(busy=busy), self.machine() as machine:
                if busy:
                    self.program(machine, 0x8000, b"\x00")
                self.failure_submit(machine, 0x50, "unsupported-opcode",
                                    flags=2)

    def test_unsupported_status_writes_fail_when_enabled(self):
        for opcode, value in ((1, 0x80), (1, 0x58), (0x31, 0x80), (0x11, 4)):
            with self.subTest(opcode=opcode, value=value), self.machine() as machine:
                self.submit(machine, 6)
                self.submit(machine, opcode, count=1)
                self.fails(machine, f"writeb {BASE + 0x100:#x} {value:#x}",
                           "unsupported-status-write")

    def test_profiles_are_explicit_bounded_and_not_runtime_mutable(self):
        for changes in ({"chunk": 0}, {"chunk": 3}, {"chunk": 255},
                        {"sr1": 1}, {"sr1": 0x80}, {"sr1": 0x58},
                        {"sr2": 4}, {"sr2": 0x80}, {"sr3": 4},
                        {"sr3": 0x80}, {"sr1": 256},
                        {"registers": {"0x50001010": 0x100}}):
            with self.subTest(changes=changes):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    f"ti84-evo,x-spi-profile={self.profile(**changes)}",
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none"],
                    capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
        with self.machine() as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                                "property": "x-spi-profile", "value": "other.json"})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            result = machine.command("human-monitor-command", {
                "command-line": f"savevm {self.root / 'snapshot'}"})
            self.assertIn("cannot be migrated", result)

    def assemble(self, body, address):
        source = self.root / "guest.S"
        source.write_text(".syntax unified\n.cpu cortex-m33\n.thumb\n"
                          ".global _start\n_start:\n" + body)
        obj = self.root / "guest.o"
        elf = self.root / "guest.elf"
        binary = self.root / "guest.bin"
        for command in (
                ["arm-none-eabi-as", "-mcpu=cortex-m33", "-mthumb", "-o", obj, source],
                ["arm-none-eabi-ld", "-Ttext", hex(address), "-o", elf, obj],
                ["arm-none-eabi-objcopy", "-O", "binary", elf, binary]):
            result = subprocess.run(command, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
        return binary.read_bytes()

    def wait_word(self, machine, address, expected):
        deadline = time.monotonic() + 5
        while True:
            actual = int(machine.io(f"readl {address:#x}"), 0)
            if actual == expected:
                return
            self.assertLess(time.monotonic(), deadline, machine.stderr())
            time.sleep(0.01)

    def test_cpu_pending_irq22_survives_cold_and_warm_nvic_reset(self):
        guest = self.assemble("""
    ldr r0, =0xe000e200
    ldr r1, [r0]
    ldr r0, =0x30003000
    str r1, [r0]
1:  b 1b
""", 0x200)
        self.fixture_patch(0x200, guest)
        profile = self.profile(registers={"0x50001020": 0x1102, "0x50001024": 1})
        with board.Machine(self.flash, spi_profile=profile) as machine:
            for warm in (False, True):
                with self.subTest(warm=warm):
                    machine.io("writel 0x30003000 0")
                    if warm:
                        machine.command("system_reset")
                    machine.command("cont")
                    self.wait_word(machine, 0x30003000, 1 << 22)
                    machine.command("stop")

    def test_cpu_fetches_modified_code_through_both_aliases_without_reset(self):
        # MOVS r0,#3 -> MOVS r0,#1 is a valid one-to-zero NOR transition.
        self.fixture_patch(0x8000, struct.pack("<HH", 0x2003, 0x4770))
        guest = self.assemble("""
    cpsid i
    ldr r4, =0x50001000
    ldr r5, =0x30003000
    ldr r6, =0x8001
    blx r6
    str r0, [r5, #0]
    ldr r6, =0x10008001
    blx r6
    str r0, [r5, #4]
    movs r0, #1
    str r0, [r4, #0x24]
    movs r0, #0
    str r0, [r4]
    str r0, [r4, #8]
    ldr r0, =0x01000000
    str r0, [r4, #4]
    ldr r0, =0x06000002
    str r0, [r4, #12]
    movs r0, #1
    str r0, [r4, #0x24]
    ldr r0, =0x8000
    str r0, [r4]
    ldr r0, =0x01000003
    str r0, [r4, #4]
    movs r0, #1
    str r0, [r4, #8]
    ldr r0, =0x02000002
    str r0, [r4, #12]
    movs r0, #1
    strb r0, [r4, #0x100]
    ldr r6, =0x8001
    blx r6
    str r0, [r5, #8]
    ldr r6, =0x10008001
    blx r6
    str r0, [r5, #12]
    movs r0, #0x55
    str r0, [r5, #16]
1:  b 1b
""", 0x30001000)
        self.fixture_patch(0x200, struct.pack("<HHI", 0x4800, 0x4700, 0x30001001))
        with board.Machine(self.flash, spi_profile=self.profile()) as machine:
            machine.io(f"write 0x30001000 {len(guest)} 0x{guest.hex()}")
            machine.command("cont")
            self.wait_word(machine, 0x30003010, 0x55)
            machine.command("stop")
            self.assertEqual([int(machine.io(f"readl {0x30003000 + i * 4:#x}"), 0)
                              for i in range(4)], [3, 3, 1, 1])

    def test_cpu_erase_program_readback_without_host_mutations(self):
        self.fixture_patch(0x7FFF, b"\x6d" + bytes(4096) + b"\x6e")
        guest = self.assemble("""
    cpsid i
    ldr r4, =0x50001000
    ldr r5, =0x30003000
    bl wren
    bl read_status
    str r0, [r5]
    ldr r0, =0x8007
    ldr r1, =0x01000003
    movs r2, #0
    ldr r3, =0x20000006
    bl submit
    ldr r7, =0x100000
1:  ldr r0, [r4, #0x24]
    cbnz r0, 2f
    subs r7, #1
    bne 1b
    b failed
2:  ldr r6, =0x8000
    ldr r0, [r6]
    str r0, [r5, #4]
    ldr r6, =0x10008000
    ldr r0, [r6]
    str r0, [r5, #8]
    bl read_status
    str r0, [r5, #12]
    bl wren
    ldr r6, =0x55aa0ff0
    bl program
    bl wait_ready
    bl wren
    ldr r6, =0x0ff055aa
    bl program
    bl wait_ready
    ldr r0, =0x8000
    ldr r1, =0x01000003
    movs r2, #4
    ldr r3, =0x03000000
    bl submit
    ldr r0, [r4, #0x100]
    str r0, [r5, #16]
    ldr r6, =0x8000
    ldr r0, [r6]
    str r0, [r5, #20]
    ldr r6, =0x10008000
    ldr r0, [r6]
    str r0, [r5, #24]
    bl read_status
    str r0, [r5, #28]
    movs r0, #0x55
    str r0, [r5, #32]
3:  b 3b
submit:
    movs r12, #1
    str r12, [r4, #0x24]
    str r0, [r4]
    str r1, [r4, #4]
    str r2, [r4, #8]
    str r3, [r4, #12]
    bx lr
wren:
    movs r0, #0
    ldr r1, =0x01000000
    movs r2, #0
    ldr r3, =0x06000002
    b submit
program:
    push {lr}
    ldr r0, =0x8000
    ldr r1, =0x01000003
    movs r2, #4
    ldr r3, =0x02000002
    bl submit
    str r6, [r4, #0x100]
    pop {pc}
read_status:
    push {lr}
    movs r0, #0
    ldr r1, =0x01000000
    movs r2, #1
    ldr r3, =0x05000000
    bl submit
    ldrb r0, [r4, #0x100]
    pop {pc}
wait_ready:
    push {lr}
    ldr r7, =0x100000
4:  bl read_status
    tst r0, #1
    beq 5f
    subs r7, #1
    bne 4b
    b failed
5:  pop {pc}
failed:
    movs r0, #0xde
    str r0, [r5, #32]
6:  b 6b
""", 0x200)
        self.fixture_patch(0x200, guest)
        with board.Machine(self.flash, spi_profile=self.profile(),
                           process_timeout=20) as machine:
            machine.command("cont")
            self.wait_word(machine, 0x30003020, 0x55)
            machine.command("stop")
            words = [int(machine.io(f"readl {address:#x}"), 0)
                     for address in range(0x30003000, 0x30003020, 4)]
            self.assertEqual(words, [2, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                                     0x05A005A0, 0x05A005A0, 0x05A005A0, 0])
            self.assertEqual(machine.io("read 0x7fff 1"), "0x6d")
            self.assertEqual(machine.io("read 0x8004 4092"), "0x" + "ff" * 4092)
            self.assertEqual(machine.io("read 0x9000 1"), "0x6e")
            self.assertNotIn("EVO_NOR_IGNORED_COMMAND", machine.stderr())

    def test_cpu_status_completion_ack_before_rx_drain(self):
        guest = self.assemble("""
    cpsid i
    ldr r4, =0x50001000
    ldr r5, =0x30003000
    movs r0, #0
    str r0, [r4]
    ldr r0, =0x01000000
    str r0, [r4, #4]
    movs r0, #3
    str r0, [r4, #8]
    ldr r0, =0x9f000000
    str r0, [r4, #12]
    ldr r0, =0x1102
    str r0, [r4, #0x20]
1:  ldr r0, [r4, #0x24]
    cmp r0, #0
    beq 1b
    str r0, [r4, #0x24]
    ldr r0, =0x1100
    str r0, [r4, #0x20]
    ldrb r0, [r4, #0x100]
    strb r0, [r5]
    ldrb r0, [r4, #0x100]
    strb r0, [r5, #1]
    ldrb r0, [r4, #0x100]
    strb r0, [r5, #2]
    movs r0, #0x55
    str r0, [r5, #4]
2:  b 2b
""", 0x200)
        self.fixture_patch(0x200, guest)
        with board.Machine(self.flash, spi_profile=self.profile()) as machine:
            machine.command("cont")
            self.wait_word(machine, 0x30003004, 0x55)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003000"), 0), 0x1870EF)
            self.assertEqual(self.read(machine, 0x24), 0)

    def test_cpu_spi_requires_secure_privileged_access(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    control_address=BASE + 0x10, unprivileged_probe=unprivileged)
                self.initial_hash = hashlib.sha256(self.flash.read_bytes()).digest()
                with board.Machine(self.flash, spi_profile=self.profile()) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn("ftspi020-nonsecure-or-unprivileged", machine.stderr())

    def test_cpu_multichunk_rx_tail_and_completion_before_last_chunk_drain(self):
        data = bytes(range(19))
        self.fixture_patch(0x8000, data)
        guest = self.assemble("""
    cpsid i
    ldr r4, =0x50001000
    ldr r5, =0x30003000
    ldr r0, =0x8000
    str r0, [r4]
    ldr r0, =0x01000003
    str r0, [r4, #4]
    movs r0, #19
    str r0, [r4, #8]
    ldr r0, =0x03000000
    str r0, [r4, #12]
    movs r6, #4
1:  ldr r0, [r4, #0x18]
    tst r0, #2
    beq 1b
    ldr r0, [r4, #0x100]
    str r0, [r5], #4
    subs r6, #1
    bne 1b
    ldr r0, [r4, #0x24]
    str r0, [r5, #8]
    str r0, [r4, #0x24]
    movs r6, #3
2:  ldrb r0, [r4, #0x100]
    strb r0, [r5], #1
    subs r6, #1
    bne 2b
    ldr r5, =0x30003020
    movs r0, #0x55
    str r0, [r5]
3:  b 3b
""", 0x200)
        self.fixture_patch(0x200, guest)
        with board.Machine(self.flash, spi_profile=self.profile(chunk=4)) as machine:
            machine.command("cont")
            self.wait_word(machine, 0x30003020, 0x55)
            machine.command("stop")
            self.assertEqual(machine.io("read 0x30003000 19"), "0x" + data.hex())
            self.assertEqual(int(machine.io("readl 0x30003018"), 0), 1)
            self.assertEqual(self.read(machine, 0x24), 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--compile-commands", type=Path,
                        help="compilation DB for actual-source units")
    args, remaining = parser.parse_known_args()
    if args.compile_commands:
        from test_ftcpd210 import transaction_unit
        for name in ("deadline", "protection"):
            source = GUESTS_DIR / f"test_ftspi020_{name}.c"
            transaction_unit(args.compile_commands.resolve(strict=True),
                             source.read_text())
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_ftspi020", *remaining], verbosity=2)
