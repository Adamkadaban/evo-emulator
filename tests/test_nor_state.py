# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic native BlockBackend persistence tests."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import time
import unittest
from unittest import mock

from _paths import GUESTS_DIR, PYTHON_DIR
import nor_state as state
import test_machine as board
from test_ftspi020 import BASE, FlashControllerFixture

QEMU_IMG = None


class PersistentNORTests(FlashControllerFixture):
    def setUp(self):
        super().setUp()
        self.sfdp, _ = self.sfdp_fixture()
        self.spi = self.profile(security=True, sfdp=self.sfdp)
        self.security = self.root / "explicit-erased-test-security.bin"
        self.seeds = {path: state.digest(path) for path in (self.security, self.sfdp)}
        self.state = self.root / "private,state.img"
        state.create_state(self.flash, self.spi, self.state)

    def tearDown(self):
        for path, before in self.seeds.items():
            self.assertEqual(state.digest(path), before)
        super().tearDown()

    def machine(self, **options):
        return board.Machine(self.flash, spi_profile=self.spi, nor_state=self.state,
                             accelerator=options.pop("accelerator", "qtest"), **options)

    def startup_failure(self, reason, options=None, profile=None, backing=None,
                        loaded=False, flash=None):
        command = [
            str(board.BINARY), "-machine",
            "ti84-evo,x-spi-profile=" + str(profile or self.spi).replace(",", ",,")
            + ",x-nor-state=evo-nor-state", "-bios", str(flash or self.flash),
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-S", *(options if options is not None else
                    state.block_arguments(backing or self.state)),
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(reason, result.stderr)
        if loaded:
            record = state.loaded_state(result.stderr)
            self.assertNotEqual(record["seed_main_sha256"], record["effective_main_sha256"])
        else:
            self.assertNotIn("EVO_NOR_STATE ", result.stderr)

    def set_status(self, machine, opcode, value):
        self.submit(machine, 6)
        self.submit(machine, opcode, count=1)
        self.transmit(machine, bytes([value]))
        self.wait_ready(machine)

    def erase(self, machine, opcode, address=0):
        self.submit(machine, 6)
        self.submit(machine, opcode, address)
        self.assertEqual(self.read(machine, 0x24), 0)
        self.wait_ready(machine, 10_000_000)
        self.assertEqual(self.read(machine, 0x24), 1)

    def debug_options(self, iotype="write", error=5, delay=0):
        return ["-blockdev", json.dumps({
            "driver": "raw", "node-name": "evo-nor-state",
            "file": {"driver": "blkdebug",
                     "image": {"driver": "file", "filename": str(self.state)},
                     "inject-error": [{"event": "none", "iotype": iotype,
                                       "errno": error, "once": True,
                                       "delay-ns": delay}]},
        })]

    def test_exclusive_private_creation_and_inputs_unchanged(self):
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)
        self.assertEqual(self.state.stat().st_size, state.STATE_SIZE)
        before = state.digest(self.state)
        for target in (self.state, self.flash, self.security, self.sfdp):
            with self.subTest(target=target), self.assertRaises(FileExistsError):
                state.create_state(self.flash, self.spi, target)
        link = self.root / "link"
        link.symlink_to(self.flash)
        with self.assertRaises(FileExistsError):
            state.create_state(self.flash, self.spi, link)
        self.assertEqual(state.digest(self.state), before)

    def test_creation_flush_error_removes_only_the_new_partial_output(self):
        output = self.root / "failed-creation.img"
        with mock.patch.object(state.os, "fsync", side_effect=OSError("synthetic fsync error")):
            with self.assertRaisesRegex(OSError, "synthetic fsync error"):
                state.create_state(self.flash, self.spi, output)
        self.assertFalse(output.exists())
        mode = os.umask(0o777)
        try:
            state.create_state(self.flash, self.spi, output)
        finally:
            os.umask(mode)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_reset_of_incomplete_program_never_writes_backing(self):
        before = state.digest(self.state)
        with self.machine() as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 32)
            self.transmit(machine, b"\x12" * 16)
            self.assertEqual(self.read(machine, 0x24), 0)
            machine.command("system_reset")
            self.assertEqual(self.status(machine), 2)
            self.assertEqual(machine.io("read 0x8000 32"), "0x" + "ff" * 32)
        self.assertEqual(state.digest(self.state), before)
        with self.machine() as machine:
            self.assertEqual(self.status(machine), 0)

    def test_cross_process_main_page_program_and_all_erase_sizes(self):
        for opcode, address, length in ((0x20, 0x8000, 4096),
                                        (0x52, 0x10000, 32768),
                                        (0xD8, 0x20000, 65536)):
            with self.subTest(opcode=opcode):
                with self.machine() as machine:
                    self.program(machine, address + 255, b"\x12\x34")
                    self.assertEqual(machine.io(f"read {address:#x} 1"), "0x34")
                    self.assertEqual(machine.io(f"read {address + 255:#x} 1"), "0x12")
                with self.machine() as machine:
                    self.assertEqual(machine.io(f"read {address:#x} 1"), "0x34")
                    self.assertEqual(machine.io(f"read {0x10000000 + address + 255:#x} 1"),
                                     "0x12")
                    self.erase(machine, opcode, address + 13)
                with self.machine() as machine:
                    self.submit(machine, 3, address, length)
                    self.assertEqual(self.receive(machine, length), b"\xff" * length)

    def test_exact_saved_mutations_and_cold_provenance_keep_seed_bindings(self):
        original = self.state.read_bytes()
        expected = bytearray(original)
        initial = state.state_info(self.state)
        with self.machine() as machine:
            loaded = state.loaded_state(machine.stderr())
            self.assertEqual(loaded["initial_state_sha256"],
                             initial["state_image_sha256"])
            self.assertEqual(loaded["seed_main_sha256"],
                             loaded["effective_main_sha256"])
            self.assertEqual(loaded["seed_security_sha256"],
                             loaded["effective_security_sha256"])
            self.program(machine, 0xFFFFFF, b"\x12\x34")
            self.wait_ready(machine)
            expected[0xFFFFFF] = 0x12
            expected[0xFFFF00] = 0x34
            self.program(machine, 0x20FE, b"\x56\x78", 0x42)
            self.wait_ready(machine)
            security = state.MAIN_SIZE + state.SECURITY_OFFSET + 256 + 254
            expected[security:security + 2] = b"\x56\x78"
            self.set_status(machine, 0x31, 0x12)
            expected[state.MAIN_SIZE + state.STATUS_OFFSET + 1] = 0x12
        self.assertEqual(state.digest(self.state),
                         hashlib.sha256(expected).hexdigest())
        final = state.state_info(self.state)
        for name in ("seed_main_sha256", "seed_security_sha256",
                     "seed_sfdp_sha256"):
            self.assertEqual(final[name], initial[name])
        self.assertNotEqual(final["effective_main_sha256"],
                            final["seed_main_sha256"])
        self.assertNotEqual(final["effective_security_sha256"],
                            final["seed_security_sha256"])
        self.assertNotEqual(final["state_image_sha256"],
                            initial["state_image_sha256"])
        with self.machine() as machine:
            loaded = state.loaded_state(machine.stderr())
            self.assertEqual(loaded["storage"], "block-fua")
            self.assertEqual(loaded["cold_policy"], "power-cycle-before-BL2")
            self.assertEqual(loaded["initial_status"], [0, 0x12, 0])
            self.assertEqual(loaded["initial_state_sha256"],
                             final["state_image_sha256"])
            for name in ("seed_main_sha256", "seed_security_sha256",
                         "effective_main_sha256", "effective_security_sha256"):
                self.assertEqual(loaded[name], final[name])
            self.assert_array_views(machine, 0xFFFF00,
                                    b"\x34" + b"\xff" * 254 + b"\x12")
            for bank in (1, 2, 3):
                self.submit(machine, 0x48, bank << 12, 256)
                self.assertEqual(self.receive(machine, 256),
                                 b"\xff" * 254 + b"\x56\x78" if bank == 2 else
                                 b"\xff" * 256)
        self.assertEqual(state.digest(self.state), final["state_image_sha256"])

    def test_acknowledged_data_survives_sigkill_without_cleanup(self):
        with self.machine() as machine:
            self.program(machine, 0x9000, b"\x12\x34")
            self.assertEqual(self.status(machine), 3)
            children = Path(f"/proc/{machine.process.pid}/task/"
                            f"{machine.process.pid}/children").read_text().split()
            self.assertEqual(len(children), 1, children)
            os.kill(int(children[0]), signal.SIGKILL)
            machine.process.wait(timeout=5)
        with self.machine() as machine:
            self.assertEqual(machine.io("read 0x9000 2"), "0x1234")
            self.assertEqual(self.status(machine), 0)

    def test_all_security_banks_program_erase_and_nv_status_survive(self):
        with self.machine() as machine:
            for bank in (1, 2, 3):
                self.program(machine, bank << 12, bytes([bank, 0x34]), 0x42)
                self.wait_ready(machine)
            self.set_status(machine, 1, 0x24)
            self.set_status(machine, 0x31, 2)
            self.set_status(machine, 0x11, 0x60)
        with self.machine() as machine:
            self.assertEqual([self.status(machine, op) for op in (5, 0x35, 0x15)],
                             [0x24, 2, 0x60])
            self.submit(machine, 0x6B, 0x8000, 1)
            self.assertEqual(self.receive(machine, 1), b"\xff")
            for bank in (1, 2, 3):
                self.submit(machine, 0x48, bank << 12, 2)
                self.assertEqual(self.receive(machine, 2), bytes([bank, 0x34]))
                self.erase(machine, 0x44, bank << 12)
        with self.machine() as machine:
            for bank in (1, 2, 3):
                self.submit(machine, 0x48, bank << 12, 256)
                self.assertEqual(self.receive(machine, 256), b"\xff" * 256)

    def test_disabled_writes_preserve_protected_storage(self):
        with self.machine() as machine:
            self.program(machine, 0x8000, b"\x12" * 8)
            self.wait_ready(machine)
            self.program(machine, 0x1000, b"\x34" * 8, 0x42)
            self.wait_ready(machine)
            self.set_status(machine, 1, 0x24)
            self.set_status(machine, 0x11, 0x60)
            self.set_status(machine, 0x31, 0x0B)
            before = state.digest(self.state)
            writes = [(1, 0, b"\xff"), (0x31, 0, b"\x00"),
                      (0x11, 0, b"\xff"), (2, 0x8000, b"\x00" * 8),
                      (0x32, 0x8000, b"\x00" * 8),
                      (0x42, 0x1000, b"\x00" * 8)]
            writes += [(op, 0x8000, b"") for op in (0x20, 0x52, 0xD8)]
            writes += [(0x44, 0x1000, b""), (0xC7, 0, b""),
                       (0x60, 0, b"")]
            for opcode, address, data in writes:
                with self.subTest(opcode=opcode):
                    self.submit(machine, opcode, address, len(data))
                    if data:
                        self.transmit(machine, data)
                    self.assertEqual(self.read(machine, 0x24), 1)
                    self.assertEqual(
                        [self.status(machine, op) for op in (5, 0x35, 0x15)],
                        [0x24, 0x0B, 0x60])
                    self.assertEqual(state.digest(self.state), before)
            self.assertEqual(machine.io("read 0x8000 8"),
                             "0x" + "12" * 8)
            self.submit(machine, 0x48, 0x1000, 8)
            self.assertEqual(self.receive(machine, 8), b"\x34" * 8)
            self.submit(machine, 6)
            self.failure_submit(machine, 2, "array-protected",
                                0x8000, 1, 2, 0x01000003)
        self.assertEqual(state.digest(self.state), before)

    def test_power_cycle_clears_wel_wip_srl_but_mcu_reset_preserves_them(self):
        with self.machine() as machine:
            self.set_status(machine, 0x31, 3)
            self.submit(machine, 6)
            machine.command("system_reset")
            self.assertEqual(self.status(machine), 2)
            self.assertEqual(self.status(machine, 0x35), 3)
            self.program(machine, 0x8000, b"\x12")
            machine.command("system_reset")
            self.assertEqual(self.status(machine), 3)
            self.assertEqual(self.status(machine, 0x35), 3)
            self.wait_ready(machine)
            self.assertEqual(self.status(machine), 0)
            self.submit(machine, 6)
        with self.machine() as machine:
            self.assertEqual(self.status(machine), 0)
            self.assertEqual(self.status(machine, 0x35), 2)
            self.set_status(machine, 0x31, 0)
            self.assertEqual(self.status(machine, 0x35), 0)

    def test_profile_volatile_handoff_bits_are_not_replayed_in_state_mode(self):
        document = json.loads(self.spi.read_text())
        document["nor"]["sr1"] = 2
        document["nor"]["sr2"] = 1
        self.spi.write_text(json.dumps(document))
        with self.machine() as machine:
            self.assertEqual(self.status(machine), 0)
            self.assertEqual(self.status(machine, 0x35), 0)
        with board.Machine(self.flash, accelerator="qtest", spi_profile=self.spi) as machine:
            self.assertEqual(self.status(machine), 2)
            self.assertEqual(self.status(machine, 0x35), 1)

    def test_otp_locks_and_protection_reject_writes_without_backing_mutation(self):
        with self.machine() as machine:
            self.set_status(machine, 1, 0x24)
            self.set_status(machine, 0x31, 0x3A)
        before = state.digest(self.state)
        for bank in (1, 2, 3):
            for opcode in (0x42, 0x44):
                with self.machine() as machine:
                    self.submit(machine, 6)
                    self.failure_submit(machine, opcode, "OTP-locked",
                                        bank << 12, int(opcode == 0x42), 2, 0x01000003)
        with self.machine() as machine:
            self.submit(machine, 6)
            self.failure_submit(machine, 2, "array-protected",
                                0x100, 1, 2, 0x01000003)
        with self.machine() as machine:
            self.submit(machine, 6)
            self.failure_submit(machine, 0x20, "array-protected",
                                0, 0, 2, 0x01000003)
        with self.machine() as machine:
            self.submit(machine, 6)
            self.submit(machine, 0x31, count=1)
            self.fails(machine, f"writeb {BASE + 0x100:#x} 2", "OTP-lock-clear")
        self.assertEqual(state.digest(self.state), before)

    def test_effective_saved_bl2_header_and_vectors_select_cpu_handoff(self):
        header = bytearray(self.flash.read_bytes()[:0x200])
        struct.pack_into("<H", header, 8, 0x180)
        struct.pack_into("<II", header, 0x180, 0x30004800, 0x281)
        with self.machine() as machine:
            self.erase(machine, 0x20, 0)
            for offset in (0, 0x100):
                self.program(machine, offset, header[offset:offset + 256])
                self.wait_ready(machine)
            self.program(machine, 0x280, b"\xfe\xe7")
        with self.machine(accelerator="tcg") as machine:
            registers = machine.command("human-monitor-command",
                                        {"command-line": "info registers"})
            self.assertIn("R13=30004800", registers)
            self.assertIn("R15=00000280", registers)
            self.assertEqual(machine.command("qom-get", {
                "path": "/machine/armv7m", "property": "init-svtor"}), 0x180)
            loaded = state.loaded_state(machine.stderr())
            self.assertNotEqual(loaded["seed_main_sha256"], loaded["effective_main_sha256"])
            self.assertEqual(loaded["initial_state_sha256"], state.digest(self.state))
            machine.command("cont")
            machine.command("stop")
            self.assertNotIn("EVO_UNSUPPORTED", machine.stderr())

    def test_saved_invalid_boot_header_has_no_seed_fallback(self):
        with self.machine() as machine:
            self.erase(machine, 0x20, 0)
        self.startup_failure("MCUboot header", loaded=True)

    def test_exact_size_magic_version_reserved_and_seed_binding_rejection(self):
        valid = self.state.read_bytes()
        variants = [
            valid[:-1], valid[:-15], valid[:-511], valid[:-512],
            valid + b"\0", valid[:state.MAIN_SIZE],
        ]
        for offset in (0, 8, 12, 16, 20, 24, 28, 32, 64, 96, 128, 131, 2000):
            altered = bytearray(valid)
            altered[state.MAIN_SIZE + offset] ^= 0x80
            variants.append(altered)
        for status in (b"\x02\0\0", b"\0\x01\0", b"\0\x80\0", b"\x58\0\0"):
            altered = bytearray(valid)
            altered[state.MAIN_SIZE + state.STATUS_OFFSET:
                    state.MAIN_SIZE + state.STATUS_OFFSET + 3] = status
            variants.append(altered)
        for index, image in enumerate(variants):
            with self.subTest(index=index):
                self.state.write_bytes(image)
                with self.assertRaises(ValueError):
                    state.state_info(self.state, valid[state.MAIN_SIZE:
                                                       state.MAIN_SIZE + 512])
                self.startup_failure("NOR state")
        self.state.write_bytes(valid)
        for key, value in (("part", "winbond-ef4018"), ("sr1", 4), ("sr2", 2)):
            document = json.loads(self.spi.read_text())
            document["nor"][key] = value
            alternate = self.root / "other.json"
            alternate.write_text(json.dumps(document))
            self.startup_failure("binding mismatch", profile=alternate)
        self.startup_failure("Could not open", backing=self.root / "missing.img")

    def test_changed_seed_bytes_are_rejected_without_modifying_inputs(self):
        for key, source in (("main", self.flash), ("security-file", self.security),
                            ("sfdp-file", self.sfdp)):
            alternate = self.root / f"alternate-{key}.bin"
            contents = bytearray(source.read_bytes())
            contents[-1] ^= 1
            alternate.write_bytes(contents)
            document = json.loads(self.spi.read_text())
            if key != "main":
                document["nor"][key] = str(alternate)
            profile = self.root / "alternate.json"
            profile.write_text(json.dumps(document))
            with self.subTest(key=key):
                self.startup_failure("binding mismatch", profile=profile,
                                     flash=alternate if key == "main" else None)

    def test_chip_erase_persists_main_only_without_destroying_side_arrays(self):
        with self.machine() as machine:
            self.program(machine, 0x1000, b"\x34", 0x42)
            self.wait_ready(machine)
            self.set_status(machine, 0x31, 0x0A)
            self.erase(machine, 0xC7)
        image = self.state.read_bytes()
        self.assertEqual(image[:state.MAIN_SIZE], b"\xff" * state.MAIN_SIZE)
        info = state.state_info(self.state)
        self.assertEqual(info["nv_status"], [0, 0x0A, 0])
        self.assertEqual(image[state.MAIN_SIZE + state.SECURITY_OFFSET], 0x34)
        self.startup_failure("MCUboot header", loaded=True)

    def test_missing_security_is_not_fabricated_or_recovered_from_state(self):
        document = json.loads(self.spi.read_text())
        del document["nor"]["security-file"]
        self.spi.write_text(json.dumps(document))
        self.startup_failure("all three security seed banks")
        with self.assertRaisesRegex(ValueError, "model/status/security"):
            state.create_state(self.flash, self.spi, self.root / "not-created.img")
        self.assertFalse((self.root / "not-created.img").exists())

    def test_read_only_backend_fails_at_startup(self):
        options = state.block_arguments(self.state)
        options[1] += ",readonly=on"
        before = state.digest(self.state)
        self.startup_failure("writable private backend", options)
        self.assertEqual(state.digest(self.state), before)

    def test_native_exclusive_writer_lock_and_live_drive_replacement_rejection(self):
        with self.machine() as machine:
            self.startup_failure("lock")
            with self.assertRaisesRegex(AssertionError, "after.*realized"):
                machine.command("qom-set", {"path": "/machine/spi",
                                "property": "drive", "value": "evo-nor-state"})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'migration'}"})
        with self.machine() as machine:
            self.assertEqual(self.status(machine), 0)

    def test_unsafe_no_flush_backend_is_rejected(self):
        options = state.block_arguments(self.state)
        options[1] = options[1].replace("cache=writeback", "cache=unsafe")
        self.startup_failure("requires flushes", options)

    def test_native_read_error_is_not_hidden_by_seed_fallback(self):
        self.startup_failure("could not read NOR state", self.debug_options("read"))

    def test_native_write_error_has_no_ack_or_saved_array_mutation(self):
        before = state.digest(self.state)
        for opcode, address, data in ((2, 0x8000, b"\x12"),
                                      (0x42, 0x1000, b"\x12"),
                                      (0x31, 0, b"\x02")):
            with self.subTest(opcode=opcode), \
                    self.machine(block_options=self.debug_options()) as machine:
                self.submit(machine, 6)
                self.submit(machine, opcode, address, len(data))
                self.fails(machine, f"writeb {BASE + 0x100:#x} {data[0]}",
                           "EVO_NOR_IO_ERROR")
                self.assertIn("no SPI acknowledgment", machine.stderr())
            self.assertEqual(state.digest(self.state), before)

    def test_native_fua_flush_error_is_fatal_before_spi_ack(self):
        if QEMU_IMG is None:
            self.skipTest("Pass --qemu-img for qcow2 metadata flush fault coverage")
        qcow = self.root / "flush-error.qcow2"
        subprocess.run([QEMU_IMG, "convert", "-f", "raw", "-O", "qcow2",
                        self.state, qcow], check=True, capture_output=True, timeout=15)
        options = json.loads(self.debug_options("flush")[1])
        options["driver"] = "qcow2"
        options["file"]["image"]["filename"] = str(qcow)
        with self.machine(block_options=["-blockdev", json.dumps(options)]) as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 1)
            self.fails(machine, f"writeb {BASE + 0x100:#x} 0x12", "EVO_NOR_IO_ERROR")
            self.assertIn("no SPI acknowledgment", machine.stderr())

    def test_reset_requested_during_native_io_never_leaves_a_stale_ack(self):
        with self.machine(block_options=self.debug_options(error=0, delay=500_000_000)) as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 1)
            machine.qtest.write(f"writeb {BASE + 0x100:#x} 0x12\n".encode())
            self.assertFalse(select.select([machine.qtest_socket], [], [], 0.1)[0])
            machine.command("system_reset")
            self.assertEqual(machine.qtest_reader.readline(), b"OK\n")
            machine.command("query-status")
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine)
            self.assertEqual(self.read(machine, 0x24), 0)
            self.assertEqual(machine.io("read 0x8000 1"), "0x12")

    def test_delayed_native_write_does_not_ack_before_durable_completion(self):
        with self.machine(block_options=self.debug_options(error=0, delay=500_000_000)) as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 1)
            started = time.monotonic()
            machine.qtest.write(f"writeb {BASE + 0x100:#x} 0x12\n".encode())
            self.assertFalse(select.select(
                [machine.qtest_socket], [], [], 0.1)[0], "SPI write returned before FUA")
            self.assertEqual(machine.qtest_reader.readline(), b"OK\n")
            self.assertGreater(time.monotonic() - started, 0.4)
            self.assertEqual(self.read(machine, 0x24), 1)
            self.assertEqual(self.status(machine), 3)
            machine.command("system_reset")
            self.assertEqual(self.read(machine, 0x24), 0)
            self.wait_ready(machine)
            self.assertEqual(self.read(machine, 0x24), 0)
        with self.machine() as machine:
            self.assertEqual(machine.io("read 0x8000 1"), "0x12")

    def test_native_unrealize_drains_and_quiesces_delayed_write(self):
        with self.machine(block_options=self.debug_options(error=0, delay=500_000_000)) as machine:
            self.submit(machine, 6)
            self.submit(machine, 2, 0x8000, 1)
            machine.qtest.write(f"writeb {BASE + 0x100:#x} 0x12\n".encode())
            self.assertFalse(select.select([machine.qtest_socket], [], [], 0.1)[0])
            machine.command("qom-set", {"path": "/machine/spi",
                            "property": "realized", "value": False})
            self.assertEqual(machine.qtest_reader.readline(), b"OK\n")
            self.assertIsNone(machine.process.poll(), machine.stderr())
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine/spi",
                                "property": "realized", "value": True})
        with self.machine() as machine:
            self.assertEqual(machine.io("read 0x8000 1"), "0x12")

    def test_metadata_trailer_is_not_xip_addressable(self):
        for address in (state.MAIN_SIZE, 0x10000000 + state.MAIN_SIZE):
            with self.machine() as machine:
                self.fails(machine, f"readl {address:#x}", "unmapped")

    def test_native_qcow2_backend_uses_same_logical_state_and_fua(self):
        if QEMU_IMG is None:
            self.skipTest("Pass --qemu-img for native qcow2 coverage")
        qcow = self.root / "private.qcow2"
        subprocess.run([QEMU_IMG, "convert", "-f", "raw", "-O", "qcow2",
                        self.state, qcow], check=True, capture_output=True, timeout=15)
        qcow.chmod(0o600)
        options = ["-drive", f"if=none,id=evo-nor-state,format=qcow2,file={qcow}"]
        for first in (True, False):
            with self.machine(block_options=options) as machine:
                if first:
                    self.program(machine, 0x8000, b"\x12")
                    self.wait_ready(machine)
                    self.program(machine, 0x1000, b"\x34", 0x42)
                    self.wait_ready(machine)
                    self.set_status(machine, 0x31, 0x0A)
                else:
                    self.assertEqual(machine.io("read 0x8000 1"), "0x12")
                    self.submit(machine, 0x48, 0x1000, 1)
                    self.assertEqual(self.receive(machine, 1), b"\x34")
                    self.assertEqual(self.status(machine, 0x35), 0x0A)
        raw = self.root / "roundtrip.img"
        subprocess.run([QEMU_IMG, "convert", "-f", "qcow2", "-O", "raw", qcow, raw],
                       check=True, capture_output=True, timeout=15)
        info = state.state_info(raw)
        self.assertEqual(info["nv_status"], [0, 0x0A, 0])
        self.assertNotEqual(info["effective_main_sha256"], info["seed_main_sha256"])

    def test_launcher_and_observer_report_working_not_seed_provenance(self):
        with self.machine() as machine:
            self.program(machine, 0x8000, b"\x12")
            self.wait_ready(machine)
            self.program(machine, 0x1000, b"\x34", 0x42)
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--spi-profile", str(self.spi), "--nor-state", str(self.state),
            "--output", str(output), "--seconds", "1",
        ], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        loaded = report["loaded_nor_state"]
        self.assertTrue(report["flash_unchanged"])
        self.assertTrue(report["loaded_state_matches_initial"])
        self.assertNotEqual(loaded["seed_main_sha256"], loaded["effective_main_sha256"])
        self.assertNotEqual(loaded["seed_security_sha256"], loaded["effective_security_sha256"])
        self.assertEqual(report["initial_nor_state"], report["final_nor_state"])
        self.assertEqual(loaded["initial_state_sha256"],
                         report["initial_nor_state"]["state_image_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--compile-commands", type=Path)
    parser.add_argument("--qemu-img", type=Path)
    args, rest = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    if args.qemu_img:
        QEMU_IMG = args.qemu_img.resolve(strict=True)
    if args.compile_commands:
        from test_ftcpd210 import transaction_unit
        for name in ("deadline", "reentry"):
            transaction_unit(args.compile_commands.resolve(strict=True),
                             (GUESTS_DIR / f"test_ftspi020_{name}.c").read_text())
    unittest.main(argv=[__file__, *rest])
