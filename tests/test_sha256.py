"""Synthetic raw SHA-256 MMIO tests."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from _paths import PYTHON_DIR
import test_machine as board


BASE = 0x50002000
BLOCK_NS = 1000
BUSY = 0x800


def padded_blocks(message):
    padded = message + b"\x80"
    padded += bytes((56 - len(padded)) % 64)
    padded += struct.pack(">Q", len(message) * 8)
    return [padded[start:start + 64] for start in range(0, len(padded), 64)]


class SHA256Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-sha256-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        self.initial_hash = hashlib.sha256(self.flash.read_bytes()).digest()

    def tearDown(self):
        try:
            self.assertEqual(hashlib.sha256(self.flash.read_bytes()).digest(),
                             self.initial_hash)
        finally:
            self.temp.cleanup()

    def machine(self, enabled=True):
        machine = board.Machine(self.flash, accelerator="qtest", sha256=enabled)
        try:
            machine.command("cont")
        except BaseException:
            machine.close()
            raise
        return machine

    def read(self, machine, offset=0):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def stage(self, machine, block):
        self.assertEqual(len(block), 64)
        for index, word in enumerate(struct.unpack(">16I", block)):
            self.write(machine, 0x10 + index * 4, word)

    def submit(self, machine, block, first=True):
        self.stage(machine, block)
        self.write(machine, 0, 0xA if first else 0xE)
        self.assertEqual(self.read(machine), BUSY)

    def complete(self, machine):
        machine.io(f"clock_step {BLOCK_NS}")
        self.assertEqual(self.read(machine), 0)

    def digest(self, machine):
        return b"".join(self.read(machine, 0x60 + index * 4).to_bytes(4, "big")
                        for index in range(8))

    def hash(self, machine, message):
        for index, block in enumerate(padded_blocks(message)):
            self.submit(machine, block, first=index == 0)
            self.complete(machine)
        return self.digest(machine)

    def fails(self, machine, command, reason, offset, size=4, write=False):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        records = [json.loads(line.split(" ", 1)[1])
                   for line in machine.stderr().splitlines()
                   if line.startswith("EVO_UNSUPPORTED ")]
        self.assertEqual(len(records), 1, machine.stderr())
        self.assertIn(reason, records[0]["region"])
        self.assertEqual(records[0]["address"], BASE + offset)
        self.assertEqual(records[0]["size"], size)
        self.assertEqual(records[0]["write"], write)

    def test_empty_abc_and_padding_boundary_multiblock_vectors(self):
        messages = [b"", b"abc"]
        messages += [bytes((i * 73 + 19) & 255 for i in range(length))
                     for length in (55, 56, 63, 64, 65, 1000)]
        with self.machine() as machine:
            for message in messages:
                with self.subTest(length=len(message)):
                    self.assertEqual(self.hash(machine, message),
                                     hashlib.sha256(message).digest())

    def test_all_byte_values_and_zero_blocks_use_real_chaining(self):
        with self.machine() as machine:
            for message in (bytes(range(256)), bytes(64), bytes(128), b"\xff" * 129):
                with self.subTest(length=len(message), first=message[0]):
                    self.assertEqual(self.hash(machine, message),
                                     hashlib.sha256(message).digest())

    def test_first_restarts_after_an_unfinished_or_completed_hash(self):
        with self.machine() as machine:
            self.submit(machine, bytes(range(64)))
            self.complete(machine)
            for message in (b"abc", b"", b"abc"):
                self.assertEqual(self.hash(machine, message),
                                 hashlib.sha256(message).digest())

    def test_digest_words_are_repeatable_and_random_access(self):
        with self.machine() as machine:
            expected = hashlib.sha256(b"abc").digest()
            self.assertEqual(self.hash(machine, b"abc"), expected)
            result = bytearray()
            for index in range(8):
                for shift in (24, 16, 8, 0):
                    result.append((self.read(machine, 0x60 + 4 * index) >> shift) & 255)
            self.assertEqual(bytes(result), expected)
            for index in reversed(range(8)):
                self.assertEqual(self.read(machine, 0x60 + 4 * index),
                                 int.from_bytes(expected[4 * index:4 * index + 4], "big"))
            machine.io(f"clock_step {BLOCK_NS * 10}")
            self.assertEqual(self.digest(machine), expected)

    def test_busy_is_virtual_time_bounded_not_poll_count(self):
        with self.machine() as machine:
            self.assertEqual(self.read(machine), 0)
            self.submit(machine, padded_blocks(b"abc")[0])
            for _ in range(10):
                self.assertEqual(self.read(machine), BUSY)
            machine.io(f"clock_step {BLOCK_NS - 1}")
            self.assertEqual(self.read(machine), BUSY)
            machine.io("clock_step 1")
            self.assertEqual(self.read(machine), 0)
            self.assertEqual(self.digest(machine), hashlib.sha256(b"abc").digest())

    def test_digest_before_first_or_while_busy_stops(self):
        for busy in (False, True):
            with self.subTest(busy=busy), self.machine() as machine:
                if busy:
                    self.submit(machine, padded_blocks(b"abc")[0])
                self.fails(machine, f"readl {BASE + 0x60:#x}",
                           "sha256-digest-not-ready", 0x60)

    def test_staging_new_input_invalidates_previous_digest(self):
        with self.machine() as machine:
            self.hash(machine, b"abc")
            self.write(machine, 0x10, 0)
            self.fails(machine, f"readl {BASE + 0x7c:#x}",
                       "sha256-digest-not-ready", 0x7C)

    def test_continuation_before_first_stops(self):
        with self.machine() as machine:
            self.stage(machine, bytes(64))
            self.fails(machine, f"writel {BASE:#x} 0xe",
                       "sha256-continuation-before-first", 0, write=True)

    def test_every_incomplete_first_block_stops(self):
        for words in range(16):
            with self.subTest(words=words), self.machine() as machine:
                for index in range(words):
                    self.write(machine, 0x10 + 4 * index, 0)
                self.fails(machine, f"writel {BASE:#x} 0xa",
                           "sha256-incomplete-block", 0, write=True)

    def test_continuation_requires_a_fresh_complete_block(self):
        for words in (0, 1, 15):
            with self.subTest(words=words), self.machine() as machine:
                self.submit(machine, bytes(64))
                self.complete(machine)
                for index in range(words):
                    self.write(machine, 0x10 + 4 * index, 0)
                self.fails(machine, f"writel {BASE:#x} 0xe",
                           "sha256-incomplete-block", 0, write=True)

    def test_completed_input_cannot_be_reused_for_first(self):
        with self.machine() as machine:
            self.hash(machine, b"abc")
            self.fails(machine, f"writel {BASE:#x} 0xa",
                       "sha256-incomplete-block", 0, write=True)

    def test_duplicate_skipped_and_overrun_input_words_stop(self):
        for indices in ([1], [0, 0], [0, 2], list(range(16)) + [0]):
            with self.subTest(indices=indices), self.machine() as machine:
                for index in indices[:-1]:
                    self.write(machine, 0x10 + 4 * index, 0)
                offset = 0x10 + 4 * indices[-1]
                self.fails(machine, f"writel {BASE + offset:#x} 0",
                           "sha256-input-order", offset, write=True)

    def test_unknown_commands_and_mode_bits_stop(self):
        for command in (0, 1, 2, 6, 8, 0xB, 0xF, 0x10A, 0x80A, 0xFFFFFFFF):
            with self.subTest(command=command), self.machine() as machine:
                self.stage(machine, bytes(64))
                self.fails(machine, f"writel {BASE:#x} {command:#x}",
                           "sha256-unsupported-command", 0, write=True)

    def test_any_write_while_busy_stops(self):
        for offset, value in ((0, 0xA), (0, 0xE), (0x10, 0), (0x4C, 0),
                              (0x60, 0), (0x80, 0)):
            with self.subTest(offset=offset, value=value), self.machine() as machine:
                self.submit(machine, bytes(64))
                self.fails(machine, f"writel {BASE + offset:#x} {value:#x}",
                           "sha256-write-while-busy", offset, write=True)

    def test_subword_wide_and_unaligned_accesses_stop(self):
        for operation, size in (("b", 1), ("w", 2), ("q", 8), ("l", 4)):
            offsets = (1, 0x11, 0x61) if size == 4 else (0, 0x10, 0x60)
            for offset in offsets:
                for write in (False, True):
                    with self.subTest(size=size, offset=offset, write=write), \
                            self.machine() as machine:
                        command = f"{'write' if write else 'read'}{operation} "
                        command += f"{BASE + offset:#x}" + (" 0" if write else "")
                        self.fails(machine, command,
                                   "sha256-access-width-or-alignment",
                                   offset, size=size, write=write)

    def test_unobserved_register_directions_and_offsets_stop(self):
        for offset in (4, 8, 0xC, 0x10, 0x4C, 0x50, 0x5C, 0x80, 0xFFC):
            with self.subTest(read=offset), self.machine() as machine:
                self.fails(machine, f"readl {BASE + offset:#x}",
                           "sha256-unsupported-register-read", offset)
        for offset in (4, 8, 0xC, 0x50, 0x5C, 0x60, 0x7C, 0x80, 0xFFC):
            with self.subTest(write=offset), self.machine() as machine:
                self.fails(machine, f"writel {BASE + offset:#x} 0",
                           "sha256-unsupported-register-write", offset, write=True)

    def test_reset_pending_cancels_timer_and_invalidates_digest(self):
        with self.machine() as machine:
            self.submit(machine, padded_blocks(b"abc")[0])
            machine.io(f"clock_step {BLOCK_NS // 2}")
            machine.command("system_reset")
            self.assertEqual(self.read(machine), 0)
            machine.io(f"clock_step {BLOCK_NS * 2}")
            self.assertEqual(self.read(machine), 0)
            self.fails(machine, f"readl {BASE + 0x60:#x}",
                       "sha256-digest-not-ready", 0x60)

    def test_reset_pending_replacement_has_its_own_deadline_and_chain(self):
        with self.machine() as machine:
            self.submit(machine, bytes(64))
            machine.io(f"clock_step {BLOCK_NS // 2}")
            machine.command("system_reset")
            self.submit(machine, padded_blocks(b"abc")[0])
            machine.io(f"clock_step {BLOCK_NS // 2}")
            self.assertEqual(self.read(machine), BUSY)
            machine.io(f"clock_step {BLOCK_NS // 2}")
            self.assertEqual(self.read(machine), 0)
            self.assertEqual(self.digest(machine), hashlib.sha256(b"abc").digest())

    def test_reset_completed_chain_rejects_continuation(self):
        with self.machine() as machine:
            self.hash(machine, b"abc")
            machine.command("system_reset")
            self.stage(machine, bytes(64))
            self.fails(machine, f"writel {BASE:#x} 0xe",
                       "sha256-continuation-before-first", 0, write=True)

    def test_reset_clears_partial_input_and_allows_new_first(self):
        with self.machine() as machine:
            for index in range(15):
                self.write(machine, 0x10 + 4 * index, 0xFFFFFFFF)
            machine.command("system_reset")
            self.assertEqual(self.hash(machine, b"abc"), hashlib.sha256(b"abc").digest())
        with self.machine() as machine:
            self.stage(machine, bytes(64))
            machine.command("system_reset")
            self.fails(machine, f"writel {BASE:#x} 0xa",
                       "sha256-incomplete-block", 0, write=True)

    def test_experiment_is_disabled_by_default_and_startup_only(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.machine(enabled) as machine:
                self.assertEqual(machine.command("qom-get", {
                    "path": "/machine", "property": "x-sha256",
                }), enabled)
                with self.assertRaisesRegex(AssertionError, "startup-only"):
                    machine.command("qom-set", {
                        "path": "/machine", "property": "x-sha256", "value": not enabled,
                    })
                if not enabled:
                    self.assertNotIn('"device":"sha256"', machine.stderr())
                    self.fails(machine, f"readl {BASE:#x}", "", 0)
                else:
                    declarations = [json.loads(line.split(" ", 1)[1])
                                    for line in machine.stderr().splitlines()
                                    if line.startswith("EVO_MODEL ")]
                    model = next(item for item in declarations if item["device"] == "sha256")
                    self.assertFalse(model["hardware_verified"])
                    self.assertEqual(model["block_latency_ns"], BLOCK_NS)
                    self.assertEqual(model["timing"], "unverified-fixed-virtual")

    def test_migration_cannot_silently_lose_sha_state(self):
        with self.machine() as machine:
            self.submit(machine, bytes(64))
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            self.assertFalse((self.root / "state.bin").exists())

    def test_observer_records_explicit_sha_opt_in_without_private_values(self):
        destination = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(destination), "--experimental-sha256",
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((destination / "result.json").read_text())
        self.assertTrue(report["experimental_sha256"])
        self.assertTrue(report["flash_unchanged"])
        self.assertEqual(report["outcome"], "unsupported_hardware")
        models = report["experimental_device_models"]
        self.assertEqual([item["device"] for item in models], ["sha256"])
        self.assertFalse(models[0]["hardware_verified"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_sha256", *remaining], verbosity=2)
