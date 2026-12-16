"""Bounded virtual-entropy tests."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

from _paths import PYTHON_DIR
import test_machine as board


BASE = 0x5010A000
BATCH_NS = 10000
FIXTURE_MAX = 24 * 65536
COUNTS = (200, 200, 300, 100)


def repetition_healthcheck(data):
    """Synthetic equivalent of the signed 81-identical-bit rejection rule."""
    previous = None
    run = 0
    for byte in data:
        for shift in range(8):
            bit = (byte >> shift) & 1
            run = run + 1 if bit == previous else 1
            previous = bit
            if run >= 81:
                return 0x00F10C36
    return 0


class TRNGTests(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd() / (".trng-test-" + uuid.uuid4().hex[:10])
        self.root.mkdir()
        self.previous_tempdir = tempfile.tempdir
        tempfile.tempdir = str(self.root)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        self.flash_hash = hashlib.sha256(self.flash.read_bytes()).digest()
        self.profile = self.root / "profile.json"
        self.profile.write_text(json.dumps({"kind": "virtual-entropy",
                                            "source": "host-csprng"}))

    def tearDown(self):
        try:
            self.assertEqual(hashlib.sha256(self.flash.read_bytes()).digest(),
                             self.flash_hash)
        finally:
            tempfile.tempdir = self.previous_tempdir
            shutil.rmtree(self.root)

    def fixture(self, data, fault=None):
        path = self.root / "entropy.bin"
        path.write_bytes(data)
        document = {"kind": "virtual-entropy", "source": "fixture",
                    "fixture-file": str(path)}
        if fault:
            document["fault"] = fault
        self.profile.write_text(json.dumps(document))
        return path

    def machine(self, enabled=True):
        machine = board.Machine(self.flash, accelerator="qtest",
                                trng_profile=self.profile if enabled else None)
        try:
            machine.command("cont")
        except BaseException:
            machine.close()
            raise
        return machine

    def read(self, machine, offset=0x104):
        return int(machine.io(f"readl {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value):
        machine.io(f"writel {BASE + offset:#x} {value:#x}")

    def stop(self, machine):
        self.write(machine, 0x12C, 0)
        self.write(machine, 0x108, 0xFFFFFFFF)

    def start(self, machine, selector=0):
        self.write(machine, 0x130, COUNTS[selector])
        self.assertEqual(self.read(machine, 0x130), COUNTS[selector])
        self.write(machine, 0x12C, 0)
        self.write(machine, 0x10C, selector)
        self.write(machine, 0x138, 10)
        self.assertEqual(self.read(machine, 0x138), 10)
        self.write(machine, 0x100, 0xFFFFFFC5)
        self.write(machine, 0x108, 0xFFFFFFFF)
        self.write(machine, 0x12C, 1)
        self.assertEqual(self.read(machine), 0)

    def complete(self, machine, status=1):
        machine.io(f"clock_step {BATCH_NS}")
        self.assertEqual(self.read(machine), status)

    def data(self, machine):
        return struct.pack("<6I", *(self.read(machine, 0x114 + i * 4)
                                    for i in range(6)))

    def fails(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def reject_profile(self, document):
        self.profile.write_text(json.dumps(document))
        result = subprocess.run([
            str(board.BINARY), "-machine", f"ti84-evo,x-trng-profile={self.profile}",
            "-bios", str(self.flash), "-display", "none", "-serial", "none",
            "-monitor", "none",
        ], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"TRNG", result.stderr)

    def test_host_batches_counts_readiness_stability_and_quiet_irq(self):
        with self.machine() as machine:
            for selector in range(4):
                self.start(machine, selector)
                for _ in range(10):
                    self.assertEqual(self.read(machine), 0)
                machine.io(f"clock_step {BATCH_NS - 1}")
                self.assertEqual(self.read(machine), 0)
                machine.io("clock_step 1")
                self.assertEqual(self.read(machine), 1)
                sample = self.data(machine)
                self.assertEqual(len(sample), 24)
                self.assertTrue(self.data(machine) == sample,
                                "completed host batch changed on repeated read")
                for index in reversed(range(6)):
                    self.assertTrue(
                        self.read(machine, 0x114 + 4 * index) ==
                        struct.unpack_from("<I", sample, 4 * index)[0],
                        "completed host word changed on reordered read")
                machine.io(f"clock_step {100 * BATCH_NS}")
                self.assertTrue(self.data(machine) == sample,
                                "completed host batch changed without restart")
                self.stop(machine)
            models = [json.loads(line.split(" ", 1)[1])
                      for line in machine.stderr().splitlines()
                      if line.startswith("EVO_MODEL ")]
            model = next(item for item in models if item["device"] == "trng")
            self.assertEqual(model["provider"], "qcrypto_random_bytes")
            self.assertEqual(model["irq_policy"], "quiet-unwired")
            self.assertFalse(model["irq_wired"])
            self.assertFalse(model["physical_entropy_capture"])
            self.assertIn('"completed_batches":4', machine.stderr())

    def test_repeated_provider_failure_logging_is_bounded(self):
        self.profile.write_text(json.dumps({
            "kind": "virtual-entropy", "source": "host-csprng",
            "fault": "provider-failure",
        }))
        with self.machine() as machine:
            for _ in range(33):
                self.start(machine)
                self.complete(machine, status=2)
                self.stop(machine)
            events = [json.loads(line.split(" ", 1)[1])
                      for line in machine.stderr().splitlines()
                      if line.startswith("EVO_ENTROPY ")]
            self.assertEqual([event["provider_failures"] for event in events],
                             [1, 2, 4, 8, 16, 32])
            self.assertTrue(all(event["failure"] == "injected-provider-failure"
                                for event in events))

    def test_fixture_exact_bytes_snapshot_and_eof_without_fallback(self):
        first, second = bytes(range(24)), bytes(range(24, 48))
        fixture = self.fixture(first + second)
        with self.machine() as machine:
            fixture.write_bytes(bytes(48))
            for expected in (first, second):
                self.start(machine)
                self.complete(machine)
                self.assertEqual(self.data(machine), expected)
                self.stop(machine)
            self.start(machine)
            self.complete(machine, 2)
            self.assertIn('"failure":"fixture-eof"', machine.stderr())
            self.fails(machine, f"readl {BASE + 0x114:#x}", "trng-data-not-ready")

    def test_full_32bit_count_readback_and_unsupported_count_start(self):
        with self.machine() as machine:
            for value in (0, 200, 300, 100, 0x12345678, 0xFFFFFFFF):
                self.write(machine, 0x130, value)
                self.assertEqual(self.read(machine, 0x130), value)
            self.start(machine)
            self.stop(machine)
            self.write(machine, 0x130, 0x100000C8)
            self.assertEqual(self.read(machine, 0x130), 0x100000C8)
            self.fails(machine, f"writel {BASE + 0x12c:#x} 1",
                       "trng-start-without-supported-configuration")

    def test_off_clear_reset_cancel_without_consuming_or_late_completion(self):
        for action in ("off", "clear", "reset"):
            with self.subTest(action=action):
                self.fixture(bytes(range(24)))
                with self.machine() as machine:
                    self.start(machine)
                    machine.io(f"clock_step {BATCH_NS // 2}")
                    if action == "reset":
                        machine.command("system_reset")
                    else:
                        self.write(machine, 0x12C if action == "off" else 0x108,
                                   0 if action == "off" else 0xFFFFFFFF)
                    machine.io(f"clock_step {100 * BATCH_NS}")
                    self.assertEqual(self.read(machine), 0)
                    self.stop(machine)
                    self.start(machine)
                    self.complete(machine)
                    self.assertEqual(self.data(machine), bytes(range(24)))

    def test_completed_reset_never_rewinds_fixture(self):
        self.fixture(bytes(24))
        with self.machine() as machine:
            self.start(machine)
            self.complete(machine)
            machine.command("system_reset")
            self.assertEqual(self.read(machine, 0x130), 0)
            self.assertEqual(self.read(machine, 0x138), 0)
            self.start(machine)
            self.complete(machine, 2)

    def test_reads_before_ready_and_after_retirement_fail(self):
        for state in ("reset", "pending", "retired"):
            with self.subTest(state=state), self.machine() as machine:
                if state != "reset":
                    self.start(machine)
                if state == "retired":
                    self.complete(machine)
                    self.stop(machine)
                self.fails(machine, f"readl {BASE + 0x128:#x}",
                           "trng-data-not-ready")

    def test_unknown_registers_directions_widths_and_control_values(self):
        commands = []
        for offset in (0, 0x100, 0x108, 0x10C, 0x110, 0x12C, 0x134, 0x13C, 0xFFC):
            commands.append((f"readl {BASE + offset:#x}",
                             "trng-unsupported-register-read"))
        for offset in (0, 0x104, 0x110, 0x114, 0x128, 0x134, 0x13C, 0xFFC):
            commands.append((f"writel {BASE + offset:#x} 0",
                             "trng-unsupported-register-write"))
        for suffix in ("b", "w", "q"):
            for operation in ("read", "write"):
                command = f"{operation}{suffix} {BASE + 0x130:#x}"
                commands.append((command + (" 0" if operation == "write" else ""),
                                 "trng-access-width-or-alignment"))
        commands.append((f"readl {BASE + 0x131:#x}",
                         "trng-access-width-or-alignment"))
        for offset, value in ((0x100, 0), (0x108, 1), (0x108, 12),
                              (0x10C, 4), (0x12C, 2), (0x138, 9)):
            commands.append((f"writel {BASE + offset:#x} {value:#x}",
                             "trng-unsupported-control-value"))
        for command, reason in commands:
            with self.subTest(command=command), self.machine() as machine:
                self.fails(machine, command, reason)

    def test_start_without_setup_or_new_stop_clear_is_rejected(self):
        for ready in (False, True):
            with self.subTest(ready=ready), self.machine() as machine:
                if ready:
                    self.start(machine)
                    self.complete(machine)
                self.fails(machine, f"writel {BASE + 0x12c:#x} 1",
                           "trng-start-without-supported-configuration")

    def test_fixture_validation_missing_empty_short_oversized_alignment(self):
        path = self.root / "fixture.bin"
        document = {"kind": "virtual-entropy", "source": "fixture",
                    "fixture-file": str(path)}
        self.reject_profile(document)
        for length in (0, 1, 23, 25, FIXTURE_MAX + 24):
            path.write_bytes(bytes(length))
            self.reject_profile(document)
        for document in ({}, {"kind": "hardware-capture", "source": "host-csprng"},
                         {"kind": "virtual-entropy", "source": "zero"},
                         {"kind": "virtual-entropy", "source": "host-csprng",
                          "fixture-file": str(path)},
                         {"kind": "virtual-entropy", "source": "host-csprng",
                          "unexpected": 1}):
            self.reject_profile(document)

    def test_constant_entropy_fails_synthetic_firmware_repetition_check(self):
        for byte in (0, 255):
            with self.subTest(byte=byte):
                self.fixture(bytes([byte]) * 24)
                with self.machine() as machine:
                    self.start(machine)
                    self.complete(machine)
                    self.assertEqual(repetition_healthcheck(self.data(machine)),
                                     0x00F10C36)
        self.assertEqual(repetition_healthcheck(bytes([0x55]) * 24), 0)

    def test_injected_provider_failure_is_status_failure_not_success(self):
        self.fixture(bytes(24), fault="provider-failure")
        with self.machine() as machine:
            self.start(machine)
            self.complete(machine, 2)
            machine.io(f"clock_step {100 * BATCH_NS}")
            self.assertEqual(self.read(machine), 2)
            self.fails(machine, f"readl {BASE + 0x114:#x}", "trng-data-not-ready")

    def test_event_ack_retries_have_finite_limit(self):
        for fault, bit, limit in (("event2", 4, 12), ("event3", 8, 50)):
            with self.subTest(fault=fault):
                self.fixture(bytes(24), fault=fault)
                with self.machine() as machine:
                    self.start(machine)
                    for _ in range(limit):
                        self.complete(machine, bit)
                        self.write(machine, 0x108, bit)
                        self.assertEqual(self.read(machine), 0)
                    self.complete(machine, 2)
                    self.write(machine, 0x108, bit)
                    machine.io(f"clock_step {100 * BATCH_NS}")
                    self.assertEqual(self.read(machine), 2)

    def test_readback_mismatch_fault_does_not_claim_hardware(self):
        self.fixture(bytes(24), fault="readback-mismatch")
        with self.machine() as machine:
            self.write(machine, 0x130, 200)
            self.assertNotEqual(self.read(machine, 0x130), 200)

    def test_default_unmapped_no_physical_alias_and_startup_only(self):
        with self.machine(False) as machine:
            self.assertNotIn('"device":"trng"', machine.stderr())
            self.fails(machine, f"readl {BASE + 0x104:#x}", "EVO_UNSUPPORTED")
        with self.machine() as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                                            "property": "x-trng-profile",
                                            "value": str(self.profile)})
            self.fails(machine, "readl 0x4010a104", "EVO_UNSUPPORTED")

    def test_migration_cannot_lose_entropy_stream(self):
        with self.machine() as machine:
            self.start(machine)
            with self.assertRaisesRegex(AssertionError,
                                        "cannot be migrated|non-migratable device"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state'}"})
            self.assertFalse((self.root / "state").exists())

    def test_secure_privileged_guest_only(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    control_address=BASE + 0x104,
                    unprivileged_probe=unprivileged)
                self.flash_hash = hashlib.sha256(self.flash.read_bytes()).digest()
                with board.Machine(self.flash, trng_profile=self.profile) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn("trng-nonsecure-or-unprivileged", machine.stderr())

    def test_observer_provenance_contains_no_fixture_contents_or_hash(self):
        fixture = self.fixture(bytes(range(24)))
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--trng-profile", str(self.profile),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        text = (output / "result.json").read_text()
        report = json.loads(text)
        self.assertTrue(report["experimental_trng_profile"]["fixture_unchanged"])
        self.assertTrue(report["flash_unchanged"])
        self.assertNotIn(hashlib.sha256(fixture.read_bytes()).hexdigest(), text)
        self.assertNotIn(str(fixture), text)
        self.assertNotIn(fixture.read_bytes().hex(), text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_trng", *remaining], verbosity=2)
