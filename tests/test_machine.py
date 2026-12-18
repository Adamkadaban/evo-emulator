"""Bounded synthetic QEMU machine tests."""

import argparse
from collections import deque
import hashlib
import json
import os
import random
from pathlib import Path
import socket
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from _paths import GUESTS_DIR, PYTHON_DIR
from process_utils import bounded_command, process_group_options, stop_process
from guest_observation import (GuestObserver, ObservedQMP, StderrCapture,
                               sample_registers)


FLASH_SIZE = 16 * 1024 * 1024
TIMER_BASE = 0x40101000
WATCHDOG_BASE = 0x50203000
BINARY = None


def flash_image(path, vector=0x100):
    image = bytearray(b"\xff" * FLASH_SIZE)
    struct.pack_into("<IIHHIIBBHII", image, 0, 0x96F3B83D, 0, vector, 12,
                     0x400, 0, 6, 0, 0, 1, 0)
    struct.pack_into("<II", image, vector, 0x30004000, 0x201)
    # Store/load a peripheral address through SRAM, then perform the bus read.
    struct.pack_into("<6H", image, 0x200,
                     0x4803, 0x4904, 0x6001, 0x6800, 0x6802, 0xE7FE)
    struct.pack_into("<II", image, 0x210, 0x30001000, 0x50200020)
    image[0xB1ADC:0xB1AE0] = b"\x72\xb6\x00\xbf"
    path.write_bytes(image)


class Machine:
    def __init__(self, flash, profile=None, accelerator="tcg", icache=False,
                 uart=False, gpio_profile=None, timer_profile=None,
                 watchdog_profile=None, spi_profile=None, mtb_profile=None,
                 sha256=False, secctl_profile=None, clcd_dma_security=None,
                 gdb=False, secctl_experiment_profile=None, nonsecure_peripherals=False,
                 ssp_profile=None, illumination_experiment=False, keypad_profile=None,
                 trng_profile=None, ptt_experiment=False, rtc_profile=None,
                 tcpc_profile=None, panel_presentation=False, fotg_profile=None,
                 process_timeout=180, nor_state=None, block_options=None,
                 battery_profile=None, on_wake_cause_mask=None,
                 on_wake_irq21=False, power_wake_request=False,
                 global_properties=(), itm_disabled=False, observation=False,
                 observation_dir=None):
        self.observer = (observation if isinstance(observation, GuestObserver)
                         else GuestObserver() if observation else None)
        self.closed = False
        self.process = None
        self.pre_cleanup_returncode = None
        self.observation_termination = "none"
        self.temp = tempfile.TemporaryDirectory(prefix="evo-qemu-test-")
        self.root = Path(self.temp.name)
        self.qmp_path = self.root / "qmp"
        self.qtest_path = self.root / "qtest"
        self.gdb_path = self.root / "gdb"
        self.stderr_path = ((Path(observation_dir) / "stderr.log")
                            if self.observer is not None and observation_dir is not None
                            else self.root / "stderr")
        self.output = self.stderr_path.open("xb")
        self.capture = None
        self.observed_qmp = None
        machine_name = "ti84-evo"
        profiles = {
            "sysctrl": profile, "gpio": gpio_profile, "timer": timer_profile,
            "watchdog": watchdog_profile, "spi": spi_profile, "ssp": ssp_profile,
            "mtb": mtb_profile, "secctl": secctl_profile,
            "secctl-experiment": secctl_experiment_profile,
            "keypad": keypad_profile, "trng": trng_profile, "rtc": rtc_profile,
            "tcpc": tcpc_profile, "fotg": fotg_profile,
            "battery": battery_profile,
        }
        for name, path in profiles.items():
            if path is not None:
                machine_name += f",x-{name}-profile=" + str(path).replace(",", ",,")
        if icache:
            machine_name += ",x-icache=on"
        if uart:
            machine_name += ",x-uart=on"
        if itm_disabled:
            machine_name += ",x-itm-disabled=on"
        if sha256:
            machine_name += ",x-sha256=on"
        if clcd_dma_security is not None:
            machine_name += f",x-clcd-dma-security={clcd_dma_security}"
        if panel_presentation:
            machine_name += ",x-panel-presentation=on"
        if nonsecure_peripherals:
            machine_name += ",x-nonsecure-peripherals=on"
        if illumination_experiment:
            machine_name += ",x-illumination-experiment=on"
        if ptt_experiment:
            machine_name += ",x-ptt-experiment=on"
        if on_wake_cause_mask is not None:
            machine_name += f",x-on-wake-cause-mask={on_wake_cause_mask}"
        if on_wake_irq21:
            machine_name += ",x-on-wake-irq21=on"
        if power_wake_request:
            machine_name += ",x-power-wake-request=on"
        if nor_state is not None:
            machine_name += ",x-nor-state=evo-nor-state"
            if block_options is None:
                from nor_state import block_arguments
                block_options = block_arguments(nor_state)
        command = [
            str(BINARY), "-run-with", "exit-with-parent=on",
            "-machine", machine_name, "-bios", str(flash),
            "-accel", accelerator,
            "-display", "none", "-serial",
            f"file:{self.root / 'uart.log'}" if uart else "none",
            "-monitor", "none",
            "-S",
            "-qmp", f"unix:{self.qmp_path},server=on,wait=off",
            "-qtest", f"unix:{self.qtest_path},server=on,wait=off",
            "-qtest-log", "/dev/null",
            *(["-gdb", f"unix:{self.gdb_path},server=on,wait=off"] if gdb else []),
            *(block_options or []),
            *(arg for prop in global_properties for arg in ("-global", prop)),
            *(["-d", "int"] if self.observer is not None else []),
        ]
        self.sockets = []
        self.irq_levels = {}
        self.events = deque(maxlen=self.observer.limits.records if self.observer is not None else 1024)
        self.reset_count = 0
        try:
            self.process = subprocess.Popen(
                bounded_command(command, process_timeout),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE if self.observer is not None else self.output,
                **process_group_options())
            if self.observer is not None:
                self.capture = StderrCapture(self.observer, self.process.stderr, self.output)
            self.qmp_socket = self.connect(self.qmp_path)
            self.qmp = self.qmp_socket.makefile("rwb", buffering=0)
            self.observed_qmp = ObservedQMP(
                self.qmp_socket, self._event, use_ids=self.observer is not None)
            try:
                greeting = self.observed_qmp.message(time.monotonic() + 3)
                if "QMP" not in greeting:
                    raise AssertionError(greeting)
                self.command("qmp_capabilities")
            except OSError as error:
                try:
                    self.process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    raise error
                raise AssertionError(self.stderr()) from error
            self.qtest_socket = self.connect(self.qtest_path)
            # Unbuffered readline does one syscall per byte of a multi-MiB SRAM snapshot.
            self.qtest = self.qtest_socket.makefile("wb", buffering=0)
            self.qtest_reader = self.qtest_socket.makefile("rb")
        except BaseException:
            try:
                if self.process is not None:
                    try:
                        self.process.wait(timeout=0.25)
                    except subprocess.TimeoutExpired:
                        pass
                    if self.capture is not None and self.process.poll() is not None:
                        self.capture.finish()
                self.output.flush()
                self.startup_failure = {
                    "returncode": self.process.poll() if self.process is not None else None,
                    "stderr_tail": self.stderr()[-16384:],
                }
            finally:
                self.close()
            raise

    def connect(self, path):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(3)
        self.sockets.append(connection)
        deadline = time.monotonic() + 10
        while True:
            if self.process.poll() is not None:
                raise AssertionError(self.stderr())
            try:
                connection.connect(str(path))
                return connection
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"QEMU did not create {path.name}")
                time.sleep(0.02)

    def command(self, command, arguments=None):
        try:
            return self.observed_qmp.command(command, arguments)
        except RuntimeError as error:
            raise AssertionError(str(error)) from error

    def _event(self, response):
        self.events.append(response)
        if response.get("event") == "RESET":
            self.reset_count += 1
        if self.observer is not None:
            self.observer.observe_qmp(response)

    def observe_boundary(self, phase):
        if self.observer is not None:
            return sample_registers(self.command, self.observer, phase)
        return None

    def observation_report(self, **kwargs):
        if self.observer is None:
            return None
        status = (self.pre_cleanup_returncode if self.closed else
                  self.process.poll() if self.process is not None else None)
        return self.observer.report(
            returncode=status, status_source="gnu-timeout",
            termination=self.observation_termination, **kwargs)

    def run_until_exit(self, timeout=5):
        # A fatal guest access can exit before QMP flushes the cont reply.
        self.qmp.write(b'{"execute":"cont"}\n')
        status = self.process.wait(timeout=timeout)
        if self.capture is not None:
            self.capture.finish()
        return status

    def io(self, command):
        self.qtest_socket.sendall(command.encode() + b"\n")
        while True:
            line = self.qtest_reader.readline()
            if not line.endswith(b"\n"):
                raise AssertionError(f"Incomplete qtest reply for {command.split()[0]}: "
                                     f"{len(line)} bytes before EOF")
            result = line.decode().strip()
            if result.startswith("IRQ "):
                _, transition, line = result.split()
                self.irq_levels[int(line)] = transition == "raise"
                continue
            if not result.startswith("OK"):
                raise AssertionError(f"qtest {command}: {result}; {self.stderr()}")
            value = result[2:].strip()
            if command.startswith("read "):
                size = int(command.split()[2], 0)
                if not value.startswith("0x") or len(value) != 2 + 2 * size:
                    raise AssertionError(f"Invalid qtest read length for {size} bytes")
            return value

    def stderr(self):
        self.output.flush()
        if self.observer is None:
            return self.stderr_path.read_text(errors="replace")
        with self.stderr_path.open("rb") as stream:
            return stream.read(self.observer.limits.log_bytes).decode("utf-8", "replace")

    def close(self):
        if self.closed:
            return
        self.pre_cleanup_returncode = self.process.poll() if self.process is not None else None
        if self.process is not None and self.pre_cleanup_returncode is None:
            if self.observed_qmp is not None:
                self.observe_boundary("before-cleanup")
            self.pre_cleanup_returncode = self.process.poll()
            if self.pre_cleanup_returncode is None:
                self.observation_termination = "harness-stop"
        try:
            if self.process is not None:
                stop_process(self.process)
            if self.capture is not None:
                self.capture.finish()
        finally:
            for name in ["qmp", "qtest", "qtest_reader"]:
                stream = getattr(self, name, None)
                if stream:
                    stream.close()
            for connection in self.sockets:
                connection.close()
            self.output.close()
            self.temp.cleanup()
            self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class MachineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-qemu-fixture-")
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        flash_image(self.flash)

    def tearDown(self):
        self.temp.cleanup()

    def reject(self, expected, *extra):
        result = subprocess.run([
            str(BINARY), "-machine", "ti84-evo", "-bios", str(self.flash),
            "-display", "none", "-serial", "none", "-monitor", "none",
            *extra,
        ], capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(expected, result.stderr.decode())

    def test_reset_vectors_are_loaded_by_the_cortex_m33(self):
        with Machine(self.flash) as machine:
            registers = machine.command("human-monitor-command", {"command-line": "info registers"})
            self.assertRegex(registers, r"R13=30004000")
            self.assertRegex(registers, r"R15=00000200")
            self.assertEqual(machine.command("query-status")["status"], "prelaunch")

    def test_full_flash_offsets_and_secure_alias_are_identical(self):
        with Machine(self.flash) as machine:
            for offset in [0, 0x100, 0x200, 0xB1ADC, 0xFFFFFC]:
                self.assertEqual(machine.io(f"readl {offset:#x}"),
                                 machine.io(f"readl {0x10000000 + offset:#x}"))
            self.assertEqual(int(machine.io("readl 0xb1adc"), 0), 0xBF00B672)

    def test_sram_aliases_share_one_backing(self):
        with Machine(self.flash) as machine:
            machine.io("writel 0x20001000 0x12345678")
            self.assertEqual(int(machine.io("readl 0x30001000"), 0), 0x12345678)
            machine.io("writel 0x30001000 0xabcdef12")
            self.assertEqual(int(machine.io("readl 0x20001000"), 0), 0xABCDEF12)

    def test_sram_bank_edges_survive_warm_reset_not_a_new_machine(self):
        edges = [0x20000000 + bank * 0x80000 + offset
                 for bank in range(3) for offset in (0, 0x7fffc)]
        with Machine(self.flash) as machine:
            for address in edges:
                machine.io(f"writel {address:#x} {address:#x}")
            machine.command("system_reset")
            machine.command("query-status")
            for address in edges:
                for view in (address, address + 0x10000000):
                    self.assertEqual(int(machine.io(f"readl {view:#x}"), 0), address)
        with Machine(self.flash) as machine:
            for address in edges:
                self.assertEqual(int(machine.io(f"readl {address:#x}"), 0), 0)

    def test_system_reset_restores_cpu_entry(self):
        with self.flash.open("r+b") as output:
            output.seek(0x200)
            output.write(struct.pack("<H", 0xE00E))
            output.seek(0x220)
            output.write(struct.pack("<H", 0xE7FE))
        with Machine(self.flash) as machine:
            machine.io("writel 0x20001000 0x12345678")
            machine.command("cont")
            deadline = time.monotonic() + 3
            while True:
                registers = machine.command("human-monitor-command",
                                            {"command-line": "info registers"})
                if "R15=00000220" in registers:
                    break
                self.assertLess(time.monotonic(), deadline, registers)
                time.sleep(0.01)
            machine.command("stop")
            machine.command("system_reset")
            registers = machine.command("human-monitor-command", {"command-line": "info registers"})
            self.assertRegex(registers, r"R13=30004000")
            self.assertRegex(registers, r"R15=00000200")
            self.assertEqual(int(machine.io("readl 0x20001000"), 0), 0x12345678)

    def test_unmodified_instructions_reach_reported_unsupported_device(self):
        before = hashlib.sha256(self.flash.read_bytes()).digest()
        with Machine(self.flash) as machine:
            self.assertEqual(machine.run_until_exit(timeout=10), 1, machine.stderr())
            records = [json.loads(line.split(" ", 1)[1])
                       for line in machine.stderr().splitlines()
                       if line.startswith("EVO_UNSUPPORTED ")]
            self.assertEqual(len(records), 1, machine.stderr())
            self.assertEqual(records[0]["address"], 0x50200020)
            self.assertEqual(records[0]["pc"], 0x208)
            self.assertFalse(records[0]["write"])
            self.assertTrue(records[0]["secure"])
        self.assertEqual(hashlib.sha256(self.flash.read_bytes()).digest(), before)

    def test_guest_flash_write_is_not_silently_accepted(self):
        before = hashlib.sha256(self.flash.read_bytes()).digest()
        for request in [b"writeb 0x200 0\n", b"writew 0x201 0\n"]:
            with self.subTest(request=request), Machine(self.flash) as machine:
                machine.qtest.write(request)
                self.assertEqual(machine.process.wait(timeout=10), 1, machine.stderr())
                self.assertIn('"region":"read-only-flash-offset"', machine.stderr())
        self.assertEqual(hashlib.sha256(self.flash.read_bytes()).digest(), before)

    def test_incomplete_flash_is_rejected(self):
        self.flash.write_bytes(b"not a full flash")
        self.reject("exactly 16 MiB")

    def test_invalid_header_is_rejected(self):
        with self.flash.open("r+b") as output:
            output.write(bytes(4))
        self.reject("MCUboot header")

    def test_reset_cannot_point_outside_the_boot_image(self):
        with self.flash.open("r+b") as output:
            output.seek(0x104)
            output.write(struct.pack("<I", 0x400001))
        self.reject("vectors are outside")

    def test_vector_offset_comes_from_header_not_a_fixed_os_address(self):
        flash_image(self.flash, vector=0x180)
        with Machine(self.flash) as machine:
            registers = machine.command("human-monitor-command", {"command-line": "info registers"})
            self.assertRegex(registers, r"R15=00000200")
            self.assertEqual(machine.command("qom-get", {
                "path": "/machine/armv7m", "property": "init-svtor",
            }), 0x180)

    def test_v1_kernel_loader_is_not_available(self):
        self.reject("-kernel and OTA", "-kernel", str(self.flash))

    def test_loader_does_not_key_on_an_os_version(self):
        with self.flash.open("r+b") as output:
            output.seek(20)
            output.write(struct.pack("<BBHI", 99, 42, 65535, 123456))
        with Machine(self.flash) as machine:
            registers = machine.command("human-monitor-command", {"command-line": "info registers"})
            self.assertRegex(registers, r"R15=00000200")

    def test_stack_outside_the_declared_sram_map_is_rejected(self):
        with self.flash.open("r+b") as output:
            output.seek(0x100)
            output.write(struct.pack("<I", 0x50000000))
        self.reject("vectors are outside")

    def test_unaligned_vector_table_is_rejected(self):
        with self.flash.open("r+b") as output:
            output.seek(8)
            output.write(struct.pack("<H", 0x101))
        self.reject("invalid BL2 header")

    def test_named_pipe_is_rejected_without_waiting_for_input(self):
        self.flash.unlink()
        os.mkfifo(self.flash)
        self.reject("existing regular file")

    def test_observer_distinguishes_timeout_from_hardware_stop(self):
        with self.flash.open("r+b") as output:
            output.seek(0x200)
            output.write(struct.pack("<H", 0xE7FE))
        destination = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(BINARY), "--flash", str(self.flash),
            "--output", str(destination), "--seconds", "1",
        ], capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((destination / "result.json").read_text())
        self.assertEqual(report["outcome"], "timeout")
        self.assertTrue(report["flash_unchanged"])
        self.assertEqual(report["unsupported_accesses"], [])

    def test_observer_keeps_the_unsupported_exit_status(self):
        destination = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(BINARY), "--flash", str(self.flash),
            "--output", str(destination),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((destination / "result.json").read_text())
        self.assertEqual(report["outcome"], "unsupported_hardware")
        self.assertTrue(report["flash_unchanged"])
        self.assertEqual(report["unsupported_accesses"][0]["pc"], 0x208)

    def test_observer_records_security_input_and_rejects_its_mutation(self):
        security = self.root / "test-security.bin"
        profile = self.root / "spi-input.json"
        profile.write_text(json.dumps({"nor": {"security-file": str(security)}}))
        for mutate in (False, True):
            with self.subTest(mutate=mutate):
                security.write_bytes(b"\xff" * 768)
                executable = self.root / "fake-qemu"
                executable.write_text(
                    f"#!{sys.executable}\nfrom pathlib import Path\n"
                    + (f"Path({str(security)!r}).write_bytes(bytes(768))\n"
                       if mutate else "")
                )
                executable.chmod(0o700)
                destination = self.root / f"security-observer-{mutate}"
                result = subprocess.run([
                    sys.executable, str(PYTHON_DIR / "observe_boot.py"),
                    "--qemu", str(executable), "--flash", str(self.flash),
                    "--spi-profile", str(profile), "--output", str(destination),
                ], capture_output=True, text=True, timeout=10)
                report = json.loads((destination / "result.json").read_text())
                self.assertEqual(result.returncode, int(mutate), result.stderr)
                self.assertTrue(report["flash_unchanged"])
                self.assertEqual(report["security_register_input"], {
                    "sha256": hashlib.sha256(b"\xff" * 768).hexdigest(),
                    "bytes": 768, "unchanged": not mutate,
                })

    def test_observer_records_sfdp_input_and_rejects_its_mutation(self):
        sfdp = self.root / "test-sfdp.bin"
        security = self.root / "test-security.bin"
        security.write_bytes(b"\xff" * 768)
        profile = self.root / "spi-input.json"
        profile.write_text(json.dumps({"nor": {
            "sfdp-file": str(sfdp), "security-file": str(security),
        }}))
        data = b"SFDP" + bytes(252)
        for mutate in (False, True):
            with self.subTest(mutate=mutate):
                sfdp.write_bytes(data)
                executable = self.root / "fake-qemu"
                executable.write_text(
                    f"#!{sys.executable}\nfrom pathlib import Path\n"
                    + (f"Path({str(sfdp)!r}).write_bytes(bytes(256))\n"
                       if mutate else "")
                )
                executable.chmod(0o700)
                destination = self.root / f"sfdp-observer-{mutate}"
                result = subprocess.run([
                    sys.executable, str(PYTHON_DIR / "observe_boot.py"),
                    "--qemu", str(executable), "--flash", str(self.flash),
                    "--spi-profile", str(profile), "--output", str(destination),
                ], capture_output=True, text=True, timeout=10)
                report = json.loads((destination / "result.json").read_text())
                self.assertEqual(result.returncode, int(mutate), result.stderr)
                self.assertTrue(report["flash_unchanged"])
                self.assertTrue(report["security_register_input"]["unchanged"])
                self.assertEqual(report["sfdp_input"], {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": 256, "unchanged": not mutate,
                })

    def profile(self, registers, kind="synthetic-hypothesis", name="control.json"):
        path = self.root / name
        path.write_text(json.dumps({"kind": kind, "registers": registers}))
        return path

    def test_control_profile_is_explicit_and_preserves_untouched_bits(self):
        profile = self.profile({"0x50200020": 0x80000000, "0x502000fc": 0x110000})
        with Machine(self.flash, profile) as machine:
            self.assertIn('"kind":"synthetic-hypothesis"', machine.stderr())
            self.assertIn('"hardware_values_verified":false', machine.stderr())
            self.assertEqual(int(machine.io("readl 0x50200020"), 0), 0x80000000)
            machine.io("writel 0x50200020 0x801fffef")
            self.assertEqual(int(machine.io("readl 0x50200020"), 0), 0x801FFFEF)
            self.assertEqual(int(machine.io("readl 0x502000fc"), 0), 0x110000)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50200020"), 0), 0x80000000)

    def test_unprovided_control_values_are_not_zero_defaults(self):
        with Machine(self.flash, self.profile({"0x50200020": 0})) as machine:
            machine.qtest.write(b"readl 0x50200004\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unknown-sysctrl-state"', machine.stderr())

    def test_unknown_control_offsets_and_widths_stop(self):
        for request in [b"readl 0x50200024\n", b"readb 0x50200020\n"]:
            with self.subTest(request=request), \
                    Machine(self.flash, self.profile({"0x50200020": 0})) as machine:
                machine.qtest.write(request)
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unknown-sysctrl-state"', machine.stderr())

    def test_readonly_and_unmodeled_control_bits_cannot_be_changed(self):
        profile = self.profile({"0x50200020": 0x80000000, "0x502000fc": 0x110000})
        for request in [b"writel 0x50200020 0\n", b"writel 0x502000fc 1\n"]:
            with self.subTest(request=request), Machine(self.flash, profile) as machine:
                machine.qtest.write(request)
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-sysctrl-write"', machine.stderr())

    def test_profile_rejects_unknown_fields_invalid_values_and_schema(self):
        profiles = [
            {"kind": "invented", "registers": {"0x50200020": 0}},
            {"kind": "hardware-capture", "registers": {"0x50200020": -1}},
            {"kind": "hardware-capture", "registers": {"0x50200020": 1 << 32}},
            {"kind": "hardware-capture", "registers": {"0x50200020": 1.5}},
            {"kind": "hardware-capture", "registers": {"0x50200024": 0}},
            {"kind": "hardware-capture", "registers": {}},
            {"kind": "hardware-capture", "registers": {"0x50200020": 0}, "extra": 1},
            [],
        ]
        for value in profiles:
            with self.subTest(value=value):
                path = self.root / "invalid-profile.json"
                path.write_text(json.dumps(value))
                self.reject("profile", "-machine", f"ti84-evo,x-sysctrl-profile={path}")

    def test_control_profile_cannot_be_replaced_after_startup(self):
        profile = self.profile({"0x50200020": 0})
        with Machine(self.flash, profile) as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-sysctrl-profile",
                    "value": "different.json",
                })
            self.assertEqual(int(machine.io("readl 0x50200020"), 0), 0)

    def test_profile_state_cannot_be_silently_dropped_by_migration(self):
        profile = self.profile({"0x50200020": 0})
        with Machine(self.flash, profile) as machine:
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            self.assertFalse((self.root / "state.bin").exists())

    def test_sram_banks_match_firmware_mpc_ranges(self):
        with Machine(self.flash) as machine:
            for bank in range(3):
                low = 0x20000000 + bank * 0x80000
                secure = low + 0x10000000
                machine.io(f"writel {low:#x} {bank + 1}")
                self.assertEqual(int(machine.io(f"readl {secure:#x}"), 0), bank + 1)

    def test_addresses_above_real_sram_banks_are_unmapped(self):
        for address in (0x20180000, 0x30180000):
            with self.subTest(address=address), Machine(self.flash) as machine:
                machine.qtest.write(f"readl {address:#x}\n".encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmapped"', machine.stderr())

    def security_fixture(self, allowed, mpc_probe=False, irq_probe=False,
                         control_probe=False, control_address=0x50200020,
                         unprivileged_probe=False, control_write=False,
                         nsc_loop=False, nsc_guest_revoke=False):
        tools = ["arm-none-eabi-as", "arm-none-eabi-ld", "arm-none-eabi-objcopy"]
        self.assertTrue(all(shutil.which(tool) for tool in tools),
                        "binutils-arm-none-eabi is required for CPU security tests")
        assembly = GUESTS_DIR / "security-test.S"
        object_file = self.root / "security.o"
        elf = self.root / "security.elf"
        binary = self.root / "security.bin"
        subprocess.run([tools[0], "-mcpu=cortex-m33", "--defsym",
                        f"NSC_ALLOWED={int(allowed)}", "--defsym",
                        f"NSC_LOOP={int(nsc_loop)}", "--defsym",
                        f"NSC_GUEST_REVOKE={int(nsc_guest_revoke)}", "--defsym",
                        f"MPC_PROBE={int(mpc_probe)}", "--defsym",
                        f"IRQ_PROBE={int(irq_probe)}", "--defsym",
                        f"CONTROL_PROBE={int(control_probe)}", "--defsym",
                        f"CONTROL_WRITE={int(control_write)}", "--defsym",
                        f"CONTROL_ADDRESS={control_address}", "--defsym",
                        f"UNPRIVILEGED_PROBE={int(unprivileged_probe)}", "-o", str(object_file),
                        str(assembly)], check=True, capture_output=True, timeout=10)
        subprocess.run([tools[1], "-Ttext=0x200", "--entry=_start", "-o",
                        str(elf), str(object_file)], check=True, capture_output=True, timeout=10)
        subprocess.run([tools[2], "-O", "binary", str(elf), str(binary)],
                       check=True, capture_output=True, timeout=10)
        payload = binary.read_bytes()
        with self.flash.open("r+b") as output:
            output.seek(12)
            output.write(struct.pack("<I", 0x9000))
            output.seek(0x10c)
            output.write(struct.pack("<I", 0x601))
            output.seek(0x11c)
            output.write(struct.pack("<I", 0x601))
            output.seek(0x200)
            output.write(payload)

    def test_guest_sau_can_enable_an_sg_veneer_but_cannot_skip_nsc(self):
        for allowed in (True, False):
            with self.subTest(nsc=allowed):
                self.security_fixture(allowed)
                with Machine(self.flash) as machine:
                    machine.command("cont")
                    deadline = time.monotonic() + 5
                    while True:
                        marker = int(machine.io("readl 0x30003000"), 0)
                        if marker:
                            break
                        self.assertLess(time.monotonic(), deadline, machine.stderr())
                        time.sleep(0.01)
                    machine.command("stop")
                    fault = machine.io("read 0x30003000 16")
                    self.assertEqual(marker, 42 if allowed else 0xBAD, fault + machine.stderr())
                    flash_block = 1 << (int(machine.io("readl 0x30003030"), 0) + 5)
                    self.assertLessEqual(flash_block, 0x8000)
                    for bank in range(3):
                        address = 0x30003010 + bank * 8
                        block = 1 << (int(machine.io(f"readl {address:#x}"), 0) + 5)
                        words = int(machine.io(f"readl {address + 4:#x}"), 0) + 1
                        self.assertLessEqual(block, 0x10000)
                        self.assertEqual(words * block * 32, 0x80000)
                    if not allowed:
                        self.assertNotEqual(int(machine.io("readl 0x30003004"), 0) & 1, 0)

    def test_guest_mpc_blocks_cross_security_reads_in_both_directions(self):
        self.security_fixture(True, mpc_probe=True)
        with Machine(self.flash) as machine:
            machine.io("writel 0x30000000 0xdeadbeef")
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) == 0:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
            self.assertEqual(int(machine.io("readl 0x30003040"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x30003044"), 0) & 1, 1)
            self.assertEqual(int(machine.io("readl 0x30003048"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x3000304c"), 0) & 1, 1)
            self.assertEqual(int(machine.io("readl 0x30000000"), 0), 0xDEADBEEF)

    def test_secctl_flash_gate_and_sau_must_both_allow_nsc(self):
        for gate in (0, 1):
            for sau in (False, True):
                with self.subTest(gate=gate, sau=sau):
                    self.security_fixture(sau)
                    profile = self.profile({"0x50201014": gate}, name="secctl.json")
                    with Machine(self.flash, secctl_profile=profile) as machine:
                        machine.command("cont")
                        deadline = time.monotonic() + 5
                        while int(machine.io("readl 0x30003000"), 0) == 0:
                            self.assertLess(time.monotonic(), deadline, machine.stderr())
                            time.sleep(0.01)
                        machine.command("stop")
                        expected = 42 if gate and sau else 0xBAD
                        self.assertEqual(int(machine.io("readl 0x30003000"), 0), expected)
                        if expected == 0xBAD:
                            self.assertEqual(int(machine.io("readl 0x30003004"), 0) & 1, 1)

    def test_secctl_revoking_gate_faults_previously_executed_gateway(self):
        self.security_fixture(True, nsc_loop=True)
        profile = self.profile({"0x50201014": 1}, name="secctl.json")
        with Machine(self.flash, secctl_profile=profile) as machine:
            for warm in (False, True):
                if warm:
                    machine.command("system_reset")
                    machine.io("writel 0x30003000 0")
                    self.assertEqual(int(machine.io("readl 0x50201014"), 0), 1)
                machine.command("cont")
                deadline = time.monotonic() + 5
                while int(machine.io("readl 0x30003000"), 0) != 42:
                    self.assertLess(time.monotonic(), deadline, machine.stderr())
                    time.sleep(0.01)
                machine.io("writel 0x50201014 0")
                deadline = time.monotonic() + 5
                while int(machine.io("readl 0x30003000"), 0) != 0xBAD:
                    self.assertLess(time.monotonic(), deadline, machine.stderr())
                    time.sleep(0.01)
                machine.command("stop")
                self.assertEqual(int(machine.io("readl 0x30003004"), 0) & 1, 1)

    def test_secctl_preserves_strict_boundaries_and_profile_lifetime(self):
        profile = self.profile({"0x50201014": 0}, name="secctl.json")
        for command in ("readl 0x50201080", "readl 0x50201060", "readl 0x5020101c",
                        "readb 0x50201014", "readq 0x50201014",
                        "writel 0x50201014 2", "writel 0x50201014 0xffffffff"):
            with self.subTest(command=command), \
                    Machine(self.flash, secctl_profile=profile) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-secctl"', machine.stderr())
        with Machine(self.flash, secctl_profile=profile) as machine:
            machine.io("writel 0x50201014 1")
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50201014"), 0), 0)
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-secctl-profile", "value": "other.json",
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
        profile = self.profile({"0x50201014": 2}, name="invalid-secctl.json")
        self.reject("only flash NSC", "-machine", f"ti84-evo,x-secctl-profile={profile}")

    def test_secctl_secure_guest_revokes_previously_executed_gateway(self):
        self.security_fixture(True, nsc_loop=True, nsc_guest_revoke=True)
        profile = self.profile({"0x50201014": 1}, name="secctl.json")
        with Machine(self.flash, secctl_profile=profile) as machine:
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) != 0xBAD:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003050"), 0), 2)
            self.assertEqual(int(machine.io("readl 0x50201014"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x30003004"), 0) & 1, 1)

    def test_secctl_qtest_accelerator_and_paused_cpu_flush_complete(self):
        profile = self.profile({"0x50201014": 0}, name="secctl.json")
        for accelerator in ("qtest", "tcg"):
            with self.subTest(accelerator=accelerator), \
                    Machine(self.flash, accelerator=accelerator,
                            secctl_profile=profile) as machine:
                for _ in range(10):
                    machine.io("writel 0x50201014 1")
                    self.assertEqual(int(machine.io("readl 0x50201014"), 0), 1)
                    machine.command("system_reset")
                    self.assertEqual(int(machine.io("readl 0x50201014"), 0), 0)

    def test_secctl_rejects_nonsecure_and_unprivileged_cpu_access(self):
        profile = self.profile({"0x50201014": 0}, name="secctl.json")
        for unprivileged in (False, True):
            self.security_fixture(True, control_probe=not unprivileged,
                                  control_address=0x50201014,
                                  unprivileged_probe=unprivileged)
            with Machine(self.flash, secctl_profile=profile) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn('"region":"unmodeled-secctl"', machine.stderr())

    def test_secctl_experiment_is_audited_storage_not_a_permission_claim(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 0x80000000}, name="experiment.json")
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            self.assertIn('"security_effects_modeled":false', machine.stderr())
            self.assertIn('"hardware_acceptance_eligible":false', machine.stderr())
            self.assertEqual(int(machine.io("readl 0x50201080"), 0), 0x80000000)
            machine.io("writel 0x50201080 0x80000001")
            self.assertEqual(int(machine.io("readl 0x50201080"), 0), 0x80000001)
            self.assertEqual(int(machine.io("readl 0x50201014"), 0), 0)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50201080"), 0), 0x80000000)
            records = [json.loads(line.split(" ", 1)[1])
                       for line in machine.stderr().splitlines()
                       if line.startswith("EVO_HYPOTHESIS ")]
            self.assertEqual([record["operation"] for record in records], [1, 2, 3, 4])
            self.assertEqual([record["write"] for record in records],
                             [False, True, False, False])
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-secctl-experiment-profile",
                    "value": "other.json",
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})

    def test_secctl_experiment_does_not_implicitly_supply_other_registers(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 0}, name="experiment.json")
        for command in ("readl 0x50201064", "readl 0x50201020",
                        "readl 0x502010c4", "readb 0x50201080",
                        "writel 0x50201080 2"):
            with self.subTest(command=command), Machine(
                    self.flash, secctl_profile=normal,
                    secctl_experiment_profile=experiment) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-secctl"', machine.stderr())

    def test_secctl_power_commands_are_ordered_write_only_and_have_no_power_effects(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x502010d4": 0}, name="experiment.json")
        control = self.profile({"0x50200008": 0, "0x50200094": 0xA5000000})
        with Machine(self.flash, control, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            self.assertIn('"power_command_sequence_hypothesis":true', machine.stderr())
            self.assertIn('"power_effects_modeled":false', machine.stderr())
            machine.io("writel 0x20001000 0x12345678")
            for _ in range(2):
                machine.io("writel 0x50200094 0xa5000100")
                machine.io("writel 0x502010d4 0x10")
                machine.io("writel 0x502010d4 0x100")
                self.assertEqual(int(machine.io("readl 0x50200094"), 0), 0xA5000100)
                machine.io("writel 0x50200094 0xa5000000")
                self.assertEqual(int(machine.io("readl 0x20001000"), 0), 0x12345678)
                self.assertEqual(int(machine.io("readl 0x50200008"), 0), 0)
                self.assertEqual(int(machine.io("readl 0xe000e200"), 0) & (1 << 21), 0)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50200094"), 0), 0xA5000000)
            machine.io("writel 0x502010d4 0x10")
            machine.io("writel 0x502010d4 0x100")
            machine.qtest.write(b"readl 0x502010d4\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmodeled-secctl"', machine.stderr())

    def test_secctl_power_command_experiment_rejects_other_sequences(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x502010d4": 0}, name="experiment.json")
        for sequence in ((0x100,), (0x10, 0x10), (0x10, 0x100, 0x100), (0,), (0x110,)):
            with self.subTest(sequence=sequence), Machine(
                    self.flash, secctl_profile=normal,
                    secctl_experiment_profile=experiment) as machine:
                for value in sequence[:-1]:
                    machine.io(f"writel 0x502010d4 {value:#x}")
                machine.qtest.write(f"writel 0x502010d4 {sequence[-1]:#x}\n".encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("secctl-power-command-order", machine.stderr())
        for initial in (1, 0x10, 0x100):
            experiment = self.profile({"0x502010d4": initial}, name="experiment.json")
            self.reject("initial sequence state zero", "-machine",
                        f"ti84-evo,x-secctl-profile={normal},"
                        f"x-secctl-experiment-profile={experiment}")

    def test_sysctrl94_requires_explicit_word_and_preserves_unmodeled_bits(self):
        for command, registers, reason in (
                ("readl 0x50200094", {"0x50200000": 0}, "unknown-sysctrl-state"),
                ("writeb 0x50200094 1", {"0x50200094": 0}, "unmodeled-sysctrl-write"),
                ("writel 0x50200094 1", {"0x50200094": 0}, "unmodeled-sysctrl-write"),
                ("writel 0x50200094 0x100", {"0x50200094": 0x80000000},
                 "unmodeled-sysctrl-write")):
            with self.subTest(command=command, registers=registers), Machine(
                    self.flash, self.profile(registers)) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn(reason, machine.stderr())

    def test_secctl_experiment_budget_cannot_be_reset_away(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 0}, name="experiment.json")
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            for i in range(512):
                if i == 256:
                    machine.command("system_reset")
                self.assertEqual(int(machine.io("readl 0x50201080"), 0), 0)
            machine.qtest.write(b"readl 0x50201080\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("secctl-experiment-operation-budget", machine.stderr())
            self.assertEqual(machine.stderr().count("EVO_HYPOTHESIS "), 512)

    def test_secctl_experiment_requires_explicit_synthetic_profile_and_nsc(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 0}, name="experiment.json")
        self.reject("requires a separate NSCCFG profile", "-machine",
                    f"ti84-evo,x-secctl-experiment-profile={experiment}")
        for registers, kind, error in (
                ({"0x50201080": 0}, "hardware-capture", "requires synthetic-hypothesis"),
                ({"0x502010c4": 0}, "synthetic-hypothesis", "unrecognized register"),
                ({"0x50201014": 0}, "synthetic-hypothesis", "unrecognized register")):
            with self.subTest(registers=registers, kind=kind):
                experiment = self.profile(registers, kind=kind, name="experiment.json")
                self.reject(error, "-machine",
                            f"ti84-evo,x-secctl-profile={normal},"
                            f"x-secctl-experiment-profile={experiment}")

    def test_secctl_experiment_preserves_secure_access_restrictions(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 0}, name="experiment.json")
        for unprivileged in (False, True):
            self.security_fixture(True, control_probe=not unprivileged,
                                  control_address=0x50201080,
                                  unprivileged_probe=unprivileged)
            with Machine(self.flash, secctl_profile=normal,
                         secctl_experiment_profile=experiment) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn('"region":"unmodeled-secctl"', machine.stderr())
                self.assertNotIn("EVO_HYPOTHESIS ", machine.stderr())

    def test_secctl_experiment_irq_mask_ack_and_status_are_distinct(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201020": 7, "0x50201028": 0},
                                  name="experiment.json")
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            machine.io("irq_intercept_in /machine/armv7m")
            self.assertIn('"ppc_fault_sources_modeled":false', machine.stderr())
            self.assertIn('"ppc_status_irq8_hypothesis":true', machine.stderr())
            machine.io("writel 0x50201028 1")
            self.assertTrue(machine.irq_levels[8])
            self.assertEqual(int(machine.io("readl 0x50201020"), 0), 7)
            machine.io("writel 0x50201024 1")
            self.assertFalse(machine.irq_levels[8])
            self.assertEqual(int(machine.io("readl 0x50201020"), 0), 6)
            machine.io("writel 0x50201028 6")
            self.assertTrue(machine.irq_levels[8])
            machine.io("writel 0x50201024 2")
            self.assertEqual(int(machine.io("readl 0x50201020"), 0), 4)
            self.assertTrue(machine.irq_levels[8])
            machine.io("writel 0x50201028 0")
            self.assertFalse(machine.irq_levels[8])
            self.assertEqual(int(machine.io("readl 0x50201020"), 0), 4)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50201020"), 0), 7)
            self.assertEqual(int(machine.io("readl 0x50201028"), 0), 0)

    def test_secctl_experiment_pending_irq_survives_nvic_reset(self):
        self.nvic_pending_fixture()
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201020": 2, "0x50201028": 2},
                                  name="experiment.json")
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            self.assert_pending_irq_on_resets(machine, 1 << 8)

    def test_secctl_experiment_irq_requires_pair_and_rejects_invalid_directions(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        for registers in ({"0x50201020": 0}, {"0x50201028": 0}):
            experiment = self.profile(registers, name="experiment.json")
            self.reject("requires status and mask together", "-machine",
                        f"ti84-evo,x-secctl-profile={normal},"
                        f"x-secctl-experiment-profile={experiment}")
        experiment = self.profile({"0x50201020": 0, "0x50201028": 0},
                                  name="experiment.json")
        for command in ("readl 0x50201024", "writel 0x50201020 0",
                        "writel 0x50201024 8", "writel 0x50201028 8"):
            with self.subTest(command=command), Machine(
                    self.flash, secctl_profile=normal,
                    secctl_experiment_profile=experiment) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-secctl"', machine.stderr())

    def test_secctl_key_source_selector_is_explicit_readonly_not_key_material(self):
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x502010c0": 0x50}, name="experiment.json")
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            self.assertEqual(int(machine.io("readl 0x502010c0"), 0), 0x50)
            self.assertIn('"key_source_selector_supplied":true', machine.stderr())
            self.assertIn('"key_material_injected_by_experiment":false', machine.stderr())
            machine.qtest.write(b"writel 0x502010c0 0x50\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmodeled-secctl"', machine.stderr())
        with Machine(self.flash, secctl_profile=normal,
                     secctl_experiment_profile=experiment) as machine:
            machine.qtest.write(b"readl 0x1800e000\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmapped"', machine.stderr())
    def test_observer_labels_secctl_experiment_and_records_guest_access(self):
        with self.flash.open("r+b") as output:
            output.seek(0x214)
            output.write(struct.pack("<I", 0x50201080))
        normal = self.profile({"0x50201014": 0}, name="secctl.json")
        experiment = self.profile({"0x50201080": 1}, name="experiment.json")
        destination = self.root / "hypothesis-observer"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(BINARY), "--flash", str(self.flash), "--seconds", "1",
            "--secctl-profile", str(normal),
            "--secctl-experiment-profile", str(experiment), "--output", str(destination),
        ], capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((destination / "result.json").read_text())
        self.assertEqual(report["outcome"], "timeout")
        self.assertFalse(report["diagnostic_secctl_experiment"]["hardware_acceptance_eligible"])
        self.assertEqual(len(report["hypothesis_accesses"]), 1)
        self.assertEqual(report["hypothesis_accesses"][0]["value"], 1)
        self.assertTrue(report["flash_unchanged"])

    def test_nonsecure_peripheral_hypothesis_allows_only_privileged_known_devices(self):
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        gpio = self.profile({"0x40105000": 6}, name="gpio.json")
        for address, expected in ((0x40105000, 6), (0x40101030, 0)):
            with self.subTest(address=address):
                self.security_fixture(True, control_probe=True, control_address=address)
                with Machine(self.flash, clock, gpio_profile=gpio,
                             timer_profile=self.timer_profile(),
                             nonsecure_peripherals=True) as machine:
                    machine.command("cont")
                    deadline = time.monotonic() + 5
                    while int(machine.io("readl 0x30003000"), 0) == 0:
                        self.assertLess(time.monotonic(), deadline, machine.stderr())
                        time.sleep(0.01)
                    machine.command("stop")
                    self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
                    self.assertEqual(int(machine.io("readl 0x30003040"), 0), expected)
                    self.assertIn('"ppc_enforcement_modeled":false', machine.stderr())
        for address, reason in ((0x40105000, "unverified-gpio-access"),
                                (0x40101030, "unmodeled-timer-access")):
            self.security_fixture(True, unprivileged_probe=True, control_address=address)
            with Machine(self.flash, clock, gpio_profile=gpio,
                         timer_profile=self.timer_profile(),
                         nonsecure_peripherals=True) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn(reason, machine.stderr())

    def test_nonsecure_peripheral_hypothesis_does_not_open_secure_watchdog(self):
        self.security_fixture(True, control_probe=True, control_address=0x50203000)
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        with Machine(self.flash, clock, watchdog_profile=self.watchdog_profile(),
                     nonsecure_peripherals=True) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn("unmodeled-watchdog-access", machine.stderr())

    def test_nonsecure_peripheral_hypothesis_is_startup_only_and_migration_blocked(self):
        with Machine(self.flash, nonsecure_peripherals=True) as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-nonsecure-peripherals", "value": False,
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})

    def test_illumination_experiment_retains_full_word_audit_without_readback(self):
        with Machine(self.flash, illumination_experiment=True) as machine:
            for address, value in ((0x40104000, 0xA0), (0x40104004, 0xFF),
                                   (0x40104004, 0xFFFFF), (0x40104000, 0xFFFFF)):
                machine.io(f"writel {address:#x} {value:#x}")
            machine.command("system_reset")
            machine.io("writel 0x40104000 0xa0")
            records = [json.loads(line.split(" ", 1)[1])
                       for line in machine.stderr().splitlines()
                       if line.startswith("EVO_ILLUMINATION ")]
            self.assertEqual([record["value"] for record in records],
                             [0xA0, 0xFF, 0xFFFFF, 0xFFFFF, 0xA0])
            self.assertEqual([record["operation"] for record in records], list(range(1, 6)))
            self.assertTrue(all(not record["physical_effects_modeled"] for record in records))
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                                "property": "x-illumination-experiment", "value": False})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            machine.qtest.write(b"readl 0x40104000\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("illumination-readback-unknown", machine.stderr())

    def test_illumination_experiment_has_finite_budget_and_strict_widths(self):
        for command in ("writeb 0x40104000 1", "writel 0x40104002 1",
                        "writel 0x40104008 1"):
            with self.subTest(command=command), Machine(
                    self.flash, illumination_experiment=True) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("illumination-access-unknown", machine.stderr())
        with Machine(self.flash, illumination_experiment=True) as machine:
            for index in range(512):
                if index == 256:
                    machine.command("system_reset")
                machine.io("writel 0x40104000 0xa0")
            machine.qtest.write(b"writel 0x40104000 0xa0\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("illumination-operation-budget", machine.stderr())
        with Machine(self.flash) as machine:
            machine.qtest.write(b"writel 0x40104000 0xa0\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmapped"', machine.stderr())

    def test_illumination_cpu_write_requires_privilege_and_declared_ns_route(self):
        for unprivileged, shared in ((False, False), (False, True), (True, True)):
            with self.subTest(unprivileged=unprivileged, shared=shared):
                self.security_fixture(True, control_probe=not unprivileged,
                                      control_address=0x40104000, control_write=True,
                                      unprivileged_probe=unprivileged)
                with Machine(self.flash, illumination_experiment=True,
                             nonsecure_peripherals=shared) as machine:
                    if not shared or unprivileged:
                        self.assertEqual(machine.run_until_exit(), 1)
                        self.assertIn("illumination-access-unknown", machine.stderr())
                    else:
                        machine.command("cont")
                        deadline = time.monotonic() + 5
                        while int(machine.io("readl 0x30003000"), 0) == 0:
                            self.assertLess(time.monotonic(), deadline, machine.stderr())
                            time.sleep(0.01)
                        machine.command("stop")
                        self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
                        self.assertIn("EVO_ILLUMINATION ", machine.stderr())

    def test_ptt_word_writes_are_audited_without_readback_or_watchdog_overlap(self):
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        with Machine(self.flash, clock, ptt_experiment=True,
                     watchdog_profile=self.watchdog_profile()) as machine:
            writes = ((8, 0xFFFFF800), (16, 0xFFFFF800), (4, 0x12345678),
                      (12, 0x87654321), (0, 0x80000603), (0, 0x80001643))
            for offset, value in writes:
                machine.io(f"writel {0x50202B00 + offset:#x} {value:#x}")
            records = [json.loads(line.split(" ", 1)[1])
                       for line in machine.stderr().splitlines()
                       if line.startswith("EVO_PTT ")]
            self.assertEqual([record["value"] for record in records],
                             [value for _, value in writes])
            self.assertTrue(all(not record["physical_effects_modeled"] for record in records))
            self.assertEqual(int(machine.io("readl 0x50203004"), 0), 0)
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {"path": "/machine",
                                "property": "x-ptt-experiment", "value": False})
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            machine.qtest.write(b"readl 0x50202b00\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("ptt-readback-unknown", machine.stderr())

    def test_ptt_is_bounded_secure_only_and_off_by_default(self):
        for command in ("writeb 0x50202b00 0", "writel 0x50202b02 0",
                        "writel 0x50202b14 0"):
            with self.subTest(command=command), Machine(
                    self.flash, ptt_experiment=True) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("ptt-access-unknown", machine.stderr())
        with Machine(self.flash, ptt_experiment=True) as machine:
            for index in range(512):
                if index == 256:
                    machine.command("system_reset")
                machine.io("writel 0x50202b00 0x80001643")
            machine.qtest.write(b"writel 0x50202b00 0x80001643\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("ptt-operation-budget", machine.stderr())
        self.security_fixture(True, control_probe=True,
                              control_write=True, control_address=0x50202B00)
        with Machine(self.flash, ptt_experiment=True,
                     nonsecure_peripherals=True) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn("ptt-access-unknown", machine.stderr())
        with Machine(self.flash) as machine:
            machine.qtest.write(b"writel 0x50202b00 0\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmapped"', machine.stderr())

    def test_sysctrl_status_word_requires_explicit_state_and_only_zero_clear(self):
        for address in (0x50200008, 0x50200060):
            with self.subTest(address=address):
                profile = self.profile({f"{address:#x}": 0x80000021})
                with Machine(self.flash, profile) as machine:
                    self.assertEqual(int(machine.io(f"readl {address:#x}"), 0),
                                     0x80000021)
                    machine.io(f"writel {address:#x} 0")
                    self.assertEqual(int(machine.io(f"readl {address:#x}"), 0), 0)
                    machine.command("system_reset")
                    self.assertEqual(int(machine.io(f"readl {address:#x}"), 0),
                                     0x80000021)
                    machine.qtest.write(f"writel {address:#x} 1\n".encode())
                    self.assertEqual(machine.process.wait(timeout=5), 1)
                    self.assertIn("sysctrl-status-clear-only", machine.stderr())
                with Machine(self.flash, self.profile({"0x50200000": 0})) as machine:
                    machine.qtest.write(f"readl {address:#x}\n".encode())
                    self.assertEqual(machine.process.wait(timeout=5), 1)
                    self.assertIn("unknown-sysctrl-state", machine.stderr())
    def test_nvic_priority_width_matches_firmware(self):
        with Machine(self.flash) as machine:
            machine.io("writeb 0xe000ed23 0xff")
            self.assertEqual(int(machine.io("readb 0xe000ed23"), 0), 0xF0)

    def test_mtb_is_not_hidden_by_generic_arm_raz_wi(self):
        with self.flash.open("r+b") as output:
            output.seek(0x214)
            output.write(struct.pack("<I", 0xE0043018))
        with Machine(self.flash) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn('"region":"unmodeled-mtb"', machine.stderr())
            self.assertIn(f'"address":{0xE0043018}', machine.stderr())

    def test_mtb_profile_is_control_only_and_restores_explicit_bits(self):
        profile = self.profile({"0xe0043018": 0x80}, name="mtb.json")
        with Machine(self.flash, mtb_profile=profile) as machine:
            self.assertIn('"RAM_attribution_enforced":false', machine.stderr())
            self.assertEqual(int(machine.io("readl 0xe0043018"), 0), 0x80)
            machine.io("writel 0xe0043018 0x82")
            self.assertEqual(int(machine.io("readl 0xe0043018"), 0), 0x82)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0xe0043018"), 0), 0x80)
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-mtb-profile", "value": "other.json",
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
        for command in ("readl 0xe0043004", "readl 0xe004300c",
                        "readl 0xe0043fc8", "readb 0xe0043018",
                        "writel 0xe0043018 0x81", "writel 0xe0043018 0"):
            with self.subTest(command=command), Machine(self.flash, mtb_profile=profile) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-mtb"', machine.stderr())
        profile = self.profile({"0xe0043018": 1}, name="invalid-mtb.json")
        self.reject("threshold disabled", "-machine", f"ti84-evo,x-mtb-profile={profile}")

    def test_mtb_control_does_not_downgrade_application_ram(self):
        self.security_fixture(True, mpc_probe=True)
        profile = self.profile({"0xe0043018": 0}, name="mtb.json")
        with Machine(self.flash, mtb_profile=profile) as machine:
            machine.io("writel 0xe0043018 2")
            machine.io("writel 0x30000000 0xdeadbeef")
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) == 0:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
            self.assertEqual(int(machine.io("readl 0x30003040"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x30003044"), 0) & 1, 1)
            self.assertEqual(int(machine.io("readl 0x30003048"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x3000304c"), 0) & 1, 1)

    def test_mtb_secure_guest_can_set_ns_bit_preserving_threshold(self):
        with self.flash.open("r+b") as output:
            output.seek(0x200)
            output.write(struct.pack("<6H", 0x4803, 0x6801, 0x2202,
                                     0x4311, 0x6001, 0xE7FE))
            output.seek(0x210)
            output.write(struct.pack("<I", 0xE0043018))
        profile = self.profile({"0xe0043018": 0x80}, name="mtb.json")
        with Machine(self.flash, mtb_profile=profile) as machine:
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0xe0043018"), 0) != 0x82:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")

    def test_mtb_nonsecure_read_preserves_control_but_write_is_refused(self):
        profile = self.profile({"0xe0043018": 2}, name="mtb.json")
        for write in (False, True):
            with self.subTest(write=write):
                self.security_fixture(True, control_probe=True,
                                      control_address=0xE0043018,
                                      control_write=write)
                with Machine(self.flash, mtb_profile=profile) as machine:
                    if write:
                        self.assertEqual(machine.run_until_exit(), 1)
                        self.assertIn('"region":"unmodeled-mtb"', machine.stderr())
                    else:
                        machine.command("cont")
                        deadline = time.monotonic() + 5
                        while int(machine.io("readl 0x30003000"), 0) == 0:
                            self.assertLess(time.monotonic(), deadline, machine.stderr())
                            time.sleep(0.01)
                        machine.command("stop")
                        self.assertEqual(int(machine.io("readl 0x30003000"), 0), 42)
                        self.assertEqual(int(machine.io("readl 0x30003040"), 0), 2)

    def test_unmodeled_debug_registers_are_not_silent_zero_reads(self):
        for address in (0xE0001004, 0xE0042000):
            with self.subTest(address=address):
                with self.flash.open("r+b") as output:
                    output.seek(0x214)
                    output.write(struct.pack("<I", address))
                with Machine(self.flash) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn('"region":"unmodeled-ppb"', machine.stderr())
                    self.assertIn(f'"address":{address}', machine.stderr())

    def test_disabled_itm_tcr_is_explicit_and_survives_reset(self):
        with Machine(self.flash, itm_disabled=True) as machine:
            self.assertIn('"contract":"explicit-disabled-TCR-read-only"', machine.stderr())
            for _ in range(2):
                self.assertEqual(int(machine.io("readl 0xe0000e80"), 0), 0)
                machine.command("system_reset")
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-itm-disabled", "value": False,
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'itm-state'}"})
        with Machine(self.flash) as machine:
            machine.qtest.write(b"readl 0xe0000e80\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn('"region":"unmodeled-ppb"', machine.stderr())

    def test_disabled_itm_does_not_emulate_ports_enable_or_other_debug_registers(self):
        for command in ("readb 0xe0000e80", "readw 0xe0000e80",
                        "readl 0xe0000e81", "readq 0xe0000e80",
                        "writel 0xe0000e80 0", "writel 0xe0000e80 1",
                        "readl 0xe0000000", "readl 0xe0000e00",
                        "writeb 0xe0000000 0x41", "readl 0xe0001004",
                        "readl 0xe0042000"):
            with self.subTest(command=command), Machine(
                    self.flash, itm_disabled=True) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn('"region":"unmodeled-ppb"', machine.stderr())

    def test_native_disabled_itm_read_allows_ns_privileged_but_not_unprivileged(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                self.security_fixture(True, control_probe=not unprivileged,
                                      control_address=0xE0000E80,
                                      unprivileged_probe=unprivileged)
                with Machine(self.flash, itm_disabled=True) as machine:
                    if unprivileged:
                        self.assertEqual(machine.run_until_exit(), 1)
                        self.assertIn('"region":"unmodeled-ppb"', machine.stderr())
                    else:
                        machine.command("cont")
                        deadline = time.monotonic() + 5
                        while int(machine.io("readl 0x30003000"), 0) != 42:
                            self.assertLess(time.monotonic(), deadline, machine.stderr())
                            time.sleep(0.01)
                        machine.command("stop")
                        self.assertEqual(int(machine.io("readl 0x30003040"), 0), 0)

    def test_duplicate_profile_keys_are_rejected(self):
        path = self.root / "duplicate.json"
        path.write_text(
            '{"kind":"synthetic-hypothesis","registers":'
            '{"0x50200020":0,"0x50200020":1}}'
        )
        self.reject("duplicate", "-machine", f"ti84-evo,x-sysctrl-profile={path}")

    def test_unwired_protection_interrupt_is_not_dropped_silently(self):
        self.security_fixture(True, mpc_probe=True, irq_probe=True)
        with Machine(self.flash) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn('"region":"unwired-mpc-interrupt"', machine.stderr())

    def test_nonsecure_guest_cannot_read_the_control_capture(self):
        # The current peripheral IDAU policy permits this SAU NS region.
        # A future stricter hardware IDAU may fault before the device callback.
        self.security_fixture(True, control_probe=True)
        with Machine(self.flash, self.profile({"0x50200020": 0})) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn('"region":"nonsecure-sysctrl-access"', machine.stderr())
            self.assertIn('"secure":false', machine.stderr())

    def test_cache_requires_secure_privileged_guest_access(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                self.security_fixture(True, control_probe=not unprivileged,
                                      control_address=0x50005004,
                                      unprivileged_probe=unprivileged)
                with Machine(self.flash, icache=True) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn('"region":"icache-access"', machine.stderr())
                    secure = "true" if unprivileged else "false"
                    self.assertIn(f'"secure":{secure}', machine.stderr())

    def test_uart_divisor_latches_fifo_transmit_and_reset(self):
        profile = self.profile({"0x50200004": 0, "0x502000fc": 0})
        with Machine(self.flash, profile, "qtest", uart=True) as machine:
            self.assertIn('"input_clock_hz":48000000', machine.stderr())
            machine.io("writel 0x4010600c 0x83")
            machine.io("writel 0x40106004 1")
            machine.io("writel 0x40106000 0x23")
            self.assertEqual(int(machine.io("readl 0x40106004"), 0), 1)
            self.assertEqual(int(machine.io("readl 0x40106000"), 0), 0x23)
            machine.io("writel 0x4010600c 3")
            self.assertEqual(int(machine.io("readl 0x40106004"), 0), 0)
            machine.io("writel 0x40106008 7")
            machine.io("writel 0x4010601c 0x5a")
            self.assertEqual(int(machine.io("readl 0x4010601c"), 0), 0x5A)
            machine.command("cont")
            machine.io("writel 0x40106000 0x41")
            machine.io("clock_step 10000000")
            self.assertEqual((machine.root / "uart.log").read_bytes(), b"A")
            self.assertEqual(int(machine.io("readl 0x40106014"), 0) & 0x60, 0x60)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x4010600c"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x40106004"), 0), 0)

    def test_uart_requires_clock_and_routes_masked_level_irq_17(self):
        self.reject("resolved clock profile", "-machine", "ti84-evo,x-uart=on")
        profile = self.profile({"0x50200004": 0, "0x502000fc": 0})
        with Machine(self.flash, profile, uart=True) as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-uart", "value": False,
                })
            machine.io("irq_intercept_in /machine/armv7m")
            machine.io("writel 0x40106004 2")
            self.assertTrue(machine.irq_levels[17])
            self.assertEqual(int(machine.io("readl 0x40106008"), 0) & 0xF, 2)
            self.assertFalse(machine.irq_levels[17])
            machine.io("writel 0x40106004 0")
            machine.io("writel 0x40106000 0x41")
            self.assertFalse(machine.irq_levels[17])
            machine.io("writel 0x40106004 2")
            self.assertTrue(machine.irq_levels[17])
            machine.command("system_reset")
            machine.io("readl 0x40106004")
            self.assertFalse(machine.irq_levels[17])

    def test_uart_timebase_uses_revision_not_cpu_or_apb_dividers(self):
        for revision, frequency in ((0x110000, 24_000_000), (0x11ABCD, 24_000_000),
                                    (0, 48_000_000), (0x120000, 48_000_000)):
            for config in (0, 0x20000, 0x10100, 0x20200):
                with self.subTest(revision=revision, config=config):
                    profile = self.profile({"0x50200004": config, "0x502000fc": revision,
                                            "0x5020001c": 0})
                    with Machine(self.flash, profile, "qtest", uart=True) as machine:
                        devices = machine.command("qom-list", {"path": "/machine/unattached"})
                        serial = [entry["name"] for entry in devices
                                  if entry["type"] == "child<serial-mm>"]
                        self.assertEqual(len(serial), 1, devices)

                        def baudbase():
                            return machine.command("qom-get", {
                                "path": "/machine/unattached/" + serial[0],
                                "property": "baudbase",
                            })

                        self.assertEqual(baudbase(), frequency // 16)
                        self.assertIn('"clock_source":"revision-selected-fixed"', machine.stderr())
                        machine.io("writel 0x5020001c 0x3431")
                        machine.io(f"writel 0x50200004 {config | 1}")
                        self.assertEqual(baudbase(), frequency // 16)
                        machine.io(f"writel 0x50200004 {config}")
                        self.assertEqual(baudbase(), frequency // 16)
                        machine.command("system_reset")
                        self.assertEqual(baudbase(), frequency // 16)

    def test_uart_pll_switch_preserves_pending_receive_timeout(self):
        for revision, divisor in ((0x110000, 150), (0, 300)):
            with self.subTest(revision=revision):
                profile = self.profile({"0x50200004": 0x20000, "0x502000fc": revision,
                                        "0x5020001c": 0})
                with Machine(self.flash, profile, "qtest", uart=True) as machine:
                    machine.io("irq_intercept_in /machine/armv7m")
                    machine.command("cont")
                    machine.io("writel 0x4010600c 0x83")
                    machine.io(f"writel 0x40106004 {divisor >> 8}")
                    machine.io(f"writel 0x40106000 {divisor & 255}")
                    machine.io("writel 0x4010600c 3")
                    machine.io("writel 0x40106008 0x41")
                    machine.io("writel 0x40106010 0x10")
                    machine.io("writel 0x40106004 1")
                    machine.io("writel 0x40106000 0x41")
                    machine.io("clock_step 1000000")
                    machine.io("writel 0x5020001c 0x3431")
                    machine.io("writel 0x50200004 0x20001")
                    machine.io("clock_step 2999999")
                    self.assertFalse(machine.irq_levels.get(17, False))
                    machine.io("clock_step 1")
                    self.assertTrue(machine.irq_levels[17])
                    self.assertEqual(int(machine.io("readl 0x40106008"), 0) & 0xF, 0xC)
                    self.assertEqual(int(machine.io("readl 0x40106000"), 0), 0x41)
                    self.assertFalse(machine.irq_levels[17])

    def test_gpio_output_set_clear_direction_and_pull_preserve_other_pins(self):
        registers = {f"0x401050{offset:02x}": 0x80000000
                     for offset in (0, 8, 0x18, 0x1C)}
        with Machine(self.flash, gpio_profile=self.profile(registers)) as machine:
            self.assertIn('"external_inputs":"unmodeled"', machine.stderr())
            self.assertIn('"hardware_verified":false', machine.stderr())
            for offset in (8, 0x18, 0x1C):
                machine.io(f"writel {0x40105000 + offset:#x} 0x80000006")
                self.assertEqual(int(machine.io(f"readl {0x40105000 + offset:#x}"), 0),
                                 0x80000006)
            machine.io("writel 0x40105010 6")
            self.assertEqual(int(machine.io("readl 0x40105000"), 0), 0x80000006)
            machine.io("writel 0x40105014 2")
            self.assertEqual(int(machine.io("readl 0x40105000"), 0), 0x80000004)
            machine.io("writel 0x40105000 0x80000002")
            machine.io("writel 0x40105010 4")
            self.assertEqual(int(machine.io("readl 0x40105000"), 0), 0x80000006)
            machine.command("system_reset")
            for address, value in registers.items():
                self.assertEqual(int(machine.io(f"readl {address}"), 0), value)

    def test_gpio_unknown_inputs_irqs_reset_fields_and_other_pins_stop(self):
        profile = self.profile({"0x40105000": 0})
        for command, reason in [
            ("readl 0x40105004", "unknown-gpio-state"),
            ("readl 0x40105008", "unknown-gpio-state"),
            ("readl 0x40105028", "unknown-gpio-state"),
            ("readl 0x40105010", "unknown-gpio-state"),
            ("writeb 0x40105000 2", "unknown-gpio-state"),
            ("writel 0x40105010 1", "unmodeled-gpio-pin"),
            ("writel 0x40105000 0x80", "unmodeled-gpio-pin"),
        ]:
            with self.subTest(command=command), Machine(self.flash, gpio_profile=profile) as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn(reason, machine.stderr())

    def test_gpio_rejects_unprovided_latch_state_on_set_alias(self):
        profile = self.profile({"0x40105008": 0})
        with Machine(self.flash, gpio_profile=profile) as machine:
            machine.qtest.write(b"writel 0x40105010 2\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("unknown-gpio-state", machine.stderr())

    def extended_gpio_profile(self, inputs=0, overrides=None):
        registers = {f"0x401050{offset:02x}": 0
                     for offset in (0, 4, 8, 0x18, 0x1C, 0x20, 0x24,
                                    0x2C, 0x34, 0x38, 0x3C)}
        registers["0x40105004"] = inputs
        registers.update(overrides or {})
        return self.profile(registers, name="extended-gpio.json")

    def set_virtual_gpio_inputs(self, machine, value):
        machine.command("qom-set", {"path": "/machine", "property": "x-gpio-input-levels",
                                   "value": hex(value)})

    def test_extended_gpio_samples_outputs_and_preserves_external_levels_on_reset(self):
        output_mask = (1 << 0) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 12)
        with Machine(self.flash, gpio_profile=self.extended_gpio_profile(0xA00)) as m:
            m.io(f"writel 0x40105008 {output_mask}")
            m.io(f"writel 0x40105010 {output_mask}")
            self.assertEqual(int(m.io("readl 0x40105004"), 0), output_mask | 0xA00)
            m.io("writel 0x40105014 1")
            self.set_virtual_gpio_inputs(m, 0)
            self.assertEqual(int(m.io("readl 0x40105004"), 0), output_mask & ~1)
            m.command("system_reset")
            self.assertEqual(int(m.io("readl 0x40105004"), 0), 0)
            self.assertEqual(m.command("qom-get", {
                "path": "/machine", "property": "x-gpio-input-levels"}), "0x00000000")
            for value in ("-1", "0x2000", "not-a-number"):
                with self.assertRaisesRegex(AssertionError, "13-bit unsigned"):
                    m.command("qom-set", {"path": "/machine",
                              "property": "x-gpio-input-levels", "value": value})

    def test_extended_gpio_edge_level_mask_and_ack_drive_irq24(self):
        bit = 1 << 9
        with Machine(self.flash, gpio_profile=self.extended_gpio_profile()) as m:
            m.io("irq_intercept_in /machine/armv7m")
            m.io(f"writel 0x40105020 {bit}")
            m.io(f"writel 0x4010502c {bit}")
            self.set_virtual_gpio_inputs(m, bit)
            self.assertEqual(int(m.io("readl 0x40105024"), 0), bit)
            self.assertEqual(int(m.io("readl 0x40105028"), 0), 0)
            self.assertFalse(m.irq_levels.get(24, False))
            m.io("writel 0x4010502c 0")
            self.assertTrue(m.irq_levels[24])
            m.io(f"writel 0x40105030 {bit}")
            self.assertEqual(int(m.io("readl 0x40105024"), 0), 0)
            self.assertFalse(m.irq_levels[24])
            self.set_virtual_gpio_inputs(m, 0)
            self.assertEqual(int(m.io("readl 0x40105024"), 0), 0)
            m.io(f"writel 0x4010503c {bit}")
            self.set_virtual_gpio_inputs(m, bit)
            self.assertEqual(int(m.io("readl 0x40105024"), 0), 0)
            self.set_virtual_gpio_inputs(m, 0)
            self.assertEqual(int(m.io("readl 0x40105024"), 0), bit)
            m.io(f"writel 0x40105030 {bit}")
            m.io(f"writel 0x40105038 {bit}")
            for level in (bit, 0):
                self.set_virtual_gpio_inputs(m, level)
                self.assertEqual(int(m.io("readl 0x40105024"), 0), bit)
                m.io(f"writel 0x40105030 {bit}")
            m.io("writel 0x40105020 0")
            self.set_virtual_gpio_inputs(m, bit)
            m.io(f"writel 0x40105020 {bit}")
            self.assertEqual(int(m.io("readl 0x40105024"), 0), 0)
            m.io("writel 0x4010503c 0")
            m.io(f"writel 0x40105034 {bit}")
            self.assertEqual(int(m.io("readl 0x40105024"), 0), bit)
            m.io(f"writel 0x40105030 {bit}")
            self.assertEqual(int(m.io("readl 0x40105024"), 0), bit)
            self.set_virtual_gpio_inputs(m, 0)
            self.assertEqual(int(m.io("readl 0x40105028"), 0), 0)
            self.assertFalse(m.irq_levels[24])
            m.io(f"writel 0x4010503c {bit}")
            self.assertEqual(int(m.io("readl 0x40105028"), 0), bit)
            self.assertTrue(m.irq_levels[24])

    def test_extended_gpio_level_irq_reaches_nvic_after_cold_and_warm_reset(self):
        self.nvic_pending_fixture()
        bit = 1 << 9
        gpio = self.extended_gpio_profile(bit, {
            "0x40105020": bit, "0x40105034": bit,
        })
        with Machine(self.flash, gpio_profile=gpio) as m:
            self.assert_pending_irq_on_resets(m, 1 << 24)

    def test_extended_gpio_requires_complete_profile_and_readonly_inputs_status(self):
        partial = self.profile({"0x40105004": 0}, name="partial-gpio.json")
        self.reject("requires all 11 registers", "-machine",
                    f"ti84-evo,x-gpio-profile={partial}")
        for overrides in ({"0x40105004": 0x2000}, {"0x40105024": 0x2000}):
            profile = self.extended_gpio_profile(overrides=overrides)
            self.reject("only logical pins", "-machine", f"ti84-evo,x-gpio-profile={profile}")
        profile = self.extended_gpio_profile()
        for command in ("writel 0x40105004 0", "writel 0x40105024 0",
                        "readb 0x40105004", "writel 0x40105030 0x2000"):
            with self.subTest(command=command), Machine(self.flash, gpio_profile=profile) as m:
                m.qtest.write((command + "\n").encode())
                self.assertEqual(m.process.wait(timeout=5), 1)
                self.assertIn("gpio", m.stderr())

    def test_extended_gpio_threshold_outputs_do_not_fabricate_comparator_voltage(self):
        mask = (1 << 5) | (1 << 7) | (1 << 12)
        with Machine(self.flash, gpio_profile=self.extended_gpio_profile()) as m:
            m.io(f"writel 0x40105008 {mask}")
            for sample in (0, 1 << 11):
                self.set_virtual_gpio_inputs(m, sample)
                for index in range(8):
                    outputs = ((index >> 2) & 1) << 5
                    outputs |= ((index >> 1) & 1) << 7
                    outputs |= (index & 1) << 12
                    m.io(f"writel 0x40105000 {outputs}")
                    value = int(m.io("readl 0x40105004"), 0)
                    self.assertEqual(value & (1 << 11), sample)
                    self.assertEqual(value & mask, outputs)

    def test_gpio_profile_scope_lifetime_and_migration(self):
        for registers, reason in [({"0x50200020": 0}, "unrecognized"),
                                  ({"0x40105010": 0}, "unrecognized"),
                                  ({"0x40105000": True}, "unsigned 32-bit")]:
            path = self.profile(registers)
            self.reject(reason, "-machine", f"ti84-evo,x-gpio-profile={path}")
        with Machine(self.flash, gpio_profile=self.profile({"0x40105000": 0})) as machine:
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-gpio-profile", "value": "other.json",
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})

    def test_gpio_does_not_invent_nonsecure_peripheral_permissions(self):
        self.security_fixture(True, control_probe=True, control_address=0x40105008)
        profile = self.profile({"0x40105008": 0})
        with Machine(self.flash, gpio_profile=profile) as machine:
            self.assertEqual(machine.run_until_exit(), 1)
            self.assertIn('"region":"unverified-gpio-access"', machine.stderr())
            self.assertIn('"secure":false', machine.stderr())

    def test_profile_clock_reaches_the_actual_cpu_clock_input(self):
        for config, revision, pll, hz in [
            (0, 0, None, 48000000),
            (0x20100, 0, None, 24000000),
            (0, 0x110000, None, 48000000),
            (1, 0x110000, (52 << 8) | (3 << 4), 156000000),
            (0x101, 0x110000, (52 << 8) | (3 << 4), 78000000),
            (1, 0x110000, 16 << 8, 6000000),
        ]:
            with self.subTest(config=config, revision=revision, pll=pll):
                registers = {"0x50200004": config, "0x502000fc": revision}
                if pll is not None:
                    registers["0x5020001c"] = pll
                with Machine(self.flash, self.profile(registers), "qtest") as machine:
                    period = machine.command("qom-get", {
                        "path": "/machine/cpuclk", "property": "qtest-clock-period",
                    })
                    cpu_period = machine.command("qom-get", {
                        "path": "/machine/armv7m/cpuclk",
                        "property": "qtest-clock-period",
                    })
                    self.assertEqual(period, (1_000_000_000 << 32) // hz)
                    self.assertEqual(cpu_period, period)
                    clock = next(json.loads(line.split(" ", 1)[1]) for line
                                 in machine.stderr().splitlines()
                                 if line.startswith("EVO_CLOCK_HYPOTHESIS "))
                    self.assertEqual(clock["configured_qemu_cpu_hz"], hz)
                    self.assertFalse(clock["timing_validated"])
                    machine.command("system_reset")
                    self.assertEqual(machine.command("qom-get", {
                        "path": "/machine/armv7m/cpuclk",
                        "property": "qtest-clock-period",
                    }), period)

    def test_incomplete_clock_profile_does_not_invent_missing_pll_state(self):
        profile = self.profile({"0x50200004": 1, "0x502000fc": 0x110000})
        with Machine(self.flash, profile, "qtest") as machine:
            self.assertNotIn("EVO_CLOCK_HYPOTHESIS ", machine.stderr())
            self.assertEqual(machine.command("qom-get", {
                "path": "/machine/cpuclk", "property": "qtest-clock-period",
            }), (1_000_000_000 << 32) // 100000000)
            machine.qtest.write(b"readl 0x5020001c\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("unknown-sysctrl-state", machine.stderr())

    def test_profile_cannot_select_a_zero_cpu_clock(self):
        path = self.profile({"0x50200004": 1, "0x502000fc": 0x110000,
                             "0x5020001c": 0})
        self.reject("invalid CPU clock", "-machine", f"ti84-evo,x-sysctrl-profile={path}")

    def test_profile_clock_controls_systick_in_virtual_time(self):
        for divider, expected_count, expires in [(0, 2400, True), (0x100, 3600, False)]:
            with self.subTest(divider=divider):
                profile = self.profile({"0x50200004": divider, "0x502000fc": 0})
                with Machine(self.flash, profile, "qtest") as machine:
                    machine.command("cont")
                    machine.io("writel 0xe000e014 4799")
                    machine.io("writel 0xe000e018 0")
                    machine.io("writel 0xe000e010 5")
                    machine.io("clock_step 50000")
                    self.assertEqual(int(machine.io("readl 0xe000e018"), 0), expected_count)
                    self.assertEqual(int(machine.io("readl 0xe000e010"), 0) & 0x10000, 0)
                    machine.io("clock_step 51000")
                    self.assertEqual(bool(int(machine.io("readl 0xe000e010"), 0) & 0x10000),
                                     expires)

    def test_firmware_pll_restore_sequence_drives_status_and_cpu_clock(self):
        profile = self.profile({"0x50200004": 0, "0x502000fc": 0x110000,
                                "0x5020001c": 0})
        with Machine(self.flash, profile, "qtest") as machine:
            def period():
                return machine.command("qom-get", {
                    "path": "/machine/armv7m/cpuclk",
                    "property": "qtest-clock-period",
                })

            self.assertEqual(period(), (1_000_000_000 << 32) // 48000000)
            machine.io("writel 0x5020001c 0x3430")
            self.assertEqual(int(machine.io("readl 0x5020001c"), 0), 0x3430)
            machine.io("writel 0x5020001c 0x3431")
            self.assertEqual(int(machine.io("readl 0x5020001c"), 0), 0x3433)
            self.assertEqual(period(), (1_000_000_000 << 32) // 48000000)
            machine.io("writel 0x50200004 1")
            self.assertEqual(period(), (1_000_000_000 << 32) // 156000000)
            machine.io("writel 0x50200004 0")
            machine.io("writel 0x5020001c 0x3432")
            self.assertEqual(int(machine.io("readl 0x5020001c"), 0), 0x3430)
            self.assertEqual(period(), (1_000_000_000 << 32) // 48000000)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x5020001c"), 0), 0)
            self.assertEqual(int(machine.io("readl 0x50200004"), 0), 0)

    def test_invalid_runtime_pll_multiplier_is_rejected(self):
        profile = self.profile({"0x5020001c": 0})
        with Machine(self.flash, profile) as machine:
            machine.qtest.write(b"writel 0x5020001c 1\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("invalid-pll-multiplier", machine.stderr())

    def test_source_switch_with_unknown_pll_fails_instead_of_retaining_old_clock(self):
        profile = self.profile({"0x50200004": 0, "0x502000fc": 0x110000})
        with Machine(self.flash, profile) as machine:
            machine.qtest.write(b"writel 0x50200004 1\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("unknown-clock-state", machine.stderr())

    def test_reset_restores_incomplete_profile_provisional_clock(self):
        profile = self.profile({"0x50200004": 1, "0x502000fc": 0x110000})
        with Machine(self.flash, profile, "qtest") as machine:
            machine.io("writel 0x50200004 0")
            machine.command("system_reset")
            self.assertEqual(machine.command("qom-get", {
                "path": "/machine/armv7m/cpuclk", "property": "qtest-clock-period",
            }), (1_000_000_000 << 32) // 100000000)

    def test_disabled_pll_cannot_drive_the_cpu(self):
        for initial_config, initial_pll, command in [
            (0, 0x3430, b"writel 0x50200004 1\n"),
            (1, 0x3433, b"writel 0x5020001c 0x3430\n"),
            (0, 0, b"writel 0x50200004 1\n"),
        ]:
            profile = self.profile({"0x50200004": initial_config, "0x502000fc": 0x110000,
                                    "0x5020001c": initial_pll})
            with self.subTest(command=command), Machine(self.flash, profile) as machine:
                machine.qtest.write(command)
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("pll-source-unlocked", machine.stderr())

    def test_cache_control_strobes_are_actions_not_sticky_latches(self):
        with Machine(self.flash, icache=True) as machine:
            self.assertIn('"hardware_verified":false', machine.stderr())
            self.assertEqual(int(machine.io("readl 0x50005004"), 0), 0x40)
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 0)
            machine.io("writel 0x50005004 0x5d")
            self.assertEqual(int(machine.io("readl 0x50005004"), 0), 0x49)
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 5)
            machine.io("writel 0x50005104 1")
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 4)
            machine.io("writel 0x50005004 0x48")
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 6)
            machine.io("writel 0x50005104 6")
            machine.io("writel 0x50005004 0x4c")
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 1)
            machine.command("system_reset")
            self.assertEqual(int(machine.io("readl 0x50005004"), 0), 0x40)
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 0)

    def test_cache_irq_is_masked_level_and_can_be_acknowledged(self):
        with Machine(self.flash, icache=True) as machine:
            machine.io("irq_intercept_in /machine/armv7m")
            machine.io("writel 0x50005004 0x5d")
            self.assertFalse(machine.irq_levels.get(10, False))
            machine.io("writel 0x50005108 1")
            self.assertTrue(machine.irq_levels[10])
            self.assertEqual(int(machine.io("readl 0x50005108"), 0), 1)
            machine.io("writel 0x50005104 1")
            self.assertFalse(machine.irq_levels[10])
            self.assertEqual(int(machine.io("readl 0x50005100"), 0), 4)
            machine.io("writel 0x50005108 4")
            self.assertTrue(machine.irq_levels[10])
            machine.io("writel 0x50005108 0")
            self.assertFalse(machine.irq_levels[10])
            machine.io("writel 0x50005108 4")
            machine.command("system_reset")
            machine.io("readl 0x50005108")
            self.assertFalse(machine.irq_levels[10])

    def test_cache_does_not_fabricate_geometry_or_statistics(self):
        for address in (0x50005000, 0x50005300, 0x50005FE0):
            with self.subTest(address=address), Machine(self.flash, icache=True) as machine:
                machine.qtest.write(f"readl {address:#x}\n".encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("unmodeled-icache-register", machine.stderr())

    def test_cache_unsupported_writes_fail_and_configuration_cannot_change_live(self):
        for command in (b"writeb 0x50005004 1\n", b"writel 0x50005004 0x80\n"):
            with self.subTest(command=command), Machine(self.flash, icache=True) as machine:
                with self.assertRaisesRegex(AssertionError, "startup-only"):
                    machine.command("qom-set", {
                        "path": "/machine", "property": "x-icache", "value": False,
                    })
                with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                    machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
                machine.qtest.write(command)
                self.assertEqual(machine.process.wait(timeout=5), 1)

    def timer_profile(self, overrides=None):
        registers = {f"0x{TIMER_BASE + offset:08x}": 0 for offset in range(0, 0x3C, 4)}
        registers["0x40101038"] = 0x1FF
        if overrides is not None:
            registers.update(overrides)
        return self.profile(registers, name="timer.json")

    def timer_machine(self):
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0x110000,
                              "0x5020001c": 0})
        return Machine(self.flash, clock, "qtest", timer_profile=self.timer_profile())

    def timer_read(self, machine, offset):
        return int(machine.io(f"readl {TIMER_BASE + offset:#x}"), 0)

    def timer_write(self, machine, offset, value):
        machine.io(f"writel {TIMER_BASE + offset:#x} {value:#x}")

    def timer_program(self, machine, channel, count, reload, *,
                      match1=0xFFFFFFFF, match2=0xFFFFFFFF, up=False,
                      external=True, overflow=False):
        control = self.timer_read(machine, 0x30)
        control &= ~((7 << (3 * channel)) | (1 << (9 + channel)))
        self.timer_write(machine, 0x30, control)
        for offset, value in enumerate((count, reload, match1, match2)):
            self.timer_write(machine, channel * 0x10 + offset * 4, value)
        self.timer_write(machine, 0x34, 7 << (3 * channel))
        control |= (1 | (int(external) << 1) | (int(overflow) << 2)) << (3 * channel)
        control |= int(up) << (9 + channel)
        self.timer_write(machine, 0x30, control)

    def test_timer_requires_complete_explicit_state_and_clock(self):
        timer = self.timer_profile()
        self.reject("resolved clock profile", "-machine",
                    f"ti84-evo,x-timer-profile={timer}")
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        incomplete = self.profile({"0x40101030": 0}, name="timer-incomplete.json")
        self.reject("all 15 registers", "-machine",
                    f"ti84-evo,x-sysctrl-profile={clock},x-timer-profile={incomplete}")
        invalid = self.timer_profile({"0x40101030": 0x10000})
        self.reject("unmodeled reset bits", "-machine",
                    f"ti84-evo,x-sysctrl-profile={clock},x-timer-profile={invalid}")

    def test_timer_firmware_reload_sequence_and_external_clock(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            self.assertIn('"external_clock_hz":32768', machine.stderr())
            self.timer_write(machine, 0x30, 0)
            self.timer_write(machine, 0x34, 0x20)
            self.timer_write(machine, 0x14, 0xFFFFFFFF)
            self.timer_write(machine, 0x38, self.timer_read(machine, 0x38) & ~0x20)
            self.assertEqual(self.timer_read(machine, 0x10), 0)
            self.timer_write(machine, 0x30, 0x10)
            self.timer_write(machine, 0x10, self.timer_read(machine, 0x14))
            self.timer_write(machine, 0x30, 0x18)
            machine.io("clock_step 1000000000")
            self.assertEqual(self.timer_read(machine, 0x10), 0xFFFFFFFF - 32768)
            self.assertEqual(self.timer_read(machine, 0x14), 0xFFFFFFFF)
            self.assertEqual(self.timer_read(machine, 0x34), 0)

    def test_timer_arithmetic_matches_independent_tick_oracle(self):
        rng = random.Random(0x84)
        edges = [0, 1, 2, 0xFFFFFFFE, 0xFFFFFFFF]
        cases = [(up, count, reload, 0, 0xFFFFFFFF, ticks)
                 for up in (False, True) for count in edges
                 for reload in (0, 1, 0xFFFFFFFF) for ticks in (0, 1, 2, 9)]
        cases.extend((bool(rng.randrange(2)), rng.randrange(32), rng.randrange(32),
                      rng.randrange(32), rng.randrange(32), rng.randrange(100))
                     for _ in range(100))
        with self.timer_machine() as machine:
            machine.command("cont")
            for up, count, reload, match1, match2, ticks in cases:
                with self.subTest(up=up, count=count, reload=reload,
                                  matches=(match1, match2), ticks=ticks):
                    self.timer_program(machine, 0, count, reload, up=up,
                                       match1=match1, match2=match2)
                    expected, events = count, 0
                    for _ in range(ticks):
                        if expected == (0xFFFFFFFF if up else 0):
                            expected = reload
                            events |= 4
                        else:
                            expected += 1 if up else -1
                        if expected == match1:
                            events |= 1
                        if expected == match2:
                            events |= 2
                    if ticks:
                        machine.io(f"clock_step {(ticks * 1_000_000_000 + 32767) // 32768}")
                    self.assertEqual(self.timer_read(machine, 0), expected)
                    self.assertEqual(self.timer_read(machine, 0x34), events)

    def test_timer_three_irqs_masked_raw_events_and_partial_ack(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            self.timer_write(machine, 0x38, 0)
            for channel in range(3):
                self.timer_program(machine, channel, 3, 3, match1=2 - channel,
                                   match2=2 - channel, overflow=True)
            machine.io("clock_step 30518")
            self.assertTrue(machine.irq_levels[1])
            self.assertFalse(machine.irq_levels.get(2, False))
            self.assertFalse(machine.irq_levels.get(3, False))
            self.assertEqual(self.timer_read(machine, 0x34), 3)
            self.timer_write(machine, 0x34, 3)
            self.assertFalse(machine.irq_levels[1])
            machine.io("clock_step 30518")
            self.assertTrue(machine.irq_levels[2])
            machine.io("clock_step 30518")
            self.assertTrue(machine.irq_levels[3])
            self.assertEqual(self.timer_read(machine, 0x34), (3 << 3) | (3 << 6))
            self.timer_write(machine, 0x38, 0x1FF)
            self.assertFalse(any(machine.irq_levels.get(irq, False) for irq in (1, 2, 3)))
            self.timer_write(machine, 0x38, 0x1FF & ~(1 << 3))
            self.assertTrue(machine.irq_levels[2])
            self.timer_write(machine, 0x34, 1 << 3)
            self.assertFalse(machine.irq_levels[2])
            self.assertEqual(self.timer_read(machine, 0x34), (1 << 4) | (3 << 6))

    def test_timer_overflow_gate_does_not_stop_counting_or_clear_status(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            self.timer_write(machine, 0x38, 0x1FB)
            self.timer_program(machine, 0, 0, 1)
            machine.io("clock_step 30517")
            self.assertEqual(self.timer_read(machine, 0), 0)
            self.assertEqual(self.timer_read(machine, 0x34), 0)
            machine.io("clock_step 1")
            self.assertEqual(self.timer_read(machine, 0), 1)
            self.assertEqual(self.timer_read(machine, 0x34), 4)
            self.assertFalse(machine.irq_levels.get(1, False))
            self.timer_write(machine, 0x30, 7)
            self.assertTrue(machine.irq_levels[1])
            self.timer_write(machine, 0x34, 4)
            self.assertFalse(machine.irq_levels[1])
            self.assertEqual(self.timer_read(machine, 0x34), 0)

    def test_timer_full_width_and_zero_reload_have_bounded_catchup(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            self.timer_program(machine, 0, 0xFFFFFFFF, 0xFFFFFFFF,
                               match1=0, match2=0xFFFFFFFF)
            machine.io(f"clock_step {(1 << 32) * 17 * 1_000_000_000 // 32768}")
            self.assertEqual(self.timer_read(machine, 0), 0xFFFFFFFF)
            self.assertEqual(self.timer_read(machine, 0x34), 7)
            self.timer_program(machine, 0, 0, 0, match1=0, match2=0)
            machine.io("clock_step 1000000000")
            self.assertEqual(self.timer_read(machine, 0), 0)
            self.assertEqual(self.timer_read(machine, 0x34), 7)

    def test_timer_fractional_progress_pause_and_count_write_phase(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            self.timer_program(machine, 0, 100000, 100000)
            for _ in range(1000):
                machine.io("clock_step 1000000")
                self.timer_read(machine, 0)
            self.assertEqual(self.timer_read(machine, 0), 100000 - 32768)
            self.timer_program(machine, 0, 100, 100)
            machine.io("clock_step 10000")
            self.timer_write(machine, 0x30, 2)
            machine.io("clock_step 1000000")
            self.assertEqual(self.timer_read(machine, 0), 100)
            self.timer_write(machine, 0x30, 3)
            machine.io("clock_step 20517")
            self.assertEqual(self.timer_read(machine, 0), 100)
            machine.io("clock_step 1")
            self.assertEqual(self.timer_read(machine, 0), 99)
            self.timer_write(machine, 4, 7)
            self.assertEqual(self.timer_read(machine, 0), 99)
            self.timer_write(machine, 0, 23)
            machine.io("clock_step 30517")
            self.assertEqual(self.timer_read(machine, 0), 23)
            machine.io("clock_step 1")
            self.assertEqual(self.timer_read(machine, 0), 22)

    def test_timer_apb_changes_preserve_phase_without_changing_external_rate(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            self.timer_program(machine, 0, 1000000, 1000000, external=False)
            self.timer_program(machine, 1, 1000000, 1000000)
            machine.io("clock_step 1000")
            self.assertEqual(self.timer_read(machine, 0), 1000000 - 48)
            self.assertEqual(self.timer_read(machine, 0x10), 1000000)
            machine.io("writel 0x5020001c 0x3431")
            machine.io("writel 0x50200004 1")
            machine.io("clock_step 1000")
            self.assertEqual(self.timer_read(machine, 0), 1000000 - 48 - 156)
            self.timer_program(machine, 0, 100, 100, external=False)
            machine.io("clock_step 1")
            machine.io("writel 0x50200004 0")
            machine.io("clock_step 17")
            self.assertEqual(self.timer_read(machine, 0), 100)
            machine.io("clock_step 1")
            self.assertEqual(self.timer_read(machine, 0), 99)
            machine.io(f"clock_step {1_000_000_000 - 2019}")
            self.assertEqual(self.timer_read(machine, 0x10), 1000000 - 32768)

    def test_timer_large_jump_equals_incremental_advancement(self):
        outcomes = []
        for steps in ([1_000_000_000], [100_000_000] * 10):
            with self.timer_machine() as machine:
                machine.command("cont")
                self.timer_program(machine, 0, 7, 3, match1=1, match2=2, overflow=True)
                for step in steps:
                    machine.io(f"clock_step {step}")
                outcomes.append([self.timer_read(machine, offset)
                                 for offset in (0, 4, 8, 12, 0x30, 0x34, 0x38)])
        self.assertEqual(outcomes[0], outcomes[1])

    def test_timer_reset_cancels_events_and_irq_and_profiles_are_startup_only(self):
        with self.timer_machine() as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            self.timer_write(machine, 0x38, 0)
            for channel in range(3):
                self.timer_program(machine, channel, 1, 1, match1=0, match2=0)
            machine.io("clock_step 30518")
            self.assertTrue(all(machine.irq_levels[irq] for irq in (1, 2, 3)))
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-timer-profile", "value": "other.json",
                })
            with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
            machine.command("system_reset")
            machine.io("clock_step 1000000000")
            self.assertFalse(any(machine.irq_levels[irq] for irq in (1, 2, 3)))
            self.assertEqual(self.timer_read(machine, 0x30), 0)
            self.assertEqual(self.timer_read(machine, 0x34), 0)
            self.assertEqual(self.timer_read(machine, 0), 0)

    def test_timer_unknown_widths_registers_and_control_bits_fail(self):
        for command in ("readb 0x40101000", "readl 0x4010103c",
                        "writel 0x40101030 0x1000", "writel 0x40101034 0x200"):
            with self.subTest(command=command), self.timer_machine() as machine:
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("unmodeled-timer-", machine.stderr())

    def nvic_pending_fixture(self):
        with self.flash.open("r+b") as output:
            output.seek(0x200)
            output.write(struct.pack("<6H", 0x4803, 0x6801, 0x4A03, 0x6011, 0xE7FE, 0xBF00))
            output.seek(0x210)
            output.write(struct.pack("<II", 0xE000E200, 0x30003000))

    def assert_pending_irq_on_resets(self, machine, mask):
        for warm in (False, True):
            with self.subTest(warm=warm):
                machine.io("writel 0x30003000 0xffffffff")
                if warm:
                    machine.command("system_reset")
                machine.command("cont")
                deadline = time.monotonic() + 5
                while True:
                    pending = int(machine.io("readl 0x30003000"), 0)
                    if pending != 0xFFFFFFFF:
                        break
                    self.assertLess(time.monotonic(), deadline, machine.stderr())
                    time.sleep(0.01)
                machine.command("stop")
                self.assertEqual(pending & mask, mask)

    def test_timer_profile_pending_irq_reaches_nvic_after_cold_and_warm_reset(self):
        self.nvic_pending_fixture()
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        timer = self.timer_profile({"0x40101030": 4, "0x40101034": 4,
                                    "0x40101038": 0x1FB})
        with Machine(self.flash, clock, timer_profile=timer) as machine:
            self.assert_pending_irq_on_resets(machine, 2)

    def test_timer_does_not_guess_nonsecure_or_unprivileged_permissions(self):
        for unprivileged in (False, True):
            self.security_fixture(True, control_probe=not unprivileged,
                                  control_address=0x40101030,
                                  unprivileged_probe=unprivileged)
            clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
            with Machine(self.flash, clock, timer_profile=self.timer_profile()) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn("unmodeled-timer-access", machine.stderr())

    def test_sha256_rejects_nonsecure_or_unprivileged_cpu_access(self):
        for unprivileged in (False, True):
            self.security_fixture(True, control_probe=not unprivileged,
                                  control_address=0x50002000,
                                  unprivileged_probe=unprivileged)
            with Machine(self.flash, sha256=True) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn("sha256-nonsecure-or-unprivileged", machine.stderr())

    def watchdog_profile(self, overrides=None):
        registers = {f"0x{WATCHDOG_BASE + offset:08x}": 0 for offset in (0, 4, 12, 16)}
        if overrides is not None:
            registers.update(overrides)
        return self.profile(registers, name="watchdog.json")

    def watchdog_machine(self):
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0x110000,
                              "0x5020001c": 0})
        return Machine(self.flash, clock, "qtest", watchdog_profile=self.watchdog_profile())

    def watchdog_write(self, machine, offset, value):
        machine.io(f"writel {WATCHDOG_BASE + offset:#x} {value:#x}")

    def watchdog_read(self, machine, offset):
        return int(machine.io(f"readl {WATCHDOG_BASE + offset:#x}"), 0)

    def watchdog_start(self, machine, ticks, control=0x1D):
        self.watchdog_write(machine, 12, 0)
        self.watchdog_write(machine, 20, 1)
        self.watchdog_write(machine, 4, ticks)
        self.watchdog_write(machine, 8, 0x5AB9)
        self.watchdog_write(machine, 12, control)

    def test_watchdog_requires_complete_profile_clock_and_known_bits(self):
        profile = self.watchdog_profile()
        self.reject("resolved clock profile", "-machine",
                    f"ti84-evo,x-watchdog-profile={profile}")
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        incomplete = self.profile({"0x5020300c": 0}, name="watchdog-short.json")
        self.reject("all 4 registers", "-machine",
                    f"ti84-evo,x-sysctrl-profile={clock},x-watchdog-profile={incomplete}")
        invalid = self.watchdog_profile({"0x5020300c": 0x20})
        self.reject("unmodeled reset bits", "-machine",
                    f"ti84-evo,x-sysctrl-profile={clock},x-watchdog-profile={invalid}")

    def test_watchdog_firmware_timeout_irq_ack_and_restart_are_distinct(self):
        with self.watchdog_machine() as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            self.watchdog_start(machine, 2457600)
            machine.io("clock_step 74999999999")
            self.assertEqual(self.watchdog_read(machine, 0), 1)
            self.assertEqual(self.watchdog_read(machine, 16), 0)
            self.assertFalse(machine.irq_levels.get(12, False))
            machine.io("clock_step 1")
            self.assertEqual(self.watchdog_read(machine, 0), 0)
            self.assertEqual(self.watchdog_read(machine, 16), 1)
            self.assertTrue(machine.irq_levels[12])
            self.watchdog_write(machine, 20, 1)
            self.assertFalse(machine.irq_levels[12])
            machine.io("clock_step 1000000000")
            self.assertEqual(self.watchdog_read(machine, 16), 0)
            self.watchdog_write(machine, 4, 1)
            self.watchdog_write(machine, 8, 0x5AB9)
            machine.io("clock_step 30518")
            self.assertTrue(machine.irq_levels[12])
            self.watchdog_write(machine, 8, 0x5AB9)
            self.assertEqual(self.watchdog_read(machine, 16), 1)
            self.assertTrue(machine.irq_levels[12])
            self.watchdog_write(machine, 12, 0x11)
            self.assertFalse(machine.irq_levels[12])
            self.watchdog_write(machine, 12, 0x15)
            self.assertTrue(machine.irq_levels[12])

    def test_watchdog_pause_feed_and_clock_changes_preserve_remaining_progress(self):
        with self.watchdog_machine() as machine:
            machine.command("cont")
            self.watchdog_start(machine, 100)
            machine.io("clock_step 10000")
            self.watchdog_write(machine, 12, 0x1C)
            machine.io("clock_step 1000000")
            self.assertEqual(self.watchdog_read(machine, 0), 100)
            self.watchdog_write(machine, 12, 0x1D)
            machine.io("clock_step 20517")
            self.assertEqual(self.watchdog_read(machine, 0), 100)
            machine.io("clock_step 1")
            self.assertEqual(self.watchdog_read(machine, 0), 99)
            self.watchdog_write(machine, 4, 1000)
            self.assertEqual(self.watchdog_read(machine, 0), 99)
            self.watchdog_write(machine, 8, 0x5AB9)
            self.assertEqual(self.watchdog_read(machine, 0), 1000)
            self.watchdog_start(machine, 1000, 5)
            machine.io("clock_step 1000")
            self.assertEqual(self.watchdog_read(machine, 0), 952)
            machine.io("writel 0x5020001c 0x3431")
            machine.io("writel 0x50200004 1")
            machine.io("clock_step 1000")
            self.assertEqual(self.watchdog_read(machine, 0), 796)
            self.watchdog_start(machine, 100)
            machine.io("clock_step 1000000")
            self.assertEqual(self.watchdog_read(machine, 0), 68)

    def test_watchdog_system_reset_action_resets_devices_not_just_status(self):
        with self.watchdog_machine() as machine:
            machine.io("writel 0x2017fffc 0x12345678")
            machine.command("cont")
            machine.events.clear()
            self.watchdog_start(machine, 1, 0x13)
            machine.io("clock_step 30518")
            deadline = time.monotonic() + 5
            while not any(event["event"] == "RESET" for event in machine.events):
                machine.command("query-status")
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            self.assertTrue(any(event["event"] == "WATCHDOG" and
                                event["data"]["action"] == "reset" for event in machine.events))
            self.assertEqual(self.watchdog_read(machine, 12), 0)
            self.assertEqual(self.watchdog_read(machine, 16), 0)
            self.assertEqual(self.watchdog_read(machine, 0), 0)
            self.assertEqual(int(machine.io("readl 0x2017fffc"), 0), 0x12345678)

    def test_watchdog_zero_reload_respects_qemu_action_and_fires_once(self):
        with self.watchdog_machine() as machine:
            machine.command("cont")
            machine.command("watchdog-set-action", {"action": "none"})
            machine.events.clear()
            self.watchdog_start(machine, 0, 0x13)
            machine.io("clock_step 1")
            machine.command("query-status")
            self.assertEqual(self.watchdog_read(machine, 16), 1)
            machine.io("clock_step 1000000000")
            machine.command("query-status")
            events = [event for event in machine.events if event["event"] == "WATCHDOG"]
            self.assertEqual(len(events), 1, machine.events)
            self.assertEqual(events[0]["data"]["action"], "none")
            self.assertFalse(any(event["event"] == "RESET" for event in machine.events))

    def test_watchdog_does_not_drop_unwired_external_only_expiry(self):
        with self.watchdog_machine() as machine:
            machine.command("cont")
            self.watchdog_start(machine, 1, 0x19)
            machine.qtest.write(b"clock_step 30518\n")
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("unwired-watchdog-external-output", machine.stderr())

    def test_watchdog_pending_irq_and_timer_irq_survive_cold_and_warm_reset(self):
        self.nvic_pending_fixture()
        clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
        watchdog = self.watchdog_profile({"0x5020300c": 4, "0x50203010": 1})
        timer = self.timer_profile({"0x40101030": 4, "0x40101034": 4,
                                    "0x40101038": 0x1FB})
        for together in (False, True):
            with self.subTest(together=together), Machine(
                    self.flash, clock, watchdog_profile=watchdog,
                    timer_profile=timer if together else None) as machine:
                self.assert_pending_irq_on_resets(machine, 0x1002 if together else 0x1000)

    def test_watchdog_access_restart_keys_and_profile_lifetime_are_strict(self):
        for command in ("readb 0x50203000", "readl 0x50203008",
                        "readl 0x50203018", "writel 0x50203000 1",
                        "writel 0x50203008 0", "writel 0x50203014 2"):
            with self.subTest(command=command), self.watchdog_machine() as machine:
                with self.assertRaisesRegex(AssertionError, "startup-only"):
                    machine.command("qom-set", {
                        "path": "/machine", "property": "x-watchdog-profile",
                        "value": "other.json",
                    })
                with self.assertRaisesRegex(AssertionError, "cannot be migrated"):
                    machine.command("migrate", {"uri": f"file:{self.root / 'state.bin'}"})
                machine.qtest.write((command + "\n").encode())
                self.assertEqual(machine.process.wait(timeout=5), 1)
                self.assertIn("unmodeled-watchdog-", machine.stderr())
        for unprivileged in (False, True):
            self.security_fixture(True, control_probe=not unprivileged,
                                  control_address=0x5020300C,
                                  unprivileged_probe=unprivileged)
            clock = self.profile({"0x50200004": 0, "0x502000fc": 0})
            with Machine(self.flash, clock, watchdog_profile=self.watchdog_profile()) as machine:
                self.assertEqual(machine.run_until_exit(), 1)
                self.assertIn("unmodeled-watchdog-access", machine.stderr())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args = parser.parse_args()
    BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=["test_machine"], verbosity=2)
