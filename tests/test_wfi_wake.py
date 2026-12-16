# SPDX-License-Identifier: GPL-2.0-or-later
"""Native non-exception WFI request regressions."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import tempfile
import time
import unittest

from _paths import GUESTS_DIR, PROFILES_DIR
import test_machine as board

MARK = 0x30001000
CAUSE = 0x50200008
CONTROL = 0x50200094
POWER = 0x502010D4
COMPILE_COMMANDS = None


class WFIWakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="wfi-request-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        self.control = self.profile("control", {CAUSE: 0, CONTROL: 0})
        self.secctl = self.profile("secctl", {0x50201014: 1})
        self.power = self.profile("power", {POWER: 0})
        self.keypad = PROFILES_DIR / "keypad-virtual.json"

    def tearDown(self):
        self.temp.cleanup()

    def profile(self, name, words):
        path = self.root / f"{name}.json"
        path.write_text(json.dumps({
            "kind": "synthetic-hypothesis",
            "registers": {f"0x{k:08x}": v for k, v in words.items()},
        }))
        return path

    def fixture(self, *defines):
        obj, elf, binary = (self.root / name for name in
                            ("guest.o", "guest.elf", "guest.bin"))
        subprocess.run([
            "arm-none-eabi-as", "-mcpu=cortex-m33", "-mthumb",
            *(arg for define in defines for arg in ("--defsym", f"{define}=1")),
            "-o", str(obj), str(GUESTS_DIR / "wfi-wake-test.S"),
        ], check=True, timeout=10)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x200", "-o", str(elf),
                        str(obj)], check=True, timeout=10)
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", str(elf),
                        str(binary)], check=True, timeout=10)
        with self.flash.open("r+b") as image:
            image.seek(0x12C)
            image.write(struct.pack("<I", 0x381))
            image.seek(0x140)
            image.write(struct.pack("<I", 0x341))
            image.seek(0x194)
            image.write(struct.pack("<I", 0x301))
            image.seek(0x200)
            image.write(binary.read_bytes())

    def machine(self, **options):
        return board.Machine(self.flash, process_timeout=15, **options)

    def board_machine(self, **changes):
        options = dict(profile=self.control, secctl_profile=self.secctl,
                       secctl_experiment_profile=self.power,
                       keypad_profile=self.keypad, on_wake_cause_mask=1,
                       power_wake_request=True)
        options.update(changes)
        return self.machine(**options)

    def read(self, machine, address=MARK):
        text = machine.command("human-monitor-command", {
            "command-line": f"x /1xw {address:#x}",
        })
        match = re.search(r":\s+(0x[0-9a-fA-F]+)", text)
        self.assertIsNotNone(match, text)
        return int(match[1], 0)

    def wait(self, machine, predicate):
        deadline = time.monotonic() + 3
        while not predicate():
            self.assertLess(time.monotonic(), deadline, machine.stderr())
            time.sleep(0.005)

    def pin(self, machine, level):
        machine.io("set_irq_in /machine/armv7m wfi-wake-request 0 "
                   + str(int(level)))

    def on(self, machine, level):
        machine.io(f"set_irq_in /machine/keypad on 0 {int(level)}")

    def write(self, machine, address, value):
        machine.io(f"writel {address:#x} {value:#x}")

    def request_records(self, machine):
        return [json.loads(line.split(" ", 1)[1])
                for line in machine.stderr().splitlines()
                if line.startswith("EVO_POWER_WAKE_REQUEST ")]

    def test_no_input_really_sleeps_and_assertion_wakes_without_exception(self):
        self.fixture()
        with self.machine() as machine:
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) == 1)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), 1)
            self.pin(machine, True)
            self.wait(machine, lambda: self.read(machine) > 2)
            self.assertEqual(self.read(machine, MARK + 8), 0)
            self.assertEqual(self.read(machine, 0xE000E100), 0)
            self.pin(machine, False)
            time.sleep(0.02)
            stopped = self.read(machine)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), stopped)

    def test_held_high_before_wfi_is_not_consumed_and_survives_cpu_reset(self):
        self.fixture("MASK_GLOBAL")
        with self.machine() as machine:
            self.pin(machine, True)
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) > 2)
            machine.command("system_reset")
            self.wait(machine, lambda: self.read(machine) > 2)
            self.assertEqual(self.read(machine, MARK + 8), 0)
            self.pin(machine, False)
            time.sleep(0.02)
            stopped = self.read(machine)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), stopped)

    def test_check_to_halt_boundary_repeated_level_changes(self):
        self.fixture()
        with self.machine() as machine:
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) == 1)
            for _ in range(20):
                before = self.read(machine)
                self.pin(machine, True)
                self.wait(machine, lambda: self.read(machine) != before)
                self.pin(machine, False)
            time.sleep(0.02)
            before = self.read(machine)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), before)

    def test_wfe_does_not_consume_or_wake_from_the_wfi_input(self):
        self.fixture("USE_WFE")
        for before in (False, True):
            with self.subTest(before=before), self.machine() as machine:
                if before:
                    self.pin(machine, True)
                machine.command("cont")
                self.wait(machine, lambda: self.read(machine) == 1)
                self.pin(machine, True)
                time.sleep(0.05)
                self.assertEqual(self.read(machine), 1)

    def test_debugger_stop_is_not_resumed_by_input(self):
        self.fixture()
        with self.machine() as machine:
            self.pin(machine, True)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), 0)
            self.assertFalse(machine.command("query-status")["running"])
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) > 2)
            machine.command("stop")
            stopped = self.read(machine)
            self.pin(machine, False)
            self.pin(machine, True)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), stopped)
            self.assertFalse(machine.command("query-status")["running"])

    def test_start_powered_off_is_not_a_wfi_wakeup(self):
        self.fixture()
        with self.machine(global_properties=(
                "armv7m.start-powered-off=on",)) as machine:
            self.pin(machine, True)
            machine.command("cont")
            time.sleep(0.05)
            self.assertEqual(self.read(machine), 0)

    def test_pinned_sleeponexit_remains_ignored_not_a_separate_halt(self):
        self.fixture("SLEEP_EXIT")
        with self.machine() as machine:
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) == 1)
            self.assertEqual(self.read(machine, MARK + 8), 1)
            self.assertEqual(self.read(machine, 0xE000ED10) & 2, 2)
            time.sleep(0.03)
            self.assertEqual(self.read(machine), 1)
            self.pin(machine, True)
            self.wait(machine, lambda: self.read(machine) > 2)

    def test_no_debug_cached_zero_spin_on_then_wfi_both_irq0_states(self):
        for irq0 in (False, True):
            self.fixture("BOARD_WAKE", "SPIN_ON",
                         *(["IRQ0_ENABLED"] if irq0 else []))
            for request in (False, True):
                with (self.subTest(irq0=irq0, request=request),
                      self.board_machine(power_wake_request=request,
                                         on_wake_irq21=True) as machine):
                    machine.command("cont")
                    self.wait(machine, lambda: self.read(machine) == 1)
                    self.on(machine, True)
                    self.wait(machine,
                              lambda: self.read(machine, MARK + 8) == 1)
                    self.assertEqual(self.read(machine, MARK + 12), int(irq0))
                    self.assertEqual(self.read(machine, CAUSE), 1)
                    if request:
                        self.wait(machine, lambda: self.read(machine) == 2)
                        self.assertEqual(self.read(machine, MARK + 4), 0)
                        self.assertEqual(self.read(machine, MARK + 16), 1)
                    else:
                        time.sleep(0.05)
                        self.assertEqual(self.read(machine), 1)
                    self.assertEqual(self.read(machine, 0xE000E100), 0)
                    self.on(machine, False)

    def test_board_wake_request_alone_releases_existing_wfi(self):
        self.fixture("BOARD_WAKE")
        with self.board_machine() as machine:
            machine.command("cont")
            self.wait(machine, lambda: self.read(machine) == 1)
            self.on(machine, True)
            self.wait(machine, lambda: self.read(machine) == 2)
            self.assertEqual(self.read(machine, MARK + 8), 0)
            self.assertEqual(self.read(machine, 0xE000E100), 0x00200000)
            self.assertEqual(self.read(machine, MARK + 4), 0)

    def test_board_level_ack_disarm_and_held_reset_replay(self):
        self.fixture()
        with self.board_machine(accelerator="qtest") as machine:
            self.on(machine, True)
            self.assertEqual(self.request_records(machine), [])
            self.on(machine, False)
            self.write(machine, CONTROL, 0x100)
            self.write(machine, POWER, 0x10)
            self.on(machine, True)
            self.assertTrue(self.request_records(machine)[-1]["level"])
            self.on(machine, False)
            self.assertTrue(self.request_records(machine)[-1]["level"])
            self.write(machine, POWER, 0x100)
            self.assertFalse(self.request_records(machine)[-1]["level"])
            self.write(machine, POWER, 0x10)
            self.assertTrue(self.request_records(machine)[-1]["level"])
            self.write(machine, CONTROL, 0)
            self.assertFalse(self.request_records(machine)[-1]["level"])
            self.write(machine, CONTROL, 0x100)
            self.assertTrue(self.request_records(machine)[-1]["level"])
            self.write(machine, CAUSE, 0)
            self.assertFalse(self.request_records(machine)[-1]["level"])
            self.on(machine, True)
            self.assertTrue(self.request_records(machine)[-1]["level"])
            self.write(machine, CAUSE, 0)
            count = len(self.request_records(machine))
            self.on(machine, True)
            self.assertEqual(len(self.request_records(machine)), count)
            self.on(machine, False)
            self.on(machine, True)
            machine.command("system_reset")
            self.assertFalse(self.request_records(machine)[-1]["level"])
            self.assertEqual(self.read(machine, CAUSE), 0)
            self.write(machine, CONTROL, 0x100)
            self.write(machine, POWER, 0x10)
            self.on(machine, True)
            self.assertFalse(self.request_records(machine)[-1]["level"])
            self.on(machine, False)
            self.on(machine, True)
            self.assertTrue(self.request_records(machine)[-1]["level"])

    def test_request_property_is_startup_only_and_irq21_stays_separate(self):
        self.fixture()
        for enabled in (False, True):
            with self.board_machine(power_wake_request=enabled) as machine:
                for prop, expected in (("x-power-wake-request", enabled),
                                       ("x-on-wake-irq21", False)):
                    self.assertEqual(machine.command("qom-get", {
                        "path": "/machine", "property": prop,
                    }), expected)
                with self.assertRaisesRegex(AssertionError, "startup-only"):
                    machine.command("qom-set", {
                        "path": "/machine", "property": "x-power-wake-request",
                        "value": not enabled,
                    })

    def test_actual_source_assertion_after_entry_check_still_wakes(self):
        if COMPILE_COMMANDS is None:
            self.skipTest(
                "--compile-commands required for core interleaving unit")
        rows = json.loads(COMPILE_COMMANDS.read_text())
        row = next(row for row in rows
                   if row["file"].endswith("/target/arm/cpu.c"))
        command, skip = [], False
        for arg in shlex.split(row["command"]):
            if skip:
                skip = False
            elif arg in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif arg in ("-c", "-MD", "-MMD") or arg == row["file"]:
                continue
            else:
                command.append(arg)
        cpu_source = (Path(row["directory"]) / row["file"]).resolve()
        arm = cpu_source.parent

        def function(path, signature):
            text = path.read_text()
            start = text.index(signature)
            opening = text.index("{", start)
            depth = 1
            end = opening + 1
            while depth:
                depth += (text[end] == "{") - (text[end] == "}")
                end += 1
            return text[start:end] + "\n"

        (self.root / "wfi-core-functions.inc").write_text("".join(
            function(cpu_source, signature) for signature in (
                "bool arm_cpu_wfi_wake_requested(",
                "static void arm_cpu_set_wfi_wake_request(",
                "static bool arm_cpu_has_work(",
                "bool arm_cpu_exec_halt(",
            )))
        (self.root / "wfi-helper-function.inc").write_text(function(
            arm / "tcg/op_helper.c", "void HELPER(wfi)("))
        binary = self.root / "core-interleaving"
        libraries = shlex.split(subprocess.check_output(
            ["pkg-config", "--libs", "glib-2.0"], text=True, timeout=5))
        subprocess.run(command + [
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-iquote", str(arm), "-iquote", str(self.root),
            str((GUESTS_DIR / "wfi-wake-core-test.c").resolve()),
            "-o", str(binary), *libraries,
        ], cwd=row["directory"], env=os.environ | {"TMPDIR": str(self.root)},
            check=True, timeout=60)
        subprocess.run([binary], check=True, timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--compile-commands", type=Path)
    args, rest = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    COMPILE_COMMANDS = args.compile_commands
    unittest.main(argv=[__file__, *rest])
