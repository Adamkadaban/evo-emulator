# SPDX-License-Identifier: GPL-2.0-or-later
"""Software-defined ON cause regressions."""

import argparse
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
import time
import unittest

import test_machine as board
from test_clcd import SecureDebugBus


CAUSE = 0x50200008
CONTROL = 0x50200094
POWER = 0x502010D4
MASKS = (1, 2, 64, 8, 16)
COMPILE_COMMANDS = None


class OnWakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="evo-on-wake-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        with self.flash.open("r+b") as image:
            image.seek(0x200)
            image.write(b"\xfe\xe7")
        self.sysctrl = self.profile("sysctrl", {CAUSE: 0, CONTROL: 0})
        self.secctl = self.profile("secctl", {0x50201014: 1})
        self.power = self.profile("power", {POWER: 0})
        self.keypad = Path(__file__).with_name("keypad-virtual.json")

    def tearDown(self):
        self.temp.cleanup()

    def profile(self, name, registers):
        path = self.root / f"{name}.json"
        path.write_text(json.dumps({
            "kind": "synthetic-hypothesis",
            "registers": {f"0x{address:08x}": value
                          for address, value in registers.items()},
        }))
        return path

    def options(self, mask, changes):
        options = dict(profile=self.sysctrl, secctl_profile=self.secctl,
                       secctl_experiment_profile=self.power,
                       keypad_profile=self.keypad,
                       on_wake_cause_mask=mask, process_timeout=15)
        options.update(changes)
        return options

    def machine(self, mask=1, **changes):
        return board.Machine(self.flash, **self.options(mask, changes))

    def reject(self, expected, mask=1, **changes):
        names = {"profile": "x-sysctrl-profile",
                 "secctl_profile": "x-secctl-profile",
                 "secctl_experiment_profile": "x-secctl-experiment-profile",
                 "keypad_profile": "x-keypad-profile",
                 "on_wake_cause_mask": "x-on-wake-cause-mask",
                 "on_wake_irq21": "x-on-wake-irq21",
                 "power_wake_request": "x-power-wake-request"}
        options = self.options(mask, changes)
        options["on_wake_irq21"] = (
            "on" if options.get("on_wake_irq21") else "off")
        options["power_wake_request"] = (
            "on" if options.get("power_wake_request") else "off")
        machine = ",".join(["ti84-evo", *(
            f"{name}=" + str(options[key]).replace(",", ",,")
            for key, name in names.items() if options[key] is not None
        )])
        result = subprocess.run([
            str(board.BINARY), "-machine", machine, "-bios", str(self.flash),
            "-display", "none", "-serial", "none", "-monitor", "none", "-S",
        ], capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stderr, expected)

    def read(self, machine, address=CAUSE):
        return int(machine.io(f"readl {address:#x}"), 0)

    def write(self, machine, address, value):
        machine.io(f"writel {address:#x} {value:#x}")

    def on(self, machine, down):
        machine.io(f"set_irq_in /machine/keypad on 0 {int(down)}")

    def arm(self, machine):
        self.write(machine, CONTROL, self.read(machine, CONTROL) | 0x100)
        self.write(machine, POWER, 0x10)

    def records(self, machine):
        return [json.loads(line.split(" ", 1)[1])
                for line in machine.stderr().splitlines()
                if line.startswith("EVO_ON_WAKE ")]

    def test_disabled_keeps_original_irq_and_no_cause_even_when_armed(self):
        for mask in (None, 0):
            with (self.subTest(mask=mask),
                  self.machine(mask, gdb=True) as machine):
                bus = SecureDebugBus(machine)
                self.arm(machine)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 0)
                bus.write(0xE000E280, 1)
                self.assertEqual(bus.read(0xE000E200) & 1, 1)
                self.on(machine, False)
                bus.write(0xE000E280, 1)
                self.assertEqual(bus.read(0xE000E200) & 1, 0)
                self.assertEqual(self.records(machine), [])
        with board.Machine(self.flash, keypad_profile=self.keypad,
                           on_wake_cause_mask=0, process_timeout=15) as machine:
            self.on(machine, True)
            self.assertEqual(self.records(machine), [])

    def test_arming_requires_both_current_controls_and_a_new_rise(self):
        for control, power in ((0, 0), (0x100, 0), (0, 0x10), (0x100, 0x100)):
            with (self.subTest(control=control, power=power),
                  self.machine() as machine):
                self.write(machine, CONTROL, control)
                if power:
                    self.write(machine, POWER, 0x10)
                    if power == 0x100:
                        self.write(machine, POWER, power)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 0)
                self.write(machine, CONTROL, 0x100)
                if power != 0x10:
                    self.write(machine, POWER, 0x10)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 0)
                self.on(machine, False)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 1)
                edges = self.records(machine)[1:]
                self.assertEqual([edge["armed"] for edge in edges],
                                 [False, True])

    def test_each_mask_ack_hold_release_and_resume(self):
        for mask in MASKS:
            with self.subTest(mask=mask), self.machine(mask) as machine:
                self.assertEqual(self.read(machine), 0)
                self.arm(machine)
                self.on(machine, True)
                self.assertEqual(self.read(machine), mask)
                self.write(machine, CAUSE, 0)
                for _ in range(3):
                    self.on(machine, True)
                    self.assertEqual(self.read(machine), 0)
                self.on(machine, False)
                self.on(machine, True)
                self.assertEqual(self.read(machine), mask)
                self.write(machine, POWER, 0x100)
                self.write(machine, CONTROL, 0)
                self.on(machine, False)
                self.assertEqual(self.read(machine), mask)
                self.write(machine, CAUSE, 0)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 0)
                records = self.records(machine)
                self.assertEqual(records[0]["event"], "configured")
                self.assertEqual([r["latched"] for r in records[1:]],
                                 [True, True, False])
                for record in records:
                    self.assertTrue(record["software_defined"])
                    self.assertFalse(record["physical_mapping"])
                    self.assertEqual(record["mask"], mask)
                    self.assertEqual(record["irq"], 0)

    def test_cleared_94_disarms_an_entered_sequence(self):
        with self.machine() as machine:
            self.arm(machine)
            self.write(machine, CONTROL, 0)
            self.on(machine, True)
            self.assertEqual(self.read(machine), 0)
            self.assertFalse(self.records(machine)[-1]["armed"])

    def test_real_nvic_hold_without_irq21_cpu_or_sram_side_effects(self):
        with self.machine(gdb=True) as machine:
            bus = SecureDebugBus(machine)
            registers = machine.command("human-monitor-command",
                                        {"command-line": "info registers"})
            sram = machine.io("read 0x20000000 0x180000")
            self.arm(machine)
            self.on(machine, True)
            for _ in range(3):
                bus.write(0xE000E180, 1)
                bus.write(0xE000E280, 0xFFFFFFFF)
                self.assertEqual(bus.read(0xE000E200), 1)
                self.assertEqual(self.read(machine), 1)
            self.on(machine, False)
            bus.write(0xE000E280, 0xFFFFFFFF)
            self.assertEqual(bus.read(0xE000E200), 0)
            self.assertEqual(self.read(machine), 1)
            self.assertEqual(machine.io("read 0x20000000 0x180000"), sram)
            after = machine.command("human-monitor-command",
                                    {"command-line": "info registers"})
            self.assertEqual(after, registers)

    def test_qmp_alias_and_external_holds_share_one_edge(self):
        with self.machine(accelerator="qtest") as machine:
            machine.command("cont")

            def key(name, down):
                machine.command("input-send-event", {"events": [{
                    "type": "key", "data": {
                        "down": down, "key": {"type": "qcode", "data": name},
                    },
                }]})

            self.arm(machine)
            key("f9", True)
            self.assertEqual(self.read(machine), 1)
            self.write(machine, CAUSE, 0)
            key("f9", True)
            key("home", True)
            self.on(machine, True)
            key("f9", False)
            key("home", False)
            self.assertEqual(self.read(machine), 0)
            self.on(machine, False)
            key("home", True)
            self.assertEqual(self.read(machine), 1)
            self.assertEqual(len(self.records(machine)), 3)
            machine.command("system_reset")
            self.arm(machine)
            key("home", True)
            self.assertEqual(self.read(machine), 0)
            self.assertEqual(len(self.records(machine)), 3)
            key("home", False)
            key("home", True)
            self.assertEqual(self.read(machine), 1)
            self.assertEqual(len(self.records(machine)), 4)

    def test_reset_disarms_before_held_on_replay_without_an_edge(self):
        for held in (False, True):
            with self.subTest(held=held), self.machine(gdb=True) as machine:
                bus = SecureDebugBus(machine)
                self.arm(machine)
                self.on(machine, held)
                count = len(self.records(machine))
                for _ in range(2):
                    machine.command("system_reset")
                    self.assertEqual(self.read(machine), 0)
                    self.assertEqual(self.read(machine, CONTROL), 0)
                    self.assertEqual(len(self.records(machine)), count)
                    bus.write(0xE000E280, 1)
                    self.assertEqual(bus.read(0xE000E200) & 1, int(held))
                    # Accepted only if reset restored D4 state zero.
                    self.arm(machine)
                    if held:
                        self.on(machine, True)
                        self.assertEqual(self.read(machine), 0)
                self.on(machine, False)
                self.on(machine, True)
                self.assertEqual(self.read(machine), 1)

    def test_missing_or_invalid_profiles_cannot_enable_the_wrapper(self):
        cases = [
            {"keypad_profile": None}, {"profile": None},
            {"secctl_profile": None}, {"secctl_experiment_profile": None},
            {"profile": self.profile("no-cause", {CONTROL: 0})},
            {"profile": self.profile("no-control", {CAUSE: 0})},
            {"profile": self.profile("nonzero-cause", {CAUSE: 1, CONTROL: 0})},
            {"profile": self.profile("armed-control",
                                     {CAUSE: 0, CONTROL: 0x100})},
            {"secctl_experiment_profile":
             self.profile("no-power", {0x50201080: 0})},
            {"secctl_experiment_profile":
             self.profile("entered-power", {POWER: 0x10})},
            {"keypad_profile": self.root / "missing-keypad.json"},
        ]
        for changes in cases:
            for route in (False, True):
                with self.subTest(changes=changes, route=route):
                    self.reject("requires|initially|sequence|keypad profile",
                                on_wake_irq21=route, **changes)

    def test_unknown_composite_and_malformed_masks_fail(self):
        for mask in (3, 4, 7, 32, 65, 127, -1, 1 << 32, "1junk", "on", ""):
            with self.subTest(mask=mask):
                self.reject("ON wake cause mask must be", mask)
        control = self.profile("preserved-control",
                               {CAUSE: 0, CONTROL: 0x40000000})
        with self.machine("0x40", profile=control) as machine:
            self.arm(machine)
            self.on(machine, True)
            self.assertEqual(self.read(machine), 64)
            self.assertEqual(self.read(machine, CONTROL), 0x40000100)

    def test_power_request_requires_validated_cause_and_disarmed_profiles(self):
        for mask in (None, 0):
            self.reject("requires nonzero", mask, power_wake_request=True)
        for mask in (3, 4, 32, -1):
            self.reject("mask must be", mask, power_wake_request=True)
        for changes in (
                {"profile": None}, {"keypad_profile": None},
                {"secctl_experiment_profile": None},
                {"profile": self.profile("power-nonzero",
                                         {CAUSE: 1, CONTROL: 0})},
                {"profile": self.profile("power-armed",
                                         {CAUSE: 0, CONTROL: 0x100})},
                {"secctl_experiment_profile":
                 self.profile("power-entered", {POWER: 0x10})}):
            with self.subTest(changes=changes):
                self.reject("requires|initially|initial sequence",
                            power_wake_request=True, **changes)

    def test_mask_and_related_profiles_are_startup_only(self):
        for mask in (None, 1):
            with self.subTest(mask=mask), self.machine(mask) as machine:
                for prop, value in (
                        ("x-on-wake-cause-mask", "0" if mask else "1"),
                        ("x-keypad-profile", "other.json"),
                        ("x-sysctrl-profile", "other.json"),
                        ("x-secctl-profile", "other.json"),
                        ("x-secctl-experiment-profile", "other.json")):
                    with self.subTest(prop=prop), self.assertRaisesRegex(
                            AssertionError, "startup-only"):
                        machine.command("qom-set", {
                            "path": "/machine", "property": prop,
                            "value": value,
                        })
                self.assertEqual(machine.command("qom-get", {
                    "path": "/machine", "property": "x-on-wake-cause-mask",
                }), str(mask or 0))

    def test_cause_nonzero_guest_write_is_still_rejected(self):
        with self.machine() as machine:
            self.arm(machine)
            self.on(machine, True)
            machine.qtest.write(f"writel {CAUSE:#x} 1\n".encode())
            self.assertEqual(machine.process.wait(timeout=5), 1)
            self.assertIn("sysctrl-status-clear-only", machine.stderr())

    def test_irq21_requires_nonzero_cause_and_is_startup_only(self):
        for mask in (None, 0):
            self.reject("requires nonzero", mask, on_wake_irq21=True)
        for enabled in (False, True):
            with self.machine(on_wake_irq21=enabled) as machine:
                self.assertEqual(machine.command("qom-get", {
                    "path": "/machine", "property": "x-on-wake-irq21",
                }), enabled)
                with self.assertRaisesRegex(AssertionError, "startup-only"):
                    machine.command("qom-set", {
                        "path": "/machine", "property": "x-on-wake-irq21",
                        "value": not enabled,
                    })
                configured = self.records(machine)[0]
                self.assertEqual(configured["irq21_route"], enabled)
                self.assertEqual(configured["irq0_only_conditional"],
                                 not enabled)

    def test_irq21_level_tracks_cause_not_on_or_arm_state(self):
        for mask in MASKS:
            with (self.subTest(mask=mask),
                  self.machine(mask, on_wake_irq21=True,
                               accelerator="qtest") as machine):
                machine.io("irq_intercept_in /machine/armv7m")
                self.on(machine, True)
                self.assertFalse(machine.irq_levels.get(21, False))
                self.on(machine, False)
                self.arm(machine)
                self.on(machine, True)
                self.assertTrue(machine.irq_levels[0])
                self.assertTrue(machine.irq_levels[21])
                self.assertEqual(self.read(machine), mask)
                self.on(machine, False)
                self.write(machine, POWER, 0x100)
                self.write(machine, CONTROL, 0)
                self.assertTrue(machine.irq_levels[21])
                self.assertFalse(machine.irq_levels[0])
                self.write(machine, CAUSE, 0)
                self.assertFalse(machine.irq_levels[21])
                self.on(machine, True)
                self.assertFalse(machine.irq_levels[21])
                self.assertEqual(self.read(machine), 0)

    def test_irq21_held_ack_and_reset_replay_do_not_create_new_edges(self):
        with self.machine(on_wake_irq21=True, gdb=True) as machine:
            bus = SecureDebugBus(machine)
            self.arm(machine)
            self.on(machine, True)
            self.write(machine, CAUSE, 0)
            for _ in range(2):
                self.on(machine, True)
                bus.write(0xE000E280, 0x00200001)
                self.assertEqual(bus.read(0xE000E200), 1)
                self.assertEqual(self.read(machine), 0)
            self.on(machine, False)
            self.on(machine, True)
            self.assertEqual(self.read(machine), 1)
            machine.command("system_reset")
            self.assertEqual(self.read(machine), 0)
            self.assertEqual(self.read(machine, CONTROL), 0)
            bus.write(0xE000E280, 0x00200001)
            self.assertEqual(bus.read(0xE000E200), 1)
            self.arm(machine)
            self.on(machine, True)
            self.assertEqual(self.read(machine), 0)
            self.on(machine, False)
            self.on(machine, True)
            self.assertEqual(self.read(machine), 1)
            self.assertEqual(bus.read(0xE000E200), 0x00200001)

    def wfi_fixture(self):
        source = Path(__file__).with_name("on-wake-wfi-test.S")
        obj, elf, binary = (self.root / name
                            for name in ("wfi.o", "wfi.elf", "wfi.bin"))
        subprocess.run(["arm-none-eabi-as", "-mcpu=cortex-m33", "-mthumb",
                        "-o", str(obj), str(source)], check=True, timeout=10)
        subprocess.run(["arm-none-eabi-ld", "-Ttext=0x200", "-o", str(elf),
                        str(obj)], check=True, timeout=10)
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", str(elf),
                        str(binary)], check=True, timeout=10)
        with self.flash.open("r+b") as image:
            image.seek(0x100 + 37 * 4)
            image.write(struct.pack("<I", 0x301))
            image.seek(0x200)
            image.write(binary.read_bytes())

    def wait_marker(self, machine, bus, marker):
        deadline = time.monotonic() + 3
        machine.command("cont")
        while True:
            time.sleep(0.005)
            machine.command("stop")
            if bus.read(0x30001000) == marker:
                return
            self.assertLess(time.monotonic(), deadline, machine.stderr())
            machine.command("cont")

    def test_real_wfi_irq0_disabled_requires_explicit_irq21_route(self):
        self.wfi_fixture()
        for enabled in (False, True):
            with (self.subTest(enabled=enabled),
                  self.machine(on_wake_irq21=enabled, gdb=True) as machine):
                bus = SecureDebugBus(machine)
                self.wait_marker(machine, bus, 1)
                self.assertEqual(bus.read(0xE000E100), 0x00200000)
                self.on(machine, True)
                self.assertEqual(bus.read(CAUSE), 1)
                if enabled:
                    self.wait_marker(machine, bus, 2)
                    self.assertEqual(bus.read(0x30001004), 1)
                    self.assertEqual(bus.read(0x30001008), 1)
                    self.assertEqual(bus.read(0xE000E100), 0)
                    self.on(machine, False)
                    self.wait_marker(machine, bus, 3)
                    self.assertEqual(bus.read(CAUSE), 0)
                    self.assertEqual(bus.read(0xE000E100), 0x00200000)
                    self.on(machine, True)
                    self.wait_marker(machine, bus, 4)
                    self.assertEqual(bus.read(0x3000100C), 1)
                    self.assertEqual(bus.read(0x30001008), 2)
                    self.assertEqual(bus.read(CAUSE), 0)
                    self.on(machine, True)
                    self.assertEqual(bus.read(CAUSE), 0)
                    machine.command("system_reset")
                    self.wait_marker(machine, bus, 1)
                    self.assertEqual(bus.read(CAUSE), 0)
                    self.assertEqual(bus.read(0x30001008), 0)
                    self.on(machine, False)
                    self.on(machine, True)
                    self.wait_marker(machine, bus, 2)
                    self.assertEqual(bus.read(0x30001008), 1)
                else:
                    machine.command("cont")
                    time.sleep(0.1)
                    machine.command("stop")
                    self.assertEqual(bus.read(0x30001000), 1)
                    self.assertEqual(bus.read(0x30001008), 0)
                    self.assertEqual(bus.read(0xE000E100), 0x00200000)
                    self.assertEqual(bus.read(0xE000E200), 1)
                    self.on(machine, False)
                    self.on(machine, True)
                    machine.command("cont")
                    time.sleep(0.05)
                    machine.command("stop")
                    self.assertEqual(bus.read(0x30001000), 1)

    def test_actual_source_preserves_other_bits_and_teardown_order(self):
        if COMPILE_COMMANDS is None:
            self.skipTest("--compile-commands required for actual-source unit")
        rows = json.loads(COMPILE_COMMANDS.read_text())
        row = next(row for row in rows if row["file"].endswith("/ti84-evo.c"))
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
        source = Path(__file__).resolve().parent
        binary = self.root / "on-wake-unit"
        subprocess.run(command + [
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-Wno-unused-function", "-iquote", str(source),
            str(source / "on-wake-test.c"), "-o", str(binary),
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
