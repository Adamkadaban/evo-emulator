# SPDX-License-Identifier: GPL-2.0-or-later
"""Virtual launcher regressions."""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import run_virtual as runner
import test_machine as board
import test_firmware_ui as firmware_ui


class VirtualRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evo-runner-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        with self.flash.open("r+b") as image:
            image.seek(0x200)
            image.write(b"\xfe\xe7")
        self.security = self.root / "security.bin"
        self.security.write_bytes(b"\xff" * 768)
        self.sfdp = self.root / "sfdp.bin"
        data = bytearray(256)
        data[:4] = b"SFDP"
        data[11] = 1
        data[12] = 16
        self.sfdp.write_bytes(data)
        self.before = {path: runner.digest(path)
                       for path in (self.flash, self.security, self.sfdp)}

    def tearDown(self):
        for path, digest in self.before.items():
            self.assertEqual(runner.digest(path), digest)
        self.temp.cleanup()

    def command(self, output, *extra):
        return [
            sys.executable, str(Path(__file__).with_name("run_virtual.py")),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--security", str(self.security), "--sfdp", str(self.sfdp),
            "--output", str(output), *extra,
        ]

    def test_profiles_match_verified_product_and_hardware_inputs(self):
        inputs = runner.check_inputs(self.flash, self.security, self.sfdp)
        output = self.root / "run,with-comma"
        profiles = runner.prepare_profiles(output, inputs)
        self.assertEqual(set(profiles), set(runner.PROFILE_NAMES))
        sysctrl = json.loads(profiles["sysctrl"].read_text())["registers"]
        self.assertEqual(sysctrl["0x50200010"], 0x02000000)
        self.assertEqual(sysctrl["0x50200010"] & 0xFFFFF, 0)
        self.assertEqual(sysctrl["0x5020000c"], 0)
        gpio = json.loads(profiles["gpio"].read_text())["registers"]
        self.assertEqual(gpio["0x40105004"], 0xA00)
        nor = json.loads(profiles["spi"].read_text())["nor"]
        self.assertEqual(nor["security-file"], str(self.security))
        self.assertEqual(nor["sfdp-file"], str(self.sfdp))
        option = runner.machine_option(profiles)
        self.assertIn("x-panel-presentation=on", option)
        self.assertIn("x-itm-disabled=on", option)
        self.assertIn("x-clcd-dma-security=nonsecure", option)
        self.assertIn("run,,with-comma", option)
        self.assertNotIn("x-on-wake-cause-mask", option)
        self.assertNotIn("0x50200094", sysctrl)
        with self.assertRaises(FileExistsError):
            runner.prepare_profiles(output, inputs)

    def test_on_wake_launcher_is_explicit_and_preserves_default_preset(self):
        inputs = runner.check_inputs(self.flash, self.security, self.sfdp)
        preset = Path(runner.__file__).with_name("virtual-board.json")
        before = preset.read_bytes()
        for mask in (1, 2, 64, 8, 16):
            profiles = runner.prepare_profiles(
                self.root / f"mask-{mask}", inputs, on_wake_cause_mask=mask)
            control = json.loads(profiles["sysctrl"].read_text())["registers"]
            power = json.loads(
                profiles["secctl-experiment"].read_text())["registers"]
            self.assertEqual(control["0x50200008"], 0)
            self.assertEqual(control["0x50200094"], 0)
            self.assertEqual(power["0x502010d4"], 0)
            option = runner.machine_option(profiles, on_wake_cause_mask=mask)
            self.assertIn(f"x-on-wake-cause-mask={mask}", option)
        self.assertEqual(preset.read_bytes(), before)
        for mask in (3, 32, 65):
            with self.assertRaisesRegex(ValueError,
                                        "single documented software mask"):
                runner.prepare_profiles(self.root / "bad-mask", inputs,
                                        on_wake_cause_mask=mask)
            with self.assertRaisesRegex(ValueError,
                                        "single documented software mask"):
                runner.machine_option({}, on_wake_cause_mask=mask)
        self.assertFalse((self.root / "bad-mask").exists())

    def test_native_on_wake_launcher_option_and_metadata(self):
        output = self.root / "native-on-wake"
        result = subprocess.run(self.command(
            output, "--headless", "--seconds", "1",
            "--on-wake-cause-mask", "0x1"),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        invocation = json.loads((output / "invocation.json").read_text())
        self.assertEqual(invocation["software_on_wake_cause_mask"], 1)
        self.assertFalse(invocation["on_wake_physical_mapping"])
        self.assertIn('EVO_ON_WAKE {"event":"configured"',
                      (output / "stderr.log").read_text())
        result = subprocess.run(self.command(
            self.root / "invalid-mask", "--headless",
            "--on-wake-cause-mask", "3"),
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse((self.root / "invalid-mask").exists())

    def test_native_irq21_route_is_separate_optin_with_required_cause(self):
        inputs = runner.check_inputs(self.flash, self.security, self.sfdp)
        profiles = runner.prepare_profiles(self.root / "route-profiles",
                                           inputs, on_wake_cause_mask=1)
        self.assertNotIn("x-on-wake-irq21",
                         runner.machine_option(profiles,
                                               on_wake_cause_mask=1))
        with self.assertRaisesRegex(ValueError, "nonzero cause mask"):
            runner.machine_option(profiles, on_wake_irq21=True)
        output = self.root / "native-irq21"
        result = subprocess.run(self.command(
            output, "--headless", "--seconds", "1",
            "--on-wake-cause-mask", "1", "--on-wake-irq21"),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        invocation = json.loads((output / "invocation.json").read_text())
        self.assertTrue(invocation["software_on_wake_irq21"])
        self.assertFalse(invocation["irq0_only_wake_conditional"])
        result = subprocess.run(self.command(
            self.root / "invalid-route", "--on-wake-irq21"),
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a nonzero", result.stderr)
        self.assertFalse((self.root / "invalid-route").exists())

    def test_power_request_requires_cause_before_creating_output(self):
        for script in ("run_virtual.py", "test_firmware_ui.py"):
            output = self.root / script
            command = self.command(output, "--power-wake-request")
            command[1] = str(Path(__file__).with_name(script))
            result = subprocess.run(command, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("requires a nonzero", result.stderr)
            self.assertFalse(output.exists())
        with self.assertRaisesRegex(ValueError, "nonzero cause mask"):
            runner.machine_option({}, power_wake_request=True)

    def test_native_power_request_flag_keeps_irq21_separate(self):
        output = self.root / "power-request"
        result = subprocess.run(self.command(
            output, "--headless", "--seconds", "1",
            "--on-wake-cause-mask", "1", "--power-wake-request"),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        invocation = json.loads((output / "invocation.json").read_text())
        self.assertTrue(invocation["software_power_wake_request"])
        self.assertFalse(invocation["software_on_wake_irq21"])
        self.assertFalse(invocation["irq0_only_wake_conditional"])
        command = invocation["command"]
        option = command[command.index("-machine") + 1]
        self.assertIn("x-power-wake-request=on", option)
        self.assertNotIn("x-on-wake-irq21=on", option)

    def test_firmware_ui_cli_wires_and_records_power_request(self):
        output = self.root / "ui-power-request"
        command = self.command(
            output, "--on-wake-cause-mask", "1", "--power-wake-request")
        command[1] = str(Path(firmware_ui.__file__))

        def inspect(machine, *_args, **_kwargs):
            self.assertTrue(machine.command("qom-get", {
                "path": "/machine", "property": "x-power-wake-request",
            }))
            self.assertFalse(machine.command("qom-get", {
                "path": "/machine", "property": "x-on-wake-irq21",
            }))
            raise RuntimeError("intentional CLI fixture stop")

        with (mock.patch.object(sys, "argv", command[1:]),
              mock.patch.object(firmware_ui, "exercise", side_effect=inspect)):
            self.assertEqual(firmware_ui.main(), 1)
        report = json.loads((output / "result.json").read_text())
        self.assertFalse(report["passed"])
        self.assertEqual(report["error"], "intentional CLI fixture stop")
        self.assertTrue(report["software_power_wake_request"])
        self.assertFalse(report["software_on_wake_irq21"])

    def test_bad_inputs_fail_without_creating_output(self):
        invalid = self.root / "invalid.bin"
        invalid.write_bytes(b"bad")
        output = self.root / "not-created"
        command = self.command(output, "--headless", "--seconds", "1")
        command[command.index("--security") + 1] = str(invalid)
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("768-byte", result.stderr)
        self.assertFalse(output.exists())

    def test_battery_profile_is_optional_copied_and_hashed(self):
        profile = Path(__file__).with_name("battery-virtual.json")
        output = self.root / "battery,run"
        result = subprocess.run(
            self.command(output, "--headless", "--seconds", "1",
                         "--battery-profile", str(profile)),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        invocation = json.loads((output / "invocation.json").read_text())
        copied = output / "profiles/battery.json"
        self.assertEqual(json.loads(copied.read_text()),
                         json.loads(profile.read_text()))
        self.assertEqual(invocation["profile_sha256"]["battery"],
                         runner.digest(copied))
        self.assertIn("x-battery-profile=", " ".join(invocation["command"]))
        self.assertIn('"device":"battery-comparator"',
                      (output / "stderr.log").read_text())
        self.assertNotIn("battery", runner.PROFILE_NAMES)

    def test_invalid_battery_document_fails_before_output_creation(self):
        profile = self.root / "bad-battery.json"
        profile.write_text("null")
        output = self.root / "no-battery-output"
        result = subprocess.run(
            self.command(output, "--battery-profile", str(profile)),
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn("JSON object", result.stderr)
        self.assertFalse(output.exists())

    def test_native_battery_and_wake_options_coexist(self):
        profile = Path(__file__).with_name("battery-virtual.json")
        output = self.root / "combined-power"
        result = subprocess.run(self.command(
            output, "--headless", "--seconds", "1",
            "--battery-profile", str(profile), "--on-wake-cause-mask", "1",
            "--on-wake-irq21", "--power-wake-request"),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        invocation = json.loads((output / "invocation.json").read_text())
        command = invocation["command"]
        option = command[command.index("-machine") + 1]
        self.assertIn("x-battery-profile=", option)
        self.assertIn("x-on-wake-cause-mask=1", option)
        self.assertIn("x-on-wake-irq21=on", option)
        self.assertIn("x-power-wake-request=on", option)
        self.assertEqual(invocation["profile_sha256"]["battery"],
                         runner.digest(output / "profiles/battery.json"))
        self.assertTrue(invocation["software_on_wake_irq21"])
        self.assertTrue(invocation["software_power_wake_request"])
        control = json.loads((output / "profiles/sysctrl.json").read_text())
        power = json.loads((output / "profiles/secctl-experiment.json").read_text())
        self.assertEqual(control["registers"]["0x50200094"], 0)
        self.assertEqual(power["registers"]["0x502010d4"], 0)
        self.assertNotIn("EVO_UNSUPPORTED", (output / "stderr.log").read_text())

    def test_native_headless_session_preserves_inputs_and_provenance(self):
        output = self.root / "native"
        result = subprocess.run(self.command(output, "--headless", "--seconds", "1"),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertTrue(report["source_inputs_unchanged"])
        self.assertTrue(report["binary_path_unchanged"])
        self.assertFalse(report["full_calculator_ui_acceptance"])
        invocation = json.loads((output / "invocation.json").read_text())
        self.assertEqual(invocation["virtual_product"], 1)
        self.assertEqual(invocation["qemu_binary_sha256"], runner.digest(board.BINARY))
        self.assertNotIn("EVO_UNSUPPORTED", (output / "stderr.log").read_text())
        for name, digest in invocation["profile_sha256"].items():
            self.assertEqual(runner.digest(output / "profiles" / f"{name}.json"), digest)

    def test_qmp_helper_escapes_every_generated_profile_path(self):
        inputs = runner.check_inputs(self.flash, self.security, self.sfdp)
        profiles = runner.prepare_profiles(self.root / "qmp,comma", inputs)
        options = {
            ("profile" if name == "sysctrl" else name.replace("-", "_") + "_profile"): path
            for name, path in profiles.items()
        }
        with board.Machine(self.flash, **options, process_timeout=10) as machine:
            machine.command("cont")
            self.assertTrue(machine.command("query-status")["running"])
            self.assertNotIn("EVO_UNSUPPORTED", machine.stderr())

    def test_native_persistent_creation_and_cold_reopen_are_explicit(self):
        state = self.root / "private,state.img"
        for first in (True, False):
            output = self.root / ("created" if first else "reopened")
            result = subprocess.run(self.command(
                output, "--headless", "--seconds", "1",
                "--create-nor-state" if first else "--nor-state", str(state)),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 124, result.stderr)
            report = json.loads((output / "result.json").read_text())
            self.assertTrue(report["source_inputs_unchanged"])
            self.assertTrue(report["loaded_state_matches_initial"])
            self.assertEqual(report["loaded_nor_state"]["storage"], "block-fua")
            self.assertEqual(report["initial_nor_state"], report["final_nor_state"])
            self.assertEqual(report["loaded_nor_state"]["initial_state_sha256"],
                             report["initial_nor_state"]["state_image_sha256"])
        before = runner.digest(state)
        result = subprocess.run(self.command(
            self.root / "cannot-overwrite", "--headless", "--seconds", "1",
            "--create-nor-state", str(state)), capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(runner.digest(state), before)

    def screen_machine(self, screens):
        names = ("home", "calculator_degree", "information_title", "selftest_title",
                 "install_prompt", "selftest_boot_selftest", "selftest_boot_os",
                 "calculator", "one_plus_one", "two_plus_three", "mode_angle",
                 "graph_square", "graph_trace", "square_table", "python_icon",
                 "python_ready", "python_results", "python_quit")
        references = {"dimensions": [1, 1], "regions": {
            name: {"box": [0, 0, 1, 1],
                   "rgb_sha256": hashlib.sha256(bytes([index]) * 3).hexdigest()}
            for index, name in enumerate(names)
        }}
        indices = iter(names.index(name) for name in screens)
        machine = mock.Mock()
        machine.process.poll.return_value = None

        def command(name, arguments=None):
            if name == "screendump":
                Path(arguments["filename"]).write_bytes(
                    b"P6\n1 1\n255\n" + bytes([next(indices)]) * 3)

        machine.command.side_effect = command
        return machine, references

    def test_model_field_does_not_replace_other_sysctrl_bits(self):
        inputs = runner.check_inputs(self.flash, self.security, self.sfdp)
        original = json.loads

        def nonzero_identity(text):
            data = original(text)
            if "profiles" in data:
                data["profiles"]["sysctrl"]["registers"]["0x50200010"] = 0xC20ABCDE
            return data

        for product in (0, 1, 2, 4, 8):
            with self.subTest(product=product):
                with mock.patch.object(runner.json, "loads", side_effect=nonzero_identity):
                    profiles = runner.prepare_profiles(
                        self.root / str(product), inputs, product=product,
                        legacy_french_keys=product == 2)
                regs = json.loads(profiles["sysctrl"].read_text())["registers"]
                self.assertEqual(regs["0x50200010"], 0xC00ABCDE | (product << 25))
                layout = json.loads(profiles["keypad"].read_text()).get("host-layout")
                self.assertEqual(layout, "83fr-legacy" if product == 2 else None)
        for product in (True, -1, 3, 23):
            with self.assertRaisesRegex(ValueError, "product"):
                runner.prepare_profiles(self.root / "invalid", inputs, product=product)

    def test_cold_setting_acceptance_checks_degree_without_changing_mode(self):
        screens = ("home", "calculator_degree", "home")
        machine, references = self.screen_machine(screens)
        frames, keys = [], []
        with mock.patch.object(firmware_ui.time, "sleep"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                 persisted_degree=True)
        self.assertEqual(tuple(frame["screen"] for frame in frames), screens)
        self.assertEqual(keys, ["ret", "f9"])
        self.assertFalse(any(call.args[0] not in
                             ("cont", "input-send-event", "screendump")
                             for call in machine.command.call_args_list))

    def test_extended_apps_use_native_keys_and_confirm_python_exit(self):
        screens = ("home", "calculator", "one_plus_one", "two_plus_three",
                   "home", "calculator", "mode_angle", "home",
                   "calculator_degree", "home", "graph_square", "graph_trace", "square_table",
                   "home", "python_icon", "python_ready", "python_results", "python_quit", "home")
        machine, references = self.screen_machine(screens)
        frames, keys = [], []
        with mock.patch.object(firmware_ui.time, "sleep"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                 extended_apps=True)
        self.assertEqual(tuple(frame["screen"] for frame in frames), screens)
        self.assertEqual(keys[-13:], ["f4", "2", "kp_add", "3", "ret", "2",
                                      "kp_multiply", "kp_multiply", "1", "0",
                                      "ret", "f9", "ret"])
        self.assertTrue(all(call.args[0] in ("cont", "input-send-event", "screendump")
                            for call in machine.command.call_args_list))

    def test_extended_apps_reject_incompatible_mode_or_missing_references(self):
        machine, references = self.screen_machine(())
        for product, changes in ((0, {}), (1, {"persisted_degree": True}),
                                 (1, {"persisted_boot_os": True}),
                                 (1, {"set_boot_os": True})):
            with self.subTest(product=product, changes=changes):
                with self.assertRaisesRegex(ValueError, "ordinary positive"):
                    firmware_ui.exercise(machine, self.root, references, product,
                                         5, [], [], extended_apps=True, **changes)
        del references["regions"]["python_results"]
        with self.assertRaisesRegex(ValueError, "extended app regions"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, [], [],
                                 extended_apps=True)
        machine.command.assert_not_called()

    def test_boot_selection_requires_a_visible_change(self):
        screens = ("selftest_title", "selftest_boot_selftest", "selftest_boot_os",
                   "home", "calculator", "one_plus_one", "two_plus_three",
                   "home", "calculator", "mode_angle", "home",
                   "calculator_degree", "home")
        machine, references = self.screen_machine(screens)
        frames, keys = [], []
        with mock.patch.object(firmware_ui.time, "sleep"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                 set_boot_os=True)
        self.assertEqual(tuple(frame["screen"] for frame in frames), screens)
        self.assertEqual(keys[:2], ["4", "0"])
        self.assertEqual(keys.count("4"), 1)

        machine, references = self.screen_machine(("selftest_title", "selftest_boot_os"))
        frames, keys = [], []
        with self.assertRaisesRegex(AssertionError, "already shows Calc OS"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                 set_boot_os=True)
        self.assertEqual(keys, [])

    def test_cold_boot_selection_is_checked_before_any_key(self):
        for screen in ("home", "information_title", "selftest_title", "install_prompt"):
            with self.subTest(screen=screen):
                machine, references = self.screen_machine((screen,))
                frames, keys = [], []
                if screen == "home":
                    firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                         persisted_boot_os=True)
                else:
                    with self.assertRaisesRegex(AssertionError, "Cold boot did not preserve"):
                        firmware_ui.exercise(machine, self.root, references, 1, 5, frames, keys,
                                             persisted_boot_os=True)
                self.assertEqual(keys, [])
                self.assertEqual([frame["screen"] for frame in frames], [screen])

    def test_cold_setting_cli_requires_a_prior_writer_hash(self):
        for mode in ("--verify-persisted-degree", "--verify-persisted-boot-os"):
            for expected in (None, "not-a-sha256"):
                with self.subTest(mode=mode, expected=expected):
                    output = self.root / "invalid-cold-check"
                    command = self.command(output, "--nor-state", str(self.root / "missing.img"),
                                           mode)
                    command[1] = str(Path(firmware_ui.__file__))
                    if expected is not None:
                        command.extend(("--expect-state-sha256", expected))
                    result = subprocess.run(command, capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("--expect-state-sha256", result.stderr)
                    self.assertFalse(output.exists())

    def test_versioned_ui_references_preserve_verified_common_regions(self):
        directory = Path(firmware_ui.__file__).parent
        original = firmware_ui.load_references(directory / "firmware-ui-regions.json")
        updated = firmware_ui.load_references(directory / "firmware-ui-regions-7.1.json")
        self.assertFalse(updated["boot_selection_available"])
        self.assertEqual(updated["dimensions"], original["dimensions"])
        for name, region in updated["regions"].items():
            if name not in ("selftest_title", "square_table"):
                self.assertEqual(region, original["regions"][name])
        self.assertNotEqual(updated["regions"]["selftest_title"],
                            original["regions"]["selftest_title"])

    def test_ui_reference_schema_rejects_invalid_or_incomplete_regions(self):
        path = self.root / "references.json"
        original = Path(firmware_ui.__file__).with_name("firmware-ui-regions.json")
        for case in ("kind", "source", "dimensions", "negative", "float", "outside",
                     "hash", "missing", "availability"):
            with self.subTest(case=case):
                data = json.loads(original.read_text())
                if case == "kind":
                    data["kind"] = "unknown"
                elif case == "source":
                    data["source"] = ""
                elif case == "dimensions":
                    data["dimensions"] = [True, 240]
                elif case == "negative":
                    data["regions"]["home"]["box"] = [-1, 0, 10, 10]
                elif case == "float":
                    data["regions"]["home"]["box"] = [0, 0, 10.5, 10]
                elif case == "outside":
                    data["regions"]["home"]["box"] = [0, 0, 321, 1]
                elif case == "hash":
                    data["regions"]["home"]["rgb_sha256"] = "not-a-hash"
                elif case == "missing":
                    del data["regions"]["calculator"]
                else:
                    data["boot_selection_available"] = "false"
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    firmware_ui.load_references(path)

    def test_unavailable_boot_selection_fails_before_native_input_or_output(self):
        reference_path = Path(firmware_ui.__file__).with_name("firmware-ui-regions-7.1.json")
        references = firmware_ui.load_references(reference_path)
        machine = mock.Mock()
        with self.assertRaisesRegex(ValueError, "no verified Boot Select"):
            firmware_ui.exercise(machine, self.root, references, 1, 5, [], [],
                                 set_boot_os=True)
        machine.command.assert_not_called()
        output = self.root / "unsupported-selection"
        state = self.root / "uncreated-state.img"
        command = self.command(output, "--references", str(reference_path),
                               "--set-boot-os", "--create-nor-state", str(state))
        command[1] = str(Path(firmware_ui.__file__))
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("no verified Boot Select", result.stderr)
        self.assertFalse(output.exists())
        self.assertFalse(state.exists())

    def test_bad_ui_references_and_incomplete_power_options_fail_before_output(self):
        references = self.root / "invalid-references.json"
        references.write_text("[]")
        for extra in (("--references", str(references)), ("--on-wake-irq21",)):
            with self.subTest(extra=extra):
                output = self.root / "no-ui-output"
                command = self.command(output, *extra)
                command[1] = str(Path(firmware_ui.__file__))
                result = subprocess.run(command, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(output.exists())

    def test_qtest_snapshot_requires_a_complete_reply(self):
        machine = object.__new__(board.Machine)
        machine.qtest_socket = mock.Mock()
        machine.qtest_reader = mock.Mock()
        for reply in (b"OK 0x00ff", b"OK 0x00\n"):
            with self.subTest(reply=reply):
                machine.qtest_reader.readline.return_value = reply
                with self.assertRaisesRegex(AssertionError, "qtest"):
                    machine.io("read 0x20000000 2")

    def test_expected_exit_does_not_depend_on_a_qmp_reply(self):
        machine = object.__new__(board.Machine)
        machine.qmp = mock.Mock()
        machine.qmp.readline.side_effect = ConnectionResetError("guest already exited")
        machine.process = mock.Mock()
        machine.capture = None
        machine.process.wait.return_value = 42
        self.assertEqual(machine.run_until_exit(timeout=7), 42)
        machine.qmp.write.assert_called_once_with(b'{"execute":"cont"}\n')
        machine.qmp.readline.assert_not_called()
        machine.process.wait.assert_called_once_with(timeout=7)
        machine.process.reset_mock()
        machine.qmp.write.side_effect = BrokenPipeError("request not sent")
        with self.assertRaises(BrokenPipeError):
            machine.run_until_exit()
        machine.process.wait.assert_not_called()

    def test_vnc_is_responsive_and_launcher_termination_stops_child(self):
        display = None
        for candidate in range(70, 100):
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", 5900 + candidate))
                except OSError:
                    continue
                display = candidate
                break
        self.assertIsNotNone(display, "No free loopback VNC display for test")
        for abrupt in (False, True):
            output = self.root / ("vnc-kill" if abrupt else "vnc-term")
            with self.subTest(abrupt=abrupt), subprocess.Popen(
                    self.command(output, "--seconds", "3" if abrupt else "30",
                                 "--vnc-display", str(display)),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
                connection = None
                try:
                    deadline = time.monotonic() + 5
                    while connection is None:
                        if process.poll() is not None:
                            stdout, stderr = process.communicate()
                            self.fail(stdout + stderr)
                        self.assertLess(time.monotonic(), deadline)
                        try:
                            connection = socket.create_connection(
                                ("127.0.0.1", 5900 + display), timeout=0.2)
                        except OSError:
                            time.sleep(0.02)
                    connection.settimeout(10)
                    banner = b""
                    while len(banner) < 12:
                        part = connection.recv(12 - len(banner))
                        self.assertTrue(part)
                        banner += part
                    self.assertEqual(banner, b"RFB 003.008\n")
                    if abrupt:
                        process.kill()
                    else:
                        process.terminate()
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, -9 if abrupt else 143,
                                     stdout + stderr)
                    self.assertEqual(connection.recv(1), b"")
                    if not abrupt:
                        report = json.loads((output / "result.json").read_text())
                        self.assertEqual(report["outcome"], "interrupted")
                        self.assertTrue(report["source_inputs_unchanged"])
                finally:
                    if connection is not None:
                        connection.close()
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    args, rest = parser.parse_known_args()
    board.BINARY = args.qemu.resolve(strict=True)
    unittest.main(argv=[__file__, *rest])
