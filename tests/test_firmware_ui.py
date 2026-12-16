# SPDX-License-Identifier: GPL-2.0-or-later
"""Real-firmware UI acceptance using only native QMP keys and screendumps."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import sys
import time

from _paths import FIXTURES_DIR, PROFILES_DIR, PYTHON_DIR, TESTS_DIR
import run_virtual as runner
import test_machine as board
import nor_state as storage

EXTENDED_APP_REGIONS = frozenset(("graph_square", "graph_trace", "square_table",
                                  "python_icon", "python_ready", "python_results", "python_quit"))

# Native model names in the Information header, using the same box as 84US.
INFORMATION_TITLES = {
    "83FR": "54525fb178c87bea8aa9b6887ad101cad426898134d5ae0d02ed4deb6ac1b8ee",
    "84EU": "3dda195a62bb8e44f6302c6423d59ef18ca5a0f88b8d7202219518fe1d79e35c",
    "84SG": "0da3030a03772a8efdff34000f5aeb08ba0fa8869a267385e4dc3b884c4b643a",
}
FRENCH_REGIONS = {
    "calculator": "7059212a2ba97a72fafff806a80b10b27491e309899d02b6689ec41552c8eaf5",
    "calculator_degree": "52f38d680c9caad286305543e184353f0a9f0ef1f1a550ab39363eb58f1408f0",
    "mode_angle": "c6b53bd47596020c043a1062ab245c95b3c8bd29a941de41e60b3385f0ddd536",
    "graph_trace": "e54ccf997e9b8b45286c98d6c08d1f82f27b83d3bc30c6241bd4b4c3cce9140a",
    "python_quit": "5755893a5f4286fae26d9feb5c88b2f3d948a3f1d87d611c895852b2ed92f981",
}
FRENCH_71_REGIONS = {
    **FRENCH_REGIONS,
    "one_plus_one": "22d66062cd289f71679a6d866601d7f1053fc77a0fa7e48f849c4397bcfeaf20",
    "two_plus_three": "e5bc32b07465226a59f1d26087652d0b5760115022c43e96302a68a904bddd6f",
    "graph_trace": "f614d5f8dd8d55fca549e1ae5949721898b3dd539fd167d05ea281188a9b51ae",
}


def load_references(path: Path) -> dict:
    if not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("UI references must be a regular JSON file <=65536 bytes")
    references = json.loads(path.read_text())
    if (not isinstance(references, dict)
            or references.get("kind") != "firmware-ui-regions-v1"
            or not isinstance(references.get("source"), str)
            or not references["source"]):
        raise ValueError("Unsupported or unattributed UI references")
    dimensions = references.get("dimensions")
    if (not isinstance(dimensions, list) or len(dimensions) != 2
            or any(type(value) is not int or value <= 0 for value in dimensions)):
        raise ValueError("UI reference dimensions must be two positive integers")
    boot_available = references.get("boot_selection_available", True)
    if type(boot_available) is not bool:
        raise ValueError("UI boot-selection availability must be Boolean")
    required = {
        "information_title", "selftest_title", "home", "calculator",
        "one_plus_one", "two_plus_three", "mode_angle", "calculator_degree",
        "install_prompt",
    }
    if boot_available:
        required.update(("selftest_boot_selftest", "selftest_boot_os"))
    regions = references.get("regions")
    if not isinstance(regions, dict) or not required <= regions.keys():
        raise ValueError("UI references are missing required screen regions")
    for name, region in regions.items():
        if not isinstance(region, dict):
            raise ValueError(f"Invalid UI region {name}")
        box = region.get("box")
        if (not isinstance(box, list) or len(box) != 4
                or any(type(value) is not int for value in box)):
            raise ValueError(f"Invalid UI region coordinates for {name}")
        x, y, width, height = box
        if (min(x, y) < 0 or min(width, height) <= 0
                or x + width > dimensions[0] or y + height > dimensions[1]):
            raise ValueError(f"UI region {name} exceeds the reference dimensions")
        digest = region.get("rgb_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError(f"Invalid UI region SHA256 for {name}")
        region["rgb_sha256"] = digest.lower()
    return references


def read_frame(path: Path) -> tuple[int, int, bytes]:
    with path.open("rb") as stream:
        if stream.readline() != b"P6\n":
            raise ValueError("Unexpected native screendump format")
        width, height = map(int, stream.readline().split())
        if stream.readline() != b"255\n":
            raise ValueError("Unexpected native screendump range")
        pixels = stream.read()
    if len(pixels) != width * height * 3:
        raise ValueError("Truncated native screendump")
    return width, height, pixels


def region_digest(width: int, height: int, pixels: bytes, box: list[int]) -> str:
    x, y, cols, rows = box
    if x < 0 or y < 0 or cols <= 0 or rows <= 0 or x + cols > width or y + rows > height:
        raise ValueError("Reference region lies outside the frame")
    digest = hashlib.sha256()
    for row in range(y, y + rows):
        start = (row * width + x) * 3
        digest.update(pixels[start:start + cols * 3])
    return digest.hexdigest()


def exercise(machine, output: Path, references: dict, product: int,
             seconds: int, frames: list, keys: list,
             persisted_degree: bool = False, set_boot_os: bool = False,
             persisted_boot_os: bool = False, extended_apps: bool = False,
             french_top_row: bool = False) -> None:
    if set_boot_os and not references.get("boot_selection_available", True):
        raise ValueError("Selected UI references have no verified Boot Select control")
    if extended_apps and (
            product not in runner.PRODUCTS or persisted_degree or persisted_boot_os or set_boot_os):
        raise ValueError("Extended apps require the ordinary positive UI flow")
    if extended_apps and not EXTENDED_APP_REGIONS <= references["regions"].keys():
        raise ValueError("UI references lack the extended app regions")
    deadline = time.monotonic() + seconds

    def alive():
        if machine.process.poll() is not None:
            raise RuntimeError("Firmware process exited; inspect stderr.log")
        if time.monotonic() >= deadline:
            raise TimeoutError("Firmware UI acceptance deadline exceeded")

    def wait_screen(names):
        last_shape = None
        while True:
            alive()
            latest = output / "latest.ppm"
            machine.command("screendump", {"filename": str(latest), "format": "ppm"})
            width, height, pixels = read_frame(latest)
            last_shape = [width, height]
            if last_shape == references["dimensions"]:
                for name in names:
                    region = references["regions"][name]
                    actual = region_digest(width, height, pixels, region["box"])
                    if actual == region["rgb_sha256"]:
                        (output / f"{name}.ppm").write_bytes(latest.read_bytes())
                        frames.append({
                            "screen": name, "dimensions": last_shape,
                            "region_rgb_sha256": actual,
                            "frame_rgb_sha256": hashlib.sha256(pixels).hexdigest(),
                        })
                        return name
            if time.monotonic() + 0.1 >= deadline:
                raise TimeoutError(f"Waiting for {names}; last dimensions {last_shape}")
            time.sleep(0.1)

    def press(sequence):
        for key in sequence:
            alive()
            for down in (True, False):
                machine.command("input-send-event", {"events": [{
                    "type": "key",
                    "data": {"down": down, "key": {"type": "qcode", "data": key}},
                }]})
                time.sleep(0.1 if down else 0.15)
                alive()
            keys.append(key)

    machine.command("cont")
    screen = wait_screen(("information_title", "selftest_title", "home", "install_prompt"))
    if persisted_boot_os:
        if product not in runner.PRODUCTS or screen != "home":
            raise AssertionError("Cold boot did not preserve the Calc OS boot selection")
        return
    if screen == "information_title":
        press(["ret"])
        screen = wait_screen(("selftest_title", "home", "install_prompt"))
    if screen == "selftest_title":
        if set_boot_os:
            original = wait_screen(("selftest_boot_selftest", "selftest_boot_os"))
            if original != "selftest_boot_selftest":
                raise AssertionError("Boot Select already shows Calc OS; no change demonstrated")
            press(["4"])
            wait_screen(("selftest_boot_os",))
        press(["0"])
        screen = wait_screen(("home", "install_prompt"))
    if set_boot_os and not any(frame["screen"] == "selftest_boot_os" for frame in frames):
        raise AssertionError("Boot Select change was not observed in the firmware menu")
    if product == 0:
        if screen != "install_prompt":
            raise AssertionError("Product-0 negative control unexpectedly reached Home")
        return
    if screen != "home":
        raise AssertionError(f"Product-{product} OS admission reached the install prompt")
    press(["ret"])
    if persisted_degree:
        wait_screen(("calculator_degree",))
        press(["f9"])
        wait_screen(("home",))
        return
    wait_screen(("calculator",))
    press(["esc", "1", "kp_add", "1", "ret"])
    wait_screen(("one_plus_one",))
    press(["esc", "2", "kp_add", "3", "ret"])
    wait_screen(("two_plus_three",))
    press(["f9"])
    wait_screen(("home",))
    press(["ret"])
    wait_screen(("calculator",))
    press(["f8"])
    wait_screen(("mode_angle",))
    press(["right", "ret", "f9"])
    wait_screen(("home",))
    press(["ret"])
    wait_screen(("calculator_degree",))
    press(["f9"])
    wait_screen(("home",))
    if extended_apps:
        press(["right", "ret", "esc", "x", "q", "f5"])
        wait_screen(("graph_square",))
        # A rendered curve can precede the firmware's next input-ready state.
        time.sleep(1)
        press(["f3" if french_top_row else "f4"])
        wait_screen(("graph_trace",))
        time.sleep(1)
        press(["f4"] if french_top_row else ["f6", "f5"])
        wait_screen(("square_table",))
        press(["f9"])
        wait_screen(("home",))
        press(["down", "down", "right", "right", "right", "ret"])
        wait_screen(("python_icon",))
        press(["f4"])
        wait_screen(("python_ready",))
        press(["2", "kp_add", "3", "ret", "2", "kp_multiply",
               "kp_multiply", "1", "0", "ret"])
        wait_screen(("python_results",))
        press(["f9"])
        wait_screen(("python_quit",))
        press(["ret"])
        wait_screen(("home",))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--security", type=Path, required=True)
    parser.add_argument("--sfdp", type=Path, required=True)
    parser.add_argument("--battery-profile", type=Path,
                        help="optional explicit virtual comparator profile")
    parser.add_argument("--extended-apps", action="store_true",
                        help="also verify native graph/table and Python shell results")
    parser.add_argument("--references", type=Path,
                        help="override automatically selected version-specific screen references")
    parser.add_argument("--on-wake-cause-mask", type=lambda value: int(value, 0),
                        choices=runner.ON_WAKE_CAUSE_MASKS, default=0,
                        help="optional software-defined ON cause, not a physical bit mapping")
    parser.add_argument("--on-wake-irq21", action="store_true",
                        help="route the selected virtual cause to IRQ21")
    parser.add_argument("--power-wake-request", action="store_true",
                        help="LOCAL non-exception WFI wake request")
    state_group = parser.add_mutually_exclusive_group()
    state_group.add_argument("--nor-state", type=Path,
                             help="existing private raw NOR state")
    state_group.add_argument("--create-nor-state", type=Path,
                             help="exclusive creation of NEW private raw state")
    setting_group = parser.add_mutually_exclusive_group()
    setting_group.add_argument("--verify-persisted-degree", action="store_true",
                               help="diagnose cold DEGREE retention before any MODE change")
    setting_group.add_argument("--set-boot-os", action="store_true",
                               help="select Calc OS through the native Self-Test menu")
    setting_group.add_argument("--verify-persisted-boot-os", action="store_true",
                               help="require cold Home before sending any key")
    parser.add_argument("--expect-state-sha256",
                        help="prior writer's final state hash, required for cold-setting checks")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--product", type=int, choices=sorted(runner.PRODUCTS | {0}),
                        help="default: known firmware product; 0 tests rejection")
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 180:
        parser.error("seconds must be 1..180")
    if args.on_wake_irq21 and not args.on_wake_cause_mask:
        parser.error("--on-wake-irq21 requires a nonzero --on-wake-cause-mask")
    if args.power_wake_request and not args.on_wake_cause_mask:
        parser.error("--power-wake-request requires a nonzero "
                     "--on-wake-cause-mask")
    if args.verify_persisted_degree and (args.nor_state is None or args.product == 0):
        parser.error("--verify-persisted-degree requires --nor-state and a positive product")
    if args.verify_persisted_boot_os and (args.nor_state is None or args.product == 0):
        parser.error("--verify-persisted-boot-os requires --nor-state and a positive product")
    if args.set_boot_os and (not (args.nor_state or args.create_nor_state) or args.product == 0):
        parser.error("--set-boot-os requires persistent state and a positive product")
    if args.extended_apps and (args.product == 0 or args.set_boot_os
                              or args.verify_persisted_degree or args.verify_persisted_boot_os):
        parser.error("--extended-apps requires the ordinary positive UI flow")
    cold_check = args.verify_persisted_degree or args.verify_persisted_boot_os
    if cold_check and not args.expect_state_sha256:
        parser.error("cold-setting verification requires --expect-state-sha256")
    if args.expect_state_sha256 and (
            not cold_check or not re.fullmatch(r"[0-9a-fA-F]{64}", args.expect_state_sha256)):
        parser.error("--expect-state-sha256 must be a 64-digit hash for a cold-setting check")
    try:
        inputs = runner.check_inputs(args.flash, args.security, args.sfdp)
        before = {name: runner.digest(path) for name, path in inputs.items()}
        release = runner.installed_release(inputs["flash"])
        french_top_row = bool(release and release.french_top_row)
        if args.product is None:
            args.product = release.model.product if release else 1
        if args.references is None:
            suffix = "-7.1" if release and release.version.startswith("7.1.") else ""
            reference_path = FIXTURES_DIR / f"firmware-ui-regions{suffix}.json"
        else:
            reference_path = args.references.resolve(strict=True)
        references = load_references(reference_path)
        if args.extended_apps:
            # The shell title can be visible while a previous program is still drawing.
            references["regions"].setdefault("python_icon", {
                "box": [0, 0, 32, 30],
                "rgb_sha256": "ae0250a89f1eae278552d3b2d536850f237826d5f54e70dca436c522a73858e5",
            })
            references["regions"].setdefault("python_ready", {
                "box": [0, 46, 260, 18],
                "rgb_sha256": "9d377f7c25f92555e98654fe0552fb7b19d284d33fbd598e75105b9bbaf348df",
            })
        if args.references is None and release and args.product == release.model.product:
            target = release.model.target
            if target in INFORMATION_TITLES:
                references["regions"]["information_title"]["rgb_sha256"] = INFORMATION_TITLES[target]
                references["source"] += f"; native {target} Information header"
            if target == "83FR":
                localized = FRENCH_71_REGIONS if french_top_row else FRENCH_REGIONS
                for name, digest in localized.items():
                    references["regions"][name]["rgb_sha256"] = digest
                references["source"] += "; French Calculator, MODE, trace and Python dialog"
        if args.extended_apps and not EXTENDED_APP_REGIONS <= references["regions"].keys():
            raise ValueError("UI references lack the extended app regions")
        if args.set_boot_os and not references.get("boot_selection_available", True):
            raise ValueError("Selected UI references have no verified Boot Select control")
        board.BINARY = args.qemu.resolve(strict=True)
        binary_hash = runner.digest(board.BINARY)
        output = args.output.resolve()
        profiles = runner.prepare_profiles(output, inputs,
                                           battery_profile=args.battery_profile,
                                           on_wake_cause_mask=args.on_wake_cause_mask,
                                           product=args.product,
                                           legacy_french_keys=bool(release and release.legacy_french_keys))
        state = args.nor_state or args.create_nor_state
        initial_state = None
        state_header = None
        if state is not None:
            state = state.absolute()
            if args.create_nor_state is not None:
                storage.create_state(inputs["flash"], profiles["spi"], state)
            _, state_header, _ = storage.seed_data(inputs["flash"], profiles["spi"])
            initial_state = storage.state_info(state, state_header)
            if (args.expect_state_sha256 and initial_state["state_image_sha256"] !=
                    args.expect_state_sha256.lower()):
                raise ValueError("Initial NOR state does not match the prior writer's final hash")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    options = {
        ("profile" if name == "sysctrl" else name.replace("-", "_") + "_profile"): path
        for name, path in profiles.items()
    }
    options.update(icache=True, uart=True, sha256=True, itm_disabled=True,
                   nonsecure_peripherals=True,
                   illumination_experiment=True, ptt_experiment=True,
                   clcd_dma_security="nonsecure", panel_presentation=True,
                   process_timeout=min(args.seconds + 15, 180), nor_state=state,
                   on_wake_cause_mask=args.on_wake_cause_mask,
                   on_wake_irq21=args.on_wake_irq21,
                   power_wake_request=args.power_wake_request)
    frames, keys = [], []
    error = None
    interrupted = signal.SIGINT

    def stop_requested(signum, frame):
        nonlocal interrupted
        interrupted = signum
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, stop_requested)
    try:
        with board.Machine(inputs["flash"], **options) as machine:
            try:
                exercise(machine, output, references, args.product, args.seconds, frames, keys,
                         persisted_degree=args.verify_persisted_degree,
                         set_boot_os=args.set_boot_os,
                         persisted_boot_os=args.verify_persisted_boot_os,
                         extended_apps=args.extended_apps, french_top_row=french_top_row)
            finally:
                (output / "stderr.log").write_text(machine.stderr())
                (output / "uart.log").write_bytes((machine.root / "uart.log").read_bytes())
    except (RuntimeError, AssertionError, TimeoutError, OSError, ValueError) as failure:
        error = str(failure)
    except KeyboardInterrupt:
        error = f"Interrupted by signal {interrupted}"
    finally:
        signal.signal(signal.SIGTERM, previous)
    unchanged = all(runner.digest(path) == before[name] for name, path in inputs.items())
    binary_unchanged = runner.digest(board.BINARY) == binary_hash
    if not unchanged or not binary_unchanged:
        error = "Source input or executable changed during acceptance"
    loaded = None
    final_state = None
    try:
        if (output / "stderr.log").exists():
            loaded = storage.loaded_state((output / "stderr.log").read_text())
        if state is not None:
            final_state = storage.state_info(state, state_header)
            if (loaded is None or loaded["initial_state_sha256"] !=
                    initial_state["state_image_sha256"]):
                error = error or "Loaded NOR state differs from initial evidence"
    except (OSError, ValueError) as failure:
        error = f"Could not verify NOR evidence: {failure}"
    if (args.set_boot_os and initial_state is not None and final_state is not None
            and initial_state["state_image_sha256"] == final_state["state_image_sha256"]):
        error = error or "Boot Select operation did not change persistent NOR state"
    report = {
        "passed": error is None,
        "error": error,
        "virtual_product": args.product,
        "known_os_bundle": release.filename if release else None,
        "input_sha256": before,
        "input_sha256_role": "immutable-seeds-not-effective-working-state",
        "loaded_nor_state": loaded,
        "initial_nor_state": initial_state,
        "final_nor_state": final_state,
        "expected_initial_state_sha256": args.expect_state_sha256,
        "qemu_binary_sha256": binary_hash,
        "profile_sha256": {name: runner.digest(path) for name, path in profiles.items()},
        "reference_sha256": runner.digest(reference_path),
        "effective_regions_sha256": hashlib.sha256(
            json.dumps(references["regions"], sort_keys=True).encode()).hexdigest(),
        "reference_source": references["source"],
        "software_on_wake_cause_mask": args.on_wake_cause_mask,
        "software_on_wake_irq21": args.on_wake_irq21,
        "software_power_wake_request": args.power_wake_request,
        "harness_sha256": {
            name: runner.digest(path)
            for name, path in (
                ("test_firmware_ui.py", TESTS_DIR / "test_firmware_ui.py"),
                ("test_machine.py", TESTS_DIR / "test_machine.py"),
                ("run_virtual.py", PYTHON_DIR / "run_virtual.py"),
                ("nor_state.py", PYTHON_DIR / "nor_state.py"),
                ("process_utils.py", PYTHON_DIR / "process_utils.py"),
                ("virtual-board.json", PROFILES_DIR / "virtual-board.json"),
                ("firmware_catalog.py", PYTHON_DIR / "firmware_catalog.py"),
            )
        },
        "frames": frames,
        "input_keys": keys,
        "key_hold_ms": 100,
        "key_release_gap_ms": 150,
        "source_inputs_unchanged": unchanged,
        "gdb_used": False,
        "firmware_instruction_bytes_patched": False,
        "host_framebuffer_writes": False,
        "functional_ui_acceptance": (error is None and args.product in runner.PRODUCTS
                                     and not args.verify_persisted_degree
                                     and not args.verify_persisted_boot_os),
        "cold_persisted_degree_verified": error is None and args.verify_persisted_degree,
        "extended_apps_verified": error is None and args.extended_apps,
        "graph_input_settle_ms": 1000 if args.extended_apps else None,
        "boot_os_selected_in_firmware": error is None and args.set_boot_os,
        "cold_persisted_boot_os_verified": error is None and args.verify_persisted_boot_os,
        "negative_product_rejected": error is None and args.product == 0,
        "hardware_acceptance_eligible": False,
    }
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"passed": report["passed"], "error": error,
                      "screens": [frame["screen"] for frame in frames]}, indent=2))
    return 0 if error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
