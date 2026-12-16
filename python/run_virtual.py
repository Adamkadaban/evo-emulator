# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the explicitly virtual Evo board on a dedicated validation worker."""

import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys

from firmware_catalog import RELEASES, installed_release
from process_utils import bounded_command, process_group_options, stop_process
from nor_state import (block_arguments, create_state, digest, loaded_state,
                       seed_data, state_info)
from guest_observation import GuestObserver, StderrCapture, diagnostic_prefix, wait_observed
from paths import PROFILES_DIR

PROFILE_NAMES = (
    "sysctrl", "mtb", "secctl", "secctl-experiment", "timer", "watchdog",
    "spi", "ssp", "gpio", "keypad", "trng", "rtc", "tcpc", "fotg",
)
MODEL_FLAGS = (
    "x-icache=on", "x-uart=on", "x-sha256=on",
    "x-nonsecure-peripherals=on", "x-illumination-experiment=on",
    "x-ptt-experiment=on", "x-clcd-dma-security=nonsecure",
    "x-panel-presentation=on", "x-itm-disabled=on",
)
INPUT_SIZES = {"flash": 16 * 1024 * 1024, "security": 768, "sfdp": 256}
ON_WAKE_CAUSE_MASKS = (0, 1, 2, 64, 8, 16)
PRODUCTS = frozenset(r.model.product for r in RELEASES)


def qemu_assets(binary: Path) -> list[str]:
    """Find bundled keyboard maps when running outside the original build tree."""
    candidates = (
        binary.parent / "pc-bios",
        binary.parent.parent / "pc-bios",
        binary.parent / "share" / "qemu",
        binary.parent.parent / "share" / "qemu",
        binary.parent / "qemu-bundle" / "usr" / "local" / "share" / "qemu",
        binary.parent.parent / "upstream" / "pc-bios",
        binary.parent.parent / "qemu-bundle" / "upstream" / "pc-bios",
    )
    for path in candidates:
        if (path / "keymaps" / "en-us").is_file():
            return ["-L", str(path)]
    return []


def check_inputs(flash: Path, security: Path, sfdp: Path) -> dict[str, Path]:
    paths = {"flash": flash, "security": security, "sfdp": sfdp}
    for name, path in paths.items():
        path = path.resolve(strict=True)
        if not path.is_file() or path.stat().st_size != INPUT_SIZES[name]:
            raise ValueError(f"{name} must be a regular {INPUT_SIZES[name]}-byte file")
        paths[name] = path
    with paths["sfdp"].open("rb") as stream:
        if stream.read(4) != b"SFDP":
            raise ValueError("sfdp must contain an explicit SFDP capture")
    return paths


def prepare_profiles(output: Path, inputs: dict[str, Path],
                     battery_profile: Path | None = None,
                     on_wake_cause_mask: int = 0, *, product: int = 1,
                     legacy_french_keys: bool = False) -> dict[str, Path]:
    if on_wake_cause_mask not in ON_WAKE_CAUSE_MASKS:
        raise ValueError(
            "ON wake cause requires a single documented software mask")
    directory = PROFILES_DIR
    manifest = json.loads((directory / "virtual-board.json").read_text())
    if not isinstance(manifest, dict) or manifest.get("kind") != "virtual-ti84-evo-v1":
        raise ValueError("Unsupported virtual-board manifest")
    profiles = manifest["profiles"]
    references = manifest["references"]
    if not isinstance(profiles, dict) or not isinstance(references, dict):
        raise ValueError("Virtual-board profiles and references must be objects")
    if (set(profiles) & set(references)
            or set(profiles) | set(references) != set(PROFILE_NAMES)):
        raise ValueError("Virtual-board manifest has missing or duplicate profiles")
    for name, filename in references.items():
        if Path(filename).name != filename:
            raise ValueError("Profile references must be adjacent files")
        profiles[name] = json.loads((directory / filename).read_text())
    if type(product) is not int or product not in PRODUCTS | {0}:
        raise ValueError("Unsupported virtual board product")
    registers = profiles["sysctrl"]["registers"]
    registers["0x50200010"] = (registers["0x50200010"] & ~0x3E000000) | (product << 25)
    if legacy_french_keys:
        profiles["keypad"]["host-layout"] = "83fr-legacy"
    profiles["spi"]["nor"]["security-file"] = str(inputs["security"])
    profiles["spi"]["nor"]["sfdp-file"] = str(inputs["sfdp"])
    battery = None
    if battery_profile is not None:
        if (not battery_profile.is_file() or
                battery_profile.stat().st_size > 4096):
            raise ValueError("battery profile must be regular JSON "
                             "<=4096 bytes")
        battery = json.loads(battery_profile.read_text())
        if not isinstance(battery, dict):
            raise ValueError("battery profile must be a JSON object")
    if on_wake_cause_mask:
        profiles["sysctrl"]["registers"]["0x50200008"] = 0
        profiles["sysctrl"]["registers"]["0x50200094"] = 0
        profiles["secctl-experiment"]["registers"]["0x502010d4"] = 0
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    folder = output / "profiles"
    folder.mkdir(mode=0o700)
    paths = {}
    for name in PROFILE_NAMES:
        path = folder / f"{name}.json"
        path.write_text(json.dumps(profiles[name], indent=2) + "\n")
        paths[name] = path
    if battery is not None:
        path = folder / "battery.json"
        path.write_text(json.dumps(battery, indent=2) + "\n")
        paths["battery"] = path
    return paths


def machine_option(profiles: dict[str, Path], persistent: bool = False,
                   on_wake_cause_mask: int = 0,
                   on_wake_irq21: bool = False,
                   power_wake_request: bool = False) -> str:
    if on_wake_cause_mask not in ON_WAKE_CAUSE_MASKS:
        raise ValueError(
            "ON wake cause requires a single documented software mask")
    if on_wake_irq21 and not on_wake_cause_mask:
        raise ValueError("ON wake IRQ21 requires a nonzero cause mask")
    if power_wake_request and not on_wake_cause_mask:
        raise ValueError("Power wake request requires a nonzero cause mask")
    properties = ["ti84-evo", *MODEL_FLAGS]
    properties += [
        f"x-{name}-profile=" + str(profiles[name]).replace(",", ",,")
        for name in PROFILE_NAMES
    ]
    if persistent:
        properties.append("x-nor-state=evo-nor-state")
    if "battery" in profiles:
        properties.append("x-battery-profile=" +
                          str(profiles["battery"]).replace(",", ",,"))
    if on_wake_cause_mask:
        properties.append(f"x-on-wake-cause-mask={on_wake_cause_mask}")
    if on_wake_irq21:
        properties.append("x-on-wake-irq21=on")
    if power_wake_request:
        properties.append("x-power-wake-request=on")
    return ",".join(properties)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--security", type=Path, required=True)
    parser.add_argument("--sfdp", type=Path, required=True)
    parser.add_argument("--battery-profile", type=Path,
                        help="optional virtual comparator; preset unchanged")
    state_group = parser.add_mutually_exclusive_group()
    state_group.add_argument("--nor-state", type=Path,
                             help="existing private raw NOR state; no fallback to seeds")
    state_group.add_argument("--create-nor-state", type=Path,
                             help="explicitly create NEW mode-0600 raw state, then run")
    parser.add_argument("--output", type=Path, required=True,
                        help="new private directory for profiles and evidence")
    parser.add_argument("--seconds", type=int, default=300,
                        help="bounded session duration, 1..3600 (default 300)")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--observe-guest", action="store_true",
                        help="bounded diagnostic capture and passive QMP guest observation")
    parser.add_argument("--on-wake-cause-mask",
                        type=lambda value: int(value, 0),
                        choices=ON_WAKE_CAUSE_MASKS, default=0,
                        help="opt-in SOFTWARE-DEFINED ON cause; 0 disables, "
                             "1 is a local generic-wake experiment, "
                             "not a physical bit")
    parser.add_argument("--on-wake-irq21", action="store_true",
                        help="LOCAL virtual latched-cause level to IRQ21; "
                             "requires a nonzero --on-wake-cause-mask")
    parser.add_argument("--power-wake-request", action="store_true",
                        help="LOCAL non-exception WFI wake input; requires "
                             "a nonzero --on-wake-cause-mask")
    parser.add_argument("--vnc-display", type=int, default=0,
                        help="loopback VNC display, 0..99 (default 0)")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600 or not 0 <= args.vnc_display <= 99:
        parser.error("seconds must be 1..3600 and VNC display must be 0..99")
    if args.on_wake_irq21 and not args.on_wake_cause_mask:
        parser.error("--on-wake-irq21 requires a nonzero --on-wake-cause-mask")
    if args.power_wake_request and not args.on_wake_cause_mask:
        parser.error("--power-wake-request requires a nonzero "
                     "--on-wake-cause-mask")
    try:
        binary = args.qemu.resolve(strict=True)
        inputs = check_inputs(args.flash, args.security, args.sfdp)
        before = {name: digest(path) for name, path in inputs.items()}
        release = installed_release(inputs["flash"])
        product = release.model.product if release else 1
        binary_hash = digest(binary)
        output = args.output.resolve()
        profiles = prepare_profiles(output, inputs,
                                    battery_profile=args.battery_profile,
                                    on_wake_cause_mask=args.on_wake_cause_mask, product=product,
                                    legacy_french_keys=bool(release and release.legacy_french_keys))
        state = args.nor_state or args.create_nor_state
        initial_state = None
        state_header = None
        if state is not None:
            state = state.absolute()
            if args.create_nor_state is not None:
                create_state(inputs["flash"], profiles["spi"], state)
            _, state_header, _ = seed_data(inputs["flash"], profiles["spi"])
            initial_state = state_info(state, state_header)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))

    command = [
        str(binary), "-run-with", "exit-with-parent=on",
        "-machine", machine_option(profiles, state is not None,
                                   args.on_wake_cause_mask,
                                   args.on_wake_irq21,
                                   power_wake_request=args.power_wake_request),
        "-bios", str(inputs["flash"]), "-display", "none",
        "-serial", f"file:{output / 'uart.log'}", "-monitor", "none",
    ]
    if state is not None:
        command += block_arguments(state)
    if not args.headless:
        command += ["-vnc", f"127.0.0.1:{args.vnc_display}", *qemu_assets(binary)]
        print(f"Native display: VNC 127.0.0.1:{5900 + args.vnc_display}", flush=True)
    observer = GuestObserver() if args.observe_guest else None
    if observer is not None:
        command += ["-d", "int", "-qmp",
                    f"unix:{output / 'qmp.sock'},server=on,wait=off"]
    try:
        command = bounded_command(command, args.seconds)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print("Explicit virtual profile; source inputs stay read-only. "
          + ("Private NOR uses per-command FUA; cold starts clear WIP/WEL/SRL."
             if state is not None else "State is volatile."), flush=True)
    print("Info screen: Enter, then 0 at Self-Test. Home: Enter opens Calculator.",
          flush=True)
    print("F9/host Home sends ON; idle Calculator returns Home. See docs/keypad.md.",
          flush=True)
    (output / "invocation.json").write_text(json.dumps({
        "command": command,
        "input_sha256": before,
        "input_sha256_role": "immutable-seeds-not-effective-working-state",
        "initial_nor_state": initial_state,
        "qemu_binary_sha256": binary_hash,
        "profile_sha256": {name: digest(path) for name, path in profiles.items()},
        "hardware_acceptance_eligible": False,
        "unique_identity_verified": False,
        "virtual_product": product,
        "known_os_bundle": release.filename if release else None,
        "software_on_wake_cause_mask": args.on_wake_cause_mask,
        "software_on_wake_irq21": args.on_wake_irq21,
        "software_power_wake_request": args.power_wake_request,
        "irq0_only_wake_conditional": (
            bool(args.on_wake_cause_mask) and not args.on_wake_irq21
            and not args.power_wake_request),
        "on_wake_physical_mapping": False,
    }, indent=2) + "\n")
    with (output / "stdout.log").open("wb") as stdout, \
            (output / "stderr.log").open("wb") as stderr:
        requested_signal = signal.SIGINT

        def stop_requested(signum, frame):
            nonlocal requested_signal
            requested_signal = signum
            raise KeyboardInterrupt

        previous_handler = signal.signal(signal.SIGTERM, stop_requested)
        process = None
        capture = None
        try:
            process = subprocess.Popen(command, stdout=stdout,
                                       stderr=subprocess.PIPE if observer is not None else stderr,
                                       **process_group_options())
            if observer is not None:
                capture = StderrCapture(observer, process.stderr, stderr)
                status = wait_observed(
                    process, observer, capture, output / "qmp.sock", args.seconds + 10)
            else:
                status = process.wait(timeout=args.seconds + 10)
            outcome = "bounded-session-ended" if status == 124 else "process-exited"
        except subprocess.TimeoutExpired:
            stop_process(process)
            status, outcome = 124, "bounded-session-ended"
        except KeyboardInterrupt:
            if process is not None:
                stop_process(process)
            status, outcome = 128 + requested_signal, "interrupted"
        except OSError as error:
            parser.error(f"Could not run QEMU: {error}")
        finally:
            if process is not None and process.poll() is None:
                stop_process(process)
            if capture is not None:
                capture.finish()
            signal.signal(signal.SIGTERM, previous_handler)
    unchanged = all(digest(path) == before[name] for name, path in inputs.items())
    binary_unchanged = digest(binary) == binary_hash
    try:
        if observer is not None:
            diagnostics = diagnostic_prefix(output / "stderr.log", observer.limits.log_bytes)
        else:
            diagnostics = (output / "stderr.log").read_text(errors="replace")
        loaded = loaded_state(diagnostics)
        final_state = state_info(state, state_header) if state is not None else None
    except (OSError, ValueError) as error:
        print(f"Could not verify NOR evidence: {error}", file=sys.stderr)
        return 2
    loaded_matches = (initial_state is None or
                      loaded is not None and loaded["initial_state_sha256"] ==
                      initial_state["state_image_sha256"])
    result = {
        "exit_code": status,
        "outcome": outcome,
        "source_inputs_unchanged": unchanged,
        "binary_path_unchanged": binary_unchanged,
        "loaded_nor_state": loaded,
        "initial_nor_state": initial_state,
        "final_nor_state": final_state,
        "loaded_state_matches_initial": loaded_matches,
        "hardware_acceptance_eligible": False,
        "full_calculator_ui_acceptance": False,
    }
    if observer is not None:
        result["guest_observation"] = observer.report(
            returncode=status, status_source="gnu-timeout",
            termination=("deadline" if outcome == "bounded-session-ended" else
                         "harness-stop" if outcome == "interrupted" else "none"))
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    if not unchanged or not binary_unchanged or not loaded_matches:
        print("Input, executable or initial working state changed; evidence is invalid.",
              file=sys.stderr)
        return 2
    if status not in (0, 124, 130):
        print(f"QEMU exited with {status}; inspect {output / 'stderr.log'}",
              file=sys.stderr)
    return status if status >= 0 else 128 - status


if __name__ == "__main__":
    raise SystemExit(main())
