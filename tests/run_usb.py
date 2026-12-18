# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise benign USB delivery through the real guest controller and protocol."""

import argparse
import json
from pathlib import Path
import time

import _paths
from _paths import FIXTURES_DIR, PROFILES_DIR
import run_virtual as runner
import test_firmware_ui as ui
import test_machine as board
from nor_state import digest
from guest_observation import GuestObserver
from usb_host import USBHost
import evo_transfer


def press(machine, keys, history):
    for key in keys:
        for down in (True, False):
            machine.command("input-send-event", {"events": [{
                "type": "key", "data": {"down": down,
                                      "key": {"type": "qcode", "data": key}}}]})
            time.sleep(0.1 if down else 0.15)
        history.append(key)


def wait_region(machine, output, references, name, seconds=10):
    deadline = time.monotonic() + seconds
    path = output / "execution-latest.ppm"
    region = references["regions"][name]
    while time.monotonic() < deadline:
        machine.command("screendump", {"filename": str(path)})
        width, height, pixels = ui.read_frame(path)
        actual = ui.region_digest(width, height, pixels, region["box"])
        if [width, height] == references["dimensions"] and actual == region["rgb_sha256"]:
            return {"box": region["box"], "rgb_sha256": actual}
        time.sleep(0.1)
    raise TimeoutError(f"Waiting for native {name} screen")


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--security", type=Path, required=True)
    parser.add_argument("--sfdp", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--entropy-fixture", type=Path,
                        help="explicit read-only synthetic TRNG fixture")
    file_input = parser.add_mutually_exclusive_group()
    file_input.add_argument("--source", type=Path,
                            help="benign UTF-8 Python source to transfer and read back")
    file_input.add_argument("--mpy", type=Path,
                            help="compiler-produced compatible MPY v5 to transfer and read back")
    parser.add_argument("--name", default="FUZ")
    parser.add_argument("--check-python", action="store_true")
    parser.add_argument("--memory-summary", action="store_true",
                        help="measure guest OS free space and directory sizes before file transfer")
    parser.add_argument("--compare-usb-descriptors", type=Path,
                        help="compare guest enumeration before and after virtual reconnect "
                             "with a Linux USB descriptors file (read only)")
    args = parser.parse_args()
    if not 20 <= args.seconds <= 180:
        parser.error("--seconds must be 20..180")
    descriptors = None
    if args.compare_usb_descriptors is not None:
        with args.compare_usb_descriptors.open("rb") as stream:
            descriptors = stream.read(18 + 4096 + 1)
        if (not 27 <= len(descriptors) <= 18 + 4096 or descriptors[:2] != b"\x12\x01"
                or descriptors[17] != 1 or descriptors[18:20] != b"\x09\x02"
                or int.from_bytes(descriptors[20:22], "little") != len(descriptors) - 18):
            parser.error("Expected one USB device and its complete configuration descriptor")
    source = None
    mpy_object = None
    if args.source is not None:
        if not args.source.is_file() or args.source.stat().st_size > 4096:
            parser.error("--source must be a regular UTF-8 file <=4096 bytes")
        source = args.source.read_text(encoding="utf-8")
        evo_transfer.build_python_source_appvar(args.name, source)
    if args.mpy is not None:
        if not args.mpy.is_file() or args.mpy.stat().st_size > 4096:
            parser.error("--mpy must be a regular compiler output <=4096 bytes")
        mpy_object = evo_transfer.build_python_bytecode_container(
            args.name, args.mpy.read_bytes())
    if args.check_python:
        expected_mpy = evo_transfer.build_python_bytecode_container(
            "MPY", (FIXTURES_DIR / "usb-hello.mpy").read_bytes())
        valid_source = args.name == "FUZ" and source == "print(2 + 3)\n"
        valid_mpy = args.name == "MPY" and mpy_object == expected_mpy
        if not valid_source and not valid_mpy:
            parser.error("--check-python requires usb-hello.py named FUZ or usb-hello.mpy named MPY")
    board.BINARY = args.qemu.resolve(strict=True)
    inputs = runner.check_inputs(args.flash, args.security, args.sfdp)
    before = {name: digest(path) for name, path in inputs.items()}
    profiles = runner.prepare_profiles(args.output, inputs)
    profiles["fotg"].write_bytes((PROFILES_DIR / "fotg-virtual-host.json").read_bytes())
    entropy_hash = None
    if args.entropy_fixture is not None:
        fixture = args.entropy_fixture.resolve(strict=True)
        size = fixture.stat().st_size
        if not fixture.is_file() or not size or size % 24 or size > 1572864:
            parser.error("Entropy fixture must be a regular 24-byte multiple <=1572864 bytes")
        entropy_hash = digest(fixture)
        trng = json.loads(profiles["trng"].read_text())
        trng["source"] = "fixture"
        trng["fixture-file"] = str(fixture)
        profiles["trng"].write_text(json.dumps(trng, indent=2) + "\n")
    references = ui.load_references(FIXTURES_DIR / "firmware-ui-regions.json")
    options = {("profile" if name == "sysctrl" else
                name.replace("-", "_") + "_profile"): path
               for name, path in profiles.items()}
    observer = GuestObserver()
    options.update(icache=True, uart=True, sha256=True, itm_disabled=True,
                   nonsecure_peripherals=True, illumination_experiment=True,
                   ptt_experiment=True, clcd_dma_security="nonsecure",
                   panel_presentation=True, process_timeout=args.seconds,
                   observation=observer, observation_dir=args.output)
    report = {"schema": "evo-guest-usb-v1", "passed": False,
              "entry": "BL2-vector-no-ROM-verifier", "seed_sha256": before,
              "qemu_sha256": digest(board.BINARY),
              "hardware_acceptance_eligible": False,
              "file_transfer": None, "guest_execution_verified": False}
    report["keys"] = []
    report["boot_frames"] = []
    report["key_timing_ms"] = {"clock": "host-monotonic", "down": 100, "release": 150}
    file_path = args.source if args.source is not None else args.mpy
    report["file_input_sha256"] = digest(file_path) if file_path is not None else None
    report["process_limit_seconds"] = args.seconds
    report["profile_sha256"] = {name: digest(path) for name, path in profiles.items()}
    report["entropy"] = {"source": "fixture" if entropy_hash else "host-csprng",
                         "fixture_sha256": entropy_hash}
    machine = None
    host = None
    try:
        with board.Machine(inputs["flash"], **options) as machine:
            try:
                ui.exercise(machine, args.output, references, 1,
                            min(60, args.seconds - 10), report["boot_frames"], report["keys"])
                host = USBHost(machine, timeout=10)
                machine.observe_boundary("before-usb-attach")
                host.attach()
                machine.observe_boundary("before-usb-enumeration")
                report["usb"] = host.enumerate_cdc()
                if descriptors is not None:
                    matches = report["usb_descriptor_matches"] = {}
                    for phase in ("initial", "reconnected"):
                        if phase == "reconnected":
                            machine.observe_boundary("before-usb-reconnect")
                            host.reconnect()
                        actual = host.device_descriptor + host.configuration_descriptor
                        matches[phase] = actual == descriptors
                        if not matches[phase]:
                            raise ValueError(f"USB descriptors differ at {phase} enumeration")
                if args.memory_summary:
                    machine.observe_boundary("before-memory-summary")
                    try:
                        report["memory_summary"] = evo_transfer.memory_summary(host)
                    finally:
                        # The directory frames include names; retain only the summary.
                        host.serial_frames.clear()
                if source is not None or mpy_object is not None:
                    machine.observe_boundary("before-python-file-transfer")
                    expected = (mpy_object if mpy_object is not None else
                                evo_transfer.build_python_source_appvar(args.name, source))
                    sent = evo_transfer.send_python_object(host, args.name, expected)
                    report["file_upload_acknowledged"] = True
                    raw = evo_transfer.read_variable(
                        host, evo_transfer.token_encode_name(args.name), 15)
                    (args.output / "file-readback.cbor").write_bytes(raw)
                    readback = evo_transfer.verify_object_readback(raw, args.name, expected, 15)
                    report["file_transfer"] = {
                        "route": "USB-CDC-Kermit-CBOR-guest-storage",
                        "name": args.name, "wire_type": 15,
                        "kind": "mpy-v5" if mpy_object is not None else "python-source",
                        "payload_bytes": sent, "readback_verified": True,
                        "comparison": readback}
                    machine.observe_boundary("after-python-file-readback")
                    if args.check_python:
                        if mpy_object is not None:
                            driver_source = "import MPY\n"
                            evo_transfer.send_python_source(host, "FUZ", driver_source)
                            driver_raw = evo_transfer.read_variable(
                                host, evo_transfer.token_encode_name("FUZ"), 15)
                            driver_readback = evo_transfer.verify_python_source_readback(
                                driver_raw, "FUZ", driver_source)
                            report["import_driver"] = {
                                "name": "FUZ", "source": driver_source,
                                "readback": driver_readback}
                        host.transact("detach")
                        press(machine, ["f9"], report["keys"])
                        wait_region(machine, args.output, references, "home")
                        press(machine, ["down", "down", "right", "right", "right", "ret"],
                              report["keys"])
                        selected = wait_region(machine, args.output, references,
                                               "uploaded_python_file")
                        machine.command("screendump", {
                            "filename": str(args.output / "python-files.ppm")})
                        press(machine, ["f1"], report["keys"])
                        result = wait_region(machine, args.output, references,
                                             "uploaded_python_result")
                        machine.command("screendump", {
                            "filename": str(args.output / "python-run.ppm")})
                        report["execution_regions"] = {"selected": selected, "result": result}
                        report["guest_execution_verified"] = True
                        machine.observe_boundary("after-uploaded-python-execution")
                report["transactions"] = host.transactions
                report["guest_registers"] = machine.command(
                    "human-monitor-command", {"command-line": "info registers"})
                report["passed"] = not args.check_python or report["guest_execution_verified"]
            finally:
                if host is not None:
                    report["control_requests"] = host.controls
                    report["serial_frames"] = list(host.serial_frames)
                report["process_exit_before_cleanup"] = machine.process.poll()
                if machine.process.poll() is None:
                    try:
                        report["final_guest_registers"] = machine.command(
                            "human-monitor-command", {"command-line": "info registers"})
                        machine.command("screendump", {
                            "filename": str(args.output / "usb-final.ppm")})
                    except (OSError, AssertionError) as error:
                        report["final_observation_error"] = str(error)[:1024]
                report["qmp_events"] = list(machine.events)
                uart = machine.root / "uart.log"
                if uart.exists():
                    (args.output / "uart.log").write_bytes(uart.read_bytes())
    except (OSError, ValueError, RuntimeError, AssertionError, TimeoutError,
            evo_transfer.ProtocolError) as error:
        report["error"] = f"{type(error).__name__}: {error}"[:8192]
    report["guest_observation"] = (
        machine.observation_report() if machine is not None else observer.report())
    observation = report["guest_observation"]
    failures = {"host_loader_rejection", "unsupported_peripheral", "guest_arm_lockup",
                "host_qemu_crash", "guest_arm_fault", "guest_panic", "guest_reset_observed",
                "guest_reset_requested", "qemu_fatal", "deadline", "harness_error", "capture_error"}
    report["observation_gate_passed"] = (
        not observation["capture_incomplete"] and
        not failures.intersection(observation["labels"]) and
        observation["process"]["returncode"] is None)
    report["seeds_unchanged"] = all(
        digest(path) == before[name] for name, path in inputs.items())
    if entropy_hash is not None:
        report["seeds_unchanged"] &= digest(fixture) == entropy_hash
    report["file_input_unchanged"] = (file_path is None or
                                     digest(file_path) == report["file_input_sha256"])
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    report["passed"] &= report["seeds_unchanged"]
    report["passed"] &= report["file_input_unchanged"]
    report["passed"] &= report["observation_gate_passed"]
    (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
