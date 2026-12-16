"""Capture a bounded QEMU bring-up attempt."""

import argparse
import json
from pathlib import Path
import subprocess

from process_utils import bounded_command, process_group_options, stop_process
from nor_state import block_arguments, digest, loaded_state, seed_data, state_info
from guest_observation import GuestObserver, StderrCapture, diagnostic_prefix, wait_observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--flash", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sysctrl-profile", type=Path,
                        help="explicit experimental reset-state JSON; not a hardware claim")
    parser.add_argument("--mtb-profile", type=Path,
                        help="isolated MTB_SECURE experiment; no trace RAM or engine")
    parser.add_argument("--secctl-profile", type=Path,
                        help="explicit NSCCFG initial state with enforced flash NSC gate")
    parser.add_argument("--secctl-experiment-profile", type=Path,
                        help="diagnostic register storage; unknown security effects NOT modeled")
    parser.add_argument("--gpio-profile", type=Path,
                        help="explicit initial output-register values; no input/IRQ simulation")
    parser.add_argument("--battery-profile", type=Path,
                        help="optional comparator; not physical voltage")
    parser.add_argument("--timer-profile", type=Path,
                        help="complete experimental FTTMR010 register state")
    parser.add_argument("--watchdog-profile", type=Path,
                        help="complete experimental secure FTWDT010 register state")
    parser.add_argument("--spi-profile", type=Path,
                        help="explicit FTSPI020/NOR state; controller handoff remains unverified")
    parser.add_argument("--nor-state", type=Path,
                        help="existing private raw NOR state; cold volatile reset and FUA")
    parser.add_argument("--ssp-profile", type=Path,
                        help="explicit finite SSP/virtual panel identity; no physical wiring claim")
    parser.add_argument("--experimental-icache", action="store_true",
                        help="opt in to the documented SSE-200 cache-control candidate")
    parser.add_argument("--experimental-uart", action="store_true",
                        help="opt in to the 16550 candidate; saves private UART output")
    parser.add_argument("--itm-disabled", action="store_true",
                        help="explicit inactive ITM TCR read; does not model trace output")
    parser.add_argument("--experimental-sha256", action="store_true",
                        help="opt in to real SHA-256 raw compression; unverified virtual timing")
    parser.add_argument("--clcd-dma-security", choices=("secure", "nonsecure"),
                        help="opt-in PL111; explicitly unverified DMA master security")
    parser.add_argument("--experimental-panel-presentation", action="store_true",
                        help="virtual SSP MADCTL axis exchange and sleep/display gating")
    parser.add_argument("--experimental-nonsecure-peripherals", action="store_true",
                        help="unverified privileged NonSecure GPIO/timer routing hypothesis")
    parser.add_argument("--illumination-experiment", action="store_true",
                        help="observed illumination word writes; physical effects NOT modeled")
    parser.add_argument("--keypad-profile", type=Path,
                        help="explicit virtual keypad/ON timing and access policy")
    parser.add_argument("--trng-profile", type=Path,
                        help="explicit virtual entropy, not physical TRNG or identity/HUK")
    parser.add_argument("--ptt-experiment", action="store_true",
                        help="observed PTT pattern writes; physical effects NOT modeled")
    parser.add_argument("--rtc-profile", type=Path,
                        help="explicit virtual RTC epoch/reset/synchronization policy")
    parser.add_argument("--tcpc-profile", type=Path,
                        help="pre-identity or local-software TCPCI; no packets")
    parser.add_argument("--fotg-profile", type=Path,
                        help="virtual FOTG210 reset/EHCI; no USB transfers")
    parser.add_argument("--seconds", type=int, choices=range(1, 61), default=10,
                        metavar="1..60")
    parser.add_argument("--observe-guest", action="store_true",
                        help="bounded int trace, QMP events and passive guest-register samples")
    args = parser.parse_args()
    if args.nor_state is not None and args.spi_profile is None:
        parser.error("--nor-state requires --spi-profile")
    binary = args.qemu.resolve(strict=True)
    flash = args.flash.resolve(strict=True)
    if not flash.is_file() or flash.stat().st_size != 16 * 1024 * 1024:
        parser.error("--flash must be a regular 16-MiB file")
    machine = "ti84-evo"
    if args.experimental_icache:
        machine += ",x-icache=on"
    if args.experimental_uart:
        machine += ",x-uart=on"
    if args.itm_disabled:
        machine += ",x-itm-disabled=on"
    if args.experimental_sha256:
        machine += ",x-sha256=on"
    if args.clcd_dma_security:
        machine += f",x-clcd-dma-security={args.clcd_dma_security}"
    if args.experimental_panel_presentation:
        machine += ",x-panel-presentation=on"
    if args.experimental_nonsecure_peripherals:
        machine += ",x-nonsecure-peripherals=on"
    if args.illumination_experiment:
        machine += ",x-illumination-experiment=on"
    if args.ptt_experiment:
        machine += ",x-ptt-experiment=on"
    profile_info = None
    mtb_info = None
    secctl_info = None
    secctl_experiment_info = None
    keypad_info = None
    rtc_info = None
    tcpc_info = None
    fotg_info = None
    gpio_info = None
    battery_info = None
    timer_info = None
    watchdog_info = None
    spi_info = None
    ssp_info = None
    security = None
    security_info = None
    sfdp = None
    sfdp_info = None
    trng_info = None
    fixture = None
    fixture_before = None
    if args.trng_profile:
        try:
            profile = args.trng_profile.resolve(strict=True)
            if not profile.is_file() or profile.stat().st_size > 8192:
                raise ValueError("TRNG profile must be a regular file <=8192 bytes")
            document = json.loads(profile.read_text())
            if not isinstance(document, dict) or document.get("kind") != "virtual-entropy":
                raise ValueError("TRNG profile requires kind virtual-entropy")
            source = document.get("source")
            if source not in ("host-csprng", "fixture"):
                raise ValueError("TRNG source must be host-csprng or fixture")
            trng_info = {"sha256": digest(profile), "source": source,
                         "physical_entropy_capture": False, "identity_material": False}
            if source == "fixture":
                name = document.get("fixture-file")
                if not isinstance(name, str) or not Path(name).is_absolute():
                    raise ValueError("TRNG fixture-file must be an absolute path")
                fixture = Path(name).resolve(strict=True)
                size = fixture.stat().st_size
                if not fixture.is_file() or not 0 < size <= 24 * 65536 or size % 24:
                    raise ValueError("TRNG fixture must be bounded and 24-byte aligned")
                fixture_before = digest(fixture)
                trng_info["fixture_bytes"] = size
            machine += ",x-trng-profile=" + str(profile).replace(",", ",,")
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.ssp_profile:
        profile = args.ssp_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--ssp-profile must be a regular file of at most 8192 bytes")
        machine += ",x-ssp-profile=" + str(profile).replace(",", ",,")
        ssp_info = {"sha256": digest(profile), "physical_identity_verified": False,
                    "physical_panel_wiring_verified": False}
    if args.sysctrl_profile:
        profile = args.sysctrl_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--sysctrl-profile must be a regular file of at most 8192 bytes")
        machine += ",x-sysctrl-profile=" + str(profile).replace(",", ",,")
        profile_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.keypad_profile:
        profile = args.keypad_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 4096:
            parser.error("--keypad-profile must be a regular JSON file <=4096 bytes")
        machine += ",x-keypad-profile=" + str(profile).replace(",", ",,")
        keypad_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.rtc_profile:
        profile = args.rtc_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--rtc-profile must be a regular file <=8192 bytes")
        machine += ",x-rtc-profile=" + str(profile).replace(",", ",,")
        rtc_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.tcpc_profile:
        profile = args.tcpc_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--tcpc-profile must be a regular file <=8192 bytes")
        try:
            document = json.loads(profile.read_text())
            if not isinstance(document, dict):
                raise ValueError("TCPC profile must be an object")
        except (ValueError, OSError) as error:
            parser.error(str(error))
        machine += ",x-tcpc-profile=" + str(profile).replace(",", ",,")
        tcpc_info = {"sha256": digest(profile),
                     "hardware_values_verified": False,
                     "kind": document.get("kind"),
                     "identity_policy": document.get("identity-policy"),
                     "connector_policy": document.get("connector-policy")}
    if args.fotg_profile:
        profile = args.fotg_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--fotg-profile must be a regular file <=8192 bytes")
        machine += ",x-fotg-profile=" + str(profile).replace(",", ",,")
        fotg_info = {"sha256": digest(profile),
                     "hardware_values_verified": False,
                     "transfer_policy": "unsupported",
                     "feature_policy": "virtual-fifo4-endpoint8-hypothesis",
                     "connector_policy": "no-vbus-no-partner"}
    if args.mtb_profile:
        profile = args.mtb_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--mtb-profile must be a regular file of at most 8192 bytes")
        machine += ",x-mtb-profile=" + str(profile).replace(",", ",,")
        mtb_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.secctl_profile:
        profile = args.secctl_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--secctl-profile must be a regular file of at most 8192 bytes")
        machine += ",x-secctl-profile=" + str(profile).replace(",", ",,")
        secctl_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.secctl_experiment_profile:
        profile = args.secctl_experiment_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--secctl-experiment-profile must be a regular file <=8192 bytes")
        machine += ",x-secctl-experiment-profile=" + str(profile).replace(",", ",,")
        secctl_experiment_info = {
            "sha256": digest(profile), "security_effects_modeled": False,
            "hardware_acceptance_eligible": False,
        }
    if args.gpio_profile:
        profile = args.gpio_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--gpio-profile must be a regular file of at most 8192 bytes")
        machine += ",x-gpio-profile=" + str(profile).replace(",", ",,")
        gpio_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.battery_profile:
        profile = args.battery_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 4096:
            parser.error("--battery-profile must be regular JSON <=4096 bytes")
        machine += ",x-battery-profile=" + str(profile).replace(",", ",,")
        battery_info = {"sha256": digest(profile),
                        "hardware_values_verified": False}
    if args.timer_profile:
        profile = args.timer_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--timer-profile must be a regular file of at most 8192 bytes")
        machine += ",x-timer-profile=" + str(profile).replace(",", ",,")
        timer_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.watchdog_profile:
        profile = args.watchdog_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--watchdog-profile must be a regular file of at most 8192 bytes")
        machine += ",x-watchdog-profile=" + str(profile).replace(",", ",,")
        watchdog_info = {"sha256": digest(profile), "hardware_values_verified": False}
    if args.spi_profile:
        profile = args.spi_profile.resolve(strict=True)
        if not profile.is_file() or profile.stat().st_size > 8192:
            parser.error("--spi-profile must be a regular file of at most 8192 bytes")
        machine += ",x-spi-profile=" + str(profile).replace(",", ",,")
        spi_info = {"sha256": digest(profile), "hardware_values_verified": False}
        try:
            document = json.loads(profile.read_text())
            if not isinstance(document, dict):
                raise ValueError("SPI profile root must be an object")
            nor = document.get("nor", {})
            if not isinstance(nor, dict):
                raise ValueError("SPI profile nor must be an object")
            if "security-file" in nor:
                if not isinstance(nor["security-file"], str):
                    raise ValueError("security-file must be a path string")
                security = Path(nor["security-file"]).resolve(strict=True)
                if not security.is_file() or security.stat().st_size != 768:
                    raise ValueError("security-file must be a regular 768-byte file")
                security_info = {"sha256": digest(security), "bytes": 768}
            if "sfdp-file" in nor:
                if not isinstance(nor["sfdp-file"], str):
                    raise ValueError("sfdp-file must be a path string")
                sfdp = Path(nor["sfdp-file"]).resolve(strict=True)
                if not sfdp.is_file() or sfdp.stat().st_size != 256:
                    raise ValueError("sfdp-file must be a regular 256-byte file")
                sfdp_info = {"sha256": digest(sfdp), "bytes": 256}
        except (OSError, ValueError) as error:
            parser.error(str(error))
    state = None
    initial_state = None
    state_header = None
    if args.nor_state is not None:
        try:
            state = args.nor_state.resolve(strict=True)
            _, state_header, _ = seed_data(flash, args.spi_profile.resolve(strict=True))
            initial_state = state_info(state, state_header)
        except (OSError, ValueError, TypeError, KeyError) as error:
            parser.error(str(error))
        machine += ",x-nor-state=evo-nor-state"
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    output = args.output.resolve()
    before = digest(flash)
    timed_out = False
    observer = GuestObserver() if args.observe_guest else None
    capture = None
    with (output / "stdout.log").open("wb") as stdout, \
            (output / "stderr.log").open("wb") as stderr:
        command = [
            str(binary), "-run-with", "exit-with-parent=on",
            "-machine", machine, "-bios", str(flash),
            "-display", "none", "-serial",
            f"file:{output / 'uart.log'}" if args.experimental_uart else "none",
            "-monitor", "none",
            "-no-reboot",
            *(["-d", "int", "-qmp",
               f"unix:{output / 'qmp.sock'},server=on,wait=off"] if observer is not None else
              ["-d", "in_asm,int", "-D", str(output / "trace.log")]),
        ]
        if state is not None:
            command += block_arguments(state)
        process = subprocess.Popen(
            bounded_command(command, args.seconds),
            stdout=stdout, stderr=subprocess.PIPE if observer is not None else stderr,
            **process_group_options())
        try:
            if observer is not None:
                capture = StderrCapture(observer, process.stderr, stderr)
                status = wait_observed(
                    process, observer, capture, output / "qmp.sock", args.seconds + 10)
            else:
                status = process.wait(timeout=args.seconds + 10)
            timed_out = status == 124
        except subprocess.TimeoutExpired:
            timed_out = True
            stop_process(process)
            status = 124
        finally:
            if process.poll() is None:
                stop_process(process)
            if capture is not None:
                capture.finish()
    if observer is not None:
        diagnostics = diagnostic_prefix(output / "stderr.log", observer.limits.log_bytes)
    else:
        diagnostics = (output / "stderr.log").read_text(errors="replace")
    try:
        loaded = loaded_state(diagnostics)
        final_state = state_info(state, state_header) if state is not None else None
    except (OSError, ValueError) as error:
        parser.error(f"Could not verify NOR evidence: {error}")
    loaded_matches = (initial_state is None or
                      loaded is not None and loaded["initial_state_sha256"] ==
                      initial_state["state_image_sha256"])
    stops = [json.loads(line.split(" ", 1)[1])
             for line in diagnostics.splitlines()
             if line.startswith("EVO_UNSUPPORTED ")]
    profiles = [json.loads(line.split(" ", 1)[1])
                for line in diagnostics.splitlines() if line.startswith("EVO_PROFILE ")]
    clocks = [json.loads(line.split(" ", 1)[1])
              for line in diagnostics.splitlines()
              if line.startswith("EVO_CLOCK_HYPOTHESIS ")]
    models = [json.loads(line.split(" ", 1)[1])
              for line in diagnostics.splitlines() if line.startswith("EVO_MODEL ")]
    watchdog_events = [json.loads(line.split(" ", 1)[1])
                       for line in diagnostics.splitlines()
                       if line.startswith("EVO_WATCHDOG ")]
    hypotheses = [json.loads(line.split(" ", 1)[1])
                  for line in diagnostics.splitlines()
                  if line.startswith("EVO_HYPOTHESIS ")]
    panel_events = [json.loads(line.split(" ", 1)[1])
                    for line in diagnostics.splitlines()
                    if line.startswith("EVO_PANEL ")]
    illumination = [json.loads(line.split(" ", 1)[1])
                    for line in diagnostics.splitlines()
                    if line.startswith("EVO_ILLUMINATION ")]
    entropy_events = [json.loads(line.split(" ", 1)[1])
                      for line in diagnostics.splitlines()
                      if line.startswith("EVO_ENTROPY ")]
    ptt_events = [json.loads(line.split(" ", 1)[1])
                  for line in diagnostics.splitlines()
                  if line.startswith("EVO_PTT ")]
    unchanged = digest(flash) == before
    if security_info is not None:
        security_info["unchanged"] = digest(security) == security_info["sha256"]
    if sfdp_info is not None:
        sfdp_info["unchanged"] = digest(sfdp) == sfdp_info["sha256"]
    if fixture is not None:
        trng_info["fixture_unchanged"] = digest(fixture) == fixture_before
    report = {
        "schema_version": 2,
        "machine": "ti84-evo",
        "boot_mode": "BL2 handoff; not complete physical power-on",
        "flash_sha256": before,
        "flash_sha256_role": "immutable-seed-not-effective-working-main",
        "flash_unchanged": unchanged,
        "loaded_nor_state": loaded,
        "initial_nor_state": initial_state,
        "final_nor_state": final_state,
        "loaded_state_matches_initial": loaded_matches,
        "qemu_binary_sha256": digest(binary),
        "wallclock_limit_seconds": args.seconds,
        "exit_code": status,
        "outcome": ("timeout" if timed_out else "unsupported_hardware" if stops
                    else "process_exited_without_boot_acceptance"),
        "unsupported_accesses": stops,
        "experimental_ssp_profile": ssp_info,
        "experimental_control_profile": profile_info,
        "experimental_keypad_profile": keypad_info,
        "experimental_rtc_profile": rtc_info,
        "experimental_tcpc_profile": tcpc_info,
        "experimental_fotg_profile": fotg_info,
        "experimental_trng_profile": trng_info,
        "entropy_events": entropy_events,
        "ptt_experiment": args.ptt_experiment,
        "ptt_writes": ptt_events,
        "experimental_mtb_profile": mtb_info,
        "experimental_secctl_profile": secctl_info,
        "diagnostic_secctl_experiment": secctl_experiment_info,
        "hypothesis_accesses": hypotheses,
        "virtual_panel_events": panel_events,
        "illumination_experiment": args.illumination_experiment,
        "illumination_writes": illumination,
        "experimental_gpio_profile": gpio_info,
        "experimental_battery_profile": battery_info,
        "experimental_timer_profile": timer_info,
        "experimental_watchdog_profile": watchdog_info,
        "experimental_spi_profile": spi_info,
        "experimental_sha256": args.experimental_sha256,
        "itm_disabled": args.itm_disabled,
        "experimental_clcd_dma_security": args.clcd_dma_security,
        "experimental_panel_presentation": args.experimental_panel_presentation,
        "experimental_nonsecure_peripherals": args.experimental_nonsecure_peripherals,
        "security_register_input": security_info,
        "sfdp_input": sfdp_info,
        "profile_declarations": profiles,
        "clock_hypotheses": clocks,
        "experimental_device_models": models,
        "watchdog_events": watchdog_events,
    }
    if observer is not None:
        report["guest_observation"] = observer.report(
            returncode=status, status_source="gnu-timeout",
            termination="deadline" if timed_out else "none")
    (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    inputs_unchanged = unchanged and (
        security_info is None or security_info["unchanged"]) and (
        sfdp_info is None or sfdp_info["unchanged"]) and (
        fixture is None or trng_info["fixture_unchanged"])
    return status if inputs_unchanged and loaded_matches and status >= 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
