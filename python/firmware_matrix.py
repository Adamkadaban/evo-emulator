# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare or exercise all pinned Evo bundles with one immutable BL2 seed."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import compose_firmware
from firmware_catalog import RELEASES, installed_release
from nor_state import digest
from paths import TESTS_DIR


def exercise(args, release, folder, binary_hash, negative):
    """Run an independent, bounded, volatile QEMU process for one case."""
    case = "negative" if negative else "positive"
    output = folder / case
    command = [
        sys.executable, str(TESTS_DIR / "test_firmware_ui.py"),
        "--qemu", str(args.qemu), "--flash", str(folder / "flash.bin"),
        "--security", str(args.security), "--sfdp", str(args.sfdp),
        "--output", str(output), "--seconds", "120",
    ]
    command += ["--product", "0"] if negative else ["--extended-apps"]
    process = subprocess.run(command, timeout=150, stdout=subprocess.DEVNULL)
    result = json.loads((output / "result.json").read_text())
    expected = 0 if negative else release.model.product
    accepted = (result["negative_product_rejected"] if negative else
                result["functional_ui_acceptance"] and result["extended_apps_verified"])
    if (process.returncode or not result["passed"] or not accepted
            or result["known_os_bundle"] != release.filename
            or result["qemu_binary_sha256"] != binary_hash
            or result["virtual_product"] != expected or not result["source_inputs_unchanged"]
            or result["firmware_instruction_bytes_patched"] or result["host_framebuffer_writes"]):
        raise ValueError(f"{case} acceptance failed: {result['error'] or 'inconsistent evidence'}")
    return {
        "screens": [frame["screen"] for frame in result["frames"]],
        "regions_sha256": result["effective_regions_sha256"],
        "virtual_product": expected,
    }


def run(args):
    """Keep per-model failures visible without skipping other releases."""
    binary_hash = None if args.prepare_only else digest(args.qemu)
    rows = []
    for release in RELEASES:
        label = release.board
        folder = args.output / label
        row = {"bundle": release.filename, "sha256": release.bundle_sha256,
               "target": release.model.target, "version": release.version}
        rows.append(row)
        try:
            report = compose_firmware.compose(
                args.seed, args.bundles / release.filename, folder)
            if (report["bundle_sha256"] != release.bundle_sha256
                    or installed_release(folder / "flash.bin") != release):
                raise ValueError("Bundle identity does not match the requested release")
            row["image_count"] = report["complete_images_copied_verbatim"]
            if not args.prepare_only:
                row["positive"] = exercise(args, release, folder, binary_hash, False)
                row["negative"] = exercise(args, release, folder, binary_hash, True)
        except (OSError, ValueError, zipfile.BadZipFile, subprocess.TimeoutExpired) as error:
            row["error"] = str(error)
            print(f"{label}: {error}", file=sys.stderr, flush=True)
        else:
            print(f"{label}: {'prepared' if args.prepare_only else 'passed'}", flush=True)
    success = all("error" not in row for row in rows)
    if success:
        with (args.output / "matrix.json").open("x") as stream:
            json.dump({"qemu_binary_sha256": binary_hash, "firmware_exercised": not args.prepare_only,
                       "physical_equivalence_verified": False, "releases": rows}, stream, indent=2)
            stream.write("\n")
    return 0 if success else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True)
    parser.add_argument("--bundles", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True,
                        help="existing empty private directory outside the input directories")
    parser.add_argument("--prepare-only", action="store_true", help="compose only; do not start QEMU")
    for name in ("qemu", "security", "sfdp"):
        parser.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    if not args.prepare_only and not all((args.qemu, args.security, args.sfdp)):
        parser.error("validation requires --qemu, --security and --sfdp")
    try:
        if not args.output.is_dir() or any(args.output.iterdir()):
            parser.error("output must be an existing empty directory")
        return run(args)
    except OSError as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
