#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
  echo "Usage: $0 /absolute/path/to/build-workspace" >&2
  exit 2
fi

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
WORK=$1
binary=qemu-system-arm
if [[ ${MSYSTEM:-} == UCRT64 ]]; then
  binary=qemu-system-arm.exe
fi
PIN=4fc49f46dc95d4a27de2509e7fceb2931e91faeb
case "$WORK" in
  /*) ;;
  *) echo "Build workspace must be an absolute path." >&2; exit 2 ;;
esac
mkdir -p "$WORK"
if [[ ! -d "$WORK/upstream/.git" ]]; then
  git init -q "$WORK/upstream"
  git -C "$WORK/upstream" config core.autocrlf false
  git -C "$WORK/upstream" remote add origin https://github.com/qemu/qemu.git
  git -C "$WORK/upstream" fetch --quiet --depth 1 origin "$PIN"
  git -C "$WORK/upstream" checkout --quiet --detach FETCH_HEAD
fi
if [[ "$(git -C "$WORK/upstream" rev-parse HEAD)" != "$PIN" ]]; then
  echo "Refusing to build a different QEMU revision." >&2
  exit 1
fi
if git -C "$WORK/upstream" apply --reverse --check "$ROOT/integration.patch" 2>/dev/null; then
  :
else
  git -C "$WORK/upstream" apply --check "$ROOT/integration.patch"
  git -C "$WORK/upstream" apply "$ROOT/integration.patch"
fi
cp "$ROOT/ti84-evo.c" "$WORK/upstream/hw/arm/ti84-evo.c"
cp "$ROOT/evo-ftspi020.c" "$ROOT/evo-ftspi020.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-sha256.c" "$ROOT/evo-sha256.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-ftssp010.c" "$ROOT/evo-ftssp010.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-keypad.c" "$ROOT/evo-keypad.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-trng.c" "$ROOT/evo-trng.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-ftrtc011.c" "$ROOT/evo-ftrtc011.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-ftcpd210.c" "$ROOT/evo-ftcpd210.h" "$WORK/upstream/hw/arm/"
cp "$ROOT/evo-fotg210.c" "$ROOT/evo-fotg210.h" "$WORK/upstream/hw/arm/"
mkdir -p "$WORK/build"
cd "$WORK/build"
if [[ ! -f build.ninja ]]; then
  "$WORK/upstream/configure" --target-list=arm-softmmu \
    --without-default-features --enable-tcg --enable-pixman --enable-vnc --disable-docs
fi
ninja -j "${EVO_BUILD_JOBS:-2}" "$binary"
python3 - "$WORK" "$ROOT/ti84-evo.c" "$PIN" "$binary" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

work, machine, pin = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
binary = work / "build" / sys.argv[4]
with binary.open("rb") as stream:
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    binary_hash = digest.hexdigest()
report = {
    "upstream_commit": pin,
    "machine_source_sha256": hashlib.sha256(machine.read_bytes()).hexdigest(),
    "ftspi020_source_sha256": hashlib.sha256(
        (machine.parent / "evo-ftspi020.c").read_bytes()).hexdigest(),
    "ftspi020_header_sha256": hashlib.sha256(
        (machine.parent / "evo-ftspi020.h").read_bytes()).hexdigest(),
    "sha256_source_sha256": hashlib.sha256(
        (machine.parent / "evo-sha256.c").read_bytes()).hexdigest(),
    "sha256_header_sha256": hashlib.sha256(
        (machine.parent / "evo-sha256.h").read_bytes()).hexdigest(),
    "ftssp010_source_sha256": hashlib.sha256(
        (machine.parent / "evo-ftssp010.c").read_bytes()).hexdigest(),
    "ftssp010_header_sha256": hashlib.sha256(
        (machine.parent / "evo-ftssp010.h").read_bytes()).hexdigest(),
    "keypad_source_sha256": hashlib.sha256(
        (machine.parent / "evo-keypad.c").read_bytes()).hexdigest(),
    "keypad_header_sha256": hashlib.sha256(
        (machine.parent / "evo-keypad.h").read_bytes()).hexdigest(),
    "trng_source_sha256": hashlib.sha256(
        (machine.parent / "evo-trng.c").read_bytes()).hexdigest(),
    "trng_header_sha256": hashlib.sha256(
        (machine.parent / "evo-trng.h").read_bytes()).hexdigest(),
    "rtc_source_sha256": hashlib.sha256(
        (machine.parent / "evo-ftrtc011.c").read_bytes()).hexdigest(),
    "rtc_header_sha256": hashlib.sha256(
        (machine.parent / "evo-ftrtc011.h").read_bytes()).hexdigest(),
    "tcpc_source_sha256": hashlib.sha256(
        (machine.parent / "evo-ftcpd210.c").read_bytes()).hexdigest(),
    "tcpc_header_sha256": hashlib.sha256(
        (machine.parent / "evo-ftcpd210.h").read_bytes()).hexdigest(),
    "fotg_source_sha256": hashlib.sha256(
        (machine.parent / "evo-fotg210.c").read_bytes()).hexdigest(),
    "fotg_header_sha256": hashlib.sha256(
        (machine.parent / "evo-fotg210.h").read_bytes()).hexdigest(),
    "integration_patch_sha256": hashlib.sha256(
        (machine.parent / "integration.patch").read_bytes()).hexdigest(),
    "wfi_core_source_sha256": {
        name: hashlib.sha256((work / "upstream" / name).read_bytes()).hexdigest()
        for name in ("target/arm/cpu.c", "target/arm/cpu.h",
                     "target/arm/tcg/op_helper.c", "hw/arm/armv7m.c",
                     "include/hw/arm/armv7m.h")
    },
    "build_script_sha256": hashlib.sha256(
        (machine.parent / "build.sh").read_bytes()).hexdigest(),
    "binary_sha256": binary_hash,
    "qemu_version": subprocess.check_output([binary, "--version"], text=True).splitlines()[0],
    "target": "arm-softmmu",
}
(work / "build/evo-build.json").write_text(json.dumps(report, indent=2) + "\n")
PY
printf 'Built: %s/build/%s\n' "$WORK" "$binary"
