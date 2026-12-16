# SPDX-License-Identifier: GPL-2.0-or-later
"""Compose a pinned offline Evo emulator image; never update a device or input."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import zipfile

from firmware_catalog import OS_PACKAGE_START, OS_START, RELEASES


POLICY = "offline-evo-matrix"
FLASH_SIZE = 0x1000000
BL2_HEADER_PAYLOAD_SHA256 = (
    "e75d8abfa765216a4f971a4ca9c0ec65e9efb5cbc0b0460b57bb1ec0a4e999da"
)
BL2_PAYLOAD_END = 84488
BL2_END = 85067
BSP_START = 0xB0000
BSP_TRAILER = 0x1AF000
BSP_SLOT_END = 0x1B0000
OS_LIMIT = 0xCF0000
APP_DELTA = OS_START - OS_PACKAGE_START
BOUND_ENCODINGS = (
    (0x27FE8, bytes.fromhex("4ff46010")),
    (0x28004, bytes.fromhex("b0f5170f")),
    (0x28032, bytes.fromhex("4ff41700")),
)
HEADER = struct.Struct("<IIHHIIBBHII")
SIGNATURE_SCHEMA = {0x10: 32, 0x01: 32, 0x23: 384}


class CompositionError(ValueError):
    """An input or destination violates the validated offline policy."""


def sha256(data):
    """Return a hexadecimal SHA-256 digest without exposing contents."""
    return hashlib.sha256(data).hexdigest()


def _require(condition, message):
    if not condition:
        raise CompositionError(message)


def _tlvs(data, offset, magic):
    _require(0 <= offset <= len(data) - 4, "Truncated TLV block header")
    actual_magic, size = struct.unpack_from("<HH", data, offset)
    end = offset + size
    _require(actual_magic == magic, "Missing or reordered TLV block")
    _require(size >= 4 and end <= len(data), "Invalid TLV block length")
    cursor = offset + 4
    entries = {}
    while cursor < end:
        _require(cursor + 4 <= end, "Trailing partial TLV entry header")
        kind, length = struct.unpack_from("<HH", data, cursor)
        cursor += 4
        _require(kind <= 0xFF, "Nonzero TLV reserved byte")
        _require(kind not in entries, "Duplicate TLV type")
        _require(length > 0 and cursor + length <= end,
                 "Empty or truncated TLV value")
        entries[kind] = data[cursor:cursor + length]
        cursor += length
    return entries, end


def _schema(entries, expected, role):
    _require({kind: len(value) for kind, value in entries.items()} == expected,
             f"Unsupported {role} TLV schema")


@dataclass(frozen=True)
class Image:
    """One complete header/payload/protected/unprotected-TLV extent."""

    offset: int
    header_size: int
    payload_end: int
    end: int
    version: str
    protected: dict

    @property
    def payload_offset(self):
        return self.offset + self.header_size


def parse_image(data, offset):
    """Strictly parse a signed-format image and check its SHA-256 consistency."""
    _require(offset >= 0 and offset % 4 == 0 and offset + HEADER.size <= len(data),
             "Invalid or truncated image header")
    (magic, load, header_size, protected_size, payload_size, flags,
     major, minor, revision, build, reserved) = HEADER.unpack_from(data, offset)
    _require(magic == 0x96F3B83D, "Invalid image magic")
    _require(load == flags == reserved == 0, "Unsupported image header fields")
    _require(32 <= header_size <= 4096 and header_size % 4 == 0,
             "Invalid image header size")
    payload_end = offset + header_size + payload_size
    _require(payload_size > 0 and payload_end <= len(data), "Truncated image payload")
    protected, protected_end = _tlvs(data, payload_end, 0x6908)
    _require(protected_end - payload_end == protected_size,
             "Header protected-TLV size mismatch")
    unprotected, end = _tlvs(data, protected_end, 0x6907)
    _schema(unprotected, SIGNATURE_SCHEMA, "unprotected signature")
    _require(unprotected[0x10] == hashlib.sha256(data[offset:protected_end]).digest(),
             "Image SHA-256 digest mismatch")
    return Image(offset, header_size, payload_end, end,
                 f"{major}.{minor}.{revision}.{build}", protected)


def validate_seed(seed):
    """Validate only the known BL2 image/layout; do not interpret retained data."""
    _require(len(seed) == FLASH_SIZE,
             "Seed must be exactly 16 MiB raw NOR, not a 16 MiB + 4096 NOR-state file")
    bl2 = parse_image(seed[:BL2_END], 0)
    _require((bl2.header_size, bl2.payload_end, bl2.end, bl2.version)
             == (0x100, BL2_PAYLOAD_END, BL2_END, "6.0.0.3386"),
             "Unsupported BL2 header/extent/version")
    _schema(bl2.protected, {0x50: 4, 0x60: 91, 0xA1: 4}, "BL2 protected")
    _require(sha256(seed[:BL2_PAYLOAD_END]) == BL2_HEADER_PAYLOAD_SHA256,
             "Unsupported BL2 header/code hash")
    _require(struct.unpack_from("<4I", seed, 0xF1B8)
             == (0x6401, 0xEB8C, BSP_START, 0x100000),
             "Unsupported signed BL2 primary-area record")


def load_package(bundle):
    """Read only pinned public ZIPs, with bounded member lengths."""
    digest = sha256(bundle)
    release = next((r for r in RELEASES if r.bundle_size == len(bundle)
                    and r.bundle_sha256 == digest), None)
    _require(release is not None, "Unsupported public bundle")
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        _require(archive.namelist().count(release.member) == 1,
                 "Missing or ambiguous package member")
        info = archive.getinfo(release.member)
        _require(info.file_size == release.package_size, "Unsupported package member length")
        package = archive.read(info)
    _require(len(package) == release.package_size and sha256(package) == release.package_sha256,
             "Public package SHA-256 mismatch")
    return package


def replacement_ranges(bsp_end, package_size):
    """Return the two complete-copy ranges after checking destination capacities."""
    _require(0 < bsp_end <= OS_PACKAGE_START, "BSP overlaps package OS")
    _require(BSP_START + bsp_end <= BSP_TRAILER, "BSP exceeds preserved slot trailer")
    tail_size = package_size - OS_PACKAGE_START
    _require(tail_size > 0 and OS_START + tail_size <= OS_LIMIT,
             "OS/app tail exceeds validated capacity")
    return ((0, BSP_START, bsp_end), (OS_PACKAGE_START, OS_START, tail_size))


def plan_package(package, release):
    """Check the release's images, signed app bindings and placement policy."""
    bsp = parse_image(package, 0)
    os_image = parse_image(package, OS_PACKAGE_START)
    _require(bsp.header_size == 0x400 and bsp.version == release.bsp_version,
             "Unsupported BSP header/version")
    _require(os_image.header_size == 0x200 and os_image.version == release.version,
             "Unsupported OS header/version")
    _schema(bsp.protected, {0x50: 4, 0x60: 91}, "BSP protected")
    _schema(os_image.protected, {0x50: 4, 0xA0: 1, **dict.fromkeys(release.app_ids, 4)},
            "OS protected")
    _require(os_image.protected[0xA0] == bytes([release.model.product]),
             "Unsupported signed OS product")
    # The same three area bounds are 60 bytes earlier in the 7.0 BSP.
    displacement = -0x3C if bsp.version == "7.0.0.3992" else 0
    for offset, encoding in BOUND_ENCODINGS:
        offset += displacement
        _require(package[offset:offset + len(encoding)] == encoding,
                 "Unsupported secure OS-area bound encoding")
    images = [("secure-platform", bsp, BSP_START),
              ("calculator-os", os_image, OS_START)]
    for app_id in release.app_ids:
        payload_address = int.from_bytes(os_image.protected[app_id], "big")
        offset = payload_address - APP_DELTA - 0x40
        _require(offset >= os_image.end, "App binding precedes complete OS end")
        app = parse_image(package, offset)
        _require(app.header_size == 0x40 and app.version == os_image.version,
                 "Unsupported app header/version")
        _schema(app.protected, {0x50: 4}, "app protected")
        _require(app.payload_end - app.payload_offset >= 4, "Truncated app ID")
        _require(struct.unpack_from("<I", package, app.payload_offset)[0] == app_id,
                 "Signed OS app address/ID binding mismatch")
        images.append((f"application-{app_id:02x}", app, payload_address - 0x40))
    ranges = replacement_ranges(bsp.end, len(package))
    for (_, previous, dest), (_, current, next_dest) in zip(images, images[1:]):
        _require(previous.end <= current.offset
                 and dest + previous.end - previous.offset <= next_dest,
                 "Complete image extents overlap or app order differs")
    _require(images[-1][1].end == len(package), "Unexpected package tail after last app")
    return images, ranges


def compose_bytes(seed, package):
    """Copy complete public ranges and verify every copied and preserved byte."""
    validate_seed(seed)
    digest = sha256(package)
    release = next((r for r in RELEASES if r.package_size == len(package)
                    and r.package_sha256 == digest), None)
    _require(release is not None, "Unsupported public package")
    images, ranges = plan_package(package, release)
    _require(sha256(package[OS_PACKAGE_START:]) == release.os_apps_sha256,
             "OS/app fingerprint mismatch")
    output = bytearray(seed)
    preserved = []
    cursor = 0
    for start, destination, size in ranges:
        preserved.append((cursor, destination))
        output[destination:destination + size] = package[start:start + size]
        cursor = destination + size
    preserved.append((cursor, len(seed)))
    _require(len(output) == FLASH_SIZE, "Composed length changed")
    for start, destination, size in ranges:
        _require(output[destination:destination + size] == package[start:start + size],
                 "Public package range copy mismatch")
    for start, end in preserved:
        _require(output[start:end] == seed[start:end], "Unrelated flash bytes changed")
    _require(output[BSP_TRAILER:BSP_SLOT_END] == seed[BSP_TRAILER:BSP_SLOT_END],
             "BSP slot trailer changed")
    components = []
    for role, image, destination in images:
        size = image.end - image.offset
        _require(output[destination:destination + size] == package[image.offset:image.end],
                 "Complete signed-format image copy mismatch")
        components.append({
            "role": role, "version": image.version,
            "package_header": image.offset, "physical_header": destination,
            "physical_payload": destination + image.header_size,
            "complete_image_bytes": size,
            "complete_image_sha256": sha256(package[image.offset:image.end]),
        })
    return output, {
        "policy": POLICY, "output_bytes": len(output), "output_sha256": sha256(output),
        "seed_sha256": sha256(seed), "package_sha256": digest,
        "target": release.model.target, "version": release.version,
        "virtual_product": release.model.product,
        "bl2_header_payload_sha256": BL2_HEADER_PAYLOAD_SHA256,
        "whole_seed_hash_pinned": False,
        "components": components, "complete_images_copied_verbatim": len(components),
        "replacement_ranges": [
            {"package_start": start, "physical_start": destination, "bytes": size}
            for start, destination, size in ranges
        ],
        "preserved_ranges": [{"start": start, "end": end} for start, end in preserved],
        "bsp_slot_trailer": {"start": BSP_TRAILER, "end": BSP_SLOT_END, "preserved": True},
        "digest_consistency_checked": True,
        "rsa_authentication_executed": False,
        "native_updater_protocol_verified": False,
        "firmware_instructions_patched": False,
        "identity_or_security_state_created": False,
    }


def _absolute(path):
    _require(".." not in Path(path).parts,
             "Parent ('..') path components are forbidden in inputs and output")
    path = Path(os.path.abspath(path))
    _require(path.name != "", "A filesystem root is not an input/output destination")
    return path


def _identity(info):
    return info.st_dev, info.st_ino


@contextmanager
def _directory(path, forbidden=()):
    # Walk descriptors so a symlinked or renamed ancestor cannot redirect writes.
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        _require(_identity(os.fstat(fd)) not in forbidden,
                 "Output must be outside both input/acquisition directories")
        for part in path.parts[1:]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=fd)
            os.close(fd)
            fd = next_fd
            _require(_identity(os.fstat(fd)) not in forbidden,
                     "Output must be outside both input/acquisition directories")
        yield fd
    finally:
        os.close(fd)


def _stamp(info):
    return (_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class Source:
    """A bounded read-only regular-file snapshot and its original identity."""

    path: Path
    data: bytes
    stamp: tuple
    parent_identity: tuple


def read_source(path, size):
    """Read a size-allowlisted regular input without following any symlinks."""
    path = _absolute(path)
    with _directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            _require(stat.S_ISREG(before.st_mode), "Input must be a regular file")
            sizes = (size,) if isinstance(size, int) else size
            _require(before.st_size in sizes,
                     f"{path.name}: expected exactly {size} bytes (no NOR-state trailer)")
            size = before.st_size
            data = stream.read(size + 1)
            _require(len(data) == size and _stamp(os.fstat(stream.fileno())) == _stamp(before),
                     "Input changed while reading")
        return Source(path, data, _stamp(before), _identity(os.fstat(parent)))


def _unchanged(source):
    current = read_source(source.path, len(source.data))
    _require(current.stamp == source.stamp and current.data == source.data
             and current.parent_identity == source.parent_identity,
             f"Immutable input changed during composition: {source.path.name}")


def _write_private(directory, name, data):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "w+b") as stream:
        _require(stream.write(data) == len(data), "Short output write")
        stream.flush()
        os.fsync(stream.fileno())
        stream.seek(0)
        _require(stream.read() == data, "Output readback mismatch")
        os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())


def compose(seed_path, bundle_path, output_dir):
    """Create a NEW private directory containing flash.bin and composition.json."""
    seed = read_source(seed_path, FLASH_SIZE)
    bundle = read_source(bundle_path, tuple(sorted({r.bundle_size for r in RELEASES})))
    package = load_package(bundle.data)
    output, report = compose_bytes(seed.data, package)
    destination = _absolute(output_dir)
    forbidden = (seed.parent_identity, bundle.parent_identity)
    with _directory(destination.parent, forbidden) as parent:
        parent_info = os.fstat(parent)
        _require(parent_info.st_uid == os.geteuid() and parent_info.st_mode & 0o022 == 0,
                 "Output parent must be owned by this user and not group/world writable")
        _unchanged(seed)
        _unchanged(bundle)
        os.mkdir(destination.name, mode=0o700, dir_fd=parent)
        fd = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                     dir_fd=parent)
        try:
            _write_private(fd, "flash.bin", output)
            _unchanged(seed)
            _unchanged(bundle)
            report.update({
                "bundle_sha256": sha256(bundle.data),
                "immutable_inputs_rechecked": True,
                "output_file": "flash.bin",
            })
            _write_private(fd, "composition.json",
                           (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True,
                        help="immutable full 16 MiB raw main-array seed, not NOR state")
    parser.add_argument("--bundle", type=Path, required=True,
                        help="pinned TI-83 Evo or TI-84 Evo, T or S bundle")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="new private directory outside input/acquisition directories")
    args = parser.parse_args()
    try:
        report = compose(args.seed, args.bundle, args.output_dir)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as error:
        print(f"Composition failed: {error}. Any incomplete output must not be used.",
              file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
