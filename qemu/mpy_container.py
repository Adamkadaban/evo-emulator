# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the canonical TI-84 Evo 7.0 Python object around bytecode-only MPY v5."""

import argparse
import json
from pathlib import Path
import re
import struct


HEADER = bytes.fromhex("13 02 d8 20")


def read_uint(data: bytes, position: int) -> tuple[int, int]:
    """Read MicroPython's big-endian base-128 unsigned integer."""
    value = 0
    for _ in range(5):
        if position >= len(data):
            raise ValueError("truncated MPY integer")
        byte = data[position]
        position += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, position
    raise ValueError("MPY integer exceeds the supported 32-bit size")


def check_mpy_header(mpy: bytes) -> dict[str, int]:
    """Check the public firmware's MPY header and top-level bytecode-kind gates."""
    if len(mpy) < 6 or mpy[:2] != b"M\x05":
        raise ValueError("expected MPY v5")
    if mpy[2] != 3:
        raise ValueError("expected cache-enabled Unicode bytecode, features=3")
    if not 1 <= mpy[3] <= 31:
        raise ValueError("small-int width must be between 1 and 31")
    window, position = read_uint(mpy, 4)
    if window > 32:
        raise ValueError("qstr window exceeds the firmware limit")
    raw_size_kind, _ = read_uint(mpy, position)
    if raw_size_kind & 3:
        raise ValueError("native raw-code kinds are not supported")
    if raw_size_kind >> 2 == 0:
        raise ValueError("empty bytecode is not a module")
    return {
        "version": 5,
        "features": 3,
        "small_int_bits": mpy[3],
        "qstr_window": window,
        "top_level_bytecode_length": raw_size_kind >> 2,
    }


def record(kind: int, body: bytes) -> bytes:
    """Encode the firmware's LE24 size, kind, body and NUL record."""
    if kind not in (0, 1, 2) or not body or len(body) > 0xFFFFFF:
        raise ValueError("invalid canonical record")
    return len(body).to_bytes(3, "little") + bytes([kind]) + body + b"\x00"


def build_object(name: str, mpy: bytes) -> bytes:
    """Wrap compiler-produced bytecode, without menus or a filename extension."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,7}", name, flags=re.ASCII):
        raise ValueError("use an ASCII module identifier of at most eight characters")
    check_mpy_header(mpy)
    records = record(0, name.encode("ascii")) + record(2, mpy)
    return HEADER + struct.pack("<I", len(records) + 8) + records


def parse_object(data: bytes) -> dict[int, bytes]:
    """Decode canonical records with strict host-side size and order checks."""
    if len(data) < 8 or data[:4] != HEADER:
        raise ValueError("incorrect binary Python object header")
    if struct.unpack_from("<I", data, 4)[0] != len(data):
        raise ValueError("object total length does not match its data")
    position = 8
    records = {}
    order = []
    while position < len(data):
        if position + 5 > len(data):
            raise ValueError("truncated record")
        length = int.from_bytes(data[position : position + 3], "little")
        kind = data[position + 3]
        end = position + 4 + length
        if kind not in (0, 1, 2) or kind in records or not length:
            raise ValueError("noncanonical record kind or length")
        if end >= len(data) or data[end] != 0:
            raise ValueError("record exceeds the object or lacks its terminator")
        records[kind] = data[position + 4 : end]
        order.append(kind)
        position = end + 1
    if order not in ([0, 2], [0, 1, 2]):
        raise ValueError("expected name, optional menu, bytecode")
    check_mpy_header(records[2])
    return records


def filename_matches(filename: str, subtype: int, stem: bytes) -> bool:
    """Model the matching relevant to ordinary .mpy names at CPU 0x6007C8."""
    suffix = {1: ".py", 2: ".mpy"}.get(subtype)
    split = filename.find(".")
    if suffix is None or split < 0 or filename[split:] != suffix:
        return False
    return filename[:split].encode("ascii") == stem


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mpy", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--name", default="benign")
    args = parser.parse_args()
    mpy = args.mpy.read_bytes()
    data = build_object(args.name, mpy)
    records = parse_object(data)
    args.output.write_bytes(data)
    print(json.dumps({
        "output": str(args.output),
        "object_length": len(data),
        "module_name": records[0].decode("ascii"),
        "wire_type_7_0": 15,
        "object_subtype": 2,
        "mpy": check_mpy_header(mpy),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
