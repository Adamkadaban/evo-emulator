# SPDX-License-Identifier: GPL-2.0-or-later
"""Explicitly create or inspect a private raw Evo NOR state image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct

MAIN_SIZE = 16 * 1024 * 1024
TRAILER_SIZE = 4096
STATE_SIZE = MAIN_SIZE + TRAILER_SIZE
SECURITY_OFFSET = 512
STATUS_OFFSET = 1280
END_MARKER = b"EVONOR-END-00001"
NV_MASK = (0x7C, 0x7A, 0x60)
MODELS = {"virtual-w25q128jv-dtr": 1, "winbond-ef4018": 2}


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()


def read_exact(path: Path, size: int) -> bytes:
    if not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"{path.name} must be a regular {size}-byte file")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError(f"{path.name} changed size while reading")
    return data


def supported_status(status) -> bool:
    sr1, sr2, sr3 = status
    return (not sr1 & 0x81 and not sr2 & 0x84 and not sr3 & ~0x60
            and not (sr1 & 0x40 and (sr1 >> 2) & 7 == 6))


def seed_data(flash: Path, profile: Path) -> tuple[bytes, bytes, bytes]:
    if not profile.is_file() or profile.stat().st_size > 8192:
        raise ValueError("SPI profile must be regular JSON <=8192 bytes")
    document = json.loads(profile.read_text())
    if (not isinstance(document, dict)
            or set(document) != {"kind", "registers", "nor"}
            or document["kind"] != "synthetic-hypothesis"):
        raise ValueError("State creation requires an explicit SPI/NOR profile")
    registers = document["registers"]
    keys = ("0x50001010", "0x50001020", "0x50001024",
            "0x50001030", "0x50001034", "0x50001054")
    if (not isinstance(registers, dict) or set(registers) != set(keys)
            or any(type(value) is not int or not 0 <= value <= 0xFFFFFFFF
                   for value in registers.values())):
        raise ValueError("SPI profile requires six unsigned controller words")
    words = [registers[key] for key in keys]
    chunk = (words[5] >> 8) & 255
    if (chunk < 4 or chunk > 252 or chunk % 4
            or any(value & ~mask for value, mask in
                   zip(words[:5], (0x93, 0x1102, 1, 0xEFF00000, 8)))):
        raise ValueError("Unsupported SPI controller bits or FIFO chunk")
    nor = document["nor"]
    required = {"part", "sr1", "sr2", "sr3", "security-file"}
    if (not isinstance(nor, dict) or not required <= set(nor)
            or set(nor) - required - {"sfdp-file"}
            or not isinstance(nor["part"], str) or nor["part"] not in MODELS):
        raise ValueError("State requires explicit model/status/security seeds")
    status = [nor[f"sr{i}"] for i in (1, 2, 3)]
    if (any(type(value) is not int or not 0 <= value <= 255 for value in status)
            or not supported_status(status)):
        raise ValueError("Unsupported NOR seed status")
    for key in ("security-file", "sfdp-file"):
        if key in nor and not isinstance(nor[key], str):
            raise ValueError(f"{key} must be a path string")
    main = read_exact(flash, MAIN_SIZE)
    security = read_exact(Path(nor["security-file"]), 768)
    sfdp = read_exact(Path(nor["sfdp-file"]), 256) if "sfdp-file" in nor else None
    if sfdp is not None:
        headers = sfdp[6] + 1
        if sfdp[:4] != b"SFDP" or headers > 31:
            raise ValueError("Invalid SFDP signature or parameter headers")
        for index in range(headers):
            entry = sfdp[8 + 8 * index:16 + 8 * index]
            offset = int.from_bytes(entry[4:7], "little")
            size = entry[3] * 4
            if not size or offset >= 256 or size > 256 - offset:
                raise ValueError("SFDP table exceeds captured bytes")
    header = bytearray(SECURITY_OFFSET)
    struct.pack_into("<8s5I", header, 0, b"EVONOR1\0", 1, TRAILER_SIZE,
                     MAIN_SIZE, MODELS[nor["part"]], int(sfdp is not None))
    header[32:64] = hashlib.sha256(main).digest()
    header[64:96] = hashlib.sha256(security).digest()
    if sfdp is not None:
        header[96:128] = hashlib.sha256(sfdp).digest()
    header[128:131] = bytes(value & mask for value, mask in zip(status, NV_MASK))
    return main, bytes(header), security


def state_info(path: Path, header: bytes | None = None) -> dict:
    image = read_exact(path, STATE_SIZE)
    trailer = image[MAIN_SIZE:]
    magic, version, size, main_size, model, sfdp = struct.unpack_from("<8s5I", trailer)
    if (magic != b"EVONOR1\0" or version != 1 or size != TRAILER_SIZE
            or main_size != MAIN_SIZE or model not in MODELS.values()
            or sfdp not in (0, 1) or any(trailer[28:32])
            or any(trailer[131:SECURITY_OFFSET])
            or (not sfdp and any(trailer[96:128]))
            or any(trailer[STATUS_OFFSET + 3:-len(END_MARKER)])
            or trailer[-len(END_MARKER):] != END_MARKER):
        raise ValueError("Malformed NOR state header or reserved bytes")
    if header is not None and trailer[:SECURITY_OFFSET] != header:
        raise ValueError("NOR state header/model/seed binding mismatch")
    for status in (trailer[128:131], trailer[STATUS_OFFSET:STATUS_OFFSET + 3]):
        if (any(value & ~mask for value, mask in zip(status, NV_MASK))
                or not supported_status(status)):
            raise ValueError("NOR state contains volatile or unsupported status")
    if trailer[STATUS_OFFSET + 1] & trailer[129] & 0x38 != trailer[129] & 0x38:
        raise ValueError("NOR state clears seed OTP locks")
    return {
        "state_image_sha256": hashlib.sha256(image).hexdigest(),
        "effective_main_sha256": hashlib.sha256(image[:MAIN_SIZE]).hexdigest(),
        "effective_security_sha256": hashlib.sha256(
            trailer[SECURITY_OFFSET:STATUS_OFFSET]).hexdigest(),
        "nv_status": list(trailer[STATUS_OFFSET:STATUS_OFFSET + 3]),
        "seed_main_sha256": trailer[32:64].hex(),
        "seed_security_sha256": trailer[64:96].hex(),
        "seed_sfdp_sha256": trailer[96:128].hex() if sfdp else None,
        "model": next(name for name, value in MODELS.items() if value == model),
    }


def create_state(flash: Path, profile: Path, output: Path) -> dict:
    main, header, security = seed_data(flash, profile)
    trailer = bytearray(TRAILER_SIZE)
    trailer[:SECURITY_OFFSET] = header
    trailer[SECURITY_OFFSET:STATUS_OFFSET] = security
    trailer[STATUS_OFFSET:STATUS_OFFSET + 3] = header[128:131]
    trailer[-len(END_MARKER):] = END_MARKER
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    created = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(main)
            stream.write(trailer)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        current = output.lstat()
        if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
            output.unlink()
        raise
    return state_info(output, header)


def block_arguments(path: Path) -> list[str]:
    return ["-drive", "if=none,id=evo-nor-state,format=raw,cache=writeback,file="
            + str(path).replace(",", ",,")]


def loaded_state(diagnostics: str) -> dict | None:
    records = [json.loads(line.split(" ", 1)[1]) for line in diagnostics.splitlines()
               if line.startswith("EVO_NOR_STATE ")]
    if len(records) > 1:
        raise ValueError("Multiple initial NOR state declarations")
    return records[0] if records else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    create = subparsers.add_parser("create", help="exclusive mode-0600 creation; never overwrite")
    create.add_argument("--flash", type=Path, required=True)
    create.add_argument("--spi-profile", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    inspect = subparsers.add_parser("inspect", help="hash private state; no capture bytes printed")
    inspect.add_argument("state", type=Path)
    args = parser.parse_args()
    try:
        result = (create_state(args.flash, args.spi_profile, args.output)
                  if args.command == "create" else state_info(args.state))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
