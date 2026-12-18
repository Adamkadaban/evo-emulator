# SPDX-License-Identifier: GPL-2.0-or-later
"""Kermit check-type-1 client for guest Evo source transfer and readback.

Protocol facts only (Kermit framing/checksum: public Kermit spec; CBOR:
RFC 8949). No code copied from any third-party Evo host tool; resource
paths/CBOR field names/container layouts are wire-format facts
independently reconstructed, reused here for interoperability.

Only check type 1 is supported; outgoing packets are short and incoming
extended packets are bounded. MPY containers use wire type15 on 7.0
and type18 on 7.1. Names are ASCII-only:
the AppVar name field here cannot hold non-ASCII token characters (e.g.
theta), so that is rejected rather than mangled.

Transport is caller-supplied: ``write(data, timeout_ms) -> int`` and
``read(timeout_ms) -> bytes``, one Kermit frame per ``read()``. No
USB/CDC code lives in usb_host.py.
"""

from __future__ import annotations
import dataclasses
import hashlib
import json
import struct
import time
from typing import Protocol
from mpy_container import build_object

class ProtocolError(Exception): pass

class FrameError(ProtocolError): pass

class NegotiationError(ProtocolError): pass

class TransferError(ProtocolError):
    def __init__(self, message: str, code: bytes | None = None):
        super().__init__(message)
        self.code = code

class ValidationError(ProtocolError): pass

class Transport(Protocol):
    def write(self, data: bytes, timeout_ms: int) -> int: ...
    def read(self, timeout_ms: int) -> bytes: ...
SOH, CR = 0x01, 0x0D
DEFAULT_QCTL, DEFAULT_REPT = 0x23, 0x7E
MAX_SHORT_PACKET_LEN = 94
MAX_SHORT_FRAME_BYTES = 128
MAX_RECEIVE_FRAME_BYTES = 8192
DEFAULT_TIMEOUT_MS = 5000
DEFAULT_MAX_RETRIES = 3
DEFAULT_DEADLINE_S = 30.0
# The resource GET exchange requires a nonempty data packet before EOF.
GET_FILLER_BYTE = b"\x68"

def tochar(x: int) -> int: return x + 0x20

def unchar(x: int) -> int: return x - 0x20

def _ctl(b: int) -> int: return b ^ 0x40

def _unctl(b: int) -> int:
    if (b & 0x7F) == 0x3F or (b & 0x60) == 0x40:
        return b ^ 0x40
    return b

def _encode_one(b: int, qctl: int, rept: int) -> bytes:
    if (b & 0x7F) < 0x20 or (b & 0x7F) == 0x7F:
        return bytes([qctl, _ctl(b)])
    if b in (qctl, rept):
        return bytes([qctl, b])
    return bytes([b])

def kermit_encode(data: bytes, qctl: int = DEFAULT_QCTL, rept: int = DEFAULT_REPT) -> bytes:
    out, i, n = bytearray(), 0, len(data)
    while i < n:
        run = 1
        while i + run < n and data[i + run] == data[i] and run < 94:
            run += 1
        enc = _encode_one(data[i], qctl, rept)
        out += bytes([rept, tochar(run)]) + enc if run >= 3 else enc * run
        i += run
    return bytes(out)

def kermit_decode(data: bytes, qctl: int = DEFAULT_QCTL, rept: int = DEFAULT_REPT, binary_quote: int | None = None) -> bytes:
    out, i, n = bytearray(), 0, len(data)
    while i < n:
        count = 1
        if data[i] == rept:
            if i + 2 >= n or not 1 <= unchar(data[i + 1]) <= 94:
                raise FrameError("Invalid Kermit repeat sequence")
            count, i = unchar(data[i + 1]), i + 2
        high = 0
        if binary_quote is not None and i < n and data[i] == binary_quote:
            high, i = 0x80, i + 1
        if i >= n:
            raise FrameError("Truncated Kermit binary quote")
        if data[i] == qctl:
            if i + 1 >= n:
                raise FrameError("Truncated Kermit control quote")
            b, i = _unctl(data[i + 1]), i + 2
        else:
            b, i = data[i], i + 1
        out += bytes([b | high]) * count
    return bytes(out)

def block_check_type1(data: bytes) -> int:
    s = sum(data) & 0xFFFF
    return tochar((s + ((s >> 6) & 3)) & 0x3F)

@dataclasses.dataclass
class KermitLink:  # check type is fixed at 1
    max_packet_len: int = MAX_SHORT_PACKET_LEN
    control_quote: int = DEFAULT_QCTL
    binary_quote: int | None = None
    repeat_quote: int = DEFAULT_REPT
    def encode(self, data: bytes) -> bytes:
        return kermit_encode(data, self.control_quote, self.repeat_quote)
    def decode(self, data: bytes) -> bytes:
        return kermit_decode(data, self.control_quote, self.repeat_quote, self.binary_quote)
    def chunk_size(self) -> int:
        return max(1, self.max_packet_len - 1 - 8)

def build_send_init(link: KermitLink | None = None) -> bytes:
    link = link or KermitLink()
    # MAXL TIME NPAD PADC EOL QCTL QBIN CHKT(=1 only) REPT
    return bytes([tochar(MAX_SHORT_PACKET_LEN), tochar(10), tochar(0), tochar(0), tochar(CR), link.control_quote, ord(" "), ord("1"), link.repeat_quote])

def apply_send_init_reply(data: bytes, link: KermitLink | None = None) -> KermitLink:
    link = link or KermitLink()
    if len(data) > 7 and chr(data[7]) not in ("1", " "):
        raise NegotiationError(f"device requires Kermit check type {chr(data[7])!r}; only type 1 is supported")
    if len(data) > 5 and data[5] != 0x20:
        link.control_quote = data[5]
    if len(data) > 6 and data[6] not in (ord("Y"), ord("N"), 0x20):
        link.binary_quote = data[6]
    if len(data) > 8 and data[8] != 0x20:
        link.repeat_quote = data[8]
    if len(data) > 0:
        maxl = unchar(data[0])
        if 0 < maxl <= MAX_SHORT_PACKET_LEN:
            link.max_packet_len = maxl
    return link

def make_packet(seq: int, pkt_type: str, data: bytes = b"") -> bytes:
    if not 0 <= seq < 64:
        raise ValueError(f"seq {seq} out of range; wrap with % 64 before calling")
    n = len(data) + 3  # SEQ + TYPE + data + 1-byte check (type 1 only)
    if n > MAX_SHORT_PACKET_LEN:
        raise FrameError(f"packet body of {n} bytes exceeds the {MAX_SHORT_PACKET_LEN}-byte short-packet bound (no extended packets)")
    body = bytes([tochar(n), tochar(seq), ord(pkt_type)]) + data
    return bytes([SOH]) + body + bytes([block_check_type1(body)]) + bytes([CR])

def parse_packet(raw: bytes) -> tuple[int, str, bytes]:
    if len(raw) > MAX_RECEIVE_FRAME_BYTES:
        raise FrameError(f"frame of {len(raw)} bytes exceeds the receive bound")
    if len(raw) < 6 or raw[0] != SOH or raw[-1] != CR:
        raise FrameError(f"truncated or malformed frame: {raw!r}")
    body = raw[1:-1]
    start = 3
    if body[0] == tochar(0):
        if len(body) < 7 or not all(0 <= unchar(b) <= 94 for b in body[3:5]):
            raise FrameError("Invalid extended Kermit header")
        if block_check_type1(body[:5]) != body[5]:
            raise FrameError("Extended Kermit header checksum mismatch")
        length = unchar(body[3]) * 95 + unchar(body[4])
        if length < 1 or length != len(body) - 6:
            raise FrameError("Extended Kermit length mismatch")
        start = 6
    elif not 3 <= unchar(body[0]) <= 94 or unchar(body[0]) != len(body) - 1:
        raise FrameError(f"LEN field mismatch (truncated or corrupted): {raw!r}")
    if not 0 <= unchar(body[1]) < 64:
        raise FrameError("Invalid Kermit sequence")
    checked, check = body[:-1], body[-1]
    if check != block_check_type1(checked):
        raise FrameError(f"block check mismatch on frame {raw!r}")
    return unchar(body[1]), chr(body[2]), body[start:-1]

def _error_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace").strip()
    return text if text and all(c.isprintable() for c in text) else data.hex()

def send_and_wait(transport: Transport, seq: int, pkt_type: str, data: bytes = b"", timeout_ms: int = DEFAULT_TIMEOUT_MS, max_retries: int = DEFAULT_MAX_RETRIES) -> bytes:
    pkt = make_packet(seq, pkt_type, data)
    last: Exception | None = None
    for _ in range(max_retries):
        transport.write(pkt, timeout_ms)
        try:
            rseq, rtype, rdata = parse_packet(transport.read(timeout_ms))
        except (TimeoutError, FrameError) as exc:
            last = exc
            continue
        if rtype == "E":
            raise TransferError(f"device error on {pkt_type!r} seq {seq}: {_error_text(rdata)}", code=rdata)
        if rtype == "Y":
            if rseq != seq:
                raise TransferError(f"ack seq {rseq} does not match sent seq {seq}")
            return rdata
        last = TransferError(f"unexpected reply type {rtype!r}")
    raise TransferError(f"{pkt_type!r} seq {seq} not ack'd after {max_retries} attempts: {last}")

def recv_and_ack(transport: Transport, timeout_ms: int = DEFAULT_TIMEOUT_MS,
                 *, receive_link: KermitLink | None = None) -> tuple[int, str, bytes]:
    seq, ptype, data = parse_packet(transport.read(timeout_ms))
    # A GET switches sender and receiver. Without our receive parameters the
    # calculator can send a literal '~' that our decoder treats as a run.
    ack = build_send_init(receive_link) if ptype == "S" and receive_link else b""
    transport.write(make_packet(seq, "Y", ack), timeout_ms)
    if ptype == "E":
        raise TransferError(f"device error during GET seq {seq}: {_error_text(data)}", code=data)
    return seq, ptype, data

def cbor_uint(n: int) -> bytes: return _major_header(0, n)

def _major_header(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 2**32:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)

def cbor_bytes(data: bytes) -> bytes: return _major_header(2, len(data)) + data

def cbor_text(s: str) -> bytes:
    b = s.encode("utf-8")
    return _major_header(3, len(b)) + b

def cbor_map_begin() -> bytes: return b"\xbf"

def cbor_array_begin() -> bytes: return b"\x9f"

def cbor_break() -> bytes: return b"\xff"

def _require(data: bytes, offset: int, n: int) -> None:
    if offset + n > len(data):
        raise ValueError("truncated CBOR data")

def _read_length(data: bytes, offset: int, addl: int) -> tuple[int | None, int]:
    if addl < 24:
        return addl, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    if addl in sizes:
        n = sizes[addl]
        _require(data, offset, n)
        return int.from_bytes(data[offset : offset + n], "big"), offset + n
    if addl == 31:
        return None, offset
    raise ValueError(f"unsupported CBOR additional-info value {addl}")

def cbor_decode(data: bytes, offset: int = 0, depth: int = 0) -> tuple[object, int]:
    if depth > 32 or not 0 <= offset < len(data) or len(data) > 1024 * 1024:
        raise ValueError("CBOR input bounds exceeded")
    _require(data, offset, 1)
    initial = data[offset]
    offset += 1
    major, addl = initial >> 5, initial & 0x1F
    if major == 0:
        value, offset = _read_length(data, offset, addl)
        if value is None:
            raise ValueError("Indefinite CBOR integer")
        return value, offset
    if major == 1:
        value, offset = _read_length(data, offset, addl)
        if value is None:
            raise ValueError("Indefinite CBOR integer")
        return -1 - value, offset
    if major in (2, 3):
        length, offset = _read_length(data, offset, addl)
        if length is None:
            chunks = []
            while True:
                _require(data, offset, 1)
                if data[offset] == 0xFF:
                    offset += 1
                    break
                if data[offset] >> 5 != major or data[offset] & 31 == 31:
                    raise ValueError("Invalid indefinite CBOR string chunk")
                chunk, offset = cbor_decode(data, offset, depth + 1)
                chunks.append(chunk)
            return (b"".join(chunks) if major == 2 else "".join(chunks)), offset
        _require(data, offset, length)
        raw = data[offset : offset + length]
        offset += length
        return (raw if major == 2 else raw.decode("utf-8")), offset
    if major in (4, 5):
        length, offset = _read_length(data, offset, addl)
        out = [] if major == 4 else {}
        n = 0
        while length is None or n < length:
            if length is None:
                _require(data, offset, 1)
                if data[offset] == 0xFF:
                    offset += 1
                    break
            if major == 4:
                item, offset = cbor_decode(data, offset, depth + 1)
                out.append(item)
            else:
                key, offset = cbor_decode(data, offset, depth + 1)
                if not isinstance(key, (str, bytes, int)) or key in out:
                    raise ValueError("Unsupported or duplicate CBOR map key")
                val, offset = cbor_decode(data, offset, depth + 1)
                out[key] = val
            n += 1
        return out, offset
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl in (22, 23):
            return None, offset
    raise ValueError(f"unsupported CBOR item (major={major}, addl={addl})")

def cbor_loads(data: bytes) -> object:
    value, offset = cbor_decode(data, 0)
    if offset != len(data):
        raise ValueError(f"trailing CBOR data: consumed {offset} of {len(data)} bytes")
    return value

def evo_object_checksum(body: bytes) -> int:  # 16-bit XOR fold, on-disk trailing check
    if len(body) < 3:
        return 0
    adjusted = len(body) - 3
    word_count = adjusted >> 1
    if adjusted & 1 and word_count > 0:
        word_count -= 1
    checksum = 0
    for i in range(word_count):
        checksum ^= body[i * 2] | (body[i * 2 + 1] << 8)
    return checksum & 0xFFFF

_NAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

def is_valid_evo_python_name(name: str) -> bool:
    return 1 <= len(name) <= 8 and all(c.upper() in _NAME_CHARS for c in name)

def _name_word(c: str) -> int:
    u = c.upper()
    if "A" <= u <= "Z":
        return 0xE800 + ord(u) - ord("A")
    if u == "_":
        return 0xE400
    if "0" <= u <= "9":
        return 0xE401 + ord(u) - ord("0")
    raise ValidationError(f"unsupported Evo variable-name character: {c!r}")

def token_encode_name(name: str) -> bytes:
    if not is_valid_evo_python_name(name):
        raise ValidationError(f"{name!r} must be 1-8 ASCII letters/digits/underscore")
    return b"".join(struct.pack("<H", _name_word(c)) for c in name)

def url_encode_name(name: str) -> str:
    return url_encode_name_bytes(token_encode_name(name) + b"\x00\x00")

def url_encode_name_bytes(tok: bytes) -> str:  # percent-encode a raw tokName word string
    out = []
    for i in range(0, len(tok) - 1, 2):
        word = tok[i] | (tok[i + 1] << 8)
        if word == 0:
            break
        out.extend(f"%{b:02X}" for b in chr(word).encode("utf-8"))
    return "".join(out)

MAX_SOURCE_BYTES = 0xFFFF - 1

def build_python_source_appvar(name: str, source: str) -> bytes:
    if not is_valid_evo_python_name(name):
        raise ValidationError(f"{name!r} must be 1-8 ASCII letters/digits/underscore")
    src = source.encode("utf-8")
    if len(src) > MAX_SOURCE_BYTES:
        raise ValidationError(f"source of {len(src)} bytes exceeds the {MAX_SOURCE_BYTES}-byte container limit")
    name_b = name.upper().encode("ascii")
    total = 18 + len(name_b) + len(src)
    header = struct.pack("<4sIB3s", b"\x13\x01\x00\x00", total, len(name_b), b"\x00\x00\x00")
    return header + name_b + b"\x00" + struct.pack("<H", len(src)) + b"\x00\x02" + src + b"\x00"

def build_python_source_payload(name: str, source: str) -> bytes:
    return build_object_payload(name, build_python_source_appvar(name, source), 15)

def build_object_payload(name: str, appvar: bytes, type_id: int) -> bytes:
    if type_id not in (15, 18):
        raise ValidationError("Only Python source/module objects are supported")
    out = bytearray(cbor_map_begin())
    out += cbor_text("metaData") + cbor_map_begin()
    out += cbor_text("type") + cbor_uint(type_id)
    out += cbor_text("version") + cbor_uint(1)
    out += cbor_text("name") + cbor_bytes(
        token_encode_name(name) + (b"\0\0" if type_id == 18 else b""))
    if type_id == 18:
        out += cbor_text("flags") + cbor_uint(1)
    out += cbor_break()
    out += cbor_text("version") + cbor_uint(1)
    out += cbor_text("size") + cbor_uint(len(appvar))
    out += cbor_text("data") + cbor_bytes(appvar)
    out += cbor_break()
    return bytes(out)

def verify_python_source_readback(raw: bytes, name: str, source: str) -> dict:
    return verify_object_readback(raw, name, build_python_source_appvar(name, source), 15)

def verify_object_readback(raw: bytes, name: str, expected: bytes, type_id: int) -> dict:
    received = cbor_loads(raw)
    if not isinstance(received, dict) or not isinstance(received.get("data"), bytes):
        raise TransferError("Guest readback has no byte-string data")
    data = received["data"]
    metadata = received.get("metaData")
    if (not isinstance(metadata, dict) or metadata.get("type") != type_id or
        metadata.get("name") not in (token_encode_name(name),
                                    token_encode_name(name) + b"\0\0")):
        raise TransferError("Guest readback metadata does not match the source")
    if received.get("size") != len(data) or data[:len(expected)] != expected:
        raise TransferError("Guest source readback differs from the sent object")
    padding = len(data) - len(expected)
    if padding not in (0, (-len(expected)) % 4) or any(data[len(expected):]):
        raise TransferError("Guest source readback has unexpected trailing data")
    return {"logical_object_bytes": len(expected), "stored_bytes": len(data),
            "zero_alignment_padding": padding, "logical_bytes_equal": True}

DIRECTORY_LIST_RESOURCE = "hh01/get/hh01/inf/res?name=directory&gotohome=1"

def source_send_resource(name: str) -> str:
    return f"hh01/xfr/var?name={url_encode_name(name)}&type=15&memtarget=0&policy=1"

def variable_read_resource(tok_name: bytes, type_id: int) -> str:
    return f"hh01/get/hh01/xfr/var?name={url_encode_name_bytes(tok_name)}&type={type_id}"
_MAX_SHORT_DATA = MAX_SHORT_PACKET_LEN - 3
_FIXED_SEND_OVERHEAD = len("hh01/xfr/var?name=" + "&type=15&memtarget=0&policy=1")
_PERCENT_ENCODED_BYTES_PER_CHAR = 9  # 3-byte UTF-8 PUA code point, as "%XX" x3
MAX_NAME_LEN_FOR_SHORT_PACKET = (_MAX_SHORT_DATA - _FIXED_SEND_OVERHEAD) // _PERCENT_ENCODED_BYTES_PER_CHAR

def _ensure_fits_short_packet(data: bytes, what: str) -> None:
    n = len(data) + 3
    if n > MAX_SHORT_PACKET_LEN:
        raise ValidationError(f"{what} is {len(data)} bytes; no room in a {MAX_SHORT_PACKET_LEN}-byte short packet (no extended packets)")

def _file_attr(tag: str, value: bytes | str = b"") -> bytes:
    v = value.encode("ascii") if isinstance(value, str) else value
    if len(v) > 63:
        raise ValidationError(f"attribute value of {len(v)} bytes exceeds the 63-byte bound")
    return tag.encode("ascii") + bytes([tochar(len(v))]) + v
# v1.17's cache-enabled bytecode is required; v1.18's MPY v5 header is insufficient.
MPY_V5_REQUIRED_FEATURE_LOW_BITS = 3
MPY_V5_MAX_SMALLINT_BITS = 31
MPY_V5_MAX_QSTR_WINDOW = 32
MPY_V5_MIN_REJECTED_FEATURE_BYTE = 4

def build_python_bytecode_container(name: str, mpy: bytes) -> bytes:
    return build_object(name, mpy)

def _send_seq(transport: Transport, seq: int, pkt_type: str, data: bytes, timeout_ms: int) -> int:
    seq = (seq + 1) % 64
    send_and_wait(transport, seq, pkt_type, data, timeout_ms)
    return seq

def connect_link(transport: Transport, timeout_ms: int = DEFAULT_TIMEOUT_MS) -> KermitLink:
    link = KermitLink()
    reply = send_and_wait(transport, 0, "S", build_send_init(link), timeout_ms)
    return apply_send_init_reply(reply, link)

def send_python_source(transport: Transport, varname: str, source: str, link: KermitLink | None = None, timeout_ms: int = DEFAULT_TIMEOUT_MS) -> int:
    return send_python_object(transport, varname,
                              build_python_source_appvar(varname, source),
                              15, link, timeout_ms)

def send_python_object(transport: Transport, varname: str, data: bytes, type_id: int = 15,
                       link: KermitLink | None = None,
                       timeout_ms: int = DEFAULT_TIMEOUT_MS) -> int:
    if len(varname) > MAX_NAME_LEN_FOR_SHORT_PACKET:
        raise ValidationError(f"name {varname!r} exceeds {MAX_NAME_LEN_FOR_SHORT_PACKET} chars, the longest whose F-packet URL fits a short packet")
    link = link or connect_link(transport, timeout_ms)
    payload = build_object_payload(varname, data, type_id)
    url = (f"hh01/xfr/var?name={url_encode_name(varname)}&type={type_id}"
           "&memtarget=0&policy=1").encode("ascii")
    _ensure_fits_short_packet(url, "F-packet resource URL")
    attrs = _file_attr('"', "B8") + _file_attr("1", str(len(payload))) + _file_attr("@")
    seq = 1
    send_and_wait(transport, seq, "F", url, timeout_ms)
    seq = _send_seq(transport, seq, "A", attrs, timeout_ms)
    chunk = max(1, link.chunk_size() // 4)
    for i in range(0, len(payload), chunk):
        seq = _send_seq(transport, seq, "D", link.encode(payload[i:i + chunk]), timeout_ms)
    seq = _send_seq(transport, seq, "Z", b"", timeout_ms)
    _send_seq(transport, seq, "B", b"", timeout_ms)
    return len(payload)

def _kermit_get(transport: Transport, resource: str, link: KermitLink | None = None, timeout_ms: int = DEFAULT_TIMEOUT_MS, max_frames: int = 256, deadline_s: float = DEFAULT_DEADLINE_S) -> bytes:  # shared GET for listing + readback
    link = link or connect_link(transport, timeout_ms)
    deadline = time.monotonic() + deadline_s
    seq = 1
    send_and_wait(transport, seq, "F", resource.encode("ascii"), timeout_ms)
    seq = _send_seq(transport, seq, "A", b"", timeout_ms)
    seq = _send_seq(transport, seq, "D", GET_FILLER_BYTE, timeout_ms)
    seq = _send_seq(transport, seq, "Z", b"", timeout_ms)
    _send_seq(transport, seq, "B", b"", timeout_ms)
    def check_deadline() -> None:
        if time.monotonic() >= deadline:
            raise TransferError(f"GET exceeded its {deadline_s}s overall deadline")
    check_deadline()
    _, ptype, _ = recv_and_ack(transport, timeout_ms, receive_link=link)
    if ptype != "S":
        raise TransferError(f"expected device 'S' packet, got {ptype!r}")
    for expected in ("F", "A"):
        check_deadline()
        _, ptype, _ = recv_and_ack(transport, timeout_ms)
        if ptype != expected:
            raise TransferError(f"expected device {expected!r} packet, got {ptype!r}")
    chunks = []
    for _ in range(max_frames):
        check_deadline()
        _, ptype, data = recv_and_ack(transport, timeout_ms)
        if ptype == "Z":
            break
        if ptype != "D":
            raise TransferError(f"expected device 'D' packet, got {ptype!r}")
        chunks.append(data)
    else:
        raise TransferError(f"GET exceeded {max_frames} frames without a 'Z'")
    _, ptype, _ = recv_and_ack(transport, timeout_ms)
    if ptype != "B":
        raise TransferError(f"expected device 'B' packet, got {ptype!r}")
    return link.decode(b"".join(chunks))

def list_directory(transport: Transport, link: KermitLink | None = None, timeout_ms: int = DEFAULT_TIMEOUT_MS, max_frames: int = 256, deadline_s: float = DEFAULT_DEADLINE_S) -> list[dict]:
    raw = _kermit_get(transport, DIRECTORY_LIST_RESOURCE, link, timeout_ms, max_frames, deadline_s)
    parsed = cbor_loads(raw)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("data"), list):
        raise TransferError("directory response missing 'data' field")
    for item in parsed["data"]:
        if not isinstance(item, dict) or not {"type", "size", "mem", "tokName"} <= item.keys():
            raise TransferError("Malformed directory entry")
    return parsed["data"]

def memory_summary(transport: Transport) -> dict:
    """Compare OS counters and the object size distribution, not RAM contents."""
    resource = "hh01/get/hh01/inf/res?name=dynamicinfo"
    counters = cbor_loads(_kermit_get(transport, resource))
    if not isinstance(counters, dict) or any(
            type(counters.get(k)) is not int or counters[k] < 0 for k in ("ram", "archive")):
        raise TransferError("Invalid OS free-space counters")

    layout = []
    for item in list_directory(transport):
        kind, archived, size = item["type"], item["mem"], item["size"]
        if (type(kind) is not int or kind < 0 or type(archived) is not bool
                or type(size) is not int or size < 0):
            raise TransferError("Invalid directory storage metadata")
        layout.append((kind, archived, size))
    encoded = json.dumps(sorted(layout), separators=(",", ":")).encode("ascii")
    return {
        "free_ram_bytes": counters["ram"],
        "free_archive_bytes": counters["archive"],
        "object_count": len(layout),
        "ram_object_bytes": sum(size for _, archived, size in layout if not archived),
        "archive_object_bytes": sum(size for _, archived, size in layout if archived),
        "object_layout_sha256": hashlib.sha256(encoded).hexdigest(),
    }

def read_variable(transport: Transport, tok_name: bytes, type_id: int, link: KermitLink | None = None, timeout_ms: int = DEFAULT_TIMEOUT_MS, max_frames: int = 256, deadline_s: float = DEFAULT_DEADLINE_S) -> bytes:
    # raw CBOR readback of an existing variable; transfer only, no execution claim
    resource = variable_read_resource(tok_name, type_id)
    _ensure_fits_short_packet(resource.encode("ascii"), "F-packet resource URL")
    return _kermit_get(transport, resource, link, timeout_ms, max_frames, deadline_s)

def read_variable_as_file(transport: Transport, tok_name: bytes, type_id: int, **kwargs) -> bytes:  # + on-disk checksum
    data = read_variable(transport, tok_name, type_id, **kwargs)
    checksum = evo_object_checksum(data)
    return data + bytes([checksum >> 8, checksum & 0xFF])