# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for evo_transfer.py. Synthetic scripted transports only; no
hardware, no QEMU. Intended for stdlib unittest.
"""

import unittest
from pathlib import Path
import hashlib

from _paths import FIXTURES_DIR
import evo_transfer as et


class ScriptedTransport:
    def __init__(self, replies=()):
        self._replies = list(replies)
        self.writes = []

    def write(self, data: bytes, timeout_ms: int) -> int:
        self.writes.append(bytes(data))
        return len(data)

    def read(self, timeout_ms: int) -> bytes:
        if not self._replies:
            raise TimeoutError("scripted transport: no more replies")
        return self._replies.pop(0)


# Hand-derived Kermit checksum vectors (not self-round-trips):
# A: make_packet(0,"S",b""): n=3->tochar=0x23; seq=tochar(0)=0x20; type=0x53
#    sum=35+32+83=150; (150+((150>>6)&3))&0x3F = (150+2)&0x3F = 24 -> 0x38
# B: make_packet(1,"Y",b"A"): n=4->0x24; seq=tochar(1)=0x21; type=0x59; data=0x41
#    sum=36+33+89+65=223; (223+3)&0x3F = 34 -> 0x42
VECTOR_A = bytes([0x01, 0x23, 0x20, 0x53, 0x38, 0x0D])
VECTOR_B = bytes([0x01, 0x24, 0x21, 0x59, 0x41, 0x42, 0x0D])


class TestKnownChecksumVectors(unittest.TestCase):
    def test_vector_a_matches_hand_derivation(self):
        self.assertEqual(et.make_packet(0, "S", b""), VECTOR_A)

    def test_vector_b_matches_hand_derivation(self):
        self.assertEqual(et.make_packet(1, "Y", b"A"), VECTOR_B)

    def test_vectors_parse_back(self):
        self.assertEqual(et.parse_packet(VECTOR_A), (0, "S", b""))
        self.assertEqual(et.parse_packet(VECTOR_B), (1, "Y", b"A"))


class TestPacketTruncationAndCorruption(unittest.TestCase):
    def test_missing_trailing_cr(self):
        with self.assertRaises(et.FrameError):
            et.parse_packet(VECTOR_A[:-1])

    def test_missing_leading_soh(self):
        with self.assertRaises(et.FrameError):
            et.parse_packet(bytes([0x00]) + VECTOR_A[1:])

    def test_empty_frame(self):
        with self.assertRaises(et.FrameError):
            et.parse_packet(b"")

    def test_frame_cut_mid_body(self):
        corrupt = VECTOR_B[:4] + bytes([VECTOR_B[-2]]) + bytes([0x0D])
        with self.assertRaises(et.FrameError):
            et.parse_packet(corrupt)

    def test_corrupted_checksum_byte(self):
        corrupt = bytearray(VECTOR_A)
        corrupt[-2] ^= 0x01
        with self.assertRaises(et.FrameError):
            et.parse_packet(bytes(corrupt))

    def test_oversized_frame(self):
        huge = bytes([et.SOH]) + b"\x20" * 300 + bytes([et.CR])
        with self.assertRaises(et.FrameError):
            et.parse_packet(huge)

    def test_extended_packet_marker_rejected(self):
        ext = bytes([et.SOH, et.tochar(0), 0x20, 0x53, 0x38, 0x0D])
        with self.assertRaises(et.FrameError):
            et.parse_packet(ext)

    def test_oversized_payload_refused_at_build_time(self):
        with self.assertRaises(et.FrameError):
            et.make_packet(0, "D", b"x" * 92)


class TestSeqBounds(unittest.TestCase):
    """seq is wrapped mod 64 explicitly before every frame (not inside
    make_packet), and make_packet refuses an out-of-range seq outright."""

    def test_make_packet_rejects_out_of_range_seq(self):
        with self.assertRaises(ValueError):
            et.make_packet(64, "D", b"")
        with self.assertRaises(ValueError):
            et.make_packet(-1, "D", b"")

    def test_send_seq_wraps_at_64(self):
        seq = 63
        ack = et.make_packet(0, "Y", b"")  # (63+1) % 64 == 0
        transport = ScriptedTransport([ack])
        result = et._send_seq(transport, seq, "D", b"x", et.DEFAULT_TIMEOUT_MS)
        self.assertEqual(result, 0)

    def test_send_python_source_wraps_seq_past_64_chunks(self):
        # A long source forces more than 64 D-packet chunks, so the host
        # seq counter must wrap mod 64 mid-transfer without raising.
        link = et.KermitLink()
        send_init_ack = et.make_packet(0, "Y", et.build_send_init(link))
        f_ack = et.make_packet(1, "Y", b"")
        a_ack = et.make_packet(2, "Y", b"")
        long_source = "x = 1\n" * 2000  # forces many D chunks
        payload = et.build_python_source_payload("p", long_source)
        chunk = max(1, link.chunk_size() // 4)
        n_chunks = (len(payload) + chunk - 1) // chunk
        self.assertGreater(n_chunks, 64)  # actually exercises the wrap
        seq = 2
        d_acks = []
        for _ in range(n_chunks):
            seq = (seq + 1) % 64
            d_acks.append(et.make_packet(seq, "Y", b""))
        seq = (seq + 1) % 64
        z_ack = et.make_packet(seq, "Y", b"")
        seq = (seq + 1) % 64
        b_ack = et.make_packet(seq, "Y", b"")
        transport = ScriptedTransport([send_init_ack, f_ack, a_ack, *d_acks, z_ack, b_ack])
        sent = et.send_python_source(transport, "p", long_source)
        self.assertEqual(sent, len(payload))


class TestKermitByteStuffingRoundTrip(unittest.TestCase):
    CASES = [
        b"", b"hello evo", bytes(range(0x00, 0x20)), bytes([0x7F]),
        bytes([et.DEFAULT_QCTL]), bytes([et.DEFAULT_REPT]),
        bytes([0x41]) * 2, bytes([0x41]) * 3, bytes([0x00]) * 50,
        bytes(range(0x80, 0x100)), bytes([0x41, 0x00, 0x41, 0x00, 0x41]),
    ]

    def test_round_trip_every_case(self):
        for case in self.CASES:
            with self.subTest(case=case[:8]):
                self.assertEqual(et.kermit_decode(et.kermit_encode(case)), case)

    def test_long_run_is_compressed(self):
        case = bytes([0x00]) * 50
        self.assertLess(len(et.kermit_encode(case)), len(case))

    def test_decode_honors_peer_binary_quote(self):
        marker = 0x59
        stuffed = bytes([marker, 0x41])
        self.assertEqual(et.kermit_decode(stuffed, binary_quote=marker), bytes([0x41 | 0x80]))


class TestSendInitNegotiation(unittest.TestCase):
    def test_build_send_init_fixes_check_type_one(self):
        data = et.build_send_init()
        self.assertEqual(len(data), 9)
        self.assertEqual(chr(data[7]), "1")

    def test_apply_reply_check_type_one_ok(self):
        reply = bytearray(et.build_send_init())
        reply[7] = ord("1")
        self.assertEqual(et.apply_send_init_reply(bytes(reply)).max_packet_len, et.MAX_SHORT_PACKET_LEN)

    def test_apply_reply_check_type_two_rejected(self):
        reply = bytearray(et.build_send_init())
        reply[7] = ord("2")
        with self.assertRaises(et.NegotiationError):
            et.apply_send_init_reply(bytes(reply))

    def test_apply_reply_check_type_three_rejected(self):
        reply = bytearray(et.build_send_init())
        reply[7] = ord("3")
        with self.assertRaises(et.NegotiationError):
            et.apply_send_init_reply(bytes(reply))

    def test_maxl_94_round_trips_without_corruption(self):
        # Regression: tochar/unchar must not mask to 6 bits, or MAXL=94
        # (tochar(94)=0x7E) decodes back wrong (previously -> 30).
        reply = bytearray(et.build_send_init())
        link = et.apply_send_init_reply(bytes(reply))
        self.assertEqual(link.max_packet_len, 94)

    def test_connect_link_end_to_end(self):
        ack = et.make_packet(0, "Y", et.build_send_init())
        transport = ScriptedTransport([ack])
        link = et.connect_link(transport)
        self.assertEqual(len(transport.writes), 1)
        self.assertEqual(link.max_packet_len, 94)

    def test_connect_link_rejects_unsupported_check_type(self):
        reply = bytearray(et.build_send_init())
        reply[7] = ord("3")
        transport = ScriptedTransport([et.make_packet(0, "Y", bytes(reply))])
        with self.assertRaises(et.NegotiationError):
            et.connect_link(transport)


class TestSendAndWait(unittest.TestCase):
    def test_correct_ack_returns_data(self):
        transport = ScriptedTransport([et.make_packet(2, "Y", b"ok")])
        self.assertEqual(et.send_and_wait(transport, 2, "F", b"x"), b"ok")

    def test_mismatched_ack_seq_raises(self):
        transport = ScriptedTransport([et.make_packet(5, "Y", b"ok")])
        with self.assertRaises(et.TransferError):
            et.send_and_wait(transport, 2, "F", b"x")

    def test_device_error_packet_raises(self):
        transport = ScriptedTransport([et.make_packet(0, "E", b"15")])
        with self.assertRaises(et.TransferError) as ctx:
            et.send_and_wait(transport, 0, "F", b"x")
        self.assertEqual(ctx.exception.code, b"15")

    def test_nak_retried_then_succeeds(self):
        transport = ScriptedTransport([et.make_packet(0, "N", b""), et.make_packet(0, "Y", b"ok")])
        self.assertEqual(et.send_and_wait(transport, 0, "F", b"x", max_retries=3), b"ok")

    def test_exhausted_retries_raise(self):
        nak = et.make_packet(0, "N", b"")
        transport = ScriptedTransport([nak, nak, nak])
        with self.assertRaises(et.TransferError):
            et.send_and_wait(transport, 0, "F", b"x", max_retries=3)

    def test_timeout_raises(self):
        transport = ScriptedTransport([])
        with self.assertRaises(et.TransferError):
            et.send_and_wait(transport, 0, "F", b"x", max_retries=2)

    def test_corrupted_reply_treated_as_retry(self):
        corrupt = bytearray(et.make_packet(0, "Y", b"ok"))
        corrupt[-2] ^= 0x01
        good = et.make_packet(0, "Y", b"ok")
        transport = ScriptedTransport([bytes(corrupt), good])
        self.assertEqual(et.send_and_wait(transport, 0, "F", b"x", max_retries=3), b"ok")


class TestMinimalCbor(unittest.TestCase):
    def test_uint_boundaries_round_trip(self):
        for n in (0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32):
            self.assertEqual(et.cbor_loads(et.cbor_uint(n)), n)

    def test_bytes_and_text_round_trip(self):
        self.assertEqual(et.cbor_loads(et.cbor_bytes(bytes(range(40)))), bytes(range(40)))
        self.assertEqual(et.cbor_loads(et.cbor_text("print(2+3)")), "print(2+3)")

    def test_indefinite_map_round_trip(self):
        blob = et.cbor_map_begin() + et.cbor_text("type") + et.cbor_uint(15) + et.cbor_break()
        self.assertEqual(et.cbor_loads(blob), {"type": 15})

    def test_nested_map_round_trip(self):
        blob = (et.cbor_map_begin() + et.cbor_text("metaData") + et.cbor_map_begin()
                + et.cbor_text("type") + et.cbor_uint(15) + et.cbor_break()
                + et.cbor_text("size") + et.cbor_uint(3) + et.cbor_break())
        self.assertEqual(et.cbor_loads(blob), {"metaData": {"type": 15}, "size": 3})

    def test_indefinite_array_round_trip(self):
        blob = et.cbor_array_begin() + et.cbor_uint(1) + et.cbor_text("x") + et.cbor_break()
        self.assertEqual(et.cbor_loads(blob), [1, "x"])

    def test_array_of_maps_round_trip(self):
        item = et.cbor_map_begin() + et.cbor_text("type") + et.cbor_uint(15) + et.cbor_break()
        blob = et.cbor_array_begin() + item + et.cbor_break()
        self.assertEqual(et.cbor_loads(blob), [{"type": 15}])

    def test_truncated_cbor_raises(self):
        with self.assertRaises(ValueError):
            et.cbor_loads(et.cbor_text("print(2+3)")[:-2])

    def test_trailing_garbage_raises(self):
        with self.assertRaises(ValueError):
            et.cbor_loads(et.cbor_uint(1) + b"\x00")

    def test_unsupported_major_type_raises(self):
        with self.assertRaises(ValueError):
            et.cbor_loads(bytes([0xC0, 0x00]))


class TestNameValidation(unittest.TestCase):
    """Names are ASCII-only: build_python_source_appvar does
    name.upper().encode("ascii"), which cannot hold theta/non-ASCII."""

    def test_ascii_name_accepted(self):
        self.assertTrue(et.is_valid_evo_python_name("pyscript"))

    def test_theta_rejected_not_mangled(self):
        self.assertFalse(et.is_valid_evo_python_name("p\u03b8"))
        with self.assertRaises(et.ValidationError):
            et.build_python_source_appvar("p\u03b8", "print(2+3)")
        with self.assertRaises(et.ValidationError):
            et.token_encode_name("p\u03b8")

    def test_length_bounds(self):
        self.assertTrue(et.is_valid_evo_python_name("A"))
        self.assertTrue(et.is_valid_evo_python_name("ABCDEFGH"))
        self.assertFalse(et.is_valid_evo_python_name("ABCDEFGHI"))
        self.assertFalse(et.is_valid_evo_python_name(""))

    def test_url_encode_name_reuses_token_encode_and_bytes_helper(self):
        # url_encode_name(name) == url_encode_name_bytes(token_encode_name(name)+NUL)
        encoded = et.url_encode_name("A")
        self.assertEqual(encoded, et.url_encode_name_bytes(et.token_encode_name("A") + b"\x00\x00"))
        self.assertEqual(encoded.count("%"), 3)  # 3-byte UTF-8 PUA code point


class TestPythonSourceContainer(unittest.TestCase):
    SOURCE = "print(2+3)"

    def test_appvar_header_consistent(self):
        appvar = et.build_python_source_appvar("pyscript", self.SOURCE)
        self.assertEqual(appvar[:4], b"\x13\x01\x00\x00")
        self.assertEqual(int.from_bytes(appvar[4:8], "little"), len(appvar))
        self.assertEqual(appvar[8], len("PYSCRIPT"))
        self.assertIn(self.SOURCE.encode("utf-8"), appvar)

    def test_payload_round_trips(self):
        payload = et.build_python_source_payload("pyscript", self.SOURCE)
        obj = et.cbor_loads(payload)
        self.assertEqual(obj["metaData"]["type"], 15)
        self.assertEqual(obj["size"], len(obj["data"]))

    def test_source_bound(self):
        with self.assertRaises(et.ValidationError):
            et.build_python_source_appvar("p", "x" * (et.MAX_SOURCE_BYTES + 1))
        et.build_python_source_appvar("p", "x" * et.MAX_SOURCE_BYTES)  # at bound: ok

    def test_resource_strings_exact(self):
        self.assertEqual(et.source_send_resource("py"), f"hh01/xfr/var?name={et.url_encode_name('py')}&type=15&memtarget=0&policy=1")
        self.assertEqual(et.DIRECTORY_LIST_RESOURCE, "hh01/get/hh01/inf/res?name=directory&gotohome=1")

    def test_name_too_long_for_short_packet_rejected_before_io(self):
        self.assertGreater(len("pyscript"), et.MAX_NAME_LEN_FOR_SHORT_PACKET)
        transport = ScriptedTransport([])
        with self.assertRaises(et.ValidationError):
            et.send_python_source(transport, "pyscript", self.SOURCE)
        self.assertEqual(transport.writes, [])


class TestReadbackResourceFacts(unittest.TestCase):
    """variable_read_resource and the GET filler byte are facts pinned
    against evo_usb.py (variable_resource_name/_get_request), re-verified
    directly from the pinned public source, not just internal round trips."""

    def test_get_filler_byte_is_h_not_nul(self):
        self.assertEqual(et.GET_FILLER_BYTE, b"\x68")

    def test_variable_read_resource_matches_source_fact(self):
        tok = et.token_encode_name("PY") + b"\x00\x00"
        resource = et.variable_read_resource(tok, 15)
        self.assertEqual(resource, f"hh01/get/hh01/xfr/var?name={et.url_encode_name_bytes(tok)}&type=15")

    def test_url_encode_name_bytes_stops_at_nul_word(self):
        tok = et.token_encode_name("AB") + b"\x00\x00" + b"\xff\xff"  # garbage after NUL
        self.assertEqual(et.url_encode_name_bytes(tok), et.url_encode_name("AB"))


class TestSendPythonSourceEndToEnd(unittest.TestCase):
    NAME = "py"

    def test_full_scripted_exchange(self):
        link = et.KermitLink()
        send_init_ack = et.make_packet(0, "Y", et.build_send_init(link))
        f_ack = et.make_packet(1, "Y", b"")
        a_ack = et.make_packet(2, "Y", b"")
        payload = et.build_python_source_payload(self.NAME, "print(2+3)")
        chunk_size = max(1, link.chunk_size() // 4)
        n_chunks = (len(payload) + chunk_size - 1) // chunk_size
        d_acks = [et.make_packet(3 + i, "Y", b"") for i in range(n_chunks)]
        z_ack = et.make_packet(3 + n_chunks, "Y", b"")
        b_ack = et.make_packet(4 + n_chunks, "Y", b"")
        transport = ScriptedTransport([send_init_ack, f_ack, a_ack, *d_acks, z_ack, b_ack])
        sent = et.send_python_source(transport, self.NAME, "print(2+3)")
        self.assertEqual(sent, len(payload))
        self.assertEqual(len(transport.writes), 5 + n_chunks)
        decoded = b"".join(link.decode(et.parse_packet(frame)[2])
                           for frame in transport.writes
                           if et.parse_packet(frame)[1] == "D")
        self.assertEqual(decoded, payload)

    def test_device_error_mid_transfer(self):
        link = et.KermitLink()
        send_init_ack = et.make_packet(0, "Y", et.build_send_init(link))
        f_ack = et.make_packet(1, "Y", b"")
        error = et.make_packet(2, "E", b"15")
        transport = ScriptedTransport([send_init_ack, f_ack, error])
        with self.assertRaises(et.TransferError):
            et.send_python_source(transport, self.NAME, "print(2+3)")


class TestNativeReadback(unittest.TestCase):
    FRAME = bytes.fromhex(
        "01202344214e59bf686d65746144617461bf6474797065234f6776657273696f6e"
        "234165666c6167732340646e616d65482345e82354e82359e82340234023bf6776"
        "657273696f6e23416473697a652358246464617461582423532341234023402223"
        "4023402340234323402340234046555a2340234d2340234023427072696e742832"
        "202b203329234a23402340234023bf3b0d")

    def test_guest_generated_extended_source_readback(self):
        seq, kind, data = et.parse_packet(self.FRAME)
        self.assertEqual((seq, kind), (3, "D"))
        raw = et.kermit_decode(data)
        self.assertEqual(et.verify_python_source_readback(raw, "FUZ", "print(2 + 3)\n"),
                         {"logical_object_bytes": 34, "stored_bytes": 36,
                          "zero_alignment_padding": 2, "logical_bytes_equal": True})
        with self.assertRaises(et.TransferError):
            et.verify_python_source_readback(raw, "BAD", "print(2 + 3)\n")
        for size in range(len(self.FRAME)):
            with self.subTest(size=size), self.assertRaises(et.FrameError):
                et.parse_packet(self.FRAME[:size])
        corrupted = bytearray(self.FRAME)
        corrupted[4] ^= 1
        with self.assertRaises(et.FrameError):
            et.parse_packet(bytes(corrupted))

    def test_malformed_quote_and_cbor_fail_explicitly(self):
        for encoded in (b"#", b"~", b"~ ", b"~ A"):
            with self.subTest(encoded=encoded), self.assertRaises(et.FrameError):
                et.kermit_decode(encoded)
        for encoded in (b"\x1f", b"\x3f", b"\x61\xff", b"\x81" * 34 + b"\x00",
                        b"\x5f\x61x\xff", b"\xa2\x00\x01\x00\x02"):
            with self.subTest(encoded=encoded), self.assertRaises(ValueError):
                et.cbor_loads(encoded)


class TestGetFlows(unittest.TestCase):
    def _directory_cbor(self, size=10):
        entry = (et.cbor_map_begin() + et.cbor_text("type") + et.cbor_uint(15)
                 + et.cbor_text("size") + et.cbor_uint(size) + et.cbor_text("mem") + bytes([0xF4])
                 + et.cbor_text("tokName") + et.cbor_bytes(b"\x00\xe8\x00\x00") + et.cbor_break())
        return (et.cbor_map_begin() + et.cbor_text("data") + et.cbor_array_begin()
                + entry + et.cbor_break() + et.cbor_break())

    def _scripted_get(self, resource_bytes):
        link = et.KermitLink()
        host_acks = [et.make_packet(n, "Y", et.build_send_init(link) if n == 0 else b"") for n in range(6)]
        wire = link.encode(resource_bytes)
        device_frames = [
            et.make_packet(0, "S", et.build_send_init(link)),
            et.make_packet(1, "F", b""), et.make_packet(2, "A", b""),
            et.make_packet(3, "D", wire), et.make_packet(4, "Z", b""), et.make_packet(5, "B", b""),
        ]
        return ScriptedTransport(host_acks + device_frames)

    def test_get_uses_h_filler_byte_on_wire(self):
        # Confirms the actual D-packet payload sent (not just the constant).
        transport = self._scripted_get(b"{}")
        et._kermit_get(transport, "hh01/get/hh01/inf/res?name=directory&gotohome=1")
        d_write = transport.writes[3]  # host sends S,F,A,D,Z,B -> index 3 is D
        _, ptype, data = et.parse_packet(d_write)
        self.assertEqual(ptype, "D")
        self.assertEqual(data, b"\x68")

    def test_list_directory_decodes_entries(self):
        transport = self._scripted_get(self._directory_cbor())
        entries = et.list_directory(transport)
        self.assertEqual(entries, [{"type": 15, "size": 10, "mem": False, "tokName": b"\x00\xe8\x00\x00"}])

    def test_directory_negotiates_repeat_quoting_when_device_becomes_sender(self):
        # 382 is 0x017e: its low byte is also the Kermit repeat marker.
        transport = self._scripted_get(self._directory_cbor(size=382))
        self.assertEqual(et.list_directory(transport)[0]["size"], 382)
        seq, kind, params = et.parse_packet(transport.writes[6])
        self.assertEqual((seq, kind), (0, "Y"))
        self.assertEqual(params[8], ord("~"))
        self.assertTrue(all(not et.parse_packet(f)[2] for f in transport.writes[7:]))

    def test_memory_summary_ignores_names_and_order_but_counts_storage(self):
        counters = b"\xa2\x63ram\x18\x64\x67archive\x18\xc8"

        def summary(entries):
            transport = self._scripted_get(counters)
            directory = b"\xa1\x64data\x9f" + b"".join(entries) + b"\xff"
            transport._replies.extend(self._scripted_get(directory)._replies)
            return et.memory_summary(transport)

        ram = b"\xa4\x64type\x0f\x64size\x0a\x63mem\xf4\x67tokName\x41A"
        archived = b"\xa4\x64type\x05\x64size\x14\x63mem\xf5\x67tokName\x41B"
        result = summary([ram, archived])
        self.assertEqual(result["free_ram_bytes"], 100)
        self.assertEqual(result["free_archive_bytes"], 200)
        self.assertEqual(result["ram_object_bytes"], 10)
        self.assertEqual(result["archive_object_bytes"], 20)
        self.assertEqual(result, summary([archived, ram[:-1] + b"C"]))
        self.assertNotEqual(result["object_layout_sha256"],
                            summary([ram, ram])["object_layout_sha256"])
        with self.assertRaisesRegex(et.TransferError, "storage metadata"):
            summary([ram.replace(b"\xf4", b"\x00")])

    def test_memory_summary_requires_both_free_space_counters(self):
        with self.assertRaisesRegex(et.TransferError, "free-space counters"):
            et.memory_summary(self._scripted_get(b"\xa1\x63ram\x00"))

    def test_directory_error_after_partial_data_preserves_device_code(self):
        transport = self._scripted_get(b"\xbf")
        transport._replies[-1] = et.make_packet(5, "E", b"IN")
        with self.assertRaises(et.TransferError) as caught:
            et.list_directory(transport)
        self.assertEqual(caught.exception.code, b"IN")

    def test_read_variable_returns_raw_cbor_bytes(self):
        raw = et.cbor_bytes(b"hello")
        transport = self._scripted_get(raw)
        result = et.read_variable(transport, et.token_encode_name("PY") + b"\x00\x00", 15)
        self.assertEqual(result, raw)

    def test_read_variable_as_file_appends_checksum(self):
        raw = et.cbor_bytes(b"hello")
        transport = self._scripted_get(raw)
        result = et.read_variable_as_file(transport, et.token_encode_name("PY") + b"\x00\x00", 15)
        self.assertEqual(result[:-2], raw)
        self.assertEqual(int.from_bytes(result[-2:], "big"), et.evo_object_checksum(raw))

    def test_unbounded_d_storm_bounded_by_max_frames(self):
        link = et.KermitLink()
        host_acks = [et.make_packet(n, "Y", et.build_send_init(link) if n == 0 else b"") for n in range(6)]
        device_frames = [
            et.make_packet(0, "S", b""), et.make_packet(1, "F", b""), et.make_packet(2, "A", b""),
        ] + [et.make_packet(3 + n, "D", b"x") for n in range(10)]  # never sends 'Z'
        transport = ScriptedTransport(host_acks + device_frames)
        with self.assertRaises(et.TransferError):
            et._kermit_get(transport, "hh01/get/x", max_frames=5)

    def test_global_deadline_bounds_get_even_with_fast_replies(self):
        # deadline_s=0 must fail at the first post-send deadline check,
        # regardless of max_frames or per-call timeouts.
        link = et.KermitLink()
        host_acks = [et.make_packet(n, "Y", et.build_send_init(link) if n == 0 else b"") for n in range(6)]
        transport = ScriptedTransport(host_acks)  # would otherwise time out anyway
        with self.assertRaises(et.TransferError) as ctx:
            et._kermit_get(transport, "hh01/get/x", deadline_s=0.0)
        self.assertIn("deadline", str(ctx.exception))


class TestMpyContainer(unittest.TestCase):
    def test_compiler_fixture_matches_canonical_firmware_format(self):
        from mpy_container import parse_object
        mpy = (FIXTURES_DIR / "usb-hello.mpy").read_bytes()
        data = et.build_python_bytecode_container("FUZ", mpy)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "c3e6085aabf81b36ffacff4fd05e0250073539e848332f847d1343a97b49b6b9")
        self.assertEqual(parse_object(data), {0: b"FUZ", 2: mpy})
        for offset, value in ((1, 6), (2, 2), (3, 32)):
            bad = bytearray(mpy)
            bad[offset] = value
            with self.assertRaises(ValueError):
                et.build_python_bytecode_container("FUZ", bytes(bad))

    def test_gate_constants_recorded(self):
        self.assertEqual(et.MPY_V5_REQUIRED_FEATURE_LOW_BITS, 3)
        self.assertEqual(et.MPY_V5_MAX_SMALLINT_BITS, 31)
        self.assertEqual(et.MPY_V5_MAX_QSTR_WINDOW, 32)
        self.assertEqual(et.MPY_V5_MIN_REJECTED_FEATURE_BYTE, 4)


if __name__ == "__main__":
    unittest.main()
