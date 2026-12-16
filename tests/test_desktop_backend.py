# SPDX-License-Identifier: GPL-2.0-or-later
"""Backend tests; optionally adding --qemu and captured inputs."""

import argparse
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import queue
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock
import uuid

from _paths import PYTHON_DIR, TESTS_DIR
import desktop_backend as backend
from nor_state import state_info


NATIVE = None


def receive(connection, size):
    data = bytearray()
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise EOFError("test peer disconnected")
        data.extend(part)
    return bytes(data)


def fragmented(connection, data):
    for index in range(0, len(data), 3):
        connection.sendall(data[index:index + 3])


def read_json(connection):
    data = bytearray()
    while not data.endswith(b"\n"):
        data.extend(receive(connection, 1))
        if len(data) > backend.MAX_QMP:
            raise ValueError("oversized test request")
    return json.loads(data)


def reply(connection, request, value=None):
    fragmented(connection, json.dumps({
        "return": {} if value is None else value, "id": request["id"],
    }).encode() + b"\r\n")


def rfb_greeting(connection, width=2, height=2, name=b"QEMU", name_size=None):
    fragmented(connection, b"RFB 003.008\n")
    if receive(connection, 12) != b"RFB 003.008\n":
        raise AssertionError("wrong client version")
    fragmented(connection, b"\x01\x01")
    if receive(connection, 1) != b"\x01":
        raise AssertionError("wrong security selection")
    fragmented(connection, b"\x00" * 4)
    receive(connection, 1)
    pixel_format = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1,
                               255, 255, 255, 16, 8, 0)
    fragmented(connection, struct.pack(">HH", width, height) + pixel_format
               + struct.pack(">I", len(name) if name_size is None else name_size))
    if name_size is not None or not 1 <= width <= 1024 or not 1 <= height <= 1024:
        return
    fragmented(connection, name)
    if receive(connection, 20) != b"\0" * 4 + pixel_format:
        raise AssertionError("client must request little-endian RGB888")
    if receive(connection, 12) != struct.pack(">BBHii", 2, 0, 2, 0, -223):
        raise AssertionError("client must request raw and DesktopSize only")


def rectangle(x, y, width, height, raw=b"", encoding=0):
    return struct.pack(">HHHHi", x, y, width, height, encoding) + raw


def update(*rectangles):
    return struct.pack(">BBH", 0, 0, len(rectangles)) + b"".join(rectangles)


def process_identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return {"pid": pid, "state": fields[0], "started": fields[19]}
    except (FileNotFoundError, ProcessLookupError):
        return None


def descendants(pid):
    records = []
    pending = [pid]
    while pending:
        current = pending.pop()
        record = process_identity(current)
        if record is not None:
            records.append(record)
            children = Path(f"/proc/{current}/task/{current}/children").read_text()
            pending.extend(map(int, children.split()))
    return records


def same_live_process(record):
    current = process_identity(record["pid"])
    return (current is not None and current["state"] != "Z"
            and current["started"] == record["started"])


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.sockets = []
        self.threads = []
        self.errors = []

    def tearDown(self):
        for connection in self.sockets:
            connection.close()
        for thread in self.threads:
            thread.join(3)
            self.assertFalse(thread.is_alive(), "fake transport peer leaked")
        if self.errors:
            raise self.errors[0]

    def peer(self, handler):
        client, server = socket.socketpair()
        client.settimeout(2)
        server.settimeout(2)
        self.sockets.append(client)

        def run():
            try:
                with server:
                    handler(server)
            except (BrokenPipeError, ConnectionResetError, EOFError):
                pass
            except Exception as error:
                self.errors.append(error)

        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return client


class RFBTests(PeerTests):
    def client(self, handler):
        return backend._RFB(self.peer(handler), threading.Event())

    def test_fragmented_handshake_rgb_partial_and_portrait_resize(self):
        def server(connection):
            rfb_greeting(connection)
            first = receive(connection, 10)
            self.assertEqual(first, struct.pack(">BBHHHH", 3, 0, 0, 0, 2, 2))
            fragmented(connection, update(rectangle(
                0, 0, 2, 2,
                b"\x00\x00\xff\x00\x00\xff\x00\x00"
                b"\xff\x00\x00\x00\xff\xff\xff\x00",
            )))
            self.assertEqual(receive(connection, 10)[1], 1)
            fragmented(connection, update(rectangle(1, 1, 1, 1, b"\x03\x02\x01\0")))
            receive(connection, 10)
            fragmented(connection, update(
                rectangle(0, 0, 1, 2, encoding=-223),
                rectangle(0, 0, 1, 2, b"\x06\x05\x04\0\x09\x08\x07\0"),
            ))

        client = self.client(server)
        client.handshake()
        client.request(False)
        frame = client.update()
        self.assertEqual(frame, backend.Frame(
            2, 2, b"\xff\0\0\0\xff\0\0\0\xff\xff\xff\xff",
        ))
        client.request(True)
        frame = client.update()
        self.assertEqual(frame.rgb[-3:], b"\x01\x02\x03")
        self.assertEqual(frame.rgb[:9], b"\xff\0\0\0\xff\0\0\0\xff")
        client.request(True)
        self.assertEqual(client.update(), backend.Frame(1, 2, b"\x04\x05\x06\x07\x08\x09"))

    def test_never_publishes_unreceived_initial_or_resized_pixels(self):
        def server(connection):
            rfb_greeting(connection)
            for packet in (
                update(rectangle(0, 0, 2, 1, b"\x01\x02\x03\0" * 2)),
                update(rectangle(0, 1, 2, 1, b"\x01\x02\x03\0" * 2)),
                update(rectangle(0, 0, 240, 320, encoding=-223)),
            ):
                receive(connection, 10)
                connection.sendall(packet)

        client = self.client(server)
        client.handshake()
        client.request(False)
        self.assertIsNone(client.update())
        client.request(False)
        self.assertEqual(client.update().rgb, b"\x03\x02\x01" * 4)
        client.request(True)
        self.assertIsNone(client.update())
        self.assertEqual(client.missing, 240 * 320)

    def test_bell_and_bounded_cut_text_are_ignored(self):
        def server(connection):
            rfb_greeting(connection)
            receive(connection, 10)
            fragmented(connection, b"\x02\x03" + struct.pack(">3xI", 3) + b"abc"
                       + update(rectangle(0, 0, 2, 2, b"\x01\0\0\0" * 4)))

        client = self.client(server)
        client.handshake()
        client.request(False)
        self.assertEqual(client.update().rgb, b"\0\0\x01" * 4)

    def test_invalid_dimensions_and_name_length(self):
        for width, height, name_size, message in (
            (0, 240, None, "framebuffer size"),
            (1025, 240, None, "framebuffer size"),
            (240, 65535, None, "framebuffer size"),
            (320, 240, backend.MAX_TEXT + 1, "server name"),
        ):
            with self.subTest(width=width, height=height, name=name_size):
                client = self.client(lambda connection: rfb_greeting(
                    connection, width, height, name_size=name_size,
                ))
                with self.assertRaisesRegex(ValueError, message):
                    client.handshake()
                client.wire.socket.close()

    def test_invalid_rectangles_resize_counts_encodings_and_text_lengths(self):
        packets = (
            (update(rectangle(1, 1, 2, 2)), "outside framebuffer"),
            (update(rectangle(0, 0, 0, 1)), "outside framebuffer"),
            (update(rectangle(1, 0, 2, 2, encoding=-223)), "nonzero origin"),
            (update(rectangle(0, 0, 1025, 2, encoding=-223)), "framebuffer size"),
            (update(rectangle(0, 0, 2, 2, encoding=5)), "unsupported encoding"),
            (b"\0\0" + struct.pack(">H", backend.MAX_RECTANGLES + 1),
             "rectangle count"),
            (b"\x03" + struct.pack(">3xI", backend.MAX_TEXT + 1), "cut text"),
            (b"\x01", "unsupported server message"),
        )
        for packet, message in packets:
            with self.subTest(message=message):
                def server(connection):
                    rfb_greeting(connection)
                    receive(connection, 10)
                    connection.sendall(packet)

                client = self.client(server)
                client.handshake()
                client.request(False)
                with self.assertRaisesRegex(ValueError, message):
                    client.update()
                client.wire.socket.close()

    def test_update_cumulative_payload_cap(self):
        def server(connection):
            rfb_greeting(connection)
            receive(connection, 10)
            connection.sendall(update(
                rectangle(0, 0, 2, 2, b"\0" * 16),
                rectangle(0, 0, 2, 2, b"\0" * 16),
            ))

        client = self.client(server)
        client.handshake()
        client.request(False)
        with mock.patch.object(backend, "MAX_WIRE", 40):
            with self.assertRaisesRegex(ValueError, "update payload"):
                client.update()

    def test_partial_read_disconnect(self):
        client = self.client(lambda connection: connection.sendall(b"RFB 003"))
        with self.assertRaisesRegex(ConnectionError, "disconnected"):
            client.handshake()

    def test_handshake_timeout_and_cancel(self):
        finished = threading.Event()
        client = self.client(lambda connection: finished.wait(1))
        try:
            with mock.patch.object(backend, "IO_TIMEOUT", 0.03):
                with self.assertRaisesRegex(TimeoutError, "timeout"):
                    client.handshake()
            client.wire.stop.set()
            with self.assertRaises(backend._Stopped):
                client.handshake()
        finally:
            finished.set()

    def test_partial_frame_timeout(self):
        finished = threading.Event()

        def server(connection):
            rfb_greeting(connection)
            receive(connection, 10)
            connection.sendall(update(rectangle(0, 0, 2, 2)) + b"\0")
            finished.wait(1)

        client = self.client(server)
        client.handshake()
        client.request(False)
        try:
            with mock.patch.object(backend, "IO_TIMEOUT", 0.03):
                with self.assertRaisesRegex(TimeoutError, "timeout"):
                    client.update()
        finally:
            finished.set()

    def test_security_reason_bound_and_unsupported_version(self):
        for packet, message in (
            (b"RFB 003.003\n", "protocol 3.8"),
            (b"RFB 003.008\n", "failure reason"),
        ):
            def server(connection):
                connection.sendall(packet)
                if packet == b"RFB 003.008\n":
                    receive(connection, 12)
                    connection.sendall(b"\0" + struct.pack(">I", backend.MAX_TEXT + 1))

            client = self.client(server)
            with self.assertRaisesRegex(ValueError, message):
                client.handshake()


class QMPTests(PeerTests):
    def test_fragmented_greeting_ack_and_asynchronous_events(self):
        commands = []

        def server(connection):
            fragmented(connection, b'{"QMP":{"version":{}}}\r\n')
            for _ in range(3):
                request = read_json(connection)
                commands.append(request)
                fragmented(connection, b'{"event":"STOP","data":{}}\r\n')
                reply(connection, request)

        client = backend._QMP(self.peer(server), threading.Event())
        client.handshake()
        client.command("stop")
        client.command("input-send-event", {"events": []})
        self.assertEqual([item["execute"] for item in commands],
                         ["qmp_capabilities", "stop", "input-send-event"])
        self.assertEqual([item["id"] for item in commands], [1, 2, 3])

    def test_bad_json_ids_result_and_disconnect(self):
        for packet, error, message in (
            (b"oops\n", ValueError, "malformed JSON"),
            (b"[]\n", ValueError, "must be an object"),
            (b'{"return":{},"id":99}\n', ValueError, "ID does not match"),
            (b'{"id":1}\n', ValueError, "missing command result"),
            (b'{"id":1,"error":{"desc":"not supported"}}\n',
             ValueError, "not supported"),
            (b"", ConnectionError, "disconnected"),
        ):
            def server(connection):
                read_json(connection)
                connection.sendall(packet)

            client = backend._QMP(self.peer(server), threading.Event())
            with self.assertRaisesRegex(error, message):
                client.command("cont")

    def test_payload_limit_and_flood(self):
        for packet, cap, message in (
            (b"x" * 257, 256, "message exceeds"),
            (b'{"event":"STOP"}\n' * 3, backend.MAX_QMP, "event count"),
        ):
            def server(connection):
                read_json(connection)
                connection.sendall(packet)

            client = backend._QMP(self.peer(server), threading.Event())
            with mock.patch.object(backend, "MAX_QMP", cap), \
                    mock.patch.object(backend, "MAX_MESSAGES", 2):
                with self.assertRaisesRegex(ValueError, message):
                    client.command("cont")

    def test_timeout_with_silent_peer(self):
        finished = threading.Event()
        client = backend._QMP(self.peer(lambda connection: finished.wait(1)),
                              threading.Event())
        try:
            with self.assertRaisesRegex(TimeoutError, "timeout"):
                client.command("cont", timeout=0.03)
        finally:
            finished.set()


class FakeProcess:
    def __init__(self, command, *, cwd, stdout, stderr, **kwargs):
        self.command = command
        self.root = Path(cwd)
        self.returncode = None
        self.pid = 99999999
        self.done = threading.Event()
        self.requests = []
        self.frame_requests = []
        self.listeners = []
        self.connections = []
        self.threads = []
        self.errors = []
        self.kwargs = kwargs
        self.quitting = threading.Event()
        self.pause_requested = threading.Event()
        self.pause_release = threading.Event()
        self.pause_release.set()
        invocation = json.loads((self.root / "invocation.json").read_text())
        initial = invocation["initial_nor_state"]
        seeds = invocation["input_sha256"]
        declaration = {
            "storage": "block-fua" if initial else "volatile-working-copy",
            "initial_state_sha256": initial["state_image_sha256"] if initial else None,
            "effective_main_sha256": (
                initial["effective_main_sha256"] if initial else seeds["flash"]
            ),
            "effective_security_sha256": (
                initial["effective_security_sha256"] if initial else seeds["security"]
            ),
            "seed_main_sha256": seeds["flash"],
            "seed_security_sha256": seeds["security"],
        }
        stderr.write(("EVO_NOR_STATE " + json.dumps(declaration) + "\n").encode())
        stderr.flush()
        self.listen("qmp.sock", self.qmp)
        self.listen("rfb.sock", self.rfb)

    def listen(self, name, handler):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.root / name))
        listener.listen(1)
        listener.settimeout(3)
        self.listeners.append(listener)

        def run():
            try:
                connection, _ = listener.accept()
                connection.settimeout(3)
                self.connections.append(connection)
                with connection:
                    handler(connection)
            except (OSError, EOFError):
                if not self.done.is_set():
                    self.errors.append(sys.exc_info()[1])
            except Exception as error:
                self.errors.append(error)

        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()

    def qmp(self, connection):
        fragmented(connection, b'{"QMP":{"version":{}}}\r\n')
        while not self.done.is_set():
            request = read_json(connection)
            self.requests.append(request)
            if request["execute"] == "stop":
                self.pause_requested.set()
                if not self.pause_release.wait(2):
                    raise TimeoutError("test did not release pause ACK")
            reply(connection, request)
            if request["execute"] == "quit":
                self.quitting.set()
                self.finish(0)
                return

    def rfb(self, connection):
        rfb_greeting(connection)
        while not self.done.is_set():
            receive(connection, 10)
            self.frame_requests.append(time.monotonic())
            try:
                connection.sendall(update(rectangle(0, 0, 2, 2, b"\x01\x02\x03\0" * 4)))
            except OSError:
                return

    def finish(self, code):
        self.returncode = code
        self.done.set()
        for connection in self.connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self.done.wait(timeout):
            raise subprocess.TimeoutExpired("fake-qemu", timeout)
        return self.returncode

    def close(self):
        self.finish(0)
        for listener in self.listeners:
            listener.close()
        for connection in self.connections:
            connection.close()
        for thread in self.threads:
            thread.join(3)
            if thread.is_alive():
                raise AssertionError("fake child worker leaked")


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd() / (".desktop-test-" + uuid.uuid4().hex[:10])
        self.root.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.root)
        self.binary = self.root / "qemu-system-arm"
        self.binary.write_bytes(b"fake executable")
        self.binary.chmod(0o700)
        self.flash = self.root / "flash.bin"
        with self.flash.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024)
        self.security = self.root / "security.bin"
        self.security.write_bytes(b"\xff" * 768)
        self.sfdp = self.root / "sfdp.bin"
        sfdp = bytearray(256)
        sfdp[:4] = b"SFDP"
        sfdp[11] = 1
        sfdp[12] = 16
        self.sfdp.write_bytes(sfdp)
        self.options = backend.SessionOptions(
            self.binary, self.flash, self.security, self.sfdp, self.root / "run",
        )


@unittest.skipUnless(sys.platform == "linux", "uses Linux watchdog and UNIX socket fixtures")
class SessionTests(FixtureTests):
    def setUp(self):
        super().setUp()
        self.children = []
        self.sessions = []
        self.observed = []
        self.addCleanup(self.close_sessions)
        self.popen = mock.patch.object(backend.subprocess, "Popen", self.child)
        self.popen.start()
        self.addCleanup(self.popen.stop)
        self.stopper = mock.patch.object(backend, "stop_process",
                                        lambda child: child.finish(-15)
                                        if child.poll() is None else None)
        self.stopper.start()
        self.addCleanup(self.stopper.stop)

    def child(self, *args, **kwargs):
        child = FakeProcess(*args, **kwargs)
        self.children.append(child)
        return child

    def session(self, options=None):
        session = backend.DesktopSession(options or self.options)
        self.sessions.append(session)
        return session

    def event(self, session, kind, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            event = session.events.get(timeout=max(0.001, end - time.monotonic()))
            self.observed.append(event)
            if event.kind == kind:
                return event.data
        self.fail(f"missing {kind} event")

    def close_sessions(self):
        for session in self.sessions:
            session.stop()
            if session._thread:
                session._thread.join(8)
                self.assertFalse(session._thread.is_alive(), "session worker leaked")
        for child in self.children:
            child.close()
            self.assertEqual(child.errors, [])

    def test_start_pause_atomic_keys_resume_and_graceful_stop(self):
        session = self.session()
        start = time.monotonic()
        session.start()
        self.assertLess(time.monotonic() - start, 0.1)
        self.assertEqual(self.event(session, "ready"), str(self.options.output))
        self.assertTrue(session.is_alive)
        with self.assertRaisesRegex(RuntimeError, "once"):
            session.start()
        session.send_keys([("shift", True), ("equal", True)])
        session.send_keys([("equal", False), ("shift", False)])
        session.set_paused(True)
        self.assertTrue(self.event(session, "paused"))
        with self.assertRaisesRegex(RuntimeError, "paused"):
            session.send_keys([("ret", True)])
        session.set_paused(False)
        self.assertFalse(self.event(session, "paused"))
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "stopped", result)
        self.assertFalse(session.is_alive)
        child = self.children[0]
        self.assertEqual([item["execute"] for item in child.requests], [
            "qmp_capabilities", "cont", "input-send-event", "input-send-event",
            "stop", "cont", "quit",
        ])
        batch = child.requests[2]["arguments"]["events"]
        self.assertEqual([item["data"]["key"]["data"] for item in batch],
                         ["shift", "equal"])
        self.assertTrue(all(item["data"]["down"] for item in batch))
        self.assertTrue(child.quitting.is_set())
        self.assertTrue(result["loaded_state_matches_initial"])
        self.assertTrue(result["source_inputs_unchanged"])
        self.assertTrue(result["binary_path_unchanged"])
        self.assertTrue(result["profiles_unchanged"])
        self.assertFalse(result["full_calculator_ui_acceptance"])
        self.assertFalse((self.options.output / "qmp.sock").exists())
        self.assertFalse((self.options.output / "rfb.sock").exists())
        self.assertEqual(json.loads((self.options.output / "result.json").read_text()),
                         result)
        for path in self.options.output.rglob("*"):
            if path.is_file():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600, path)
        self.assertEqual(self.options.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual({key: child.kwargs[key] for key in backend.process_group_options()},
                         backend.process_group_options())
        self.assertEqual(child.kwargs["umask"], 0o077)
        self.assertIn("exit-with-parent=on", child.command)
        self.assertIn("--supervise", child.command)
        self.assertIn("--kill-after=5", child.command)
        self.assertIn("unix:rfb.sock", child.command)
        self.assertIn("unix:qmp.sock,server=on,wait=off", child.command)
        machine = child.command[child.command.index("-machine") + 1]
        for flag in ("x-itm-disabled=on", "x-on-wake-cause-mask=1",
                     "x-on-wake-irq21=on", "x-power-wake-request=on",
                     "x-battery-profile="):
            self.assertIn(flag, machine)
        self.assertNotIn("-qtest", child.command)
        self.assertNotIn("-gdb", child.command)
        session.stop()
        self.assertFalse(any(event.kind == "stopped"
                             for event in list(session.events.queue)))

    def test_stop_during_command_waits_for_ack_before_quit(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        child = self.children[0]
        child.pause_release.clear()
        session.set_paused(True)
        self.assertTrue(child.pause_requested.wait(1))
        self.assertFalse(any(event.kind == "paused" for event in list(session.events.queue)))
        start = time.monotonic()
        session.stop()
        self.assertLess(time.monotonic() - start, 0.1)
        child.pause_release.set()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "stopped", result)
        self.assertEqual(child.requests[-1]["execute"], "quit")

    def test_frame_requests_are_rate_limited(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        for _ in range(4):
            self.event(session, "frame")
        session.stop()
        self.assertEqual(self.event(session, "stopped")["outcome"], "stopped")
        times = self.children[0].frame_requests
        self.assertGreaterEqual(len(times), 4)
        self.assertTrue(all(right - left >= 0.045
                            for left, right in zip(times, times[1:])))

    def test_short_session_reaches_deadline_and_quits(self):
        session = self.session(replace(self.options, seconds=1))
        session.start()
        self.event(session, "ready")
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "bounded-session-ended", result)
        self.assertFalse(session.is_alive)
        self.assertTrue(self.children[0].quitting.is_set())

    def test_handshake_failure_cleans_up_child_and_emits_single_stopped(self):
        with mock.patch.object(backend._RFB, "handshake",
                               side_effect=ValueError("RFB: invalid size")):
            session = self.session()
            session.start()
            result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertTrue(any("invalid size" in message for message in result["errors"]))
        self.assertTrue(self.children[0].quitting.is_set())
        self.assertNotIn("cont", [item["execute"] for item in self.children[0].requests])
        self.assertFalse(any(event.kind == "stopped" for event in session.events.queue))

    def test_quit_timeout_still_stops_owned_group_but_is_not_success(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        original = backend._QMP.command

        def command(qmp, name, *args, **kwargs):
            if name == "quit":
                raise TimeoutError("quit ACK timed out")
            return original(qmp, name, *args, **kwargs)

        with mock.patch.object(backend._QMP, "command", command):
            session.stop()
            result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertTrue(any("quit ACK timed out" in error for error in result["errors"]))
        self.assertIsNotNone(self.children[0].poll())

    def test_stop_before_start_and_invalid_input_states(self):
        session = self.session()
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            session.send_keys([("ret", True)])
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            session.set_paused(True)
        for invalid in ([], [("ret", 1)], [("not-a-qcode", True)],
                        [["ret", True]], [("ret", True)] * 65, "ret"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    session.send_keys(invalid)
        with self.assertRaises(ValueError):
            session.set_paused(1)
        session.stop()
        self.assertEqual(self.event(session, "stopped")["outcome"], "stopped")
        session.stop()
        with self.assertRaises(RuntimeError):
            session.start()
        self.assertEqual(len(self.children), 0)

    def test_bounded_command_queue_and_copy_of_atomic_input(self):
        session = self.session()
        with session._lock:
            session._state = "ready"
        batch = [("ret", True)]
        session.send_keys(batch)
        batch.append(("ret", False))
        self.assertEqual(session._commands.queue[0], ("keys", [("ret", True)]))
        for _ in range(backend.MAX_COMMANDS - 1):
            session.send_keys([("ret", False)])
        with self.assertRaisesRegex(RuntimeError, "queue is full"):
            session.send_keys([("ret", False)])
        with session._lock:
            session._state = "new"

    def test_startup_validation_failure_and_missing_runtime_error_tail(self):
        bad = self.session(replace(self.options, qemu=self.root / "missing"))
        bad.start()
        self.assertIn("Session log:", self.event(bad, "error"))
        self.assertEqual(self.event(bad, "stopped")["outcome"], "error")
        self.assertFalse(self.options.output.exists())
        with mock.patch.object(backend.subprocess, "Popen",
                               side_effect=OSError("missing runtime/keymaps")):
            session = self.session()
            session.start()
            message = self.event(session, "error")
            self.assertIn("missing runtime/keymaps", message)
            self.assertEqual(self.event(session, "stopped")["outcome"], "error")
        self.assertTrue((self.options.output / "result.json").exists())

    def test_existing_output_is_never_modified(self):
        self.options.output.mkdir()
        marker = self.options.output / "result.json"
        marker.write_text("preserve")
        session = self.session()
        session.start()
        self.assertEqual(self.event(session, "stopped")["outcome"], "error")
        self.assertEqual(marker.read_text(), "preserve")
        self.assertEqual(list(self.options.output.iterdir()), [marker])

    def test_invalid_seconds_and_create_without_explicit_path(self):
        for options in (replace(self.options, seconds=0),
                        replace(self.options, seconds=3601),
                        replace(self.options, seconds=True),
                        replace(self.options, create_nor_state=True)):
            session = self.session(options)
            session.start()
            self.assertEqual(self.event(session, "stopped")["outcome"], "error")
        self.assertEqual(self.children, [])

    def test_private_persistent_creation_binding_and_final_state(self):
        state = self.root / "nor.raw"
        session = self.session(replace(
            self.options, nor_state=state, create_nor_state=True,
        ))
        session.start()
        self.event(session, "ready")
        initial = state_info(state)
        self.assertEqual(state.stat().st_mode & 0o777, 0o600)
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "stopped", result)
        self.assertEqual(result["initial_nor_state"], initial)
        self.assertEqual(result["final_nor_state"], initial)
        self.assertTrue(result["loaded_state_matches_initial"])
        second = self.session(replace(
            self.options, output=self.root / "second",
            nor_state=state, create_nor_state=True,
        ))
        second.start()
        self.event(second, "ready")
        second.stop()
        self.assertEqual(self.event(second, "stopped")["outcome"], "stopped")
        self.assertEqual(state_info(state), initial)

    def test_corrupt_state_never_falls_back_or_starts_child(self):
        state = self.root / "bad.raw"
        state.write_bytes(b"bad state")
        session = self.session(replace(
            self.options, nor_state=state, create_nor_state=True,
        ))
        session.start()
        message = self.event(session, "error")
        self.assertIn(f"NOR state: {state}", message)
        self.assertIn(f"Session log: {self.options.output / 'stderr.log'}", message)
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(state.read_bytes(), b"bad state")
        self.assertEqual(self.children, [])

    def test_existing_state_rejects_wrong_seed_binding(self):
        state = self.root / "nor.raw"
        first = self.session(replace(
            self.options, nor_state=state, create_nor_state=True,
        ))
        first.start()
        self.event(first, "ready")
        first.stop()
        self.assertEqual(self.event(first, "stopped")["outcome"], "stopped")
        before = backend.digest(state)
        self.security.write_bytes(b"\0" * 768)
        second = self.session(replace(
            self.options, output=self.root / "second",
            nor_state=state, create_nor_state=True,
        ))
        second.start()
        self.assertIn(f"NOR state: {state}", self.event(second, "error"))
        result = self.event(second, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertTrue(any("binding mismatch" in error for error in result["errors"]))
        self.assertEqual(backend.digest(state), before)
        self.assertEqual(len(self.children), 1)

    def test_final_state_corruption_is_not_reported_as_success(self):
        state = self.root / "nor.raw"
        session = self.session(replace(
            self.options, nor_state=state, create_nor_state=True,
        ))
        session.start()
        self.event(session, "ready")
        with state.open("r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            stream.write(b"x")
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertTrue(any("Malformed NOR state" in error for error in result["errors"]))

    def test_end_mutation_and_bad_loaded_evidence_fail_closed(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        self.security.write_bytes(b"\0" * 768)
        with (self.options.output / "stderr.log").open("ab") as stream:
            stream.write(b'EVO_NOR_STATE {"invalid":true}\n')
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertTrue(any("NOR state declarations" in error
                            for error in result["errors"]))

    def test_immutable_input_binary_and_profile_mutations_are_all_reported(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        self.security.write_bytes(b"\0" * 768)
        self.binary.write_bytes(b"changed binary")
        (self.options.output / "profiles" / "gpio.json").write_text("{}")
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        for key in ("source_inputs_unchanged", "binary_path_unchanged",
                    "profiles_unchanged"):
            self.assertFalse(result[key], key)

    def test_loaded_effective_state_mismatch_is_error(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        log = self.options.output / "stderr.log"
        declaration = json.loads(log.read_text().split(" ", 1)[1])
        declaration["effective_main_sha256"] = "0" * 64
        log.write_text("EVO_NOR_STATE " + json.dumps(declaration) + "\n")
        session.stop()
        result = self.event(session, "stopped")
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["loaded_state_matches_initial"])

    def test_adjacent_keymaps_select_only_known_runtime_directory(self):
        assets = self.binary.parent / "qemu-bundle" / "usr" / "local" / "share" / "qemu"
        (assets / "keymaps").mkdir(parents=True)
        (assets / "keymaps" / "en-us").write_text("test keymap")
        session = self.session()
        session.start()
        self.event(session, "ready")
        session.stop()
        self.assertEqual(self.event(session, "stopped")["outcome"], "stopped")
        command = self.children[0].command
        self.assertEqual(command[command.index("-L") + 1], str(assets))

    def test_unexpected_nonzero_exit_reports_only_bounded_stderr_tail(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        with (self.options.output / "stderr.log").open("ab") as stream:
            stream.write(b"private-prefix\n" + b"x" * (backend.LOG_TAIL + 100))
            stream.write(b"\nkeymaps/en-us unavailable\n")
        self.children[0].finish(1)
        message = self.event(session, "error")
        self.assertIn("keymaps/en-us unavailable", message)
        self.assertNotIn("private-prefix", message)
        self.assertLess(len(message), backend.LOG_TAIL + 1000)
        self.assertEqual(self.event(session, "stopped")["outcome"], "error")

    def test_rfb_disconnect_is_not_a_success_fallback(self):
        session = self.session()
        session.start()
        self.event(session, "ready")
        child = self.children[0]
        # Both clients are connected before ready; the second is the RFB peer.
        child.connections[1].shutdown(socket.SHUT_RDWR)
        self.assertEqual(self.event(session, "stopped")["outcome"], "error")
        child.errors.clear()


class MailboxTests(unittest.TestCase):
    def test_only_latest_frame_without_losing_status_or_errors(self):
        events = backend._EventQueue()
        events.put(backend.Event("status", "first"))
        for value in range(1000):
            events.frame(backend.Frame(1, 1, bytes([value % 256]) * 3))
            if value == 5:
                events.put(backend.Event("error", "keep"))
        events.put(backend.Event("stopped", {}))
        self.assertEqual(events.qsize(), 4)
        items = [events.get_nowait() for _ in range(4)]
        self.assertEqual([event.kind for event in items],
                         ["status", "frame", "error", "stopped"])
        self.assertEqual(items[1].data.rgb, bytes([999 % 256]) * 3)
        for _ in items:
            events.task_done()
        self.assertEqual(events.unfinished_tasks, 0)

    def test_asset_lookup_is_adjacent_and_otherwise_uses_qemu_defaults(self):
        self.assertEqual(backend.run_virtual.qemu_assets(Path("/nonexistent/desktop/qemu")), [])


@unittest.skipUnless(sys.platform == "linux", "requires Linux process groups and prctl")
class SupervisorTests(unittest.TestCase):
    def test_dead_parent_before_registration_never_launches_child(self):
        command = [sys.executable, "-E", "-s", "-S", backend.__file__,
                   "--supervise", "0", sys.executable, "-c", "raise SystemExit(99)"]
        result = subprocess.run(command, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 125, result.stderr)

    def test_parent_death_during_registration_prevents_launch(self):
        with mock.patch.object(backend.signal, "signal"), \
                mock.patch("ctypes.CDLL") as library, \
                mock.patch.object(backend.os, "getppid", side_effect=[1234, 1]), \
                mock.patch.object(backend.subprocess, "Popen") as launch:
            library.return_value.prctl.return_value = 0
            self.assertEqual(backend._supervise(1234, ["unused"]), 125)
            launch.assert_not_called()

    def test_parent_death_during_spawn_kills_only_owned_group(self):
        with mock.patch.object(backend.signal, "signal"), \
                mock.patch("ctypes.CDLL") as library, \
                mock.patch.object(backend.os, "getppid", side_effect=[1234, 1234, 1]), \
                mock.patch.object(backend.subprocess, "Popen") as launch, \
                mock.patch.object(backend.os, "killpg") as kill:
            library.return_value.prctl.return_value = 0
            child = launch.return_value
            child.pid = 5432
            child.poll.return_value = None
            self.assertEqual(backend._supervise(1234, ["unused"]), 125)
            self.assertEqual(
                {key: launch.call_args.kwargs[key]
                 for key in backend.process_group_options()},
                backend.process_group_options())
            kill.assert_called_once_with(5432, signal.SIGKILL)
            child.wait.assert_called_once_with(timeout=2)

    def test_parent_death_registration_failure_never_launches_child(self):
        with mock.patch.object(backend.signal, "signal"), \
                mock.patch("ctypes.CDLL") as library, \
                mock.patch("ctypes.get_errno", return_value=1), \
                mock.patch.object(backend.os, "getppid", return_value=1234), \
                mock.patch.object(backend.subprocess, "Popen") as launch:
            library.return_value.prctl.return_value = -1
            with self.assertRaises(PermissionError):
                backend._supervise(1234, ["unused"])
            launch.assert_not_called()

    def test_independent_hard_deadline_survives_supervision(self):
        command = [
            sys.executable, "-E", "-s", "-S", backend.__file__,
            "--supervise", str(os.getpid()),
            *backend.bounded_command(
                [sys.executable, "-c", "import time; time.sleep(60)"], 1),
        ]
        start = time.monotonic()
        result = subprocess.run(command, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertLess(time.monotonic() - start, 5)


@unittest.skipUnless(sys.platform == "win32", "requires Windows Job Objects")
class WindowsSupervisorTests(unittest.TestCase):
    def test_state_is_exclusive_until_owner_closes(self):
        import desktop_windows
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "flash.img"
            lock = desktop_windows.lock_state(state)
            try:
                with self.assertRaisesRegex(ValueError, "already in use"):
                    desktop_windows.lock_state(state)
            finally:
                lock.Close()
            desktop_windows.lock_state(state).Close()
            self.assertEqual(os.listdir(directory), [])

    def launch(self, seconds):
        import desktop_windows

        command = [sys.executable, "-E", "-s", "-S", desktop_windows.__file__,
                   str(seconds), sys.executable, "-c",
                   "import os, time; print(os.getpid(), flush=True); time.sleep(60)"]
        process, job = desktop_windows.launch(command, stdout=subprocess.PIPE)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait, timeout=5)
        self.addCleanup(job.Close)
        return process, job

    def test_independent_deadline(self):
        process, _ = self.launch(1)
        self.assertEqual(process.wait(timeout=5), 124)

    def test_closing_job_terminates_watchdog_and_child(self):
        import win32api
        import win32con
        import win32event

        process, job = self.launch(60)
        pid = int(process.stdout.readline())
        child = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
        self.addCleanup(child.Close)
        job.Close()
        process.wait(timeout=5)
        self.assertEqual(win32event.WaitForSingleObject(child, 5000), win32event.WAIT_OBJECT_0)


@unittest.skipUnless(NATIVE, "pass --qemu for a firmware-free desktop smoke test")
class SyntheticSessionTests(FixtureTests):
    def test_display_input_pause_and_state_reopen(self):
        from test_machine import flash_image

        flash_image(self.flash)
        state = self.root / "working flash.img"
        for index in range(2):
            options = replace(self.options, qemu=NATIVE.qemu, seconds=30,
                              output=self.root / f"run {index}", nor_state=state,
                              create_nor_state=index == 0)
            session = backend.DesktopSession(options)

            def wait(kind):
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    event = session.events.get(timeout=max(0.01, deadline - time.monotonic()))
                    if event.kind == "error":
                        self.fail(event.data)
                    if event.kind == kind:
                        return event.data
                self.fail(f"missing {kind}")

            session.start()
            try:
                wait("ready")
                frame = wait("frame")
                self.assertEqual(len(frame.rgb), 3 * frame.width * frame.height)
                session.send_keys([("ret", True), ("ret", False)])
                session.set_paused(True)
                self.assertTrue(wait("paused"))
                session.set_paused(False)
                self.assertFalse(wait("paused"))
                session.stop()
                result = wait("stopped")
                self.assertEqual(result["outcome"], "stopped", result)
                self.assertTrue(result["loaded_state_matches_initial"])
                self.assertEqual(result["final_nor_state"], result["initial_nor_state"])
            finally:
                session.stop()
                session._thread.join(15)
                self.assertFalse(session.is_alive)


@unittest.skipUnless(NATIVE, "pass --qemu and captured inputs for native smoke")
class NativeSessionTests(FixtureTests):
    def test_native_duration_bound(self):
        options = replace(
            self.options, qemu=NATIVE.qemu, flash=NATIVE.flash,
            security=NATIVE.security, sfdp=NATIVE.sfdp, seconds=2,
        )
        session = backend.DesktopSession(options)
        try:
            session.start()
            end = time.monotonic() + 15
            while time.monotonic() < end:
                event = session.events.get(timeout=max(0.001, end - time.monotonic()))
                if event.kind == "stopped":
                    self.assertEqual(event.data["outcome"], "bounded-session-ended",
                                     event.data)
                    self.assertTrue(event.data["loaded_state_matches_initial"])
                    break
            else:
                self.fail("native duration bound did not terminate session")
        finally:
            session.stop()
            session._thread.join(15)
            self.assertFalse(session.is_alive)

    @unittest.skipUnless(sys.platform == "linux", "uses /proc and POSIX signals")
    def test_native_sigkill_parent_releases_nor_with_hour_budget(self):
        self.abrupt_parent(signal.SIGKILL)

    @unittest.skipUnless(sys.platform == "linux", "uses /proc and POSIX signals")
    def test_native_sigterm_parent_releases_nor_with_hour_budget(self):
        self.abrupt_parent(signal.SIGTERM)

    def abrupt_parent(self, signum):
        source = """
import json, sys
from pathlib import Path
from desktop_backend import DesktopSession, SessionOptions
from test_desktop_backend import descendants
session = DesktopSession(SessionOptions(
    *map(Path, sys.argv[1:6]), nor_state=Path(sys.argv[6]),
    create_nor_state=True, seconds=3600))
session.start()
while True:
    event = session.events.get(timeout=15)
    if event.kind == "error":
        print(json.dumps({"error": event.data}), flush=True)
        raise SystemExit(1)
    if event.kind == "ready":
        print(json.dumps({"processes": descendants(session._process.pid)}),
              flush=True)
        while True:
            session.events.get(timeout=4000)
"""
        state = self.root / "abrupt.raw"
        parent = subprocess.Popen(
            [sys.executable, "-c", source,
             str(NATIVE.qemu), str(NATIVE.flash), str(NATIVE.security),
             str(NATIVE.sfdp), str(self.root / "abrupt"), str(state)],
            cwd=PYTHON_DIR,
            env=os.environ | {"PYTHONPATH": f"{PYTHON_DIR}{os.pathsep}{TESTS_DIR}"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, **backend.process_group_options(),
        )
        records = []
        reopened = None
        try:
            self.assertTrue(select.select([parent.stdout], [], [], 15)[0],
                            "native parent did not become ready")
            ready = json.loads(parent.stdout.readline())
            self.assertNotIn("error", ready, ready)
            records = ready["processes"]
            self.assertGreaterEqual(len(records), 3, "must track supervisor, timeout and QEMU")
            started = time.monotonic()
            parent.send_signal(signum)
            parent.wait(timeout=3)
            deadline = started + 5
            while any(same_live_process(record) for record in records):
                if time.monotonic() >= deadline:
                    self.fail("owned QEMU descendants survived GUI death for five seconds")
                time.sleep(0.02)
            descendants_gone = time.monotonic() - started
            reopened = backend.DesktopSession(replace(
                self.options, qemu=NATIVE.qemu, flash=NATIVE.flash,
                security=NATIVE.security, sfdp=NATIVE.sfdp, seconds=60,
                output=self.root / "reopened", nor_state=state,
            ))
            reopened.start()
            while time.monotonic() < deadline:
                event = reopened.events.get(timeout=max(0.001, deadline - time.monotonic()))
                self.assertNotEqual(event.kind, "error", event.data)
                if event.kind == "ready":
                    self.assertLess(time.monotonic() - started, 5)
                    print(json.dumps({
                        "test": "native-parent-death",
                        "signal": signal.Signals(signum).name,
                        "configured_seconds": 3600,
                        "descendants_gone_seconds": round(descendants_gone, 3),
                        "nor_reopened_seconds": round(time.monotonic() - started, 3),
                    }), flush=True)
                    break
            else:
                self.fail("native NOR writer did not reopen within five seconds")
            reopened.stop()
            while True:
                event = reopened.events.get(timeout=10)
                if event.kind == "stopped":
                    self.assertEqual(event.data["outcome"], "stopped", event.data)
                    self.assertTrue(event.data["loaded_state_matches_initial"])
                    break
        finally:
            if parent.poll() is None:
                parent.kill()
            parent.wait(timeout=5)
            parent.stdout.close()
            parent.stderr.close()
            if reopened is not None:
                reopened.stop()
                reopened._thread.join(10)
            for record in records:
                try:
                    descriptor = os.pidfd_open(record["pid"])
                except ProcessLookupError:
                    continue
                try:
                    if same_live_process(record):
                        signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    os.close(descriptor)

    def test_native_private_display_input_pause_and_persistent_evidence(self):
        options = replace(
            self.options, qemu=NATIVE.qemu, flash=NATIVE.flash,
            security=NATIVE.security, sfdp=NATIVE.sfdp, seconds=60,
            nor_state=self.root / "native-nor.raw", create_nor_state=True,
        )
        session = backend.DesktopSession(options)
        self.addCleanup(session.stop)
        frames = []

        def wait(kind, timeout=25):
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                event = session.events.get(timeout=max(0.001, end - time.monotonic()))
                if event.kind == "error":
                    self.fail(event.data)
                if event.kind == "frame":
                    frames.append(event.data)
                if event.kind == kind:
                    return event.data
            self.fail(f"native session missing {kind}")

        try:
            session.start()
            wait("ready")
            end = time.monotonic() + 25
            initial = None
            last_change = time.monotonic()
            while time.monotonic() < end:
                try:
                    event = session.events.get(timeout=0.1)
                except queue.Empty:
                    event = None
                if event is not None and event.kind == "error":
                    self.fail(event.data)
                if event is not None and event.kind == "frame":
                    frame = event.data
                    frames.append(frame)
                    if ((frame.width, frame.height) in ((320, 240), (240, 320))
                            and len(set(frame.rgb)) > 2):
                        current = hashlib.sha256(frame.rgb).hexdigest()
                        if current != initial:
                            initial = current
                            last_change = time.monotonic()
                if initial is not None and time.monotonic() - last_change >= 0.5:
                    break
            else:
                self.fail("native firmware did not settle on a nonblank frame")
            session.send_keys([("ret", True)])
            time.sleep(0.1)
            session.send_keys([("ret", False)])
            end = time.monotonic() + 15
            while time.monotonic() < end:
                frame = wait("frame")
                if hashlib.sha256(frame.rgb).hexdigest() != initial:
                    break
            else:
                self.fail("native key input did not change QEMU framebuffer")
            session.set_paused(True)
            self.assertTrue(wait("paused"))
            session.set_paused(False)
            self.assertFalse(wait("paused"))
            session.stop()
            result = wait("stopped")
            self.assertEqual(result["outcome"], "stopped", result)
            self.assertTrue(result["loaded_state_matches_initial"])
            self.assertTrue(result["source_inputs_unchanged"])
            self.assertTrue(result["binary_path_unchanged"])
            self.assertIsNotNone(result["final_nor_state"])
            self.assertGreater(len(frames), 1)
        finally:
            session.stop()
            session._thread.join(15)
            self.assertFalse(session.is_alive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--flash", type=Path)
    parser.add_argument("--security", type=Path)
    parser.add_argument("--sfdp", type=Path)
    args, remaining = parser.parse_known_args()
    if args.qemu:
        args.qemu = args.qemu.resolve(strict=True)
        NATIVE = args
        SyntheticSessionTests.__unittest_skip__ = False
    if any((args.flash, args.security, args.sfdp)):
        if not all((args.qemu, args.flash, args.security, args.sfdp)):
            parser.error("native smoke requires --qemu --flash --security --sfdp")
        for name in ("flash", "security", "sfdp"):
            setattr(args, name, getattr(args, name).resolve(strict=True))
        NativeSessionTests.__unittest_skip__ = False
    unittest.main(argv=[sys.argv[0], *remaining])
