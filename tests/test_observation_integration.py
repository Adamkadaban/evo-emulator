# SPDX-License-Identifier: GPL-2.0-or-later
"""Observer transport/consumer regressions."""

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from _paths import PYTHON_DIR
import desktop_backend
import guest_observation as observation
import test_machine as board
import test_virtual_runner


class TransportTests(unittest.TestCase):
    @contextmanager
    def peer(self, respond):
        client, server = socket.socketpair()
        errors = []

        def serve():
            try:
                server.settimeout(2)
                request = json.loads(server.recv(65536))
                respond(server, request)
            except (OSError, ValueError) as error:
                errors.append(error)
            finally:
                server.close()

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield client
        finally:
            client.close()
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])

    def test_qmp_events_are_forwarded_once_and_reply_ids_checked(self):
        def respond(peer, request):
            peer.sendall(b'{"event":"RESET","data":{"guest":true,"reason":"guest-reset"}}\n'
                         + json.dumps({"return": {}, "id": request["id"]}).encode() + b"\n")
        observer = observation.GuestObserver()
        with self.peer(respond) as socket_:
            client = observation.ObservedQMP(socket_, observer.observe_qmp)
            self.assertEqual(client.command("query-status"), {})
        self.assertEqual(observer.report()["counts"]["qmp_reset"], 1)

    def test_desktop_qmp_forwards_without_duplicating_events(self):
        def respond(peer, request):
            peer.sendall(b'{"event":"RESET","data":{"guest":false}}\n'
                         + json.dumps({"return": {}, "id": request["id"]}).encode() + b"\n")
        observer = observation.GuestObserver()
        with self.peer(respond) as socket_:
            client = desktop_backend._QMP(socket_, threading.Event(), observer)
            client.command("query-status")
        self.assertEqual(observer.report()["counts"]["qmp_reset"], 1)
        self.assertNotIn("guest_resets", observer.report()["counts"])

    def test_qmp_event_flood_and_long_lines_are_bounded(self):
        for data, message in ((b'{"event":"RESET"}\n' * 4, "event count"),
                              (b"x" * 257, "byte cap")):
            with self.subTest(message=message):
                with self.peer(lambda peer, request: peer.sendall(data)) as socket_:
                    client = observation.ObservedQMP(socket_, lambda event: None)
                    with mock.patch.object(observation, "QMP_MESSAGES", 3), \
                            mock.patch.object(observation, "QMP_BYTES", 256):
                        with self.assertRaisesRegex(ValueError, message):
                            client.command("query-status")

    def test_qmp_silent_peer_uses_whole_command_deadline(self):
        with self.peer(lambda peer, request: time.sleep(0.1)) as socket_:
            client = observation.ObservedQMP(socket_, lambda event: None)
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                client.command("query-status", timeout=0.02)
            self.assertLess(time.monotonic() - started, 0.2)

    def test_legacy_no_id_mode_remains_bounded(self):
        def respond(peer, request):
            self.assertNotIn("id", request)
            peer.sendall(b'{"return":{"status":"running"}}\n')
        with self.peer(respond) as socket_:
            client = observation.ObservedQMP(socket_, lambda event: None, use_ids=False)
            self.assertEqual(client.command("query-status"), {"status": "running"})

    def test_capture_keeps_draining_after_cap_without_blocking_child(self):
        observer = observation.GuestObserver(observation.Limits(log_bytes=128))
        sink = io.BytesIO()
        process = subprocess.Popen(
            [sys.executable, "-c", "import os; os.write(2, b'x' * 1048576)"],
            stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
        capture = observation.StderrCapture(observer, process.stderr, sink)
        try:
            self.assertEqual(process.wait(timeout=3), 0)
            capture.finish()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=3)
        self.assertEqual(len(sink.getvalue()), 128)
        self.assertEqual(observer.report()["logs"]["stderr"]["bytes_seen"], 1048576)
        self.assertTrue(observer.report()["capture_incomplete"])

    def test_capture_sink_error_is_reported_and_drain_still_finishes(self):
        class BadSink:
            def write(self, _):
                raise OSError("disk failure")

            def flush(self):
                pass
        observer = observation.GuestObserver()
        stream = io.BytesIO(b"data\n" * 10000)
        capture = observation.StderrCapture(observer, stream, BadSink())
        with self.assertRaisesRegex(OSError, "disk failure"):
            capture.finish()
        self.assertFalse(capture.thread.is_alive())
        self.assertTrue(observer.report()["capture_incomplete"])
        self.assertEqual(observer.report()["classification"], "capture_error")

    def test_capture_accepts_an_unbuffered_binary_reader(self):
        class RawReader:
            def __init__(self):
                self.source = io.BytesIO(b"ordinary diagnostic\n")

            def read(self, size):
                return self.source.read(size)

            def close(self):
                self.source.close()
        observer = observation.GuestObserver()
        sink = io.BytesIO()
        capture = observation.StderrCapture(observer, RawReader(), sink)
        capture.finish()
        self.assertEqual(sink.getvalue(), b"ordinary diagnostic\n")
        self.assertTrue(observer.report()["logs"]["stderr"]["finished"])

    def test_missing_sample_is_explicit_and_does_not_issue_stop(self):
        commands = []
        observer = observation.GuestObserver()

        def command(name, arguments=None):
            commands.append(name)
            if name == "human-monitor-command":
                raise ConnectionError("gone")
        state = observation.sample_registers(command, observer, "before-input")
        self.assertEqual(commands, ["query-status", "human-monitor-command"])
        self.assertIsNone(state["pc"])
        self.assertIn("before-input", state["pc_unavailable_reason"])

    def test_loader_errors_are_not_firmware_rejection_or_crash_leads(self):
        for reason in observation.HOST_LOADER_REASONS:
            observer = observation.GuestObserver()
            observer.feed_log(f"renamed-emulator: {reason}\n".encode())
            report = observer.report(returncode=1)
            self.assertEqual(report["classification"], "host_loader_rejection")
            self.assertFalse(observation.crash_lead(report))

    def test_trace_flood_does_not_evict_input_boundary_samples(self):
        observer = observation.GuestObserver(observation.Limits(records=2))
        observer.observe_registers(
            "CPU#0\nR15=00000200\nXPSR=01000000 ---- T S priv-thread\n",
            phase="before-input")
        observer.feed_log(b"...taking pending secure exception 15\n" * 10)
        self.assertNotIn("register_sample", [item["kind"] for item in observer.report()["records"]])
        self.assertEqual(observer.report()["register_samples"][0]["phase"], "before-input")

    def test_no_reboot_shutdown_preserves_guest_reset_request_without_claiming_reset(self):
        observer = observation.GuestObserver()
        observer.observe_qmp({"event": "SHUTDOWN", "data": {
            "guest": True, "reason": "guest-reset"}})
        report = observer.report(returncode=0)
        self.assertEqual(report["classification"], "guest_reset_requested")
        self.assertNotIn("reset_observed", report["labels"])
        self.assertEqual(report["records"][0]["reason"], "guest-reset")


@unittest.skipUnless(os.environ.get("EVO_OBSERVATION_QEMU"), "Set isolated QEMU path")
class NativeObservationTests(unittest.TestCase):
    command = test_virtual_runner.VirtualRunnerTests.command

    def setUp(self):
        self.previous_binary = board.BINARY
        board.BINARY = Path(os.environ["EVO_OBSERVATION_QEMU"])
        test_virtual_runner.VirtualRunnerTests.setUp(self)

    def tearDown(self):
        try:
            test_virtual_runner.VirtualRunnerTests.tearDown(self)
        finally:
            board.BINARY = self.previous_binary

    def test_observation_default_off_preserves_plain_diagnostics(self):
        with board.Machine(self.flash, process_timeout=5) as machine:
            self.assertIsNone(machine.observer)
            self.assertIsNone(machine.observation_report())
            self.assertEqual(machine.command("query-status")["status"], "prelaunch")
            self.assertNotIn("Taking exception", machine.stderr())

    def test_machine_samples_and_retains_report_after_temp_cleanup(self):
        output = self.root / "observation"
        output.mkdir()
        with board.Machine(self.flash, observation=True, observation_dir=output) as machine:
            state = machine.observe_boundary("before-input")
            self.assertEqual(state["pc"], 0x200)
            self.assertEqual(state["security"], "secure")
            baseline = machine.observer.checkpoint()
            machine.command("system_reset")
            machine.observe_boundary("after-input")
        report = machine.observation_report(baseline=baseline)
        self.assertEqual(report["counts"]["qmp_reset"], 1)
        self.assertFalse(report["process"]["host_crash_evidence"])
        self.assertIsNone(report["process"]["returncode"])
        self.assertTrue((output / "stderr.log").is_file())

    def test_machine_real_unsupported_is_not_a_crash(self):
        board.flash_image(self.flash)
        self.before[self.flash] = test_virtual_runner.runner.digest(self.flash)
        with board.Machine(self.flash, observation=True) as machine:
            machine.observe_boundary("before-input")
            self.assertEqual(machine.run_until_exit(), 1)
        report = machine.observation_report()
        self.assertEqual(report["classification"], "unsupported_peripheral")
        self.assertEqual(report["guest_state"]["pc"], 0x208)
        self.assertIsNone(report["guest_state"]["security"])
        self.assertFalse(observation.crash_lead(report))

    def test_machine_real_lockup_is_not_host_abort(self):
        with self.flash.open("r+b") as stream:
            stream.seek(0x200)
            stream.write(struct.pack("<H", 0xDE00))
        self.before[self.flash] = test_virtual_runner.runner.digest(self.flash)
        with board.Machine(self.flash, observation=True) as machine:
            self.assertNotEqual(machine.run_until_exit(), 0)
        report = machine.observation_report()
        self.assertEqual(report["classification"], "guest_arm_lockup")
        self.assertFalse(report["process"]["host_crash_evidence"])
        self.assertTrue(observation.crash_lead(report))

    def test_virtual_runner_observation_is_opt_in_and_nested(self):
        output = self.root / "observed-runner"
        result = subprocess.run(self.command(
            output, "--headless", "--seconds", "1", "--observe-guest"),
            capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 124, result.stderr)
        report = json.loads((output / "result.json").read_text())["guest_observation"]
        self.assertIn("deadline", report["labels"])
        self.assertEqual(report["guest_state"]["security"], "secure")
        self.assertEqual(report["guest_state"]["pc"], 0x200)
        self.assertFalse(report["migration_allowed"])

    def test_observe_boot_uses_bounded_trace_and_preserves_model_stop(self):
        board.flash_image(self.flash)
        self.before[self.flash] = test_virtual_runner.runner.digest(self.flash)
        output = self.root / "observed-boot"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash), "--output", str(output),
            "--seconds", "1", "--observe-guest"],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue((output / "result.json").exists(), result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["outcome"], "unsupported_hardware")
        self.assertEqual(report["guest_observation"]["classification"], "unsupported_peripheral")
        self.assertFalse((output / "trace.log").exists())

    def test_desktop_observation_samples_native_key_boundaries(self):
        options = desktop_backend.SessionOptions(
            qemu=board.BINARY, flash=self.flash, security=self.security,
            sfdp=self.sfdp, output=self.root / "observed-desktop",
            seconds=3, observe_guest=True)
        session = desktop_backend.DesktopSession(options)
        session.start()
        result = None
        try:
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                event = session.events.get(timeout=5)
                if event.kind == "ready":
                    session.send_keys([("ret", True), ("ret", False)])
                if event.kind == "stopped":
                    result = event.data
                    break
        finally:
            if session.is_alive:
                session.stop()
                session._thread.join(timeout=10)
        self.assertIsNotNone(result)
        self.assertEqual(result["errors"], [], result)
        observed = result["guest_observation"]
        phases = [record.get("phase") for record in observed["register_samples"]]
        self.assertIn("before-input", phases)
        self.assertIn("after-input", phases)
        self.assertIn("deadline", observed["labels"])
        self.assertFalse(observed["process"]["host_crash_evidence"])


if __name__ == "__main__":
    unittest.main()
