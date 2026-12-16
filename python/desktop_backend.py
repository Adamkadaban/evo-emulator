# SPDX-License-Identifier: GPL-2.0-or-later
"""Private, bounded desktop QEMU sessions; no GUI imports or guest-memory access."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

from nor_state import (
    block_arguments, create_state, digest, loaded_state, seed_data, state_info,
)
from process_utils import bounded_command, process_group_options, stop_process
from guest_observation import GuestObserver, StderrCapture, diagnostic_prefix, sample_registers
from paths import PROFILES_DIR, create_private_file
import run_virtual

if sys.platform == "win32":
    import desktop_windows


IO_TIMEOUT = 5.0
START_TIMEOUT = 15.0
MAX_DIMENSION = 1024
MAX_WIRE = 16 * 1024 * 1024
MAX_TEXT = 64 * 1024
MAX_QMP = 256 * 1024
MAX_RECTANGLES = 4096
MAX_MESSAGES = 1024
MAX_KEY_BATCH = 64
MAX_COMMANDS = 128
FRAME_INTERVAL = 0.05
LOG_TAIL = 8192
MAX_EVIDENCE_LOG = 8 * 1024 * 1024
Q_CODES = frozenset(
    list("abcdefghijklmnopqrstuvwxyz0123456789")
    + [f"f{i}" for i in range(1, 13)]
    + [f"kp_{i}" for i in range(10)]
    + """shift shift_r alt alt_r ctrl ctrl_r menu esc minus equal backspace
    tab bracket_left bracket_right ret semicolon apostrophe grave backslash
    comma dot slash asterisk spc caps_lock num_lock scroll_lock kp_divide
    kp_multiply kp_subtract kp_add kp_enter kp_decimal sysrq print home pgup
    pgdn end left up down right insert delete stop again props undo front
    copy open paste find cut help meta_l meta_r compose pause less""".split()
)


@dataclass(frozen=True)
class SessionOptions:
    """Explicit inputs and hard lifetime bound; cleanup reserves up to 3 seconds."""

    qemu: Path
    flash: Path
    security: Path
    sfdp: Path
    output: Path
    nor_state: Path | None = None
    create_nor_state: bool = False
    seconds: int = 3600
    observe_guest: bool = False


@dataclass(frozen=True)
class Frame:
    """One complete QEMU framebuffer, row-major RGB888."""

    width: int
    height: int
    rgb: bytes


@dataclass(frozen=True)
class Event:
    """Worker notification: status, ready, frame, paused, error or stopped."""

    kind: str
    data: object


class _Stopped(Exception):
    pass


class _EventQueue(queue.Queue):
    def frame(self, frame: Frame) -> None:
        with self.not_empty:
            event = Event("frame", frame)
            for index, old in enumerate(self.queue):
                if old.kind == "frame":
                    self.queue[index] = event
                    return
            self._put(event)
            self.unfinished_tasks += 1
            self.not_empty.notify()


class _Wire:
    def __init__(self, connection: socket.socket, stop: threading.Event,
                 protocol: str):
        self.socket = connection
        self.socket.settimeout(0.2)
        self.stop = stop
        self.protocol = protocol

    def read(self, size: int, deadline: float | None) -> bytes:
        if not 0 <= size <= MAX_WIRE:
            raise ValueError(f"{self.protocol}: payload exceeds limit")
        data = bytearray()
        while len(data) < size:
            self.check(deadline)
            try:
                part = self.socket.recv(min(size - len(data), 65536))
            except socket.timeout:
                continue
            if not part:
                raise ConnectionError(f"{self.protocol}: disconnected")
            data.extend(part)
        return bytes(data)

    def check(self, deadline: float | None) -> None:
        if self.stop.is_set():
            raise _Stopped()
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError(f"{self.protocol}: protocol timeout")

    def send(self, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            self.check(deadline)
            try:
                sent = self.socket.send(view)
            except socket.timeout:
                continue
            if not sent:
                raise ConnectionError(f"{self.protocol}: disconnected while sending")
            view = view[sent:]


class _RFB:
    def __init__(self, connection: socket.socket, stop: threading.Event):
        self.wire = _Wire(connection, stop, "RFB")
        self.width = self.height = 0
        self.pixels = bytearray()
        self.covered = bytearray()
        self.missing = 0

    def resize(self, width: int, height: int) -> None:
        if not (1 <= width <= MAX_DIMENSION and 1 <= height <= MAX_DIMENSION):
            raise ValueError(f"RFB: invalid framebuffer size {width}x{height}")
        self.width, self.height = width, height
        self.pixels = bytearray(width * height * 3)
        self.covered = bytearray(width * height)
        self.missing = width * height

    def handshake(self) -> None:
        end = time.monotonic() + IO_TIMEOUT
        read = lambda size: self.wire.read(size, end)
        if read(12) != b"RFB 003.008\n":
            raise ValueError("RFB: QEMU must offer protocol 3.8")
        self.wire.send(b"RFB 003.008\n", end)
        count = read(1)[0]
        if not count:
            self._reason(end)
        if count > 32:
            raise ValueError("RFB: too many security types")
        if 1 not in read(count):
            raise ValueError("RFB: private socket must offer no-auth security")
        self.wire.send(b"\x01", end)
        if struct.unpack(">I", read(4))[0]:
            self._reason(end)
        self.wire.send(b"\x01", end)
        width, height = struct.unpack(">HH", read(4))
        self.resize(width, height)
        read(16)
        name_size = struct.unpack(">I", read(4))[0]
        if name_size > MAX_TEXT:
            raise ValueError("RFB: server name exceeds limit")
        read(name_size)
        pixel_format = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1,
                                   255, 255, 255, 16, 8, 0)
        self.wire.send(b"\x00\x00\x00\x00" + pixel_format, end)
        self.wire.send(struct.pack(">BBHii", 2, 0, 2, 0, -223), end)

    def _reason(self, deadline: float) -> None:
        size = struct.unpack(">I", self.wire.read(4, deadline))[0]
        if size > MAX_TEXT:
            raise ValueError("RFB: failure reason exceeds limit")
        reason = self.wire.read(size, deadline).decode("utf-8", "replace")
        raise ValueError(f"RFB: handshake rejected: {reason[:1024]}")

    def request(self, incremental: bool) -> None:
        self.wire.send(
            struct.pack(">BBHHHH", 3, int(incremental), 0, 0,
                        self.width, self.height),
            time.monotonic() + IO_TIMEOUT,
        )

    def update(self) -> Frame | None:
        messages = 0
        while True:
            kind = self.wire.read(1, None)[0]
            end = time.monotonic() + IO_TIMEOUT
            read = lambda size: self.wire.read(size, end)
            messages += 1
            if messages > MAX_MESSAGES:
                raise ValueError("RFB: too many messages without a framebuffer update")
            if kind == 2:
                continue
            if kind == 3:
                size = struct.unpack(">3xI", read(7))[0]
                if size > MAX_TEXT:
                    raise ValueError("RFB: cut text exceeds limit")
                read(size)
                continue
            if kind != 0:
                raise ValueError(f"RFB: unsupported server message {kind}")
            count = struct.unpack(">xH", read(3))[0]
            if count > MAX_RECTANGLES:
                raise ValueError("RFB: rectangle count exceeds limit")
            budget = 0
            changed = False
            for _ in range(count):
                x, y, width, height, encoding = struct.unpack(">HHHHi", read(12))
                if encoding == -223:
                    if x or y:
                        raise ValueError("RFB: DesktopSize has nonzero origin")
                    self.resize(width, height)
                    changed = True
                    continue
                if encoding != 0:
                    raise ValueError(f"RFB: unsupported encoding {encoding}")
                if (not width or not height or x + width > self.width
                        or y + height > self.height):
                    raise ValueError("RFB: rectangle outside framebuffer bounds")
                size = width * height * 4
                budget += size + 12
                if budget > MAX_WIRE:
                    raise ValueError("RFB: update payload exceeds limit")
                raw = read(size)
                rgb = bytearray(width * height * 3)
                rgb[0::3] = raw[2::4]
                rgb[1::3] = raw[1::4]
                rgb[2::3] = raw[0::4]
                for row in range(height):
                    offset = (y + row) * self.width + x
                    start = row * width * 3
                    self.pixels[offset * 3:(offset + width) * 3] = (
                        rgb[start:start + width * 3]
                    )
                    self.missing -= self.covered[offset:offset + width].count(0)
                    self.covered[offset:offset + width] = b"\x01" * width
                changed = True
            if changed and not self.missing:
                return Frame(self.width, self.height, bytes(self.pixels))
            return None


class _QMP:
    def __init__(self, connection: socket.socket, stop: threading.Event, observer=None):
        self.wire = _Wire(connection, stop, "QMP")
        self.buffer = bytearray()
        self.serial = 0
        self.observer = observer

    def message(self, deadline: float) -> dict:
        while b"\n" not in self.buffer:
            self.wire.check(deadline)
            try:
                chunk = self.wire.socket.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise ConnectionError("QMP: disconnected")
            self.buffer.extend(chunk)
            if len(self.buffer) > MAX_QMP:
                raise ValueError("QMP: message exceeds limit")
        line, _, remainder = self.buffer.partition(b"\n")
        self.buffer = bytearray(remainder)
        try:
            message = json.loads(line)
        except (ValueError, RecursionError) as error:
            raise ValueError("QMP: malformed JSON message") from error
        if not isinstance(message, dict):
            raise ValueError("QMP: response must be an object")
        return message

    def handshake(self) -> None:
        if not isinstance(self.message(time.monotonic() + IO_TIMEOUT).get("QMP"),
                          dict):
            raise ValueError("QMP: missing greeting")
        self.command("qmp_capabilities")

    def command(self, name: str, arguments: dict | None = None,
                timeout: float = IO_TIMEOUT) -> object:
        self.serial += 1
        request = {"execute": name, "id": self.serial}
        if arguments is not None:
            request["arguments"] = arguments
        end = time.monotonic() + timeout
        self.wire.send(json.dumps(request).encode() + b"\r\n", end)
        for _ in range(MAX_MESSAGES):
            response = self.message(end)
            if "event" in response:
                if not isinstance(response["event"], str):
                    raise ValueError("QMP: malformed asynchronous event")
                if self.observer is not None:
                    self.observer.observe_qmp(response)
                continue
            if response.get("id") != self.serial:
                raise ValueError("QMP: response ID does not match command")
            if "error" in response:
                raise ValueError(f"QMP {name}: {str(response['error'])[:1024]}")
            if "return" not in response:
                raise ValueError("QMP: missing command result")
            return response["return"]
        raise ValueError("QMP: asynchronous event count exceeds limit")


def _private_file(path: Path):
    return os.fdopen(create_private_file(path), "wb")


def _write_json(path: Path, document: dict) -> None:
    with _private_file(path) as stream:
        stream.write((json.dumps(document, indent=2) + "\n").encode())


def _tail(path: Path) -> str:
    if not path.exists():
        return ""
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        stream.seek(max(0, stream.tell() - LOG_TAIL))
        return stream.read(LOG_TAIL).decode("utf-8", "replace")


def _supervise(parent: int, command: list[str]) -> int:
    import ctypes

    if sys.platform != "linux":
        raise ValueError("Desktop parent-death supervision requires Linux")
    stopping = False

    def request_stop(signum, frame):
        nonlocal stopping
        stopping = True

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, request_stop)
    if os.getppid() != parent:
        return 125
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, *([ctypes.c_ulong] * 4)]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    # PR_SET_PDEATHSIG does not report death before registration.
    if stopping or os.getppid() != parent:
        return 125
    child = None
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                 **process_group_options())
        while not stopping and os.getppid() == parent:
            try:
                status = child.wait(timeout=0.1)
                return status if status >= 0 else 128 - status
            except subprocess.TimeoutExpired:
                pass
        return 125
    finally:
        # A dirty GUI exit must release NOR locks, not wait out the hard budget.
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=2)


class DesktopSession:
    """Nonblocking session API; drain events on the GUI thread, never callbacks.

    Start once. Invalid arguments raise ValueError; non-ready input or a full
    command queue raises RuntimeError. Frames coalesce without dropping other
    events. A stopped event follows cleanup, even for startup failure or a stop
    before start. Parent death kills the owned watchdog/QEMU group.
    Results describe NOR persistence, not RAM snapshots or UI acceptance.
    """

    def __init__(self, options: SessionOptions):
        self.options = options
        self._events = _EventQueue()
        self._commands: queue.Queue = queue.Queue(MAX_COMMANDS)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._state = "new"
        self._requested_paused = False
        self._thread: threading.Thread | None = None
        self._frame_thread: threading.Thread | None = None
        self._frame_errors: queue.Queue = queue.Queue(1)
        self._process = None
        self._job = None
        self._deadline: float | None = None
        self._qmp: _QMP | None = None
        self._sockets: list[socket.socket] = []
        self._output = options.output.absolute()
        self._owns_output = False
        self._binary: Path | None = None
        self._inputs: dict[str, Path] = {}
        self._profiles: dict[str, Path] = {}
        self._before: dict[str, str] = {}
        self._profile_hashes: dict[str, str] = {}
        self._binary_hash: str | None = None
        self._nor: Path | None = None
        self._nor_lock = None
        self._header: bytes | None = None
        self._initial: dict | None = None
        self._observer = GuestObserver() if options.observe_guest else None
        self._capture = None
        self._stderr_sink = None
        self._pre_cleanup_returncode = None
        self._observation_termination = "none"

    @property
    def events(self) -> queue.Queue[Event]:
        """Thread-safe notifications, with at most one pending full frame."""
        return self._events

    @property
    def is_alive(self) -> bool:
        """Whether startup, execution or cleanup is still in progress."""
        with self._lock:
            return self._state not in ("new", "stopped")

    def start(self) -> None:
        """Schedule startup once; startup failures arrive as error/stopped."""
        with self._lock:
            if self._state != "new":
                raise RuntimeError("Desktop session can only be started once")
            self._launch_locked()

    def _launch_locked(self) -> None:
        self._state = "starting"
        self._thread = threading.Thread(
            target=self._run, name="evo-qmp-session", daemon=True,
        )
        self._thread.start()

    def send_keys(self, events: list[tuple[str, bool]]) -> None:
        """Queue one atomic native-qcode batch; never synthesize guest state."""
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_KEY_BATCH:
            raise ValueError(f"Key batch must contain 1..{MAX_KEY_BATCH} events")
        copy = []
        for event in events:
            if (not isinstance(event, tuple) or len(event) != 2
                    or not isinstance(event[0], str) or event[0] not in Q_CODES
                    or type(event[1]) is not bool):
                raise ValueError("Key events require (native qcode, bool) tuples")
            copy.append((event[0], event[1]))
        with self._lock:
            if self._requested_paused:
                raise RuntimeError("Cannot send keys while paused")
            self._enqueue_locked("keys", copy)

    def set_paused(self, paused: bool) -> None:
        """Queue stop/cont; publish paused only after the corresponding ACK."""
        if type(paused) is not bool:
            raise ValueError("paused must be bool")
        with self._lock:
            self._enqueue_locked("pause", paused)
            self._requested_paused = paused

    def _enqueue_locked(self, kind: str, data: object) -> None:
        if self._state != "ready" or self._stop.is_set():
            raise RuntimeError("Desktop session is not ready")
        try:
            self._commands.put_nowait((kind, data))
        except queue.Full as error:
            raise RuntimeError("Desktop command queue is full") from error

    def stop(self) -> None:
        """Request bounded cleanup without blocking the caller."""
        with self._lock:
            self._stop.set()
            if self._state == "new":
                self._launch_locked()

    def _prepare(self) -> list[str]:
        options = self.options
        if sys.platform not in ("linux", "win32"):
            raise ValueError("Desktop QEMU supervision requires Linux or Windows")
        if type(options.seconds) is not int or not 1 <= options.seconds <= 3600:
            raise ValueError("Session duration must be 1..3600 seconds")
        if type(options.create_nor_state) is not bool:
            raise ValueError("create_nor_state must be bool")
        if type(options.observe_guest) is not bool:
            raise ValueError("observe_guest must be bool")
        if options.create_nor_state and options.nor_state is None:
            raise ValueError("Creating NOR state requires an explicit path")
        binary = options.qemu.resolve(strict=True)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError("QEMU must be an executable regular file")
        self._binary = binary
        self._inputs = run_virtual.check_inputs(
            options.flash, options.security, options.sfdp,
        )
        self._before = {key: digest(path) for key, path in self._inputs.items()}
        release = run_virtual.installed_release(self._inputs["flash"])
        product = release.model.product if release else 1
        self._binary_hash = digest(binary)
        self._output = options.output.resolve()
        if any(len(os.fsencode(self._output / name)) > 103
               for name in ("qmp.sock", "rfb.sock")):
            raise ValueError("Evidence directory path is too long for UNIX sockets")
        if self._output.exists():
            raise FileExistsError("Evidence output must be a NEW directory")
        try:
            self._profiles = run_virtual.prepare_profiles(
                self._output, self._inputs,
                battery_profile=PROFILES_DIR / "battery-virtual.json",
                on_wake_cause_mask=1,
                product=product,
                legacy_french_keys=bool(release and release.legacy_french_keys),
            )
        except FileExistsError:
            raise
        except Exception:
            # prepare_profiles may create the directory before rejecting a profile.
            self._owns_output = self._output.is_dir()
            raise
        self._owns_output = True
        if os.name != "nt":
            os.chmod(self._output, 0o700)
            for path in self._profiles.values():
                os.chmod(path, 0o600)
        self._profile_hashes = {
            key: digest(path) for key, path in self._profiles.items()
        }
        if options.nor_state is not None:
            self._nor = options.nor_state.absolute()
            if sys.platform == "win32":
                self._nor_lock = desktop_windows.lock_state(self._nor)
            if options.create_nor_state and not self._nor.exists():
                create_state(self._inputs["flash"], self._profiles["spi"],
                             self._nor)
            _, self._header, _ = seed_data(
                self._inputs["flash"], self._profiles["spi"],
            )
            self._initial = state_info(self._nor, self._header)
        for name in ("stdout.log", "stderr.log", "uart.log"):
            with _private_file(self._output / name):
                pass
        command = [
            str(binary),
            "-machine", run_virtual.machine_option(
                self._profiles, self._nor is not None, 1, True,
                power_wake_request=True,
            ),
            "-bios", str(self._inputs["flash"]), "-display", "none",
            "-serial", f"file:{self._output / 'uart.log'}",
            "-monitor", "none", "-S",
            "-qmp", "unix:qmp.sock,server=on,wait=off",
            "-vnc", "unix:rfb.sock", *run_virtual.qemu_assets(binary),
            *(["-d", "int"] if self._observer is not None else []),
        ]
        if self._nor is not None:
            command += block_arguments(self._nor)
        supervisor = [sys.executable, "-E", "-s", "-S"]
        if sys.platform == "win32":
            lifetime = "windows-kill-on-job-close"
            command = [*supervisor, desktop_windows.__file__, str(options.seconds), *command]
        else:
            lifetime = "linux-pdeathsig-supervised-owned-process-group"
            command[1:1] = ["-run-with", "exit-with-parent=on"]
            command = [
                *supervisor, str(Path(__file__).resolve()), "--supervise", str(os.getpid()),
                *bounded_command(command, options.seconds),
            ]
        _write_json(self._output / "invocation.json", {
            "command": command, "cwd": str(self._output),
            "transport": "private-unix-qmp-rfb-3.8",
            "parent_lifetime": lifetime,
            "input_sha256": self._before,
            "input_sha256_role": "immutable-seeds-not-effective-working-state",
            "qemu_binary_sha256": self._binary_hash,
            "profile_sha256": self._profile_hashes,
            "initial_nor_state": self._initial,
            "software_on_wake_cause_mask": 1,
            "software_on_wake_irq21": True,
            "software_power_wake_request": True,
            "on_wake_physical_mapping": False,
            "hardware_acceptance_eligible": False,
            "unique_identity_verified": False,
            "virtual_product": product,
            "known_os_bundle": release.filename if release else None,
        })
        if not self._unchanged():
            raise ValueError("Inputs, executable or profiles changed during startup")
        if (self._nor is not None
                and state_info(self._nor, self._header) != self._initial):
            raise ValueError("NOR state changed before QEMU startup")
        return command

    def _unchanged(self) -> bool:
        return (
            all(digest(path) == self._before[key]
                for key, path in self._inputs.items())
            and digest(self._binary) == self._binary_hash
            and all(digest(path) == self._profile_hashes[key]
                    for key, path in self._profiles.items())
        )

    def _connect(self, filename: str, deadline: float) -> socket.socket:
        path = self._output / filename
        while not self._stop.is_set():
            if self._process.poll() is not None:
                raise RuntimeError(f"QEMU exited before {filename} was ready")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"QEMU did not create {filename}")
            try:
                if sys.platform == "win32":
                    connection = desktop_windows.connect(path)
                else:
                    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    connection.settimeout(0.2)
                    try:
                        connection.connect(str(path))
                    except OSError:
                        connection.close()
                        raise
                self._sockets.append(connection)
                return connection
            except (FileNotFoundError, ConnectionRefusedError):
                self._stop.wait(0.02)
        raise _Stopped()

    def _frames(self, rfb: _RFB) -> None:
        try:
            incremental = False
            while not self._stop.is_set():
                started = time.monotonic()
                rfb.request(incremental)
                frame = rfb.update()
                if frame is not None:
                    self._events.frame(frame)
                incremental = not rfb.missing
                self._stop.wait(max(0, FRAME_INTERVAL - (time.monotonic() - started)))
        except _Stopped:
            pass
        except Exception as error:
            if not self._stop.is_set():
                self._frame_errors.put_nowait(error)

    def _serve(self) -> str:
        while not self._stop.is_set():
            if self._capture is not None:
                self._capture.check()
            status = self._process.poll()
            if status is not None:
                if status == 124:
                    return "bounded-session-ended"
                raise RuntimeError(f"QEMU exited unexpectedly with status {status}")
            if time.monotonic() >= self._deadline:
                return "bounded-session-ended"
            try:
                error = self._frame_errors.get_nowait()
            except queue.Empty:
                pass
            else:
                raise error
            try:
                kind, data = self._commands.get(timeout=0.05)
            except queue.Empty:
                continue
            if kind == "keys":
                if self._observer is not None:
                    sample_registers(self._qmp.command, self._observer, "before-input")
                self._qmp.command("input-send-event", {"events": [
                    {"type": "key",
                     "data": {"down": down,
                              "key": {"type": "qcode", "data": code}}}
                    for code, down in data
                ]})
                if self._observer is not None:
                    sample_registers(self._qmp.command, self._observer, "after-input")
            else:
                self._qmp.command("stop" if data else "cont")
                self._events.put(Event("paused", data))
        return "stopped"

    def _cleanup(self) -> list[str]:
        errors = []
        if self._process is not None:
            self._pre_cleanup_returncode = self._process.poll()
            if self._pre_cleanup_returncode is None:
                if self._observer is not None and self._qmp is not None:
                    sample_registers(self._qmp.command, self._observer, "before-cleanup")
                self._pre_cleanup_returncode = self._process.poll()
                if self._pre_cleanup_returncode is None and self._observation_termination == "none":
                    self._observation_termination = "harness-stop"
        self._stop.set()
        with self._lock:
            self._state = "stopping"
        if self._process is not None and self._process.poll() is None:
            if self._qmp is not None:
                try:
                    self._qmp.command("quit", timeout=1.0)
                    self._process.wait(timeout=2.0)
                except (OSError, ValueError, TimeoutError,
                        subprocess.TimeoutExpired) as error:
                    errors.append(f"Graceful QMP quit failed: {error}")
        try:
            if self._job is not None:
                self._job.Close()
                self._process.wait(timeout=5)
            elif self._process is not None:
                stop_process(self._process)
        except (OSError, subprocess.TimeoutExpired) as error:
            errors.append(f"QEMU cleanup failed: {error}")
        for connection in self._sockets:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        if self._frame_thread is not None:
            self._frame_thread.join(timeout=IO_TIMEOUT + 1)
            if self._frame_thread.is_alive():
                errors.append("RFB worker failed to stop")
        if self._capture is not None:
            try:
                self._capture.finish()
            except OSError as error:
                errors.append(str(error))
        if self._stderr_sink is not None:
            self._stderr_sink.close()
        try:
            errors.append(str(self._frame_errors.get_nowait()))
        except queue.Empty:
            pass
        if self._owns_output:
            for filename in ("qmp.sock", "rfb.sock"):
                try:
                    (self._output / filename).unlink(missing_ok=True)
                except OSError as error:
                    errors.append(f"Socket cleanup failed: {error}")
        return errors

    def _evidence(self, outcome: str) -> dict:
        result = {
            "outcome": outcome,
            "exit_code": self._process.poll() if self._process is not None else None,
            "output": str(self._output),
            "hardware_acceptance_eligible": False,
            "full_calculator_ui_acceptance": False,
            "initial_nor_state": self._initial,
        }
        if self._process is None:
            return result
        result["source_inputs_unchanged"] = all(
            digest(path) == self._before[key] for key, path in self._inputs.items()
        )
        result["binary_path_unchanged"] = digest(self._binary) == self._binary_hash
        result["profiles_unchanged"] = all(
            digest(path) == self._profile_hashes[key]
            for key, path in self._profiles.items()
        )
        with (self._output / "stderr.log").open("rb") as stream:
            diagnostics = stream.read(MAX_EVIDENCE_LOG + 1)
        if len(diagnostics) > MAX_EVIDENCE_LOG:
            raise ValueError("QEMU diagnostics exceed bounded evidence limit")
        text = (diagnostic_prefix(self._output / "stderr.log", MAX_EVIDENCE_LOG)
                if self._observer is not None else diagnostics.decode("utf-8", "replace"))
        loaded = loaded_state(text)
        result["loaded_nor_state"] = loaded
        result["final_nor_state"] = (
            state_info(self._nor, self._header) if self._nor is not None else None
        )
        expected_main = (self._initial["effective_main_sha256"]
                         if self._initial else self._before["flash"])
        expected_security = (self._initial["effective_security_sha256"]
                             if self._initial else self._before["security"])
        result["loaded_state_matches_initial"] = (
            isinstance(loaded, dict)
            and loaded.get("effective_main_sha256") == expected_main
            and loaded.get("effective_security_sha256") == expected_security
            and loaded.get("seed_main_sha256") == self._before["flash"]
            and loaded.get("seed_security_sha256") == self._before["security"]
            and loaded.get("initial_state_sha256")
            == (self._initial["state_image_sha256"] if self._initial else None)
        )
        return result

    def _run(self) -> None:
        errors = []
        outcome = "stopped"
        try:
            if self._stop.is_set():
                raise _Stopped()
            self._events.put(Event("status", "Preparing private QEMU session"))
            command = self._prepare()
            if self._stop.is_set():
                raise _Stopped()
            with (self._output / "stdout.log").open("ab") as stdout:
                self._stderr_sink = (self._output / "stderr.log").open("ab")
                self._deadline = (time.monotonic() + self.options.seconds
                                  - min(3.0, self.options.seconds / 2))
                stderr = subprocess.PIPE if self._observer is not None else self._stderr_sink
                if sys.platform == "win32":
                    self._process, self._job = desktop_windows.launch(
                        command, stdout=stdout, stderr=stderr, cwd=self._output)
                else:
                    self._process = subprocess.Popen(
                        command, stdout=stdout, stderr=stderr, cwd=self._output,
                        stdin=subprocess.DEVNULL, umask=0o077, **process_group_options(),
                    )
                if self._observer is not None:
                    self._capture = StderrCapture(
                        self._observer, self._process.stderr, self._stderr_sink)
            self._events.put(Event("status", "Connecting private QMP and display"))
            deadline = time.monotonic() + START_TIMEOUT
            # Finish each bounded QMP command before quitting, preserving reply IDs.
            self._qmp = _QMP(
                self._connect("qmp.sock", deadline), threading.Event(), self._observer)
            self._qmp.handshake()
            rfb = _RFB(self._connect("rfb.sock", deadline), self._stop)
            rfb.handshake()
            self._qmp.command("cont")
            if self._observer is not None:
                sample_registers(self._qmp.command, self._observer, "started")
            with self._lock:
                if self._stop.is_set():
                    raise _Stopped()
                self._state = "ready"
            self._events.put(Event("ready", str(self._output)))
            self._frame_thread = threading.Thread(
                target=self._frames, args=(rfb,), name="evo-rfb", daemon=True,
            )
            self._frame_thread.start()
            outcome = self._serve()
        except _Stopped:
            pass
        except Exception as error:
            errors.append(str(error))
            outcome = "error"
        finally:
            if outcome == "bounded-session-ended":
                self._observation_termination = "deadline"
            try:
                errors.extend(self._cleanup())
            except Exception as error:
                errors.append(f"Unexpected cleanup failure: {error}")
            try:
                result = self._evidence(outcome)
                for key in ("source_inputs_unchanged", "binary_path_unchanged",
                            "profiles_unchanged", "loaded_state_matches_initial"):
                    if result.get(key) is False:
                        errors.append(f"Evidence verification failed: {key}")
            except Exception as error:
                errors.append(f"Could not verify final evidence: {error}")
                result = {"outcome": "error", "output": str(self._output)}
            finally:
                if self._nor_lock is not None:
                    self._nor_lock.Close()
            if self._observer is not None:
                result["guest_observation"] = self._observer.report(
                    returncode=self._pre_cleanup_returncode, status_source="gnu-timeout",
                    termination=self._observation_termination,
                    harness_error="; ".join(errors) if errors else None)
            if self._process is not None:
                status = self._process.poll()
                if status not in (0, 124, None):
                    errors.append(f"QEMU exit status {status}")
                    try:
                        tail = _tail(self._output / "stderr.log")
                        if tail:
                            errors.append(f"QEMU stderr tail:\n{tail}")
                    except OSError as error:
                        errors.append(f"Could not read stderr tail: {error}")
            if errors:
                result["outcome"] = "error"
            result["errors"] = errors
            if self._owns_output:
                try:
                    _write_json(self._output / "result.json", result)
                except (OSError, ValueError) as error:
                    errors.append(f"Could not write final result: {error}")
                    result["outcome"] = "error"
            if errors:
                state_path = (f"\nNOR state: {self.options.nor_state.absolute()}"
                              if self.options.nor_state is not None else "")
                self._events.put(Event(
                    "error", "\n".join(errors)
                    + f"\nSession log: {self._output / 'stderr.log'}{state_path}",
                ))
            with self._lock:
                self._state = "stopped"
            self._events.put(Event("stopped", result))


if __name__ == "__main__":
    try:
        if len(sys.argv) < 4 or sys.argv[1] != "--supervise":
            raise ValueError("This module is launched through DesktopSession")
        raise SystemExit(_supervise(int(sys.argv[2]), sys.argv[3:]))
    except Exception as error:
        print(f"Desktop supervisor: {error}", file=sys.stderr)
        raise SystemExit(125) from error
