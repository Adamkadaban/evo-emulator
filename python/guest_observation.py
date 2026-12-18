# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded, passive evidence collection for the single-core Evo QEMU machine."""

from collections import Counter, deque
from copy import deepcopy
from dataclasses import asdict, dataclass
import json
import re
import signal
import socket
import subprocess
from threading import RLock, Thread
import time
from typing import BinaryIO


QEMU_REVISION = "4fc49f46dc95d4a27de2509e7fceb2931e91faeb"
READ_CHUNK = 65536
QMP_BYTES = 256 * 1024
QMP_MESSAGES = 1024
HOST_LOADER_REASONS = (
    "invalid BL2 header/vector extent",
    "ti84-evo requires exactly 16 MiB of physical flash",
    "Evo flash must be an existing regular file",
    "flash offset zero does not contain a MCUboot header",
    "BL2 vectors are outside the supported handoff map",
)
FAULTS = {3: "HardFault", 4: "MemManage", 5: "BusFault",
          6: "UsageFault", 7: "SecureFault"}
EVENTS = frozenset(("RESET", "SHUTDOWN", "WATCHDOG", "GUEST_PANICKED",
                   "STOP", "RESUME"))
_PENDING = re.compile(r"\.\.\.taking pending (secure|nonsecure) exception (\d{1,3})")
_VECTOR = re.compile(
    r"\.\.\.loading from element (\d{1,3}) of (secure|non-secure)"
    r" vector table at 0x([0-9a-fA-F]{1,8})")
_LOADED_PC = re.compile(r"\.\.\.loaded new PC 0x([0-9a-fA-F]{1,8})")
_INTERNAL_EXCEPTION = re.compile(
    r"Taking exception (\d{1,3}) \[([A-Za-z0-9_ -]{1,64})\] on CPU (\d{1,3})")
_FAULT_DETAIL = re.compile(
    r"\.\.\..*(?:HardFault|MemManage|BusFault|UsageFault|SecureFault"
    r"|[CHBSU]FSR\.[A-Z0-9_]+|MMFAR|BFAR).*")
_XPSR = re.compile(
    r"^XPSR=([0-9a-fA-F]{8}) [N-][Z-][C-][V-] [TA] "
    r"(?:(S|NS) )?(handler|priv-thread|unpriv-thread)\s*$", re.MULTILINE)
_R15 = re.compile(r"(?:^|[ \t])R15=([0-9a-fA-F]{8})(?=\s|$)", re.MULTILINE)
_CPU = re.compile(r"^CPU#(\d+)\s*$", re.MULTILINE)
_LOCKUP = re.compile(
    r"qemu: fatal: Lockup: can't (?:escalate\b.*|take terminal derived exception\b.*)")


@dataclass(frozen=True)
class Limits:
    """Hard per-stream parsing/storage limits and shared evidence-ring size."""

    log_bytes: int = 8 * 1024 * 1024
    line_bytes: int = 8192
    records: int = 128
    register_bytes: int = 16384

    def __post_init__(self):
        for name, ceiling in (("log_bytes", 64 * 1024 * 1024),
                              ("line_bytes", 65536), ("records", 4096),
                              ("register_bytes", 65536)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f"{name} must be an integer in 1..{ceiling}")


def _text(value, limit=256):
    return value[:limit] if isinstance(value, str) else None


def _uint32(value):
    return value if type(value) is int and 0 <= value <= 0xFFFFFFFF else None


def _bool(value):
    return value if type(value) is bool else None


def unavailable_state(reason: str) -> dict:
    """Return explicit missing guest state without using host register dumps."""
    return {"pc": None, "pc_unavailable_reason": reason,
            "security": None, "security_unavailable_reason": reason,
            "xpsr": None, "exception_number": None, "mode": None,
            "source": None}


def parse_hmp_registers(text: str, limit: int = 16384) -> dict:
    """Parse one ARM-M HMP response, never infer security from a PC or MSP."""
    if type(limit) is not int or not 1 <= limit <= 65536:
        raise ValueError("Register byte limit must be an integer in 1..65536")
    if not isinstance(text, str):
        return unavailable_state("HMP info registers did not return text")
    try:
        oversized = len(text) > limit or len(text.encode("utf-8")) > limit
    except UnicodeEncodeError:
        return unavailable_state("HMP register response contains invalid Unicode")
    if oversized:
        return unavailable_state("HMP register response exceeded byte limit")
    cpus = _CPU.findall(text)
    pcs, xpsrs = _R15.findall(text), _XPSR.findall(text)
    if len(cpus) > 1 or cpus and cpus[0] != "0":
        return unavailable_state("Expected one Evo CPU (CPU#0)")
    if len(pcs) != 1 or len(xpsrs) != 1:
        return unavailable_state("Missing or ambiguous ARM-M R15/XPSR record")
    xpsr, security, mode = xpsrs[0]
    value = int(xpsr, 16)
    exception = value & 0x1FF
    if (mode == "handler") != bool(exception):
        return unavailable_state("Inconsistent ARM-M XPSR exception/mode record")
    return {
        "pc": int(pcs[0], 16), "pc_unavailable_reason": None,
        "security": {"S": "secure", "NS": "nonsecure"}.get(security),
        "security_unavailable_reason": (
            None if security else "HMP XPSR has no explicit S/NS marker"),
        "xpsr": value, "exception_number": exception, "mode": mode,
        "source": "qmp-human-monitor-info-registers",
    }


class _LogStream:
    def __init__(self, limits, sink, callback):
        self.limits, self.sink, self.callback = limits, sink, callback
        self.buffer = bytearray()
        self.discarding = False
        self.closed = False
        self.seen = self.accepted = self.lines = 0
        self.overlong = self.partial = 0
        self.sink_failed = False
        self.vector = None

    def feed(self, data):
        if self.closed:
            raise ValueError("Cannot feed a finished log stream")
        if not isinstance(data, bytes) or len(data) > READ_CHUNK:
            raise ValueError(f"Feed bytes in chunks of at most {READ_CHUNK}")
        self.seen += len(data)
        data = data[:max(0, self.limits.log_bytes - self.accepted)]
        self.accepted += len(data)
        if self.sink is not None and data:
            try:
                if self.sink.write(data) != len(data):
                    raise OSError("Short write to bounded evidence sink")
            except OSError:
                self.sink_failed = True
                raise
        start = 0
        while start < len(data):
            end = data.find(b"\n", start)
            complete = end >= 0
            end = end if complete else len(data)
            part = data[start:end]
            if not self.discarding:
                if len(self.buffer) + len(part) > self.limits.line_bytes:
                    self.buffer.clear()
                    self.discarding = True
                    self.overlong += 1
                    self.vector = None
                else:
                    self.buffer.extend(part)
            if complete:
                self.lines += 1
                if not self.discarding:
                    self.callback(bytes(self.buffer), self.lines, self)
                self.buffer.clear()
                self.discarding = False
            start = end + 1

    def finish(self):
        if not self.closed:
            # A truncated JSON/trace prefix is never a complete observation.
            self.partial += bool(self.buffer) or self.discarding
            self.buffer.clear()
            self.vector = None
            self.closed = True

    def report(self):
        return {"bytes_seen": self.seen, "bytes_captured": self.accepted,
                "bytes_dropped": self.seen - self.accepted,
                "complete_lines": self.lines, "overlong_lines": self.overlong,
                "partial_lines_discarded": self.partial,
                "sink_write_failed": self.sink_failed,
                "pending_bytes": len(self.buffer), "finished": self.closed}


class GuestObserver:
    """Collect trusted QEMU channels; never send commands, halt CPUs, or read MMIO.

    Feed each QMP event exactly once and logs in chunks no larger than READ_CHUNK.
    Optional binary sinks receive at most Limits.log_bytes each. Callers own
    sink creation/permissions, transport deadlines, continuous draining and EOF.
    """

    def __init__(self, limits: Limits | None = None, *,
                 stderr_sink: BinaryIO | None = None,
                 trace_sink: BinaryIO | None = None):
        self.limits = limits or Limits()
        self._lock = RLock()
        self._records = deque(maxlen=self.limits.records)
        self._last_reset = None
        self._register_samples = deque(maxlen=self.limits.records)
        self._sample_count = 0
        self._counts = Counter()
        self._sequence = 0
        self._state = unavailable_state("No guest register observation supplied")
        self._streams = {
            source: _LogStream(
                self.limits, sink,
                lambda raw, line, stream, source=source:
                self._log_line(raw, source, line, stream))
            for source, sink in (("stderr", stderr_sink), ("trace", trace_sink))
        }

    def _record(self, kind, source, **fields):
        self._sequence += 1
        self._counts[kind] += 1
        record = {"sequence": self._sequence, "kind": kind, "source": source,
                  **fields}
        self._records.append(record)
        return record

    def feed_log(self, data: bytes, *, source: str = "stderr") -> None:
        """Drain a bounded chunk, dropping bytes past the per-stream budget."""
        with self._lock:
            if source not in self._streams:
                raise ValueError("Log source must be stderr or trace, never guest UART")
            self._streams[source].feed(data)

    def finish_log(self, *, source: str = "stderr") -> None:
        """Mark actual EOF or an explicit end of capture, discarding partial lines."""
        with self._lock:
            self._streams[source].finish()

    def _log_line(self, raw, source, line, stream):
        try:
            text = raw.decode("utf-8").rstrip("\r")
        except UnicodeDecodeError:
            self._record("malformed_log", source, line=line)
            stream.vector = None
            return
        if text.startswith(("EVO_UNSUPPORTED ", "EVO_WATCHDOG ")):
            stream.vector = None
            prefix, payload = text.split(" ", 1)
            try:
                record = json.loads(payload)
            except (ValueError, RecursionError):
                record = None
            if not isinstance(record, dict):
                self._record("malformed_log", source, line=line)
            elif prefix == "EVO_UNSUPPORTED":
                pc = _uint32(record.get("pc"))
                if (not _text(record.get("region"))
                        or _uint32(record.get("address")) is None
                        or _uint32(record.get("size")) is None
                        or _bool(record.get("write")) is None
                        or "secure" not in record
                        or (record["secure"] is not None
                            and _bool(record["secure"]) is None)
                        or pc is None):
                    self._record("malformed_log", source, line=line)
                    return
                self._state = unavailable_state(
                    "MemTxAttrs is bus attribution, not CPU security")
                self._state.update(pc=pc, pc_unavailable_reason=None,
                                   source="evo-unsupported-cpu-r15")
                self._record(
                    "unsupported_peripheral", source, line=line,
                    region=_text(record.get("region")),
                    address=_uint32(record.get("address")),
                    size=_uint32(record.get("size")), write=_bool(record.get("write")),
                    access_secure=_bool(record.get("secure")),
                    pc=pc, pc_role="CPU R15 sampled at unsupported transaction",
                    security=None,
                    security_unavailable_reason="MemTxAttrs is bus attribution, not CPU security",
                    pc_unavailable_reason=None if pc is not None else "No valid board R15")
            else:
                if (_bool(record.get("expired")) is None
                        or _bool(record.get("system_reset_requested")) is None):
                    self._record("malformed_log", source, line=line)
                    return
                self._record("watchdog", source, line=line,
                             expired=_bool(record.get("expired")),
                             system_reset_requested=_bool(record.get("system_reset_requested")),
                             interrupt=_bool(record.get("interrupt")),
                             external_output=_bool(record.get("external_output")))
            return
        if _LOCKUP.fullmatch(text):
            stream.vector = None
            self._record("guest_lockup", source, line=line, detail=text[:512])
            return
        if host_loader_rejection(text):
            self._record("host_loader_rejection", source, line=line, detail=text[:512])
        if text.startswith("qemu: fatal: "):
            self._record("qemu_fatal", source, line=line, detail=text[:512])
        match = _PENDING.fullmatch(text)
        if match:
            security, number = match.groups()
            number = int(number)
            self._record("guest_fault" if number in FAULTS else "arm_exception",
                         source, line=line, exception_number=number,
                         exception_name=FAULTS.get(number),
                         target_security=security, stage="pending-exception-entry",
                         pc=None, pc_unavailable_reason="Trace does not log faulting R15")
        match = _INTERNAL_EXCEPTION.fullmatch(text)
        if match:
            # QEMU EXCP_* numbers are not the architectural IPSR exception IDs.
            self._record("qemu_internal_exception", source, line=line,
                         qemu_exception_index=int(match[1]), name=match[2],
                         cpu=int(match[3]))
        if _FAULT_DETAIL.fullmatch(text):
            self._record("guest_fault_detail", source, line=line, detail=text[:512])
        match = _VECTOR.fullmatch(text)
        if match:
            stream.vector = (int(match[1]), match[2], int(match[3], 16), line)
            return
        match = _LOADED_PC.fullmatch(text)
        if match and stream.vector is not None:
            number, security, address, previous = stream.vector
            if previous + 1 == line:
                self._record(
                    "exception_vector", source, line=line, exception_number=number,
                    target_security=security.replace("-", ""),
                    vector_address=address, vector_value=int(match[1], 16),
                    pc=None, pc_unavailable_reason=(
                        "Loaded handler vector is not the faulting or current PC"))
        stream.vector = None

    def observe_qmp(self, event: dict) -> None:
        """Consume one decoded event; preserve reset origin without guessing cause."""
        with self._lock:
            if not isinstance(event, dict) or not isinstance(event.get("event"), str):
                self._record("malformed_qmp", "qmp")
                return
            name = event["event"]
            if name not in EVENTS:
                self._counts["other_qmp"] += 1
                return
            data = event.get("data", {})
            if not isinstance(data, dict):
                self._record("malformed_qmp", "qmp")
                return
            fields = {}
            timestamp = event.get("timestamp")
            if isinstance(timestamp, dict):
                seconds, microseconds = timestamp.get("seconds"), timestamp.get("microseconds")
                if (type(seconds) is int and 0 <= seconds < 1 << 63
                        and type(microseconds) is int and 0 <= microseconds < 1000000):
                    fields["qmp_timestamp"] = {"seconds": seconds, "microseconds": microseconds}
            if name in ("RESET", "SHUTDOWN"):
                guest = _bool(data.get("guest"))
                reason = _text(data.get("reason"))
                unavailable = None
                if "reason" not in data:
                    unavailable = f"QMP omitted {name} reason"
                elif not reason or not reason.strip():
                    reason = None
                    unavailable = f"QMP supplied an invalid {name} reason"
                elif len(data["reason"]) > len(reason):
                    unavailable = f"Full QMP {name} reason unavailable (truncated)"
                if (("guest" in data and guest is None)
                        or ("reason" in data and reason is None)):
                    self._counts["malformed_qmp"] += 1
                if name == "RESET":
                    self._state = unavailable_state("RESET invalidated earlier register observation")
                    if guest is True:
                        self._counts["guest_resets"] += 1
                elif guest is True and reason == "guest-reset":
                    self._counts["guest_reset_requests"] += 1
                fields.update(
                    guest=guest, reason=reason, reason_unavailable=unavailable,
                    physical_reset_cause=None,
                    physical_reset_cause_unavailable=(
                        "QMP reason is a QEMU request cause, not an MCU reset register"))
            elif name == "WATCHDOG":
                fields["action"] = _text(data.get("action"))
            record = self._record("qmp_" + name.lower(), "qmp", **fields)
            if name == "RESET":
                self._last_reset = record

    def observe_registers(self, text: str, *, phase: str | None = None) -> dict:
        """Record an already-received HMP sample of the active CPU, not both banks."""
        with self._lock:
            self._state = parse_hmp_registers(text, self.limits.register_bytes)
            self._record("register_sample", "qmp", state=self._state.copy(), phase=_text(phase))
            self._register_samples.append(
                {"sequence": self._sequence, "phase": _text(phase), "state": self._state.copy()})
            self._sample_count += 1
            if self._state["exception_number"] in FAULTS:
                self._record("guest_fault", "qmp",
                             exception_number=self._state["exception_number"],
                             exception_name=FAULTS[self._state["exception_number"]],
                             stage="sampled-active-handler",
                             pc=self._state["pc"],
                             pc_role="sampled handler PC, not stacked faulting PC",
                             security=self._state["security"])
            return self._state.copy()

    def registers_unavailable(self, reason: str, *, phase: str | None = None) -> None:
        """Invalidate stale samples when the transport cannot provide current state."""
        with self._lock:
            reason = _text(reason) or "Register observation unavailable"
            if self._state["source"] != "evo-unsupported-cpu-r15":
                self._state = unavailable_state(reason)
            self._record("register_unavailable", "qmp", reason=reason)
            if phase is not None:
                self._register_samples.append(
                    {"sequence": self._sequence, "phase": _text(phase),
                     "state": unavailable_state(reason)})
                self._sample_count += 1

    def checkpoint(self) -> dict:
        """Return counter baselines for a new input phase, independent of ring eviction."""
        with self._lock:
            return dict(self._counts)

    def report(self, *, baseline: dict | None = None, returncode: int | None = None,
               status_source: str = "direct", termination: str = "none",
               screen_observed: bool | None = None,
               python_exception_observed: bool = False,
               harness_error: str | None = None) -> dict:
        """Classify evidence, not bugs; pass process status BEFORE harness cleanup.

        status_source='gnu-timeout' explicitly interprets 124 and 128+signal.
        termination is 'none', 'deadline', or 'harness-stop', never inferred from
        a missing screen. Baselines apply to counters, not the last state sample.
        """
        if status_source not in ("direct", "gnu-timeout"):
            raise ValueError("Unknown return-code source")
        if termination not in ("none", "deadline", "harness-stop"):
            raise ValueError("Unknown termination cause")
        if returncode is not None and type(returncode) is not int:
            raise ValueError("returncode must be an integer or None")
        with self._lock:
            counts = {key: count - (baseline or {}).get(key, 0)
                      for key, count in self._counts.items()}
            if any(type(value) is not int or value < 0 for value in counts.values()):
                raise ValueError("Invalid observation baseline")
            deadline = termination == "deadline" or (
                status_source == "gnu-timeout" and returncode == 124)
            signum = -returncode if returncode is not None and returncode < 0 else None
            if status_source == "gnu-timeout" and returncode is not None and returncode > 128:
                signum = returncode - 128
            guest_lockup = bool(counts.get("guest_lockup"))
            controlled = deadline or termination == "harness-stop"
            crash_signals = (signal.SIGABRT, signal.SIGFPE, signal.SIGILL, signal.SIGSEGV)
            if hasattr(signal, "SIGBUS"):
                crash_signals += (signal.SIGBUS,)
            host_crash = (not controlled and signum in crash_signals
                          and not (guest_lockup and signum == signal.SIGABRT))
            labels = []
            for kind, present in (
                ("host_loader_rejection", counts.get("host_loader_rejection")),
                ("unsupported_peripheral", counts.get("unsupported_peripheral")),
                ("guest_arm_lockup", guest_lockup),
                ("host_qemu_crash", host_crash),
                ("guest_arm_fault", counts.get("guest_fault") or counts.get("guest_fault_detail")),
                ("guest_panic", counts.get("qmp_guest_panicked")),
                ("guest_reset_observed", counts.get("guest_resets")),
                ("guest_reset_requested", counts.get("guest_reset_requests")),
                ("reset_observed", counts.get("qmp_reset")),
                ("watchdog_observed", counts.get("watchdog") or counts.get("qmp_watchdog")),
                ("qemu_fatal", counts.get("qemu_fatal")),
                ("deadline", deadline),
                ("harness_error", harness_error is not None),
                ("capture_error", counts.get("capture_error")),
                ("no_screen_observed", screen_observed is False),
                ("python_exception_normal", python_exception_observed),
            ):
                if present:
                    labels.append(kind)
            if labels:
                classification = labels[0]
            elif termination == "harness-stop":
                classification = "harness_stopped"
            elif returncode is not None:
                classification = "process_exited_unclassified"
            else:
                classification = "no_failure_evidence"
            streams = {name: stream.report() for name, stream in self._streams.items()}
            incomplete = any(
                stream["bytes_dropped"] or stream["overlong_lines"] or stream["sink_write_failed"]
                or stream["partial_lines_discarded"] or stream["pending_bytes"]
                for stream in streams.values())
            incomplete = incomplete or bool(
                self._counts["malformed_log"] or self._counts["malformed_qmp"]
                or self._counts["capture_error"])
            return {
                "schema": "evo-guest-observation-v1",
                "classification": classification, "labels": labels,
                "bug_confirmed": False,
                "counts": counts,
                "last_reset": deepcopy(self._last_reset) if counts.get("qmp_reset") else None,
                "guest_state": self._state.copy(),
                "guest_state_scope": "last supplied sample, not necessarily failure-time state",
                "records": deepcopy(list(self._records)),
                "register_samples": deepcopy(list(self._register_samples)),
                "register_samples_evicted": max(0, self._sample_count - self.limits.records),
                "records_evicted": max(0, self._sequence - self.limits.records),
                "logs": streams, "capture_incomplete": incomplete,
                "limits": asdict(self.limits),
                "process": {"returncode": returncode, "status_source": status_source,
                            "termination": termination, "signal": signum,
                            "host_crash_evidence": host_crash},
                "harness_error": _text(harness_error, 512),
                "migration_allowed": False,
                "snapshot_state_complete": False,
                "hardware_acceptance_eligible": False,
            }


class StderrCapture:
    """Drain a child's stderr continuously, including after its storage cap."""

    def __init__(self, observer: GuestObserver, stream: BinaryIO, sink: BinaryIO):
        self.observer, self.stream, self.sink = observer, stream, sink
        self.error = None
        with observer._lock:
            log = observer._streams["stderr"]
            if log.seen or log.closed or log.sink not in (None, sink):
                raise ValueError("Capture needs a fresh observer stderr stream")
            log.sink = sink
        self.thread = Thread(target=self._drain, name="evo-stderr", daemon=True)
        self.thread.start()

    def _drain(self):
        try:
            read = getattr(self.stream, "read1", self.stream.read)
            while data := read(READ_CHUNK):
                if self.error is None:
                    try:
                        self.observer.feed_log(data)
                    except (OSError, ValueError) as error:
                        self._failed(error)
            self.observer.finish_log()
            self.sink.flush()
        except (OSError, ValueError) as error:
            self._failed(error)

    def _failed(self, error):
        if self.error is None:
            self.error = str(error)[:512]
            with self.observer._lock:
                self.observer._record("capture_error", "stderr", reason=self.error)

    def check(self):
        """Raise any reader/sink failure on the controlling thread."""
        if self.error is not None:
            raise OSError(f"Bounded stderr capture failed: {self.error}")

    def finish(self, timeout: float = 3):
        """Join after stopping the producer; never wait indefinitely for EOF."""
        self.thread.join(timeout)
        if self.thread.is_alive():
            self._failed(OSError("stderr reader did not reach EOF"))
        try:
            self.check()
        finally:
            if not self.thread.is_alive():
                self.stream.close()


class ObservedQMP:
    """Single-owner, bounded QMP transport with an exactly-once event callback."""

    def __init__(self, connection: socket.socket, on_event, *, use_ids=True):
        self.connection, self.on_event = connection, on_event
        self.buffer = bytearray()
        self.serial = 0
        self.use_ids = use_ids

    def message(self, deadline: float) -> dict:
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("QMP command deadline")
            self.connection.settimeout(remaining)
            data = self.connection.recv(min(READ_CHUNK, QMP_BYTES + 1 - len(self.buffer)))
            if not data:
                raise ConnectionError("QMP disconnected")
            self.buffer.extend(data)
            if len(self.buffer) > QMP_BYTES:
                raise ValueError("QMP message exceeds byte cap")
        line, _, rest = self.buffer.partition(b"\n")
        self.buffer = bytearray(rest)
        try:
            response = json.loads(line)
        except (ValueError, RecursionError) as error:
            raise ValueError("Malformed QMP JSON") from error
        if not isinstance(response, dict):
            raise ValueError("QMP response must be an object")
        return response

    def command(self, name, arguments=None, timeout=3):
        self.serial += 1
        request = {"execute": name}
        if self.use_ids:
            request["id"] = self.serial
        if arguments is not None:
            request["arguments"] = arguments
        encoded = json.dumps(request).encode() + b"\n"
        if len(encoded) > QMP_BYTES:
            raise ValueError("QMP request exceeds byte cap")
        deadline = time.monotonic() + timeout
        self.connection.settimeout(timeout)
        self.connection.sendall(encoded)
        for _ in range(QMP_MESSAGES):
            if time.monotonic() >= deadline:
                raise TimeoutError("QMP command deadline")
            response = self.message(deadline)
            if "event" in response:
                self.on_event(response)
                continue
            if self.use_ids and response.get("id") != self.serial:
                raise ValueError("QMP response ID mismatch")
            if "error" in response:
                raise RuntimeError(f"QMP {name}: {str(response['error'])[:512]}")
            if "return" not in response:
                raise ValueError("QMP response has no return value")
            return response["return"]
        raise ValueError("QMP event count exceeds cap")


def sample_registers(command, observer: GuestObserver, phase: str) -> dict:
    """Sample without stop/MMIO operations; report transport failures explicitly."""
    try:
        command("query-status")
        return observer.observe_registers(
            command("human-monitor-command", {"command-line": "info registers"}), phase=phase)
    except (OSError, RuntimeError, AssertionError, ValueError) as error:
        observer.registers_unavailable(f"{phase}: {error}", phase=phase)
        return observer.report()["guest_state"]


def wait_observed(process, observer: GuestObserver, capture: StderrCapture,
                  qmp_path, timeout: float) -> int:
    """Wait with a deadline, bounded QMP polling, and no deliberate CPU stops."""
    deadline = time.monotonic() + timeout
    connection = socket.socket(socket.AF_UNIX)
    client = None
    retry_until = min(deadline, time.monotonic() + 3)
    try:
        while process.poll() is None and time.monotonic() < retry_until:
            try:
                connection.settimeout(max(0.001, retry_until - time.monotonic()))
                connection.connect(str(qmp_path))
                client = ObservedQMP(connection, observer.observe_qmp)
                if "QMP" not in client.message(retry_until):
                    raise ValueError("Missing QMP greeting")
                client.command("qmp_capabilities")
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.02)
            except (OSError, RuntimeError, ValueError) as error:
                observer.registers_unavailable(f"QMP startup: {error}")
                client = None
                break
        if client is None:
            observer.registers_unavailable("QMP unavailable before process exit/startup deadline")
        next_sample = 0.0
        while process.poll() is None:
            capture.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, timeout)
            if client is not None and time.monotonic() >= next_sample:
                state = sample_registers(client.command, observer, "running")
                if state["source"] is None:
                    client = None
                next_sample = time.monotonic() + 1
            try:
                return process.wait(timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                continue
        return process.returncode
    finally:
        connection.close()


def crash_lead(report: dict) -> bool:
    """Select evidence-backed investigation leads, never screen/timeout/loader errors."""
    return bool(set(report["labels"]) & {
        "guest_arm_fault", "guest_arm_lockup", "guest_panic",
        "host_qemu_crash", "guest_reset_observed",
        "guest_reset_requested",
    })


def diagnostic_prefix(path, limit: int) -> str:
    """Read only complete newline-terminated records from a bounded capture."""
    with path.open("rb") as stream:
        raw = stream.read(limit)
    if not raw.endswith(b"\n"):
        raw = raw.rpartition(b"\n")[0]
    return raw.decode("utf-8", "replace")


def host_loader_rejection(diagnostics: str) -> str | None:
    """Recognize exact board loader errors, not firmware rejection evidence."""
    for line in diagnostics.splitlines():
        for reason in HOST_LOADER_REASONS:
            if line == reason or line.endswith(": " + reason):
                return reason
    return None
