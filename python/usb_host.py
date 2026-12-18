# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded full-speed USB host transactions through the guest FOTG controller."""

import json
import struct
import time
from collections import deque


class USBTransferError(RuntimeError):
    """The guest or virtual controller rejected a USB transaction."""


class USBHost:
    """Issue packet transactions, never guest memory or filesystem writes."""

    def __init__(self, machine, timeout=3.0):
        if not 0 < timeout <= 30:
            raise ValueError("USB timeout must be in (0,30] seconds")
        self.machine = machine
        self.timeout = timeout
        self.transactions = 0
        self.last_status = None
        self.last_result = None
        self.received = bytearray()
        self.controls = []
        self.serial_frames = deque(maxlen=32)
        self._clear_configuration()

    def _clear_configuration(self):
        self.reset_count = self.machine.reset_count
        self.address = 0
        self.bulk_in = self.bulk_out = self.interface = None
        self.device_descriptor = self.configuration_descriptor = None
        self.received.clear()

    def _check_reset(self):
        if self.reset_count != self.machine.reset_count:
            self._clear_configuration()
            raise USBTransferError("Machine reset; reattach and enumerate USB again")

    def packet(self, token, endpoint=0, data=b"", length=0):
        bus_event = token in ("attach", "detach", "reset", "status")
        if not bus_event:
            self._check_reset()
        request = {"token": token, "address": 0 if bus_event else self.address,
                   "endpoint": endpoint, "length": length, "data": data.hex()}
        self.machine.command("qom-set", {
            "path": "/machine", "property": "x-usb-host-packet",
            "value": json.dumps(request)})
        result = json.loads(self.machine.command("qom-get", {
            "path": "/machine", "property": "x-usb-host-packet"}))
        self.transactions += 1
        self.last_status = result["status"]
        self.last_result = result
        if result["status"] == "disconnected" or (
                result["status"] == "ack" and token in ("attach", "reset", "detach")):
            self._clear_configuration()
        else:
            self._check_reset()
        return result["status"], bytes.fromhex(result["data"])

    def transact(self, token, endpoint=0, data=b"", length=0, deadline=None):
        deadline = deadline or time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            status, received = self.packet(token, endpoint, data, length)
            if status == "ack":
                return received
            if status == "disconnected" and token != "reset":
                raise USBTransferError(f"USB disconnected during {token} EP{endpoint}")
            if status not in ("nak", "disconnected", "no-response"):
                raise USBTransferError(f"{token} EP{endpoint}: {status}")
            if self.machine.process.poll() is not None:
                raise USBTransferError("QEMU exited during USB transaction")
            time.sleep(0.002)
        raise TimeoutError(f"USB {token} EP{endpoint}: {self.last_result}")

    def attach(self):
        self._clear_configuration()
        self.transact("attach")
        self.transact("reset")
        self._wait_bus(10_000_000, reset=True)

    def _wait_bus(self, delay_ns, *, reset=False):
        deadline = time.monotonic() + self.timeout
        ready_at = self.last_result["virtual_ns"] + delay_ns
        while time.monotonic() < deadline:
            self.transact("status", deadline=deadline)
            if (self.last_result["virtual_ns"] >= ready_at
                    and (not reset or not self.last_result["group2"] & 1)):
                return
            time.sleep(0.002)
        raise TimeoutError("Guest USB reset recovery" if reset else "Guest USB detach deadline")

    def reconnect(self):
        self.transact("detach")
        # Let the guest process removal before presenting the same cable again.
        self._wait_bus(600_000_000)
        self.attach()
        return self.enumerate_cdc()

    def control(self, kind, request, value=0, index=0, data=b"", length=0):
        if not 0 <= length <= 4096 or len(data) > 4096:
            raise ValueError("Control transfer exceeds bounded host buffer")
        incoming = bool(kind & 0x80)
        if incoming and data or not incoming and length:
            raise ValueError("Control transfer direction and data disagree")
        size = length if incoming else len(data)
        setup = struct.pack("<BBHHH", kind, request, value, index, size)
        if len(self.controls) < 64:
            self.controls.append({"setup": setup.hex(), "complete": False})
        deadline = time.monotonic() + self.timeout
        self.transact("setup", data=setup, deadline=deadline)
        result = bytearray()
        if incoming:
            while len(result) < size:
                chunk = self.transact("in", length=64,
                                      deadline=deadline)
                if len(result) + len(chunk) > size:
                    raise USBTransferError("Control IN babble exceeds wLength")
                result.extend(chunk)
                if len(chunk) < 64:
                    break
            self.transact("out", deadline=deadline)
        else:
            for offset in range(0, size, 64):
                self.transact("out", data=data[offset:offset + 64],
                              deadline=deadline)
            if self.transact("in", length=64, deadline=deadline):
                raise USBTransferError("Nonempty control status packet")
        if self.controls:
            self.controls[-1]["complete"] = True
            self.controls[-1]["response"] = bytes(result).hex()
        return bytes(result)

    def enumerate_cdc(self):
        descriptor = self.control(0x80, 6, 0x100, length=18)
        if len(descriptor) != 18 or descriptor[:2] != b"\x12\x01":
            raise USBTransferError("Invalid guest device descriptor")
        if descriptor[7] != 64:
            raise USBTransferError("Only 64-byte EP0 is currently supported")
        self.device_descriptor = descriptor
        self.control(0, 5, 1)
        self.address = 1
        header = self.control(0x80, 6, 0x200, length=9)
        if len(header) != 9 or header[:2] != b"\x09\x02":
            raise USBTransferError("Invalid configuration header")
        size = int.from_bytes(header[2:4], "little")
        config = self.control(0x80, 6, 0x200, length=size)
        interface, bulk_in, bulk_out = cdc_endpoints(config)
        self.control(0, 9, config[5])
        self.control(0x21, 0x20, index=interface,
                     data=struct.pack("<IBBB", 115200, 0, 0, 8))
        self.control(0x21, 0x22, 3, interface)
        self.interface, self.bulk_in, self.bulk_out = interface, bulk_in, bulk_out
        self.configuration_descriptor = config
        return {"device": descriptor.hex(), "configuration": config.hex(),
                "control_interface": self.interface,
                "bulk_in": self.bulk_in, "bulk_out": self.bulk_out}

    def write(self, data, timeout_ms=3000):
        self._check_reset()
        if self.bulk_out is None:
            raise USBTransferError("CDC is not configured")
        self.serial_frames.append({"direction": "out", "bytes": len(data),
                                   "prefix": data[:256].hex()})
        deadline = time.monotonic() + timeout_ms / 1000
        # CDC is a byte stream. A host write boundary is not an empty USB packet.
        for offset in range(0, len(data), 64):
            self.transact("out", self.bulk_out, data[offset:offset + 64],
                          deadline=deadline)
        return len(data)

    def read(self, timeout_ms=3000):
        self._check_reset()
        if self.bulk_in is None:
            raise USBTransferError("CDC is not configured")
        deadline = time.monotonic() + timeout_ms / 1000
        while b"\r" not in self.received:
            self.received.extend(self.transact(
                "in", self.bulk_in, length=64, deadline=deadline))
            if len(self.received) > 8192:
                raise USBTransferError("CDC receive frame exceeds 8192 bytes")
        end = self.received.index(13) + 1
        result = bytes(self.received[:end])
        del self.received[:end]
        self.serial_frames.append({"direction": "in", "bytes": len(result),
                                   "prefix": result[:256].hex()})
        return result


def cdc_endpoints(config):
    """Discover the single supported CDC function from guest descriptors."""
    if len(config) < 9 or config[:2] != b"\x09\x02":
        raise USBTransferError("Invalid configuration descriptor")
    if int.from_bytes(config[2:4], "little") != len(config):
        raise USBTransferError("Incomplete configuration descriptor")
    control = None
    interface_class = None
    endpoints = {}
    offset = 0
    while offset < len(config):
        size = config[offset]
        if size < 2 or offset + size > len(config):
            raise USBTransferError("Invalid descriptor extent")
        item = config[offset:offset + size]
        if item[1] == 4:
            if size != 9 or item[3]:
                raise USBTransferError("Unsupported interface descriptor")
            interface_class = item[5]
            if interface_class == 2:
                if control is not None:
                    raise USBTransferError("Multiple CDC functions unsupported")
                control = item[2]
        elif item[1] == 5 and interface_class == 10:
            if size < 7 or item[3] & 3 != 2:
                raise USBTransferError("Expected CDC bulk endpoint")
            address = item[2]
            if address & 0x70 or not 1 <= address & 15 <= 8:
                raise USBTransferError("Unsupported endpoint number")
            if int.from_bytes(item[4:6], "little") != 64:
                raise USBTransferError("Expected full-speed 64-byte bulk packets")
            direction = "in" if address & 0x80 else "out"
            if direction in endpoints:
                raise USBTransferError("Duplicate CDC bulk endpoint")
            endpoints[direction] = address & 15
        offset += size
    if control is None or set(endpoints) != {"in", "out"}:
        raise USBTransferError("Guest did not expose a supported CDC function")
    return control, endpoints["in"], endpoints["out"]
