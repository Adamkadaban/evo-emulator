# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded USB host/controller regressions."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import unittest

from _paths import PROFILES_DIR
import test_machine as board
from test_clcd import SecureDebugBus
from usb_host import USBHost, USBTransferError, cdc_endpoints


class DescriptorTests(unittest.TestCase):
    def test_descriptor_discovery_and_truncation(self):
        data = bytes.fromhex(
            "090230000201008032"
            "090400000102020100"
            "07058303080010"
            "09040100020a000000"
            "07050102400000"
            "07058202400000")
        self.assertEqual(cdc_endpoints(data), (0, 2, 1))
        for size in range(len(data)):
            with self.assertRaises(USBTransferError):
                cdc_endpoints(data[:size])


class PacketTests(unittest.TestCase):
    @contextmanager
    def machine(self, **options):
        with tempfile.TemporaryDirectory(prefix="usb-packet-") as name:
            root = Path(name)
            flash = root / "flash"
            board.flash_image(flash)
            directory = PROFILES_DIR
            with board.Machine(
                    flash, accelerator="tcg", gdb=True,
                    fotg_profile=directory / "fotg-virtual-host.json",
                    tcpc_profile=directory / "tcpc-local-software.json", **options) as machine:
                secure = SecureDebugBus(machine)
                secure.write(0x50204028, 0)
                secure.write(0x50204018, 0)
                secure.write(0x5020401c, 0xffffffff)
                machine.secure = secure
                yield machine, USBHost(machine)

    @staticmethod
    def write(machine, offset, value):
        machine.io(f"writel {0x40003000 + offset:#x} {value:#x}")

    @staticmethod
    def read(machine, offset):
        return int(machine.io(f"readl {0x40003000 + offset:#x}"), 0)

    def prepare(self, machine, host):
        self.write(machine, 0x100, 0x24)
        self.write(machine, 0x114, 0)
        self.assertEqual(host.packet("attach")[0], "ack")
        self.assertEqual(host.packet("reset")[0], "ack")
        self.assertEqual(self.read(machine, 0x14c) & 1, 1)
        self.write(machine, 0x14c, 1)
        self.assertEqual(self.read(machine, 0x14c), 0)

    def test_setup_fifo_and_control_status(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            data = bytes.fromhex("0005010000000000")
            self.assertEqual(host.packet("setup", data=data)[0], "ack")
            self.assertEqual(self.read(machine, 0x144), 1)
            self.write(machine, 0x1c0, 0x10)
            words = [self.read(machine, 0x1d0), self.read(machine, 0x1d0)]
            self.assertEqual(b"".join(w.to_bytes(4, "little") for w in words), data)
            self.assertEqual(self.read(machine, 0x144) & 1, 0)
            self.write(machine, 0x104, 1)
            self.write(machine, 0x120, 1)
            self.assertEqual(host.packet("in", length=64), ("ack", b""))
            self.assertEqual(self.read(machine, 0x144) & 8, 8)

    def test_fifo_out_dma_and_in_response(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x104, 0x80)
            self.write(machine, 0x1a0, 0x33333100)
            self.write(machine, 0x1a8, 0x0f0f1201)
            self.write(machine, 0x1ac, 0x2222)
            self.write(machine, 0x180, 64)
            self.write(machine, 0x164, 64)
            payload = b"guest-dma"
            self.assertEqual(host.packet("out", 1, payload)[0], "ack")
            self.assertEqual(self.read(machine, 0x1b0), len(payload))
            self.write(machine, 0x1cc, 0x20000100)
            self.write(machine, 0x1c0, 1)
            self.write(machine, 0x1c8, (len(payload) << 8) | 1)
            self.assertEqual(self.read(machine, 0x14c) & 0x80, 0x80)
            machine.secure.write(0x50204018, 0)
            machine.secure.write(0x5020401c, 0)
            actual = machine.io(f"read 0x20000100 {len(payload)}")
            self.assertEqual(bytes.fromhex(actual.removeprefix("0x")), payload)
            machine.secure.write(0x50204018, 0)
            machine.secure.write(0x5020401c, 0xffffffff)
            self.assertEqual(self.read(machine, 0x1b0), 0)
            self.write(machine, 0x14c, 0x80)
            self.write(machine, 0x1c0, 2)
            self.write(machine, 0x1cc, 0x20000100)
            self.write(machine, 0x1c8, (len(payload) << 8) | 3)
            self.assertEqual(host.packet("in", 2, length=64), ("ack", payload))

    def test_invalid_packet_does_not_change_bus(self):
        with self.machine() as (machine, host):
            with self.assertRaises(AssertionError):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-usb-host-packet",
                    "value": json.dumps({"token": "attach", "address": 0,
                                         "endpoint": 0, "length": 0, "data": "ff"})})
            self.assertEqual(host.packet("reset")[0], "disconnected")

    def test_vendor_setup_dma_requires_guest_enable_and_acks_w1c(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            setup = bytes.fromhex("8006000100001200")
            self.assertEqual(host.packet("setup", data=setup)[0], "ack")
            self.write(machine, 0x304, 0x20000200)
            self.write(machine, 0x300, 0x801)
            self.assertEqual(self.read(machine, 0x300), 0x801)
            self.assertEqual(self.read(machine, 0x328), 0)
            self.write(machine, 0x330, 1)
            self.assertEqual(self.read(machine, 0x300), 0)
            self.assertEqual(self.read(machine, 0x328), 1)
            self.write(machine, 0x328, 0)
            self.assertEqual(self.read(machine, 0x328), 1)
            self.write(machine, 0x328, 2)
            self.assertEqual(self.read(machine, 0x328), 1)
            self.write(machine, 0x328, 1)
            self.assertEqual(self.read(machine, 0x328), 0)
            machine.secure.write(0x50204018, 0)
            machine.secure.write(0x5020401c, 0)
            actual = machine.io("read 0x20000200 8")
            self.assertEqual(bytes.fromhex(actual.removeprefix("0x")), setup)

    def test_bus_reset_cancels_pending_vendor_dma_and_old_completion(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x330, 1)
            self.write(machine, 0x304, 0x20000200)
            self.write(machine, 0x300, 0x1001)
            self.assertEqual(self.read(machine, 0x300) & 1, 1)
            self.assertEqual(host.packet("reset")[0], "ack")
            self.assertEqual(self.read(machine, 0x300) & 1, 0)
            self.assertEqual(self.read(machine, 0x328), 0)
            self.assertEqual(self.read(machine, 0x104), 0)
            self.assertEqual(self.read(machine, 0x14c), 1)

    def test_usb_charging_input_follows_cable_not_mcu_reset(self):
        profile = PROFILES_DIR / "gpio-unplugged-comparator-high.json"
        with self.machine(gpio_profile=profile) as (machine, host):
            def pads():
                return int(machine.io("readl 0x40105004"), 0)

            self.assertEqual(pads(), 0xa00)
            self.prepare(machine, host)
            self.assertEqual(pads(), 0x800)
            machine.command("system_reset")
            machine.command("query-status")
            self.assertEqual(pads(), 0x800)
            for enabled, expected in ((False, 0xa00), (True, 0x800)):
                machine.command("qom-set", {"path": "/machine", "property": "x-usb-charging",
                                            "value": enabled})
                self.assertEqual(pads(), expected)
                self.assertEqual(self.read(machine, 0x80) & 0x30000, 0x20000)
            host.transact("detach")
            self.assertEqual(pads(), 0xa00)
            host.transact("attach")
            machine.command("qom-set", {"path": "/machine", "property": "x-gpio-input-levels",
                                        "value": "0x801"})
            host.transact("detach")
            self.assertEqual(pads(), 0x801)

    def test_reset_and_detach_discard_old_connection(self):
        for token in ("reset", "detach"):
            with self.subTest(token=token), self.machine() as (machine, host):
                self.prepare(machine, host)
                self.write(machine, 0x104, 0x81)
                host.address = 1
                host.bulk_out, host.bulk_in, host.interface = 1, 2, 0
                host.received.extend(b"old\r")
                self.write(machine, 0x1a0, 0x33333100)
                self.write(machine, 0x1a8, 0x0f0f1201)
                self.write(machine, 0x1ac, 0x2222)
                self.write(machine, 0x180, 64)
                self.write(machine, 0x164, 0x8040)
                self.assertEqual(host.packet("in", 2, length=64), ("ack", b""))
                self.assertEqual(host.packet("out", 1)[0], "ack")
                self.assertEqual(self.read(machine, 0x150), 1)
                self.assertEqual(self.read(machine, 0x154), 2)
                self.write(machine, 0x164, 0x8040)
                self.assertEqual(host.packet(token)[0], "ack")
                for offset in (0x104, 0x144, 0x148, 0x150, 0x154, 0x328):
                    self.assertEqual(self.read(machine, offset), 0, hex(offset))
                self.assertEqual(self.read(machine, 0x164) & 0x8000, 0)
                self.assertEqual(host.address, 0)
                self.assertFalse(host.received)
                with self.assertRaisesRegex(USBTransferError, "not configured"):
                    host.read()
                if token == "detach":
                    self.assertEqual(host.packet("reset")[0], "disconnected")
                    self.assertEqual(host.packet("attach")[0], "ack")
                    self.assertEqual(host.packet("reset")[0], "ack")
                setup = bytes.fromhex("8006000100001200")
                self.assertEqual(host.packet("setup", data=setup)[0], "ack")

    def test_mcu_reset_preserves_cable_but_invalidates_cdc(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            host.address = 1
            host.bulk_in, host.bulk_out = 2, 1
            host.received.extend(b"stale\r")
            machine.command("system_reset")
            machine.command("query-status")
            self.assertEqual(self.read(machine, 0x80) & 0x30000, 0x20000)
            result = json.loads(machine.command("qom-get", {
                "path": "/machine", "property": "x-usb-host-packet"}))
            self.assertEqual(result["status"], "disconnected")
            with self.assertRaises(USBTransferError):
                host.read()
            self.assertFalse(host.received)
            self.assertEqual(host.packet("reset")[0], "disconnected")
            self.write(machine, 0x100, 0x24)
            self.write(machine, 0x114, 0)
            self.assertEqual(host.packet("reset")[0], "ack")

    def test_cdc_full_packets_do_not_inject_empty_out(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x104, 0x80)
            self.write(machine, 0x1a0, 0x33333300)
            self.write(machine, 0x1a8, 0x0f0f0f01)
            self.write(machine, 0x1ac, 0x22)
            self.write(machine, 0x180, 64)
            host.bulk_out = 1
            for length in (63, 64, 65, 128):
                with self.subTest(length=length):
                    self.write(machine, 0x1b0, 0x1000)
                    self.write(machine, 0x150, 1)
                    self.assertEqual(host.write(bytes(length)), length)
                    self.assertEqual(self.read(machine, 0x1b0), length)
                    self.assertEqual(self.read(machine, 0x150), 0)
                    if length % 64 == 0:
                        self.assertEqual(host.packet("out", 1, b"next")[0], "ack")

    def test_power_off_fifo_reset_with_echoed_byte_count(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x104, 0x80)
            self.write(machine, 0x1a0, 0x33333320)
            self.write(machine, 0x1a8, 0x0f010f0f)
            self.write(machine, 0x1ac, 0x00220000)
            self.write(machine, 0x180, 64)
            self.assertEqual(host.packet("out", 1, bytes(10))[0], "ack")
            count = self.read(machine, 0x1b8)
            self.assertEqual(count, 10)
            self.write(machine, 0x1b8, count | 0x1000)
            self.assertEqual(self.read(machine, 0x1b8), 0)
            self.assertEqual(self.read(machine, 0x148) & 0x30, 0)
            self.assertEqual(host.packet("out", 1, b"new")[0], "ack")

    def test_short_packet_tracks_configured_endpoint_size(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x104, 0x80)
            self.write(machine, 0x1a0, 0x33313100)
            self.write(machine, 0x1a8, 0x0f0f1301)
            self.write(machine, 0x1ac, 0x2322)
            self.write(machine, 0x180, 16)
            self.write(machine, 0x168, 16)
            for _ in range(2):
                self.assertEqual(host.packet("out", 1, bytes(16))[0], "ack")
                self.assertEqual(self.read(machine, 0x148) & 3, 1)
            self.assertEqual(host.packet("out", 1, b"x")[0], "ack")
            self.assertEqual(self.read(machine, 0x148) & 3, 3)
            self.assertEqual(host.packet("in", 3, length=16)[0], "nak")
            self.write(machine, 0x168, 0x8010)
            self.assertEqual(host.packet("in", 3, length=16), ("ack", b""))

    def test_reserved_inactive_reset_clears_selector_without_starting_dma(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x330, 1)
            self.write(machine, 0x1c0, 2)
            self.write(machine, 0x1c0, 0x1000)
            self.write(machine, 0x1c4, 0x1000)
            self.assertEqual(self.read(machine, 0x1c0), 0)
            self.assertEqual(self.read(machine, 0x1c8) & 1, 0)
            self.assertEqual(self.read(machine, 0x328), 0)

    def test_zlp_is_completed_by_host_in_not_command_write(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.write(machine, 0x104, 0x80)
            self.write(machine, 0x1a0, 0x33333300)
            self.write(machine, 0x1a8, 0x0f0f0f11)
            self.write(machine, 0x1ac, 0x22)
            self.write(machine, 0x160, 0x8040)
            self.assertEqual(self.read(machine, 0x154), 0)
            self.assertEqual(self.read(machine, 0x160) & 0x8000, 0x8000)
            self.assertEqual(host.packet("in", 1, length=64), ("ack", b""))
            self.assertEqual(self.read(machine, 0x154), 1)
            self.assertEqual(self.read(machine, 0x160) & 0x8000, 0)
            self.assertEqual(self.read(machine, 0x14c) & 0x20, 0x20)

    def test_control_out_waits_for_setup_and_status_waits_for_guest_done(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            setup = bytes.fromhex("2120000000000700")
            self.assertEqual(host.packet("setup", data=setup)[0], "ack")
            self.assertEqual(host.packet("out", data=b"1234567")[0], "nak")
            self.assertEqual(host.packet("in", length=64)[0], "nak")
            self.assertEqual(self.read(machine, 0x144), 1)
            self.write(machine, 0x1c0, 0x10)
            self.read(machine, 0x1d0)
            self.read(machine, 0x1d0)
            self.assertEqual(host.packet("in", length=64)[0], "nak")
            self.assertEqual(self.read(machine, 0x144), 0)
            self.assertEqual(host.packet("out", data=b"1234567")[0], "ack")
            self.assertEqual(host.packet("in", length=64)[0], "nak")
            self.assertEqual(self.read(machine, 0x144), 4)
            self.write(machine, 0x1cc, 0x20000200)
            self.write(machine, 0x1c8, 0x701)
            self.write(machine, 0x120, 1)
            self.assertEqual(host.packet("in", length=64), ("ack", b""))
            self.assertEqual(self.read(machine, 0x144) & 8, 8)

    def test_new_setup_aborts_old_transfer_and_in_cannot_split_packets(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.assertEqual(host.packet("setup", data=bytes.fromhex("8006000100001200"))[0], "ack")
            self.assertEqual(host.packet("setup", data=bytes.fromhex("0005010000000000"))[0], "ack")
            self.assertEqual(self.read(machine, 0x144), 0x21)
            with self.assertRaises(AssertionError):
                host.packet("in", length=1)

    def test_early_control_done_ends_short_data_and_completion_stays_latched(self):
        with self.machine() as (machine, host):
            self.prepare(machine, host)
            self.assertEqual(host.packet("setup", data=bytes.fromhex("8006000100004000"))[0], "ack")
            self.write(machine, 0x1c0, 0x10)
            self.read(machine, 0x1d0)
            self.read(machine, 0x1d0)
            self.write(machine, 0x120, 1)
            self.assertEqual(host.packet("in", length=64), ("ack", b""))
            self.assertEqual(host.packet("out"), ("ack", b""))
            self.assertEqual(self.read(machine, 0x144) & 8, 8)
            self.assertEqual(host.packet("setup", data=bytes.fromhex("0005010000000000"))[0], "ack")
            self.assertEqual(self.read(machine, 0x144), 9)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", type=Path)
    args, extra = parser.parse_known_args()
    if args.qemu:
        board.BINARY = args.qemu.resolve(strict=True)
    else:
        PacketTests = unittest.skip("Pass --qemu for controller tests")(PacketTests)
    unittest.main(argv=[__file__, *extra])
