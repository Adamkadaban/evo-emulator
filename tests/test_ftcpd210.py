# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded FTCPD210 regressions."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest

from _paths import PROFILES_DIR, PYTHON_DIR, QEMU_DIR
import test_machine as board


BASE = 0x4010C000
INIT_NS = 1_000_000


def transaction_unit(compile_commands, source_code=None):
    """Compile in private scratch using read-only QEMU build configuration."""
    rows = json.loads(compile_commands.read_text())
    row = next(r for r in rows if r["file"].endswith("evo-ftrtc011.c"))
    args = shlex.split(row["command"])
    command = []
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in ("-o", "-MF", "-MQ", "-MT"):
            skip = True
        elif arg in ("-c", "-MD", "-MMD") or arg == row["file"]:
            continue
        else:
            command.append(arg)
    with tempfile.TemporaryDirectory(
            prefix="tcpc-unit-", dir=Path.cwd()) as folder:
        root = Path(folder)
        source = root / "transaction.c"
        binary = root / "transaction"
        source.write_text(source_code if source_code is not None else r'''
#include "evo-ftcpd210.c"

static unsigned failures;
static unsigned irq_calls;

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return 0;
}

void timer_mod(QEMUTimer *timer, int64_t when)
{
    timer->expire_time = when;
}

void timer_del(QEMUTimer *timer)
{
    timer->expire_time = -1;
}

void qemu_set_irq(qemu_irq irq, int level)
{
    irq_calls++;
}

static MemTxResult reject(void *opaque, hwaddr address, unsigned size,
                          bool write, MemTxAttrs attrs, const char *reason)
{
    failures++;
    return MEMTX_ERROR;
}

int main(void)
{
    EvoFTCPD210 s = { .unsupported = reject };
    uint8_t before[sizeof(s.registers)];
    uint64_t value = UINT64_MAX;
    MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;

    s.registers[0x10] = 2;
    s.registers[0x12] = 2;
    memcpy(before, s.registers, sizeof(before));
    /* Valid W1C bytes followed by an unsupported mask bit: no partial ACK. */
    assert(tcpc_write(&s, 0x10, 0x80000002, 4, attrs) == MEMTX_ERROR);
    assert(!memcmp(before, s.registers, sizeof(before)));
    assert(failures == 1 && irq_calls == 0);
    /* Valid mask bytes followed by unsupported lanes: no partial mask. */
    assert(tcpc_write(&s, 0x14, 0x00008040, 4, attrs) == MEMTX_ERROR);
    assert(!memcmp(before, s.registers, sizeof(before)));
    assert(failures == 2 && irq_calls == 0);
    /* A bad final role-control lane must not commit the preceding controls. */
    assert(tcpc_write(&s, 0x18, 0x00800000, 4, attrs) == MEMTX_ERROR);
    assert(!memcmp(before, s.registers, sizeof(before)));
    assert(failures == 3 && irq_calls == 0);
    assert(tcpc_read(&s, 0x14, &value, 4, attrs) == MEMTX_ERROR);
    assert(value == UINT64_MAX);
    assert(failures == 4 && irq_calls == 0);
    s.vendor[0] = 0x55aa0000;
    assert(tcpc_write(&s, 0x84, 0, 4, attrs) == MEMTX_ERROR);
    assert(s.vendor[0] == 0x55aa0000);
    assert(failures == 5 && irq_calls == 0);
    assert(tcpc_write(&s, 0x10, 0x00020002, 4, attrs) == MEMTX_OK);
    assert(s.registers[0x10] == 0 && s.registers[0x12] == 2);
    assert(irq_calls == 1);
    assert(tcpc_read(&s, 0x10, &value, 4, attrs) == MEMTX_OK);
    assert(value == 0x00020000);
    return 0;
}
''')
        command += [
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-iquote", str(QEMU_DIR),
            str(source), "-o", str(binary),
        ]
        subprocess.run(command, cwd=row["directory"], check=True, timeout=60,
                       env=os.environ | {"TMPDIR": str(root)})
        subprocess.run([binary], check=True, timeout=5)
    if source_code is None:
        print("TCPC transactional rejection unit: PASS")


class TCPCTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="evo-tcpc-", dir=Path.cwd())
        self.root = Path(self.temp.name)
        self.previous_tempdir = tempfile.tempdir
        tempfile.tempdir = str(self.root)
        self.flash = self.root / "flash.bin"
        board.flash_image(self.flash)
        profile = PROFILES_DIR / "tcpc-virtual-disconnected.json"
        self.defaults = json.loads(profile.read_text())

    def tearDown(self):
        tempfile.tempdir = self.previous_tempdir
        self.temp.cleanup()

    def profile(self, **changes):
        path = self.root / "tcpc.json"
        path.write_text(json.dumps(self.defaults | changes))
        return path

    @contextmanager
    def machine(self, **changes):
        with board.Machine(self.flash, accelerator="qtest",
                           tcpc_profile=self.profile(**changes)) as machine:
            machine.command("cont")
            machine.io("irq_intercept_in /machine/armv7m")
            yield machine

    def read(self, machine, offset, size="w"):
        return int(machine.io(f"read{size} {BASE + offset:#x}"), 0)

    def write(self, machine, offset, value, size="w"):
        machine.io(f"write{size} {BASE + offset:#x} {value:#x}")

    def step(self, machine, ns=INIT_NS):
        machine.io(f"clock_step {ns}")

    def irq(self, machine):
        self.read(machine, 0x10)
        return machine.irq_levels.get(28, False)

    def assert_stops(self, machine, command, reason):
        machine.qtest.write((command + "\n").encode())
        self.assertEqual(machine.process.wait(timeout=5), 1, machine.stderr())
        self.assertIn(reason, machine.stderr())

    def test_signed_probe_reads_busy_then_initialized_then_identity_stops(self):
        with self.machine() as machine:
            for _ in range(8):
                self.assertEqual(self.read(machine, 0x1E), 0x40)
            self.step(machine, INIT_NS - 1)
            self.assertEqual(self.read(machine, 0x1E), 0x40)
            self.step(machine, 1)
            self.assertEqual(self.read(machine, 0x1E), 0)
            self.assertFalse(self.irq(machine))
            self.assert_stops(machine, f"readw {BASE:#x}",
                              "tcpc-identity-or-capability-unresolved")

    def test_init_event_without_polling_and_masked_power_change_irq(self):
        with self.machine() as machine:
            self.write(machine, 0x14, 0x40, "b")
            self.step(machine)
            self.assertEqual(self.read(machine, 0x10), 2)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x12, 2)
            self.assertTrue(self.irq(machine))
            self.assertFalse(machine.irq_levels.get(16, False))
            self.write(machine, 0x12, 0)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x12, 2)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 2)
            self.assertFalse(self.irq(machine))
            self.step(machine, 10 * INIT_NS)
            self.assertEqual(self.read(machine, 0x10), 0)

    def test_word_alert_and_mask_transaction_is_lane_correct(self):
        with self.machine() as machine:
            self.write(machine, 0x14, 0x40, "b")
            self.step(machine)
            self.write(machine, 0x10, 0x00020000, "l")
            self.assertEqual(self.read(machine, 0x10, "l"), 0x00020002)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 0x00020002, "l")
            self.assertEqual(self.read(machine, 0x10, "l"), 0x00020000)
            self.assertFalse(self.irq(machine))

    def test_no_vbus_detect_control_is_not_vbus_presence(self):
        with self.machine() as machine:
            self.step(machine)
            self.write(machine, 0x12, 2)
            self.write(machine, 0x14, 8, "b")
            self.write(machine, 0x23, 0x33, "b")
            self.assertEqual(self.read(machine, 0x1E, "b"), 8)
            self.assertEqual(self.read(machine, 0x70), 0)
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x10, 2)
            self.write(machine, 0x23, 0x33, "b")
            self.assertFalse(self.irq(machine))
            for command in (0x44, 0x66):
                self.write(machine, 0x23, command, "b")
                self.assertEqual(self.read(machine, 0x1E, "b"), 8)
            self.write(machine, 0x23, 0x22, "b")
            self.assertEqual(self.read(machine, 0x1E, "b"), 0)
            self.assertTrue(self.irq(machine))

    def test_cc_open_under_source_sink_and_drp_without_attach_irq(self):
        with self.machine() as machine:
            self.step(machine)
            self.write(machine, 0x12, 1)
            for role, cc in ((5, 0), (10, 0x10), (15, 0)):
                self.write(machine, 0x1A, role, "b")
                self.write(machine, 0x23, 0x99, "b")
                self.assertEqual(self.read(machine, 0x1D, "b"), cc)
                self.assertFalse(self.irq(machine))
            for role in (0x45, 0x4A):
                self.write(machine, 0x18, role << 16, "l")
                self.write(machine, 0x23, 0x99, "b")
                self.step(machine, 100 * INIT_NS)
                self.assertEqual(self.read(machine, 0x1D, "b"), 0x20)
                self.assertEqual(self.read(machine, 0x1E, "b"), 0)
                self.assertFalse(self.irq(machine))

    def test_vendor_rmw_preserves_profile_unknown_bits_without_effects(self):
        with self.machine(**{"vendor-84-reset": 0xA5010000,
                             "vendor-190-reset": 0x5A000000,
                             "vendor-1a4-reset": 0xA5A50000}) as machine:
            value = self.read(machine, 0x84, "l") & ~0x10000
            self.write(machine, 0x84, value, "l")
            self.assertEqual(self.read(machine, 0x84, "l"), 0xA5000000)
            self.write(machine, 0x192, 0x5A01)
            self.assertEqual(self.read(machine, 0x190, "l"), 0x5A010000)
            self.write(machine, 0x1A4, 0x95, "b")
            self.assertEqual(self.read(machine, 0x1A4, "l"), 0xA5A50095)
            self.assertEqual(self.read(machine, 0x1E), 0x40)
            self.assertFalse(self.irq(machine))

    def test_reset_cancels_pending_init_and_restarts_without_stale_irq(self):
        with self.machine(**{"vendor-84-reset": 0x10000}) as machine:
            self.write(machine, 0x14, 0x40, "b")
            self.write(machine, 0x12, 2)
            self.step(machine, INIT_NS // 2)
            machine.command("system_reset")
            self.step(machine, INIT_NS // 2)
            self.assertEqual(self.read(machine, 0x1E), 0x40)
            self.step(machine, INIT_NS // 2)
            self.assertEqual(self.read(machine, 0x1E), 0)
            self.assertEqual(self.read(machine, 0x10, "l"), 0)
            self.assertFalse(self.irq(machine))
            self.write(machine, 0x14, 8, "b")
            self.write(machine, 0x12, 2)
            self.write(machine, 0x23, 0x33, "b")
            self.assertTrue(self.irq(machine))
            self.write(machine, 0x84, 0, "l")
            machine.command("system_reset")
            self.assertFalse(self.irq(machine))
            self.assertEqual(self.read(machine, 0x84, "l"), 0x10000)
            self.assertEqual(self.read(machine, 0x1A, "b"), 15)

    def test_reject_unknown_access_bits_pd_and_identity(self):
        cases = [
            ("readl", 0x14, None, "register-read"),
            ("readl", 0x70, None, "register-read"),
            ("readb", 0x23, None, "register-read"),
            ("readl", 0x80, None, "register-read"),
            ("readw", 0x24, None, "identity-or-capability-unresolved"),
            ("readq", 0x10, None, "width-or-alignment"),
            ("readw", 0x11, None, "width-or-alignment"),
            ("writeq", 0x10, 0, "width-or-alignment"),
            ("writel", 0x10, 0x80000002, "register-bits"),
            ("writel", 0x14, 0x8040, "register-write"),
            ("writel", 0x1C, 0, "register-write"),
            ("writeb", 0x19, 2, "register-bits"),
            ("writeb", 0x1A, 0, "role-unsupported"),
            ("writeb", 0x1A, 0x4F, "role-unsupported"),
            ("writeb", 0x23, 0x77, "command-unsupported"),
            ("writeb", 0x23, 0x55, "command-unsupported"),
            ("writeb", 0x50, 0, "register-write"),
            ("writel", 0x84, 1, "vendor-unmodeled-bits"),
            ("writew", 0x1A4, 0x400, "vendor-unmodeled-bits"),
        ]
        for op, offset, value, reason in cases:
            with self.subTest(op=op, offset=offset), self.machine() as machine:
                command = f"{op} {BASE + offset:#x}"
                if value is not None:
                    command += f" {value:#x}"
                self.assert_stops(machine, command, "tcpc-" + reason)

    def test_default_off_immutable_profile_and_migration_blocker(self):
        with board.Machine(self.flash, accelerator="qtest") as machine:
            self.assert_stops(machine, f"readl {BASE + 0x84:#x}", "unmapped")
        with self.machine() as machine:
            with self.assertRaisesRegex(
                    AssertionError, "FTCPD210.*cannot be migrated"):
                machine.command("migrate", {
                    "uri": f"file:{self.root / 'state'}",
                })
            with self.assertRaisesRegex(AssertionError, "startup-only"):
                machine.command("qom-set", {
                    "path": "/machine", "property": "x-tcpc-profile",
                    "value": "other",
                })

    def test_nonsecure_privileged_cpu_vendor_rmw_window(self):
        board.MachineTests.security_fixture(
            self, True, control_probe=True, control_address=BASE + 0x84)
        with board.Machine(self.flash, tcpc_profile=self.profile(**{
            "vendor-84-reset": 0x10000,
        })) as machine:
            machine.command("cont")
            deadline = time.monotonic() + 5
            while int(machine.io("readl 0x30003000"), 0) != 42:
                self.assertLess(time.monotonic(), deadline, machine.stderr())
                time.sleep(0.01)
            machine.command("stop")
            self.assertEqual(int(machine.io("readl 0x30003040"), 0), 0x10000)
            self.assertNotIn("EVO_UNSUPPORTED", machine.stderr())

    def test_nonsecure_restricted_and_unprivileged_cpu_rejected(self):
        for unprivileged in (False, True):
            with self.subTest(unprivileged=unprivileged):
                board.MachineTests.security_fixture(
                    self, True, control_probe=not unprivileged,
                    unprivileged_probe=unprivileged,
                    control_address=BASE + 0x84)
                policy = ("secure-and-nonsecure-privileged" if unprivileged
                          else "secure-privileged")
                with board.Machine(self.flash, tcpc_profile=self.profile(**{
                    "access-policy": policy,
                })) as machine:
                    self.assertEqual(machine.run_until_exit(), 1)
                    self.assertIn("tcpc-access-policy", machine.stderr())

    def test_invalid_profiles_rejected_without_fallback(self):
        for changes in ({"extra": 0}, {"initialization-ns": 0},
                        {"initialization-ns": 100000001},
                        {"vendor-84-reset": -1}, {"vendor-190-reset": True},
                        {"vendor-1a4-reset": 1 << 32}, {"clock-source": "host"},
                        {"identity-policy": "invent"},
                        {"pd-policy": "always-nack"},
                        {"connector-policy": "attached"},
                        {"vendor-policy": "fotg210"}):
            with self.subTest(changes=changes):
                result = subprocess.run([
                    str(board.BINARY), "-machine",
                    "ti84-evo,x-tcpc-profile=" + str(self.profile(**changes)),
                    "-bios", str(self.flash), "-display", "none",
                    "-serial", "none", "-monitor", "none",
                ], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("TCPC", result.stderr)

    def test_observer_preserves_explicit_profile_policy_and_hash(self):
        profile = self.profile()
        output = self.root / "observation"
        result = subprocess.run([
            sys.executable, str(PYTHON_DIR / "observe_boot.py"),
            "--qemu", str(board.BINARY), "--flash", str(self.flash),
            "--output", str(output), "--tcpc-profile", str(profile),
        ], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((output / "result.json").read_text())
        self.assertEqual(report["experimental_tcpc_profile"]["sha256"],
                         hashlib.sha256(profile.read_bytes()).hexdigest())
        model = next(m for m in report["experimental_device_models"]
                     if m["device"] == "tcpc")
        self.assertEqual(model["identity_policy"], "unsupported")
        self.assertEqual(model["irq"], 28)
        self.assertFalse(model["hardware_acceptance_eligible"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--compile-commands", type=Path,
                        help="read-only QEMU compilation DB for C unit")
    args, remaining = parser.parse_known_args()
    if not args.qemu and not args.compile_commands:
        parser.error("provide --qemu and/or --compile-commands")
    if args.compile_commands:
        transaction_unit(args.compile_commands.resolve(strict=True))
    if args.qemu:
        board.BINARY = args.qemu.resolve(strict=True)
        unittest.main(argv=["test_ftcpd210", *remaining], verbosity=2)
