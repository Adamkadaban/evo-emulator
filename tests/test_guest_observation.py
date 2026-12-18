# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic observer regressions."""

import io
import json
import signal
import unittest

import _paths
from guest_observation import GuestObserver, Limits, READ_CHUNK, parse_hmp_registers


def registers(pc="00380200", security="NS", xpsr="21000000", mode="priv-thread"):
    marker = security + " " if security else ""
    return (
        "CPU#0\n"
        "R00=00000000 R01=00000000 R02=00000000 R03=00000000\n"
        f"R12=00000000 R13=20018000 R14=ffffffff R15={pc}\n"
        f"XPSR={xpsr} --C- T {marker}{mode}\n"
    )


def unsupported(**extra):
    record = {"region": "unmodeled", "address": 0x50200020,
              "size": 4, "write": False, "secure": True, "pc": 0x208}
    record.update(extra)
    return ("EVO_UNSUPPORTED " + json.dumps(record) + "\n").encode()


LOCKUP = b"qemu: fatal: Lockup: can't escalate 3 to HardFault (current priority -1)\n"


class RegisterTests(unittest.TestCase):
    def test_secure_and_nonsecure_are_explicit_active_state(self):
        for security, expected in (("S", "secure"), ("NS", "nonsecure")):
            with self.subTest(security=security):
                state = parse_hmp_registers(registers(security=security))
                self.assertEqual(state["pc"], 0x380200)
                self.assertEqual(state["security"], expected)
                self.assertEqual(state["exception_number"], 0)
                self.assertIsNone(state["security_unavailable_reason"])

    def test_addresses_and_stack_bank_do_not_determine_security(self):
        text = registers(pc="100b0400", security="NS")
        self.assertEqual(parse_hmp_registers(text)["security"], "nonsecure")
        self.assertEqual(parse_hmp_registers(registers(pc="00000200", security="S"))[
            "security"], "secure")
        state = parse_hmp_registers(registers(security="") + "MSP_S=30008000\n")
        self.assertIsNone(state["security"])
        self.assertIn("no explicit S/NS", state["security_unavailable_reason"])
        self.assertEqual(state["pc"], 0x380200)

    def test_handler_ip_sr_is_architectural_exception(self):
        state = parse_hmp_registers(registers(xpsr="61000003", mode="handler"))
        self.assertEqual(state["exception_number"], 3)
        self.assertEqual(state["mode"], "handler")

    def test_wrong_architecture_host_or_ambiguous_dump_is_not_guest_state(self):
        samples = (
            "pc 0xfeedbeef sp 0x1234",
            "PC=00000200 XPSR=21000000",
            registers().replace("XPSR=", "PSR="),
            registers().replace("CPU#0", "CPU#1"),
            registers() + registers(),
            registers() + "R15=12345678\n",
            registers(xpsr="21000003"),
            registers(xpsr="21000000", mode="handler"),
            "\ud800",
            None,
        )
        for sample in samples:
            with self.subTest(sample=sample):
                state = parse_hmp_registers(sample)
                self.assertIsNone(state["pc"])
                self.assertIsNone(state["security"])
                self.assertTrue(state["pc_unavailable_reason"])

    def test_response_is_bounded_in_bytes(self):
        for text in ("a" * 100, "\u2603" * 34):
            state = parse_hmp_registers(text, 99)
            self.assertIn("byte limit", state["pc_unavailable_reason"])
        for limit in (True, -1, 0, 65537):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                parse_hmp_registers(registers(), limit)

    def test_register_sample_fault_is_handler_not_stacked_fault_pc(self):
        observer = GuestObserver()
        observer.observe_registers(registers(xpsr="21000005", mode="handler"))
        report = observer.report()
        self.assertEqual(report["classification"], "guest_arm_fault")
        self.assertEqual(report["records"][-1]["pc_role"],
                         "sampled handler PC, not stacked faulting PC")
        self.assertFalse(report["bug_confirmed"])

    def test_missing_registers_do_not_reuse_stale_state(self):
        observer = GuestObserver()
        observer.observe_registers(registers())
        observer.registers_unavailable("QMP deadline while CPU was running")
        self.assertIsNone(observer.report()["guest_state"]["pc"])
        self.assertIn("deadline", observer.report()["guest_state"]["pc_unavailable_reason"])


class BoundedLogTests(unittest.TestCase):
    def test_chunking_does_not_change_evidence(self):
        data = unsupported() + LOCKUP
        whole = GuestObserver()
        whole.feed_log(data)
        whole.finish_log()
        for width in (1, 2, 7, 64):
            fragmented = GuestObserver()
            for start in range(0, len(data), width):
                fragmented.feed_log(data[start:start + width])
            fragmented.finish_log()
            self.assertEqual(fragmented.report(), whole.report())

    def test_byte_budget_bounds_disk_and_memory_and_reports_loss(self):
        sink = io.BytesIO()
        observer = GuestObserver(Limits(log_bytes=64, line_bytes=8), stderr_sink=sink)
        for _ in range(20):
            observer.feed_log(b"x" * READ_CHUNK)
        observer.finish_log()
        report = observer.report()
        self.assertEqual(len(sink.getvalue()), 64)
        self.assertEqual(report["logs"]["stderr"]["bytes_seen"], 20 * READ_CHUNK)
        self.assertEqual(report["logs"]["stderr"]["bytes_dropped"], 20 * READ_CHUNK - 64)
        self.assertEqual(report["logs"]["stderr"]["pending_bytes"], 0)
        self.assertTrue(report["capture_incomplete"])
        self.assertEqual(report["classification"], "no_failure_evidence")

    def test_partial_at_budget_is_not_parsed_as_record(self):
        data = unsupported()
        observer = GuestObserver(Limits(log_bytes=len(data) - 1))
        observer.feed_log(data)
        observer.finish_log()
        self.assertNotIn("unsupported_peripheral", observer.report()["counts"])
        self.assertEqual(observer.report()["logs"]["stderr"]["partial_lines_discarded"], 1)

    def test_oversized_line_discards_all_continuations(self):
        observer = GuestObserver(Limits(line_bytes=256))
        observer.feed_log(b"x" * 257)
        observer.feed_log(LOCKUP)
        observer.feed_log(unsupported())
        observer.finish_log()
        report = observer.report()
        self.assertNotIn("guest_lockup", report["counts"])
        self.assertEqual(report["counts"]["unsupported_peripheral"], 1)
        self.assertEqual(report["logs"]["stderr"]["overlong_lines"], 1)

    def test_event_ring_eviction_does_not_lose_reset_count(self):
        observer = GuestObserver(Limits(records=2))
        for _ in range(10):
            observer.observe_qmp({"event": "RESET", "data": {"guest": True}})
        report = observer.report()
        self.assertEqual(len(report["records"]), 2)
        self.assertEqual(report["records_evicted"], 8)
        self.assertEqual(report["counts"]["qmp_reset"], 10)
        self.assertEqual(report["counts"]["guest_resets"], 10)

    def test_two_log_streams_have_independent_budgets(self):
        stderr, trace = io.BytesIO(), io.BytesIO()
        observer = GuestObserver(Limits(log_bytes=10), stderr_sink=stderr, trace_sink=trace)
        observer.feed_log(b"s" * 20)
        observer.feed_log(b"t" * 30, source="trace")
        self.assertEqual(stderr.getvalue(), b"s" * 10)
        self.assertEqual(trace.getvalue(), b"t" * 10)
        self.assertEqual(observer.report()["logs"]["trace"]["bytes_dropped"], 20)

    def test_bounded_chunks_sources_and_finish_are_enforced(self):
        observer = GuestObserver()
        with self.assertRaises(ValueError):
            observer.feed_log(b"x" * (READ_CHUNK + 1))
        with self.assertRaises(ValueError):
            observer.feed_log(b"", source="uart")
        with self.assertRaises(ValueError):
            observer.feed_log("not bytes")
        observer.finish_log()
        observer.finish_log()
        with self.assertRaises(ValueError):
            observer.feed_log(b"")

    def test_limits_reject_boolean_zero_negative_and_excess(self):
        for options in ({"records": True}, {"records": 0}, {"line_bytes": -1},
                        {"log_bytes": 64 * 1024 * 1024 + 1}, {"register_bytes": 65537}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                Limits(**options)

    def test_malformed_json_types_and_unicode_are_bounded_unknowns(self):
        for data in (
            b"EVO_UNSUPPORTED {bad}\n", b"EVO_UNSUPPORTED []\n",
            b"EVO_UNSUPPORTED {}\n",
            b"EVO_UNSUPPORTED " + b"[" * 1500 + b"]" * 1500 + b"\n",
            unsupported(pc=True), unsupported(secure="secure"),
            unsupported(address=-1), unsupported(write=0),
            b"EVO_UNSUPPORTED \xff\n",
            b"EVO_WATCHDOG {}\n",
        ):
            with self.subTest(data=data[:100]):
                observer = GuestObserver()
                observer.feed_log(data)
                self.assertEqual(observer.report()["counts"], {"malformed_log": 1})

    def test_no_partial_or_cr_delimited_fatal_is_accepted(self):
        observer = GuestObserver()
        observer.feed_log(b"unrelated\r" + LOCKUP)
        observer.feed_log(LOCKUP.rstrip(b"\n"))
        observer.finish_log()
        self.assertNotIn("guest_lockup", observer.report()["counts"])

    def test_short_sink_write_is_not_silently_successful(self):
        class ShortSink:
            def write(self, data):
                return len(data) - 1
        observer = GuestObserver(stderr_sink=ShortSink())
        with self.assertRaises(OSError):
            observer.feed_log(b"data\n")
        self.assertTrue(observer.report()["capture_incomplete"])
        self.assertTrue(observer.report()["logs"]["stderr"]["sink_write_failed"])

    def test_report_does_not_expose_mutable_internal_records(self):
        observer = GuestObserver()
        observer.observe_registers(registers())
        observer.report()["records"][0]["state"]["pc"] = 99
        self.assertEqual(observer.report()["records"][0]["state"]["pc"], 0x380200)


class EvidenceTests(unittest.TestCase):
    def test_unsupported_is_not_guest_fault_or_host_crash(self):
        observer = GuestObserver()
        observer.feed_log(unsupported())
        report = observer.report(returncode=1)
        self.assertEqual(report["classification"], "unsupported_peripheral")
        self.assertEqual(report["guest_state"]["pc"], 0x208)
        self.assertIsNone(report["guest_state"]["security"])
        self.assertIn("bus attribution", report["guest_state"]["security_unavailable_reason"])
        self.assertTrue(report["records"][0]["access_secure"])
        self.assertFalse(report["process"]["host_crash_evidence"])

    def test_unspecified_access_security_stays_unknown(self):
        observer = GuestObserver()
        observer.feed_log(unsupported(secure=None))
        self.assertIsNone(observer.report()["records"][0]["access_secure"])

    def test_native_fault_trace_and_vector_are_not_faulting_pc(self):
        observer = GuestObserver()
        observer.feed_log(
            b"Taking exception 3 [Prefetch Abort] on CPU 0\n"
            b"...with CFSR.IACCVIOL\n"
            b"...taking pending secure exception 3\n"
            b"...loading from element 3 of secure vector table at 0x10c\n"
            b"...loaded new PC 0x201\n", source="trace")
        report = observer.report()
        self.assertEqual(report["classification"], "guest_arm_fault")
        self.assertEqual(report["records"][-1]["vector_value"], 0x201)
        self.assertEqual(report["records"][-1]["target_security"], "secure")
        self.assertIsNone(report["guest_state"]["pc"])
        self.assertIsNone(report["records"][-1]["pc"])

    def test_no_vector_pairing_across_streams_or_intervening_lines(self):
        vector = b"...loading from element 3 of secure vector table at 0x10c\n"
        pc = b"...loaded new PC 0x201\n"
        observer = GuestObserver()
        observer.feed_log(vector, source="trace")
        observer.feed_log(pc)
        observer.feed_log(b"unrelated\n" + pc, source="trace")
        self.assertNotIn("exception_vector", observer.report()["counts"])

    def test_irq_svc_and_exception_return_are_not_faults(self):
        observer = GuestObserver()
        observer.feed_log(
            b"Taking exception 2 [SVC] on CPU 0\n"
            b"...taking pending nonsecure exception 11\n"
            b"...taking pending nonsecure exception 15\n"
            b"...taking pending secure exception 37\n"
            b"Exception return: magic PC fffffffd previous exception 15\n"
            b"...successful exception return\n", source="trace")
        report = observer.report()
        self.assertEqual(report["classification"], "no_failure_evidence")
        self.assertEqual(report["counts"]["arm_exception"], 3)
        self.assertNotIn("guest_fault", report["counts"])

    def test_qemu_lockup_abort_is_a_guest_lockup_not_host_bug(self):
        for code, source in ((-signal.SIGABRT, "direct"), (134, "gnu-timeout")):
            with self.subTest(code=code):
                observer = GuestObserver()
                observer.feed_log(LOCKUP)
                report = observer.report(returncode=code, status_source=source)
                self.assertEqual(report["classification"], "guest_arm_lockup")
                self.assertFalse(report["process"]["host_crash_evidence"])

    def test_all_pinned_nvic_lockup_messages(self):
        for message in (
            b"can't take terminal derived exception (original exception priority -1)",
            b"can't escalate to HardFault during lazy FP register stacking",
        ):
            observer = GuestObserver()
            observer.feed_log(b"qemu: fatal: Lockup: " + message + b"\n")
            self.assertEqual(observer.report()["classification"], "guest_arm_lockup")

    def test_host_dump_never_supplies_guest_pc(self):
        observer = GuestObserver()
        observer.feed_log(b"Segmentation fault\npc=0x7fffffff\nR15=deadbeef\n")
        report = observer.report(returncode=-signal.SIGSEGV)
        self.assertEqual(report["classification"], "host_qemu_crash")
        self.assertIsNone(report["guest_state"]["pc"])
        self.assertIsNone(report["guest_state"]["security"])

    def test_host_abort_without_guest_lockup_is_host_crash_evidence(self):
        observer = GuestObserver()
        report = observer.report(returncode=-signal.SIGABRT)
        self.assertEqual(report["classification"], "host_qemu_crash")
        self.assertFalse(report["bug_confirmed"])

    def test_positive_exit_needs_explicit_wrapper_semantics(self):
        observer = GuestObserver()
        self.assertEqual(observer.report(returncode=139)["classification"],
                         "process_exited_unclassified")
        self.assertEqual(observer.report(returncode=139, status_source="gnu-timeout")[
            "classification"], "host_qemu_crash")
        self.assertEqual(observer.report(returncode=124)["classification"],
                         "process_exited_unclassified")
        self.assertEqual(observer.report(returncode=124, status_source="gnu-timeout")[
            "classification"], "deadline")

    def test_deadline_harness_termination_and_no_screen_are_not_bugs(self):
        observer = GuestObserver()
        for arguments, expected in (
            ({"termination": "deadline", "returncode": -9}, "deadline"),
            ({"termination": "harness-stop", "returncode": -15}, "harness_stopped"),
            ({"screen_observed": False}, "no_screen_observed"),
            ({"harness_error": "input transport deadline"}, "harness_error"),
        ):
            with self.subTest(arguments=arguments):
                report = observer.report(**arguments)
                self.assertEqual(report["classification"], expected)
                self.assertFalse(report["bug_confirmed"])
                self.assertFalse(report["process"]["host_crash_evidence"])

    def test_python_exception_is_normal_not_arm_fault(self):
        observer = GuestObserver()
        observer.feed_log(b"ZeroDivisionError: division by zero\n")
        report = observer.report(python_exception_observed=True)
        self.assertEqual(report["classification"], "python_exception_normal")
        self.assertNotIn("guest_arm_fault", report["labels"])

    def test_reset_origin_reason_and_baseline_survive_eviction(self):
        observer = GuestObserver(Limits(records=1))
        observer.observe_qmp({"event": "RESET", "data": {
            "guest": False, "reason": "host-qmp-system-reset"}})
        baseline = observer.checkpoint()
        observer.observe_registers(registers())
        observer.observe_qmp({"event": "RESET", "data": {
            "guest": True, "reason": "guest-reset"}})
        report = observer.report(baseline=baseline)
        self.assertEqual(report["counts"]["qmp_reset"], 1)
        self.assertEqual(report["classification"], "guest_reset_observed")
        self.assertEqual(report["records"][0]["reason"], "guest-reset")
        self.assertIsNone(report["records"][0]["physical_reset_cause"])
        self.assertIsNone(report["guest_state"]["pc"])
        observer.observe_registers(registers())
        report = observer.report(baseline=baseline)
        self.assertEqual(report["last_reset"]["reason"], "guest-reset")
        self.assertNotEqual(report["records"][0]["kind"], "qmp_reset")
        self.assertIsNone(observer.report(baseline=observer.checkpoint())["last_reset"])

    def test_reset_guest_flag_and_request_reason_are_independent(self):
        for guest, reason in ((False, "host-qmp-system-reset"),
                              (False, "guest-reset"),
                              (True, "x" * 256),
                              (True, "guest-reset")):
            with self.subTest(guest=guest, reason=reason):
                observer = GuestObserver()
                observer.observe_qmp({"event": "RESET", "data": {
                    "guest": guest, "reason": reason, "extra": "private"}})
                report = observer.report()
                record, = report["records"]
                self.assertIs(record["guest"], guest)
                self.assertEqual(record["reason"], reason)
                self.assertIsNone(record["reason_unavailable"])
                self.assertIsNone(record["physical_reset_cause"])
                self.assertEqual(report["counts"].get("guest_resets", 0), int(guest))
                self.assertNotIn("private", json.dumps(report))

    def test_reset_missing_guest_is_not_inferred_from_reason(self):
        observer = GuestObserver()
        observer.observe_qmp({"event": "RESET", "data": {"reason": "guest-reset"}})
        report = observer.report()
        self.assertIsNone(report["records"][0]["guest"])
        self.assertEqual(report["records"][0]["reason"], "guest-reset")
        self.assertEqual(report["counts"], {"qmp_reset": 1})
        self.assertEqual(report["classification"], "reset_observed")

    def test_invalid_reset_metadata_keeps_reset_and_valid_fields(self):
        for data, guest, reason in (
            ({"guest": 1, "reason": "guest-reset"}, None, "guest-reset"),
            ({"guest": "private", "reason": {"private": True}}, None, None),
            ({"guest": True, "reason": None}, True, None),
            ({"guest": False, "reason": ""}, False, None),
            ({"guest": False, "reason": "  "}, False, None),
        ):
            with self.subTest(data=data):
                observer = GuestObserver()
                observer.observe_registers(registers())
                observer.observe_qmp({"event": "RESET", "data": data})
                report = observer.report()
                record = report["records"][-1]
                self.assertEqual(record["kind"], "qmp_reset")
                self.assertIs(record["guest"], guest)
                self.assertEqual(record["reason"], reason)
                if reason is None:
                    self.assertIn("invalid", record["reason_unavailable"])
                self.assertEqual(report["counts"]["qmp_reset"], 1)
                self.assertEqual(report["counts"]["malformed_qmp"], 1)
                self.assertEqual(report["counts"].get("guest_resets", 0), int(guest is True))
                self.assertTrue(report["capture_incomplete"])
                self.assertIsNone(report["guest_state"]["pc"])
                self.assertNotIn("private", json.dumps(report))

    def test_missing_reset_reason_is_not_invented_from_watchdog(self):
        observer = GuestObserver()
        observer.feed_log(b'EVO_WATCHDOG {"expired":true,"system_reset_requested":true}\n')
        observer.observe_qmp({"event": "RESET"})
        report = observer.report()
        self.assertIsNone(report["records"][-1]["reason"])
        self.assertIn("omitted", report["records"][-1]["reason_unavailable"])
        self.assertEqual(report["classification"], "reset_observed")
        self.assertIn("watchdog_observed", report["labels"])

    def test_unknown_qmp_events_are_counted_without_unbounded_keys(self):
        observer = GuestObserver()
        for index in range(1000):
            observer.observe_qmp({"event": f"unknown-{index}", "data": {}})
        self.assertEqual(observer.report()["counts"], {"other_qmp": 1000})
        self.assertEqual(observer.report()["records"], [])

    def test_qmp_malformed_and_oversized_reason(self):
        observer = GuestObserver()
        observer.observe_qmp([])
        observer.observe_qmp({"event": "RESET", "data": []})
        observer.observe_qmp({"event": "RESET", "data": {"reason": "x" * 256 + "private" * 1000}})
        report = observer.report()
        self.assertEqual(report["counts"]["malformed_qmp"], 2)
        self.assertEqual(report["records"][-1]["reason"], "x" * 256)
        self.assertNotIn("private", json.dumps(report))
        self.assertIn("truncated", report["records"][-1]["reason_unavailable"])
        self.assertTrue(report["capture_incomplete"])

    def test_qmp_timestamp_is_bounded_and_not_a_guest_cycle_counter(self):
        observer = GuestObserver()
        stamp = {"seconds": 1700000000, "microseconds": 123456}
        observer.observe_qmp({"event": "RESET", "timestamp": stamp})
        self.assertEqual(observer.report()["records"][-1]["qmp_timestamp"], stamp)
        stamp["microseconds"] = 1000000
        observer.observe_qmp({"event": "RESET", "timestamp": stamp})
        self.assertNotIn("qmp_timestamp", observer.report()["records"][-1])

    def test_report_preserves_independent_evidence_and_blocks_snapshot_claims(self):
        observer = GuestObserver()
        observer.feed_log(unsupported() + LOCKUP)
        report = observer.report(returncode=-signal.SIGSEGV, screen_observed=False)
        self.assertEqual(report["labels"][:3],
                         ["unsupported_peripheral", "guest_arm_lockup", "host_qemu_crash"])
        self.assertFalse(report["migration_allowed"])
        self.assertFalse(report["snapshot_state_complete"])
        json.dumps(report, allow_nan=False)

    def test_invalid_status_arguments_rejected(self):
        observer = GuestObserver()
        for arguments in ({"returncode": True}, {"status_source": "guess"},
                          {"termination": "maybe"}):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                observer.report(**arguments)


if __name__ == "__main__":
    unittest.main()
