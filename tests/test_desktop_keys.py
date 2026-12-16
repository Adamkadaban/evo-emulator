# SPDX-License-Identifier: GPL-2.0-or-later
"""Native desktop key mapping and source ownership, without a running VM."""
import unittest

import _paths
from desktop_keys import BY_LABEL, HOST, KEYS, KeyState, lookup


class DesktopKeyTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.keys = KeyState(self.sent.append)

    def test_all_fifty_keys_have_unique_labels_and_valid_defaults(self):
        self.assertEqual(len(KEYS), 50)
        self.assertEqual(len(BY_LABEL), 50)
        self.assertTrue(set(HOST.values()) <= set(BY_LABEL))
        self.assertEqual(lookup("F12", {}), "STAT")
        self.assertEqual(lookup("Home", {}), "ON")
        self.assertEqual(lookup("X", {}), "x/T")
        self.assertIsNone(lookup("F13", {}))

    def test_repeat_and_multiple_input_sources_do_not_release_another_hold(self):
        self.keys.press("physical", "ENTER")
        self.keys.press("physical", "ENTER")
        self.keys.press("pointer", "ENTER")
        self.keys.release("physical")
        self.assertEqual(self.sent, [[("ret", True)]])
        self.keys.release("pointer")
        self.assertEqual(self.sent[-1], [("ret", False)])
        self.assertFalse(self.keys.held)

    def test_punctuation_shift_is_batched_and_does_not_stick(self):
        self.keys.press("pointer", "(")
        self.assertEqual(self.sent, [[("shift", True), ("9", True), ("shift", False)]])
        self.keys.press("physical", "2")
        self.keys.release("pointer")
        self.assertEqual(self.sent[-1], [("9", False)])
        self.assertEqual(self.keys.held, {"physical": "2"})

    def test_conflicting_physical_qcode_is_explicitly_rejected(self):
        self.keys.press("physical", "9")
        with self.assertRaisesRegex(ValueError, "Release 9"):
            self.keys.press("pointer", "(")
        self.assertEqual(self.sent, [[("9", True)]])
        self.assertNotIn("pointer", self.keys.held)

    def test_focus_release_clears_every_source_once(self):
        self.keys.press("one", "ALPHA")
        self.keys.press("two", "2")
        self.keys.press("three", "2")
        self.keys.release_all()
        self.assertEqual(self.sent[-1], [("f7", False), ("2", False)])
        self.assertFalse(self.keys.held)
        self.assertFalse(self.keys.counts)
        size = len(self.sent)
        self.keys.release_all()
        self.assertEqual(len(self.sent), size)

    def test_failure_is_reported_but_does_not_leave_stale_holds_after_shutdown(self):
        self.keys.press("one", "ON")

        def fail(events):
            raise RuntimeError("transport closed")

        self.keys.send = fail
        with self.assertRaisesRegex(RuntimeError, "transport closed"):
            self.keys.release_all()
        self.assertFalse(self.keys.held)
        self.assertFalse(self.keys.counts)
        with self.assertRaises(RuntimeError):
            self.keys.press("two", "2")
        self.assertFalse(self.keys.held)

    def test_custom_mapping_is_explicit_and_validated(self):
        self.assertEqual(lookup("F12", {"F12": "ON"}), "ON")
        with self.assertRaisesRegex(ValueError, "Unknown calculator key"):
            lookup("F12", {"F12": "not-a-key"})


if __name__ == "__main__":
    unittest.main()
