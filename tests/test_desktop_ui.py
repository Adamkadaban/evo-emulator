# SPDX-License-Identifier: GPL-2.0-or-later
"""Tk input/display contracts. Run under Xvfb on the dedicated worker."""
from pathlib import Path
import queue
import tempfile
from types import SimpleNamespace
import tkinter as tk
import unittest
from unittest import mock

import _paths
import desktop
from desktop_backend import Event, Frame
from desktop_settings import Settings


class DesktopUITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.root = tk.Tk()
        self.app = desktop.App(
            self.root, Settings(qemu="not-run", flash="not-run",
                                security="not-run", sfdp="not-run"),
            self.directory / "settings.json", self.directory / "data", autostart=False)
        self.root.update()
        self.session = SimpleNamespace(
            events=queue.Queue(), is_alive=True, send_keys=mock.Mock(),
            set_paused=mock.Mock(), stop=mock.Mock())
        self.app.session = self.session
        self.app.ready = True

    def tearDown(self):
        if not self.app.destroyed:
            for timer in self.root.tk.call("after", "info"):
                self.root.after_cancel(timer)
            self.root.destroy()

    def test_every_key_has_a_nonoverlapping_hit_target(self):
        self.assertEqual(len(self.app.key_rects), 50)
        rectangles = list(self.app.key_rects.items())
        for index, (label, (x, y, w, h)) in enumerate(rectangles):
            self.assertEqual(self.app.hit_key(x + w / 2, y + h / 2), label)
            for other, (left, top, width, height) in rectangles[index + 1:]:
                self.assertFalse(x < left + width and left < x + w
                                 and y < top + height and top < y + h,
                                 f"Overlapping key targets: {label}, {other}")

    def test_pointer_press_release_matches_native_key(self):
        x, y, w, h = self.app.key_rects["ENTER"]
        self.app.pointer_down(SimpleNamespace(x=x + w / 2, y=y + h / 2))
        self.session.send_keys.assert_called_once_with([("ret", True)])
        self.app.pointer_up(SimpleNamespace())
        self.assertEqual(self.session.send_keys.call_args.args[0], [("ret", False)])
        self.assertFalse(self.app.key_state.held)

    def test_pause_releases_all_keys_before_pausing(self):
        self.app.press_key("keyboard:1", "1")
        ordering = mock.Mock()
        ordering.attach_mock(self.session.send_keys, "send")
        ordering.attach_mock(self.session.set_paused, "pause")
        self.app.pause()
        self.assertEqual(ordering.mock_calls, [
            mock.call.send([("1", False)]), mock.call.pause(True)])
        self.assertFalse(self.app.key_state.held)

    def test_stop_releases_inputs_and_keeps_source_state_out_of_ui(self):
        self.app.press_key("pointer", "ON")
        self.app.stop()
        self.assertFalse(self.app.ready)
        self.assertFalse(self.app.key_state.held)
        self.session.stop.assert_called_once()
        self.assertEqual(self.session.send_keys.call_args.args[0], [("f9", False)])

    def test_stop_confirmation_can_cancel_without_terminating_the_vm(self):
        with mock.patch.object(desktop.messagebox, "askokcancel", return_value=False) as prompt:
            self.app.stop(confirm=True)
        prompt.assert_called_once()
        self.session.stop.assert_not_called()
        self.assertTrue(self.app.ready)

    def test_close_releases_held_key_even_when_confirmation_is_cancelled(self):
        self.app.press_key("keyboard:1", "1")
        with mock.patch.object(desktop.messagebox, "askokcancel", return_value=False):
            self.app.close()
        self.assertFalse(self.app.key_state.held)
        self.assertEqual(self.session.send_keys.call_args.args[0], [("1", False)])
        self.session.stop.assert_not_called()

    def test_close_finishes_if_session_ends_inside_confirmation(self):
        def end_session(*args, **kwargs):
            self.session.is_alive = False
            return True

        with mock.patch.object(desktop.messagebox, "askokcancel", side_effect=end_session):
            self.app.close()
        self.assertTrue(self.app.destroyed)

    def test_stop_does_not_overwrite_final_status_if_session_ends_in_confirmation(self):
        def end_session(*args, **kwargs):
            self.session.is_alive = False
            self.app.status.set("Session limit reached")
            return True

        with mock.patch.object(desktop.messagebox, "askokcancel", side_effect=end_session):
            self.app.stop(confirm=True)
        self.session.stop.assert_not_called()
        self.assertEqual(self.app.status.get(), "Session limit reached")

    def test_signal_during_real_tk_confirmation_keeps_exit_status(self):
        self.session.stop.side_effect = lambda: setattr(self.session, "is_alive", False)
        self.root.after(10, self.app.close)
        self.root.after(70, lambda: setattr(self.app, "shutdown_signal", 15))
        self.root.after(1000, self.root.quit)
        with mock.patch.object(desktop.traceback, "print_exception") as printed:
            self.root.mainloop()
        self.assertTrue(self.app.destroyed)
        self.assertEqual(self.app.exit_code, 143)
        printed.assert_not_called()

    def test_focus_on_tk_internal_window_releases_keys_without_python_widget_lookup(self):
        self.app.press_key("keyboard:1", "1")
        self.root.tk.call("toplevel", ".internal_dialog")
        try:
            self.root.update_idletasks()
            self.root.tk.call("focus", "-force", ".internal_dialog")
            self.assertEqual(str(self.root.tk.call("focus")), ".internal_dialog")
            self.app.release_keys_if_unfocused()
            self.assertFalse(self.app.key_state.held)
            self.assertEqual(self.session.send_keys.call_args.args[0], [("1", False)])
        finally:
            self.root.tk.call("destroy", ".internal_dialog")

    def test_callback_failure_stops_child_without_breaking_poll_schedule(self):
        with mock.patch.object(desktop.traceback, "print_exception") as printed:
            self.root.after(0, lambda: 1 / 0)
            self.root.update()
        printed.assert_called_once()
        self.session.stop.assert_called_once()
        self.assertEqual(self.app.exit_code, 1)
        self.assertIn("ZeroDivisionError", self.app.last_error)
        self.assertTrue(self.root.tk.call("after", "info"))
        self.session.events.put(Event("stopped", {"outcome": "process-exited"}))
        self.app.poll()
        self.assertFalse(self.app.ready)

    def test_resource_expiry_is_distinct_from_normal_stop(self):
        self.session.events.put(Event("stopped", {"outcome": "bounded-session-ended"}))
        self.app.poll()
        self.assertIn("Session limit reached", self.app.status.get())

    def test_signal_shutdown_error_does_not_open_a_modal_dialog(self):
        self.app.closing = True
        self.app.exit_code = 143
        self.session.events.put(Event("error", "cleanup diagnostic"))
        with mock.patch.object(desktop.messagebox, "showerror") as popup, \
                mock.patch.object(desktop.sys, "stderr"):
            self.app.poll()
        popup.assert_not_called()
        self.assertEqual(self.app.exit_code, 143)
        self.assertEqual(self.app.last_error, "cleanup diagnostic")

    def test_session_limit_shows_countdown_and_warns_before_termination(self):
        self.app.session_deadline = desktop.time.monotonic() + 45
        self.app.poll()
        self.assertIn("Stops in 00:", self.app.clock.get())
        self.app.set_hover("2ND")
        self.session.events.put(Event("paused", True))
        self.app.poll()
        self.assertIn("unsaved RAM", self.app.hint_label.cget("text"))
        self.assertTrue(self.app.expiry_warning)
        self.session.events.put(Event("stopped", {"outcome": "bounded-session-ended"}))
        self.app.poll()
        self.assertNotIn("unsaved RAM", self.app.hint_label.cget("text"))

    def test_frame_pixels_are_taken_directly_from_backend(self):
        self.app.scale.set(2)
        frame = Frame(2, 1, b"\xff\x00\x00\x00\xff\x00")
        self.session.events.put(Event("frame", frame))
        self.app.poll()
        self.assertIs(self.app.latest_frame, frame)
        self.assertEqual(self.app.image.get(0, 0), (255, 0, 0))
        self.assertEqual(self.app.image.get(2, 0), (0, 255, 0))
        self.assertIn("2×", self.app.effective_scale.get())

    def test_view_switch_reflows_live_screen_and_keeps_keys_in_bounds(self):
        frame = Frame(320, 240, b"\x12\x34\x56" * (320 * 240))
        self.session.events.put(Event("frame", frame))
        self.app.poll()
        with mock.patch.object(self.root, "winfo_screenheight", return_value=1080), \
                mock.patch.object(self.root, "winfo_screenwidth", return_value=1920):
            for scale in (1, 2, 3, 1):
                self.app.scale.set(scale)
                self.root.update_idletasks()
                screen, pad = self.app.display, self.app.keypad
                self.assertEqual(self.app.image.width(), 320 * scale)
                self.assertEqual(self.app.image.height(), 240 * scale)
                self.assertEqual(self.app.image.get(0, 0), (18, 52, 86))
                if scale == 1:
                    self.assertLess(screen.winfo_rooty() + screen.winfo_height(), pad.winfo_rooty())
                else:
                    self.assertLess(screen.winfo_rootx() + screen.winfo_width(), pad.winfo_rootx())
                for x, y, w, h in self.app.key_rects.values():
                    self.assertTrue(0 <= x < x + w <= pad.winfo_width())
                    self.assertTrue(0 <= y < y + h <= pad.winfo_height())
        self.session.stop.assert_not_called()

    def test_small_display_falls_back_without_changing_preference(self):
        with mock.patch.object(self.root, "winfo_screenheight", return_value=768), \
                mock.patch.object(self.root, "winfo_screenwidth", return_value=1366):
            self.app.scale.set(3)
            self.root.update_idletasks()
        self.assertEqual(self.app.settings.scale, 3)
        self.assertEqual(self.app.display.winfo_width(), 640)
        self.assertLess(self.root.winfo_reqheight(), 708)

    def test_hover_shows_shortcut_without_pressing_or_hiding_errors(self):
        x, y, w, h = self.app.key_rects["2ND"]
        self.app.pointer_move(SimpleNamespace(x=x + w // 2, y=y + h // 2))
        self.assertIn("F6", self.app.hint_label.cget("text"))
        self.session.send_keys.assert_not_called()
        self.session.send_keys.side_effect = RuntimeError("Input queue full")
        self.app.pointer_down(SimpleNamespace(x=x + w // 2, y=y + h // 2))
        self.assertEqual(self.app.message.cget("text"), "Input queue full")

    def test_cap_returns_to_rest_only_after_last_input_releases(self):
        def position():
            return self.app.keypad.bbox(self.app.key_items["ENTER"])[1]

        rest = position()
        self.app.press_key("keyboard:1", "ENTER")
        self.assertIn("ENTER", self.app.hint_label.cget("text"))
        down = position()
        self.assertGreater(down, rest)
        self.app.press_key("pointer", "ENTER")
        self.app.release_key("keyboard:1")
        self.assertEqual(position(), down)
        self.app.release_key("pointer")
        self.assertEqual(position(), rest)

    def test_stopped_error_remains_visible_and_config_controls_reenable(self):
        with mock.patch.object(desktop.messagebox, "showerror") as show:
            self.session.events.put(Event("error", "QEMU failed; see stderr.log"))
            self.session.events.put(Event("stopped", {"exit_code": 1}))
            self.app.poll()
        show.assert_called_once()
        self.assertIn("error", self.app.status.get())
        self.assertEqual(str(self.app.setup_button["state"]), "normal")
        self.assertEqual(str(self.app.pause_button["state"]), "disabled")

    def test_keyboard_repeat_cancels_pending_release_without_duplicate_down(self):
        event = SimpleNamespace(widget=self.app.display, state=0, keysym="F9", keycode=75)
        self.app.key_down(event)
        self.app.key_up(event)
        self.app.key_down(event)
        self.assertEqual(self.session.send_keys.call_count, 1)
        self.app.key_up(event)
        self.root.update_idletasks()
        self.assertEqual(self.session.send_keys.call_args.args[0], [("f9", False)])

    def test_modifiers_and_dialog_inputs_do_not_type_into_calculator(self):
        self.app.key_down(SimpleNamespace(widget=self.app.display, state=4,
                                          keysym="q", keycode=24))
        dialog = tk.Toplevel(self.root)
        try:
            entry = tk.Entry(dialog)
            self.app.key_down(SimpleNamespace(widget=entry, state=0,
                                              keysym="1", keycode=10))
        finally:
            dialog.destroy()
        self.session.send_keys.assert_not_called()

    def test_keyboard_dialog_lists_defaults_and_supports_remapping(self):
        dialog = desktop.Shortcuts(self.app)
        try:
            self.assertGreater(len(dialog.tree.get_children()), 50)
            dialog.host.set("F13")
            dialog.target.set("ENTER")
            dialog.assign()
            self.assertEqual(self.app.settings.shortcuts["F13"], "ENTER")
            dialog.restore()
            self.assertEqual(self.app.settings.shortcuts, {})
        finally:
            dialog.destroy()

    def test_french_table_label_and_shortcut_use_native_f4_and_reset_on_switch(self):
        self.app.set_release(desktop.BOARDS["83FR-7.1.0.4421"])
        primary, second = self.app.legend_items["TRACE"]
        self.assertEqual(self.app.keypad.itemcget(primary, "text"), "TABLE")
        self.assertEqual(self.app.keypad.itemcget(second, "text"), "DÉF.TBL")
        dialog = desktop.Shortcuts(self.app)
        try:
            dialog.host.set("F13")
            dialog.target.set("TABLE")
            dialog.assign()
            self.app.press_key("keyboard:13", self.app.settings.shortcuts["F13"])
            self.session.send_keys.assert_called_once_with([("f4", True)])
            self.assertIn("TABLE", self.app.hint.get())
            self.app.release_keys()
        finally:
            dialog.destroy()
        self.app.set_release(desktop.BOARDS["83FR-7.0.0.3996"])
        self.assertEqual(self.app.keypad.itemcget(primary, "text"), "TRACE")
        self.assertEqual(self.app.keypad.itemcget(second, "text"), "CALCUL")
        self.app.set_release(desktop.BOARDS["84EU-7.1.0.4421"])
        self.assertEqual(self.app.keypad.itemcget(second, "text"), "CALC")

    def test_volatile_start_never_opens_a_state_or_changes_preferences(self):
        self.app.volatile = True
        self.app.settings.persist_flash = True
        self.app.session = None
        inputs = {key: self.directory / key for key in ("flash", "security", "sfdp")}
        for path in inputs.values():
            path.write_bytes(b"fixture")
        with mock.patch.object(desktop, "validate_paths"), \
                mock.patch.object(desktop.runner, "check_inputs", return_value=inputs), \
                mock.patch.object(desktop, "installed_release", return_value=None), \
                mock.patch.object(desktop, "DesktopSession") as session:
            self.app.start()
        self.assertIsNone(session.call_args.args[0].nor_state)
        self.assertFalse((self.app.data_root / "states").exists())
        self.assertTrue(self.app.settings.persist_flash)

    def test_setup_resolves_typed_relative_paths_before_saving(self):
        dialog = desktop.Setup(self.app)
        try:
            for name, value in dialog.values.items():
                value.set(f"relative/{name}")
            with mock.patch.object(desktop, "validate_paths"):
                dialog.save()
            for name in ("qemu", "flash", "security", "sfdp"):
                self.assertEqual(getattr(self.app.settings, name),
                                 str(Path(f"relative/{name}").absolute()))
        finally:
            if dialog.winfo_exists():
                dialog.destroy()


if __name__ == "__main__":
    unittest.main()
