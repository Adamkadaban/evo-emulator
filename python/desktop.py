# SPDX-License-Identifier: GPL-2.0-or-later
"""One-window native-firmware calculator, with a managed QEMU backend."""
import argparse
from dataclasses import replace
from datetime import datetime
import os
from pathlib import Path
import queue
import signal
import sys
import time
import traceback
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from desktop_backend import DesktopSession, Frame, SessionOptions
from desktop_keys import BY_LABEL, HOST, KeyState, lookup
import desktop_keypad
import desktop_settings as preferences
from desktop_settings import Settings
import run_virtual as runner
from firmware_catalog import RELEASES, installed_release
from paths import QEMU_BINARY

BG = "#22262c"
PANEL = "#181c21"
TEXT = "#f1f4f7"
MUTED = "#b1bcc6"
BLUE = "#75dcff"
BORDER = "#464e57"
KEY_TIP = "Hover over a key to see its shortcuts."
BOARDS = {release.board: release for release in RELEASES}
FIRMWARE = Path(__file__).resolve().parent.parent / "firmware"
FRENCH_70 = {
    "Y=": ("f(x)", "GR.STAT"),
    "WINDOW": ("FENÊTRE", "DÉF.TBL"),
    "ZOOM": ("ZOOM", "FORMAT"),
    "TRACE": ("TRACE", "CALCUL"),
    "GRAPH": ("GRAPHE", "TABLE"),
}
FRENCH_71 = {
    "Y=": ("f(x)", "GR.STAT"),
    "WINDOW": ("ZOOM", "FENÊTRE"),
    "ZOOM": ("TRACE", "CALCUL"),
    "TRACE": ("TABLE", "DÉF.TBL"),
    "GRAPH": ("GRAPHE", "FORMAT"),
}


def validate_paths(settings: Settings) -> None:
    binary = Path(settings.qemu).expanduser()
    if not settings.qemu or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("Choose an executable QEMU build containing the ti84-evo machine.")
    for field in ("flash", "security", "sfdp"):
        if not getattr(settings, field):
            raise ValueError("Choose the main flash, security-bank and SFDP input files.")
    runner.check_inputs(*(Path(getattr(settings, name)).expanduser()
                          for name in ("flash", "security", "sfdp")))
    for label in settings.shortcuts.values():
        if label not in BY_LABEL:
            raise ValueError(f"Unknown calculator shortcut: {label}")


class Setup(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root, background=BG)
        self.app = app
        self.title("Evo · Setup")
        self.transient(app.root)
        self.resizable(True, False)
        self.columnconfigure(1, weight=1)
        self.values = {}
        tk.Label(self, text="Your calculator, your firmware", bg=BG, fg=TEXT,
                 font=("TkDefaultFont", 17, "bold")).grid(
                     row=0, column=0, columnspan=3, sticky="w", padx=24, pady=(24, 8))
        tk.Label(self, text="Inputs stay read-only. Evo keeps a separate working flash image.",
                 bg=BG, fg=MUTED).grid(row=1, column=0, columnspan=3,
                                      sticky="w", padx=24, pady=(0, 22))
        for row, (name, label) in enumerate(
                (("qemu", "QEMU executable"), ("flash", "Main flash · 16 MiB"),
                 ("security", "Security banks · 768 B"), ("sfdp", "SFDP · 256 B")), 2):
            tk.Label(self, text=label, bg=BG, fg=TEXT).grid(
                row=row, column=0, sticky="w", padx=(24, 12), pady=8)
            variable = tk.StringVar(value=getattr(app.settings, name))
            self.values[name] = variable
            ttk.Entry(self, textvariable=variable, width=53).grid(
                row=row, column=1, sticky="ew", pady=8)
            ttk.Button(self, text="Browse…", command=lambda n=name: self.browse(n)).grid(
                row=row, column=2, padx=(8, 24), pady=8)
        self.persist = tk.BooleanVar(value=app.persistent)
        ttk.Checkbutton(self, text="Keep firmware flash writes between sessions"
                        if not app.volatile else "Volatile session: flash writes will be discarded",
                        state="disabled" if app.volatile else "normal", variable=self.persist).grid(
                            row=6, column=0, columnspan=3, sticky="w", padx=24, pady=(14, 5))
        tk.Label(self, text="A hard close does not save unsaved calculator RAM. Firmware controls hibernation.",
                 bg=BG, fg=MUTED, wraplength=650, justify="left").grid(
                     row=7, column=0, columnspan=3, sticky="w", padx=24, pady=(0, 12))
        self.error = tk.StringVar()
        tk.Label(self, textvariable=self.error, bg=BG, fg="#ffb5a4",
                 wraplength=650, justify="left").grid(
                     row=8, column=0, columnspan=3, sticky="w", padx=24)
        buttons = tk.Frame(self, bg=BG)
        buttons.grid(row=9, column=0, columnspan=3, sticky="e", padx=24, pady=20)
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="left", padx=6)
        ttk.Button(buttons, text="Save setup", command=self.save).pack(side="left")
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.bind("<Escape>", lambda event: self.destroy())
        self.bind("<Return>", lambda event: self.save())
        self.grab_set()

    def browse(self, name):
        path = filedialog.askopenfilename(parent=self, title=f"Choose {name}")
        if not path:
            return
        self.values[name].set(path)
        if name == "flash":
            for field, filename in (("security", "security-banks.bin"), ("sfdp", "sfdp.bin")):
                sibling = Path(path).parent / filename
                if not self.values[field].get() and sibling.is_file():
                    self.values[field].set(str(sibling))

    def save(self):
        persist = self.app.settings.persist_flash if self.app.volatile else self.persist.get()
        settings = replace(self.app.settings, persist_flash=persist,
                           **{name: str(Path(var.get().strip()).expanduser().absolute())
                              if var.get().strip() else ""
                              for name, var in self.values.items()})
        try:
            validate_paths(settings)
            preferences.save(self.app.settings_path, settings)
        except (OSError, ValueError) as error:
            self.error.set(str(error))
            return
        self.app.settings = settings
        self.app.status.set("Setup saved · ready to start")
        self.destroy()
        self.app.focus_display()


class Shortcuts(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root, background=BG)
        self.app = app
        self.title("Evo · Keyboard")
        self.transient(app.root)
        self.geometry("660x540")
        tk.Label(self, text="Keyboard & calculator keys", bg=BG, fg=TEXT,
                 font=("TkDefaultFont", 16, "bold")).pack(anchor="w", padx=22, pady=(20, 8))
        tk.Label(self, text="Letters press calculator buttons, not text. F6 = 2ND · F7 = ALPHA.",
                 bg=BG, fg=MUTED).pack(anchor="w", padx=22, pady=(0, 12))
        self.tree = ttk.Treeview(self, columns=("host", "key"), show="headings", height=13)
        self.tree.heading("host", text="Computer key")
        self.tree.heading("key", text="Calculator key")
        self.tree.pack(fill="both", expand=True, padx=22)
        self.refresh()
        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", padx=22, pady=12)
        self.host = tk.StringVar()
        entry = ttk.Entry(row, textvariable=self.host, width=19)
        entry.pack(side="left", padx=(0, 8))
        entry.insert(0, "Press a key here")
        entry.bind("<KeyPress>", self.capture)
        self.target = tk.StringVar(value="ENTER")
        self.targets = {app.legend(label)[0]: label for label in BY_LABEL}
        ttk.Combobox(row, textvariable=self.target, state="readonly",
                     values=list(self.targets), width=12).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Assign", command=self.assign).pack(side="left")
        ttk.Button(row, text="Restore defaults", command=self.restore).pack(side="right")
        tk.Label(self, text="Esc / CLEAR · Backspace / DEL · F1–F5 / graph keys · F9 / ON\n"
                 "Keys are released when focus leaves the calculator. Pause never holds a key.",
                 bg=BG, fg=MUTED, justify="left").pack(anchor="w", padx=22, pady=(0, 18))
        self.bind("<Escape>", lambda event: self.destroy())
        self.grab_set()

    def capture(self, event):
        self.host.set(event.keysym)
        return "break"

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for host, label in sorted((HOST | self.app.settings.shortcuts).items()):
            self.tree.insert("", "end", values=(host, self.app.legend(label)[0]))

    def assign(self):
        host = self.host.get()
        if not host or host == "Press a key here" or self.target.get() not in self.targets:
            return
        settings = replace(self.app.settings,
                           shortcuts=self.app.settings.shortcuts | {host: self.targets[self.target.get()]})
        self.app.save_settings(settings)
        self.refresh()

    def restore(self):
        self.app.save_settings(replace(self.app.settings, shortcuts={}))
        self.refresh()


class App:
    def __init__(self, root: tk.Tk, settings: Settings, settings_path: Path,
                 data_root: Path, autostart: bool, volatile: bool = False):
        self.root = root
        self.volatile = volatile
        self.settings = settings
        self.settings_path = settings_path
        self.data_root = data_root
        self.session = None
        self.ready = False
        self.paused = False
        self.pause_pending = False
        self.closing = False
        self.destroyed = False
        self.last_error = None
        self.session_deadline = None
        self.expiry_warning = False
        self.shutdown_signal = None
        self.exit_code = 0
        self.latest_frame = None
        self.image = None
        self.mouse = None
        self.release_jobs = {}
        self.key_state = KeyState(self.send_keys)
        self.status = tk.StringVar(value="Ready")
        self.hint = tk.StringVar(value=KEY_TIP)
        self.hover = None
        self.scale = tk.IntVar(value=settings.scale)
        self.clock = tk.StringVar(value="Up to 1 hour")
        self.effective_scale = tk.StringVar()
        root.title("Evo")
        root.configure(bg=BG)
        root.resizable(False, False)
        self.style()
        self.layout()
        root.bind("<KeyPress>", self.key_down)
        root.bind("<KeyRelease>", self.key_up)
        root.bind("<FocusOut>", self.focus_out)
        root.bind("<ButtonRelease-1>", self.pointer_up, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.report_callback_exception = self.callback_error
        root.after(20, self.poll)
        if autostart and all(getattr(settings, name) for name in ("qemu", "flash", "security", "sfdp")):
            root.after(100, self.start)
        elif not all(getattr(settings, name) for name in ("qemu", "flash", "security", "sfdp")):
            self.status.set("Choose your firmware to begin")
            root.after(100, self.setup)

    def style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("TkDefaultFont", 10))
        style.configure("TButton", background=PANEL, foreground=TEXT, bordercolor=BORDER,
                        padding=(12, 7), focusthickness=2, focuscolor=BLUE)
        style.map("TButton", background=[("active", "#294152")],
                  foreground=[("disabled", "#637684")])
        style.configure("Face.TButton", font=("DejaVu Sans", -12), width=0,
                        padding=(7, 4), relief="flat", borderwidth=0,
                        background=BG, foreground=TEXT, focuscolor=BLUE)
        style.map("Face.TButton", background=[("active", BORDER)],
                  foreground=[("disabled", "#88939d"), ("active", BLUE)])
        style.configure("Run.Face.TButton", background="#383f48", borderwidth=1,
                        bordercolor="#515b66", lightcolor="#383f48", darkcolor="#383f48")
        style.map("Run.Face.TButton", background=[("disabled", BG), ("pressed", PANEL),
                                                  ("active", "#495664")])
        style.configure("TCheckbutton", background=BG, foreground=TEXT)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("TEntry", fieldbackground=PANEL, foreground=TEXT, padding=7)
        style.configure("TCombobox", fieldbackground=PANEL, foreground=TEXT, padding=5)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)],
                  foreground=[("readonly", TEXT)],
                  selectbackground=[("readonly", PANEL)],
                  selectforeground=[("readonly", TEXT)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=25)
        style.configure("Treeview.Heading", background=BORDER, foreground=TEXT)

    def layout(self):
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=14, pady=(6, 5))
        tk.Label(header, text="Evo", font=("DejaVu Sans", -21, "bold", "italic"),
                 bg=BG, fg=TEXT).pack(side="left")
        self.firmware_label = tk.StringVar(value="Graphing calculator")
        self.setup_button = ttk.Button(header, text="Setup", style="Face.TButton", command=self.setup)
        self.setup_button.pack(side="right")
        self.setup_button.bind("<Enter>", self.setup_hint)
        self.setup_button.bind("<Leave>", lambda event: self.hint.set(KEY_TIP))
        view = tk.Menubutton(header, text="View ▾", bg=BG, fg=TEXT, relief="flat",
                             activebackground=BORDER, activeforeground=BLUE,
                             font=("DejaVu Sans", -12), takefocus=True)
        menu = tk.Menu(view, tearoff=False, bg=PANEL, fg=TEXT, selectcolor=BLUE,
                       activebackground=BORDER, activeforeground=TEXT)
        menu.add_command(label=self.effective_scale.get(), state="disabled")
        menu.add_separator()
        menu.configure(postcommand=lambda: menu.entryconfigure(0, label=self.effective_scale.get()))
        for scale, label in enumerate(("Calculator  1×", "Wide  2×", "Wide  3×"), 1):
            menu.add_radiobutton(label=label, variable=self.scale, value=scale)
        menu.add_separator()
        menu.add_command(label="Keyboard shortcuts…", command=self.shortcuts)
        view.configure(menu=menu)
        view.pack(side="right")
        tk.Label(header, textvariable=self.firmware_label, font=("DejaVu Sans", -11),
                 bg=BG, fg=MUTED).pack(side="left", padx=10, pady=(4, 0))

        body = tk.Frame(self.root, bg=BG)
        body.pack(expand=True, padx=14)
        self.bezel = tk.Frame(body, bg="#0e1115", highlightthickness=2,
                              highlightbackground="#565f69")
        self.display = tk.Canvas(self.bezel, bg="#10171b", bd=0,
                                 highlightthickness=0, takefocus=True)
        self.display.pack(padx=12, pady=10)
        self.display.bind("<ButtonPress-1>", lambda event: self.display.focus_set())
        self.keypad = tk.Canvas(body, bg=BG, width=384, height=472, bd=0,
                                highlightthickness=0, takefocus=True)
        self.keypad.bind("<ButtonPress-1>", self.pointer_down)
        self.keypad.bind("<Motion>", self.pointer_move)
        self.keypad.bind("<Leave>", lambda event: self.set_hover(None))
        self.key_rects = {}
        self.key_items = {}
        self.legends = {}
        self.legend_items = {}
        desktop_keypad.draw_keypad(self)
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x", padx=14, pady=(7, 3))
        footer = tk.Frame(self.root, bg=BG)
        footer.pack(fill="x", padx=10)
        self.start_button = ttk.Button(footer, style="Run.Face.TButton", text="Start", command=self.start)
        self.start_button.pack(side="left")
        self.pause_button = ttk.Button(footer, style="Run.Face.TButton", text="Pause",
                                       command=self.pause, state="disabled")
        self.pause_button.pack(side="left", padx=(5, 10))
        self.stop_button = ttk.Button(footer, style="Run.Face.TButton", text="Stop",
                                      command=lambda: self.stop(confirm=True), state="disabled")
        self.stop_button.pack(side="left")
        ttk.Button(footer, style="Run.Face.TButton", text="Capture", command=self.capture).pack(side="right")
        self.clock_label = tk.Label(footer, textvariable=self.clock, bg=BG, fg=MUTED,
                                    font=("DejaVu Sans", -11))
        self.clock_label.pack(side="right", padx=8)
        self.message = tk.Label(self.root, textvariable=self.status, bg=BG, fg=MUTED, width=1,
                                font=("DejaVu Sans", -11), anchor="w", justify="left")
        self.message.pack(fill="x", padx=15, pady=(2, 0))
        self.hint_label = tk.Label(self.root, textvariable=self.hint, bg=BG, fg=MUTED, width=1,
                                   font=("DejaVu Sans", -11), anchor="w", justify="left")
        self.hint_label.pack(fill="x", padx=15, pady=(0, 6))
        self.arrange()
        self.scale.trace_add("write", self.scale_changed)

    def arrange(self):
        width = self.root.winfo_screenwidth()
        height = self.root.winfo_screenheight()
        scale = max(1, min(self.scale.get(), (width - 480) // 320, (height - 200) // 240))
        portrait = scale == 1 and (height >= 920 or width < 800)
        self.display.configure(width=320 * scale, height=240 * scale)
        self.bezel.grid(row=0, column=0, padx=(0, 0 if portrait else 18))
        self.keypad.grid(row=int(portrait), column=int(not portrait), pady=(8 if portrait else 0, 0))
        self.message.configure(wraplength=380 if portrait else 700)
        self.hint_label.configure(wraplength=380 if portrait else 700)
        self.draw_frame()
        self.focus_display()

    def scale_changed(self, *_):
        value = self.scale.get()
        if value in (1, 2, 3):
            self.save_settings(replace(self.settings, scale=value))
            self.arrange()

    def save_settings(self, settings):
        try:
            preferences.save(self.settings_path, settings)
        except (OSError, ValueError) as error:
            self.show_error(str(error))
            return False
        self.settings = settings
        return True

    def setup_hint(self, event):
        if self.session and self.session.is_alive:
            self.hint.set("Stop the calculator to change firmware.")

    def setup(self):
        self.release_keys()
        if self.session and self.session.is_alive:
            self.status.set("Stop the current session before changing firmware inputs.")
            return
        dialog = Setup(self)
        dialog.bind("<Destroy>", lambda event: self.focus_display()
                    if event.widget is dialog else None, add="+")

    def shortcuts(self):
        self.release_keys()
        dialog = Shortcuts(self)
        dialog.bind("<Destroy>", lambda event: self.focus_display()
                    if event.widget is dialog else None, add="+")

    def legend(self, label):
        return self.legends.get(label, (label, BY_LABEL[label].second))

    @property
    def persistent(self):
        return self.settings.persist_flash and not self.volatile

    def set_release(self, release):
        self.root.title(f"Evo · {release.board}" if release else "Evo")
        self.firmware_label.set(f"{release.model.target}  ·  OS {release.version}"
                                if release else "Unidentified firmware")
        self.legends = {}
        if release and release.model.target == "83FR":
            self.legends = FRENCH_71 if release.french_top_row else FRENCH_70
        for label, items in self.legend_items.items():
            for item, text in zip(items, self.legend(label)):
                self.keypad.itemconfigure(item, text=text)

    def start(self):
        if self.session and self.session.is_alive:
            return
        try:
            validate_paths(self.settings)
            inputs = runner.check_inputs(*(Path(getattr(self.settings, name)).expanduser()
                                           for name in ("flash", "security", "sfdp")))
            hashes = {name: runner.digest(path) for name, path in inputs.items()}
            self.set_release(installed_release(inputs["flash"]))
            state = preferences.private_state_path(self.data_root, hashes) if self.persistent else None
            self.data_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            if state is not None:
                state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            output = self.data_root / "runs" / (
                datetime.now().strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1000000000:09d}")
            options = SessionOptions(
                qemu=Path(self.settings.qemu).expanduser(), **inputs, output=output,
                nor_state=state, create_nor_state=state is not None and not state.exists())
            self.session = DesktopSession(options)
            self.session_deadline = time.monotonic() + options.seconds
            self.expiry_warning = False
            self.session.start()
        except (OSError, ValueError, RuntimeError) as error:
            self.show_error(str(error))
            return
        self.ready = False
        self.paused = False
        self.pause_pending = False
        self.last_error = None
        self.start_button.configure(state="disabled")
        self.setup_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status.set("Starting firmware…")

    def send_keys(self, events):
        if not self.ready or self.paused or not self.session:
            raise ValueError("The calculator is not accepting input while stopped or paused.")
        self.session.send_keys(events)

    def key_down(self, event):
        if (event.widget.winfo_toplevel() != self.root or not self.ready
                or self.paused or self.pause_pending):
            return
        if isinstance(event.widget, (ttk.Entry, ttk.Combobox)):
            return
        if event.state & 0xC:
            return
        source = f"keyboard:{event.keycode}"
        job = self.release_jobs.pop(source, None)
        if job is not None:
            self.root.after_cancel(job)
        label = lookup(event.keysym, self.settings.shortcuts)
        if label is not None:
            self.press_key(source, label)
            return "break"

    def key_up(self, event):
        source = f"keyboard:{event.keycode}"
        if source not in self.key_state.held:
            return
        if source not in self.release_jobs:
            self.release_jobs[source] = self.root.after_idle(
                lambda: self.release_key(source))
        return "break"

    def press_key(self, source, label):
        try:
            self.key_state.press(source, label)
            primary, second = self.legend(label)
            self.hint.set(f"Key: {primary}" + (f"  ·  2ND: {second}" if second else ""))
            self.paint_keys()
        except (ValueError, RuntimeError) as error:
            self.status.set(str(error))

    def release_key(self, source):
        self.release_jobs.pop(source, None)
        try:
            self.key_state.release(source)
        except (ValueError, RuntimeError) as error:
            self.status.set(str(error))
        self.paint_keys()

    def release_keys(self):
        for job in self.release_jobs.values():
            self.root.after_cancel(job)
        self.release_jobs.clear()
        self.mouse = None
        try:
            self.key_state.release_all()
        except (ValueError, RuntimeError) as error:
            self.status.set(str(error))
        self.paint_keys()

    def focus_out(self, event):
        self.root.after_idle(self.release_keys_if_unfocused)

    def release_keys_if_unfocused(self):
        focus = str(self.root.tk.call("focus"))
        if (not focus or str(self.root.tk.call("winfo", "toplevel", focus))
                != str(self.root)):
            self.release_keys()

    def hit_key(self, x, y):
        return next((label for label, (left, top, width, height) in self.key_rects.items()
                     if left <= x < left + width and top <= y < top + height), None)

    def pointer_down(self, event):
        self.keypad.focus_set()
        if not self.ready or self.paused or self.pause_pending:
            return
        label = self.hit_key(event.x, event.y)
        if label:
            self.mouse = label
            self.press_key("pointer", label)

    def pointer_up(self, event):
        if self.mouse is not None:
            self.release_key("pointer")
            self.mouse = None

    def pointer_move(self, event):
        self.set_hover(self.hit_key(event.x, event.y))

    def set_hover(self, label):
        if self.hover == label:
            return
        self.hover = label
        self.keypad.configure(cursor="hand2" if label else "")
        self.paint_keys()
        if label:
            primary, second = self.legend(label)
            hosts = [host for host, target in (HOST | self.settings.shortcuts).items()
                     if target == label]
            self.hint.set(f"{primary}  ·  Keyboard: {', '.join(hosts[:3]) or 'unassigned'}"
                          + (f"  ·  2ND: {second}" if second else ""))
        else:
            self.hint.set(KEY_TIP)

    def paint_keys(self):
        desktop_keypad.paint_keys(self, self.hover)

    def pause(self):
        if not self.session or not self.ready:
            return
        self.release_keys()
        try:
            self.session.set_paused(not self.paused)
            self.pause_pending = True
            self.pause_button.configure(state="disabled")
            self.display.focus_set()
        except (ValueError, RuntimeError) as error:
            self.show_error(str(error))

    def stop(self, confirm=False):
        if self.destroyed:
            return
        self.release_keys()
        if confirm and self.session and self.session.is_alive:
            if not messagebox.askokcancel(
                    "Stop Evo", "Stop QEMU, rather than the calculator's OFF key?\n\n"
                    "Saved flash remains when enabled, but unsaved calculator RAM is lost. "
                    "Use 2ND then ON for firmware-controlled sleep.", parent=self.root):
                self.focus_display()
                return
        if self.destroyed:
            return
        if self.session and self.session.is_alive:
            self.session.stop()
            self.ready = False
            self.status.set("Stopping QEMU…")
            self.stop_button.configure(state="disabled")
            self.pause_button.configure(state="disabled")

    def close(self):
        if self.destroyed:
            return
        self.release_keys()
        if self.session and self.session.is_alive:
            if not messagebox.askokcancel(
                    "Close Evo", "Stop the calculator?\n\nFlash writes are retained when enabled, "
                    "but unsaved calculator RAM is not a snapshot.", parent=self.root):
                self.focus_display()
                return
            if self.destroyed:
                return
            self.closing = True
            if self.session.is_alive:
                self.stop()
            else:
                self.destroy()
        else:
            self.destroy()

    def destroy(self):
        if not self.destroyed:
            self.destroyed = True
            for timer in self.root.tk.call("after", "info"):
                self.root.after_cancel(timer)
            self.root.destroy()

    def focus_display(self):
        if not self.destroyed and not self.closing:
            self.display.focus_set()

    def show_error(self, message):
        if self.destroyed or self.closing:
            print(f"Evo shutdown: {message}", file=sys.stderr)
            return
        self.status.set("Session needs attention")
        messagebox.showerror("Evo", message, parent=self.root)

    def draw_frame(self):
        width = int(self.display["width"])
        height = int(self.display["height"])
        self.display.delete("all")
        if self.latest_frame is None:
            self.effective_scale.set(f"320 × 240 · {width // 320}×")
            self.display.create_text(width // 2, height // 2, text="Press Start to power on",
                                     fill=MUTED, font=("DejaVu Sans", -14))
            return
        frame = self.latest_frame
        scale = max(1, min(self.scale.get(), width // frame.width, height // frame.height))
        self.effective_scale.set(
            f"{frame.width} × {frame.height} · {scale}×"
            + (f" shown ({self.scale.get()}× requested)" if scale != self.scale.get() else " pixels"))
        ppm = f"P6\n{frame.width} {frame.height}\n255\n".encode() + frame.rgb
        self.image = tk.PhotoImage(data=ppm, format="PPM").zoom(scale)
        self.display.create_image(width // 2, height // 2, image=self.image)

    def capture(self):
        self.release_keys()
        if self.latest_frame is None:
            self.status.set("No firmware frame to capture yet.")
            return
        path = filedialog.asksaveasfilename(parent=self.root, title="Save firmware display",
                                          defaultextension=".png",
                                          filetypes=(("PNG image", "*.png"),))
        if not path:
            self.focus_display()
            return
        if self.destroyed:
            return
        try:
            frame = self.latest_frame
            ppm = f"P6\n{frame.width} {frame.height}\n255\n".encode() + frame.rgb
            tk.PhotoImage(data=ppm, format="PPM").write(path, format="png")
            self.status.set(f"Saved {Path(path).name}")
        except (OSError, tk.TclError) as error:
            self.show_error(f"Could not save the screenshot: {error}")
        finally:
            self.focus_display()

    def callback_error(self, kind, value, trace):
        if self.destroyed:
            return
        traceback.print_exception(kind, value, trace)
        if self.closing:
            if self.session and self.session.is_alive:
                self.session.stop()
            return
        self.last_error = f"Desktop callback failed: {kind.__name__}: {value}"
        self.status.set(self.last_error)
        if self.shutdown_signal is None:
            self.exit_code = 1
        self.stop()

    def poll(self):
        if self.destroyed:
            return
        self.root.after(20, self.poll)
        if self.shutdown_signal is not None and not self.closing:
            self.exit_code = 128 + self.shutdown_signal
            self.closing = True
            self.stop()
            if not self.session or not self.session.is_alive:
                self.destroy()
                return
        if self.session:
            for _ in range(50):
                try:
                    event = self.session.events.get_nowait()
                except queue.Empty:
                    break
                if event.kind == "frame":
                    self.latest_frame = event.data
                    self.draw_frame()
                elif event.kind == "status":
                    self.status.set(str(event.data))
                elif event.kind == "ready":
                    self.ready = True
                    self.status.set("Running · flash retained" if self.persistent
                                    else "Running · flash discarded on stop")
                    self.pause_button.configure(state="normal", text="Pause")
                    self.message.configure(fg=MUTED if self.persistent else "#ffcf90")
                    self.display.focus_set()
                elif event.kind == "paused":
                    self.pause_pending = False
                    self.paused = bool(event.data)
                    phase = "Paused" if self.paused else "Running"
                    self.status.set(phase + (" · flash retained" if self.persistent
                                             else " · flash discarded on stop"))
                    self.pause_button.configure(state="normal",
                                                text="Resume" if self.paused else "Pause")
                elif event.kind == "error":
                    self.last_error = str(event.data)
                    if not self.closing:
                        self.exit_code = 1
                        self.show_error(str(event.data))
                    else:
                        print(f"Evo shutdown: {event.data}", file=sys.stderr)
                elif event.kind == "stopped":
                    self.release_keys()
                    self.ready = False
                    self.message.configure(fg=MUTED)
                    self.hint.set(KEY_TIP)
                    self.hint_label.configure(textvariable=self.hint, fg=MUTED)
                    self.paused = False
                    self.pause_pending = False
                    self.session_deadline = None
                    self.clock.set("Up to 1 hour")
                    self.clock_label.configure(fg=MUTED)
                    self.start_button.configure(state="normal")
                    self.setup_button.configure(state="normal")
                    self.pause_button.configure(state="disabled", text="Pause")
                    self.stop_button.configure(state="disabled")
                    if event.data.get("outcome") == "bounded-session-ended":
                        self.status.set("Session limit reached · unsaved RAM was not captured")
                    elif self.last_error:
                        self.status.set("Stopped with an error · see the session log")
                    else:
                        self.status.set("Stopped · flash retained" if self.persistent
                                        else "Stopped · volatile flash discarded")
                    if self.closing:
                        self.destroy()
                        return
        if self.session_deadline is not None:
            remaining = max(0, int(self.session_deadline - time.monotonic()))
            self.clock.set(f"Stops in {remaining // 60:02d}:{remaining % 60:02d}")
            if remaining <= 60 and not self.expiry_warning:
                self.expiry_warning = True
                self.clock_label.configure(fg="#ffb5a4")
                self.hint_label.configure(textvariable="", fg="#ffb5a4",
                                          text="Session ending soon: unsaved RAM will be lost.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--board", choices=sorted(BOARDS),
                        help="open a prepared model/build from firmware/boards")
    parser.add_argument("--volatile", action="store_true",
                        help="start with fresh seeds without opening a persistent NOR state")
    parser.add_argument("--data-dir", type=Path, default=preferences.data_path())
    parser.add_argument("--setup", action="store_true", help="open setup without starting QEMU")
    parser.add_argument("--configure", action="store_true", help="validate and save paths, then exit")
    parser.add_argument("--install", action="store_true",
                        help="install the evo command in ~/.local/bin without replacing another command")
    for name in ("qemu", "flash", "security", "sfdp"):
        parser.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    if args.install and os.name == "nt":
        parser.error("--install is Linux-only; run python3 evo from MSYS2 UCRT64")
    if args.board and args.flash:
        parser.error("--board selects its own flash image; omit --flash")
    if args.volatile and (args.configure or args.install or args.setup):
        parser.error("--volatile is a run option, not a configuration option")
    if args.config is None:
        args.config = preferences.config_path()
        if args.board:
            args.config = args.config.with_name(f"{args.board}.json")
    try:
        settings = preferences.load(args.config)
        if args.board:
            args.flash = FIRMWARE / "boards" / args.board / "flash.bin"
            args.qemu = args.qemu or Path(settings.qemu or FIRMWARE / "runtime" / QEMU_BINARY)
            args.security = args.security or Path(settings.security or FIRMWARE / "hardware" / "security-banks.bin")
            args.sfdp = args.sfdp or Path(settings.sfdp or FIRMWARE / "hardware" / "sfdp.bin")
            inputs = runner.check_inputs(args.flash, args.security, args.sfdp)
            if installed_release(inputs["flash"]) != BOARDS[args.board]:
                parser.error("The installed OS and apps do not match the selected board")
        for name in ("qemu", "flash", "security", "sfdp"):
            value = getattr(args, name)
            if value is not None:
                setattr(settings, name, str(value.expanduser().absolute()))
        if args.install:
            launcher = preferences.install_launcher(Path(__file__).resolve().parent.parent / "evo",
                                                     Path.home() / ".local/bin")
            print(f"Installed command: {launcher}")
            if not args.configure:
                return 0
        if args.board or args.configure:
            validate_paths(settings)
        if args.configure:
            preferences.save(args.config, settings)
            command = "python3 evo" if os.name == "nt" else "evo"
            if args.board:
                command += f" --board {args.board}"
            print(f"Setup saved: {args.config}\nRun {command} to open the calculator.")
            return 0
        root = tk.Tk()
    except (OSError, ValueError, tk.TclError) as error:
        parser.error(str(error))
    app = App(root, settings, args.config, args.data_dir, autostart=not args.setup,
              volatile=args.volatile)
    previous = {}

    def request_shutdown(signum, frame):
        app.shutdown_signal = signum

    signals = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGHUP"):
        signals.append(signal.SIGHUP)
    for signum in signals:
        previous[signum] = signal.signal(signum, request_shutdown)
    try:
        root.mainloop()
    finally:
        if app.session and app.session.is_alive:
            app.session.stop()
            deadline = time.monotonic() + 8
            while app.session.is_alive and time.monotonic() < deadline:
                time.sleep(0.02)
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return app.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
