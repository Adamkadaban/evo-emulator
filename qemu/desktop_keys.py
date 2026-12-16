# SPDX-License-Identifier: GPL-2.0-or-later
"""Calculator key labels and native QEMU key-event ownership."""
from collections import Counter
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Key:
    label: str
    code: str
    second: str = ""
    alpha: str = ""
    shifted: bool = False


KEYS = (
    Key("Y=", "f1", "STATPLOT"), Key("WINDOW", "f2", "TBLSET"),
    Key("ZOOM", "f3", "FORMAT"), Key("TRACE", "f4", "CALC"), Key("GRAPH", "f5", "TABLE"),
    Key("2ND", "f6"), Key("MODE", "f8", "QUIT"), Key("DEL", "backspace", "BKSPACE"),
    Key("UP", "up", "PGUP"), Key("ALPHA", "f7", "LOCK"),
    Key("x/T", "x", "LINK"), Key("STAT", "f12", "LIST"), Key("LEFT", "left"),
    Key("RIGHT", "right"), Key("DOWN", "down", "PGDN"),
    Key("MATH", "f10", "INEQUAL", "A"), Key("n/d", "f11", "ANGLE", "B"),
    Key("PRGM", "p", "DRAW", "C"), Key("VARS", "v", "MATRIX"),
    Key("CLEAR", "esc", "UNDO"),
    Key("^", "6", "xROOT", "D", True), Key("SIN", "s", "ASIN", "E"),
    Key("COS", "c", "ACOS", "F"), Key("TAN", "t", "ATAN", "G"),
    Key("TOG", "g", "MEM", '"'),
    Key("x²", "q", "√", "I"), Key(",", "comma", "EE", "J"),
    Key("(", "9", "{", "K", True), Key(")", "0", "}", "L", True),
    Key("÷", "kp_divide", "π", "H"),
    Key("LOG", "l", "10^x", "N"), Key("7", "7", "u", "O"),
    Key("8", "8", "v", "P"), Key("9", "9", "w", "Q"), Key("×", "kp_multiply", "e", "M"),
    Key("LN", "n", "e^x", "S"), Key("4", "4", "L4", "T"),
    Key("5", "5", "L5", "U"), Key("6", "6", "L6", "V"), Key("−", "kp_subtract", "[", "R"),
    Key("STO", "r", "RCL", "X"), Key("1", "1", "L1", "Y"),
    Key("2", "2", "L2", "Z"), Key("3", "3", "L3", "TH"),
    Key("+", "kp_add", "]", "W"),
    Key("ON", "f9", "OFF"), Key("0", "0", "CATALOG", "SPACE"),
    Key(".", "dot", "i", ":"), Key("(-)", "minus", "ANS", "?", True),
    Key("ENTER", "ret", "ENTRY"),
)
BY_LABEL = {key.label: key for key in KEYS}
HOST = {
    **{str(value): str(value) for value in range(10)},
    **{f"KP_{value}": str(value) for value in range(10)},
    **{f"F{index}": label for index, label in enumerate(
        ("Y=", "WINDOW", "ZOOM", "TRACE", "GRAPH", "2ND", "ALPHA", "MODE",
         "ON", "MATH", "n/d", "STAT"), 1)},
    "Return": "ENTER", "KP_Enter": "ENTER", "equal": "ENTER",
    "Escape": "CLEAR", "BackSpace": "DEL", "Delete": "DEL",
    "Up": "UP", "Left": "LEFT", "Right": "RIGHT", "Down": "DOWN", "Home": "ON",
    "plus": "+", "KP_Add": "+", "minus": "−", "KP_Subtract": "−",
    "asterisk": "×", "KP_Multiply": "×", "slash": "÷", "KP_Divide": "÷",
    "asciicircum": "^", "parenleft": "(", "parenright": ")", "underscore": "(-)",
    "period": ".", "KP_Decimal": ".", "comma": ",",
    "x": "x/T", "p": "PRGM", "v": "VARS", "s": "SIN", "c": "COS", "t": "TAN",
    "l": "LOG", "n": "LN", "r": "STO", "q": "x²", "g": "TOG",
}


def lookup(keysym: str, shortcuts: dict[str, str]) -> str | None:
    if keysym in shortcuts:
        label = shortcuts[keysym]
        if label not in BY_LABEL:
            raise ValueError(f"Unknown calculator key in shortcut: {label}")
        return label
    return HOST.get(keysym) or HOST.get(keysym.lower())


class KeyState:
    """Coalesce physical and pointer holds without leaking synthetic Shift."""

    def __init__(self, send: Callable[[list[tuple[str, bool]]], None]):
        self.send = send
        self.held: dict[str, str] = {}
        self.counts: Counter[str] = Counter()

    def press(self, source: str, label: str) -> None:
        if source in self.held:
            return
        key = BY_LABEL[label]
        conflict = next((other for other in self.counts
                         if other != label and BY_LABEL[other].code == key.code), None)
        if conflict is not None:
            raise ValueError(f"Release {conflict} before pressing {label}")
        events = []
        if self.counts[label] == 0:
            if key.shifted:
                events.append(("shift", True))
            events.append((key.code, True))
            if key.shifted:
                events.append(("shift", False))
            self.send(events)
        self.held[source] = label
        self.counts[label] += 1

    def release(self, source: str) -> None:
        label = self.held.get(source)
        if label is None:
            return
        if self.counts[label] == 1:
            self.send([(BY_LABEL[label].code, False)])
            del self.counts[label]
        else:
            self.counts[label] -= 1
        del self.held[source]

    def release_all(self) -> None:
        try:
            if self.counts:
                self.send([(BY_LABEL[label].code, False) for label in self.counts])
        finally:
            self.held.clear()
            self.counts.clear()
