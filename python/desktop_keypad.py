# SPDX-License-Identifier: GPL-2.0-or-later
"""Moulded calculator keycaps on a 384 × 472 Tk canvas."""
from desktop_keys import KEYS


_SECOND, _ALPHA = "#8cd9ec", "#b2df9e"
_LEGEND = ("DejaVu Sans", -11, "bold")
_SHORT = {"CATALOG": "CAT", "INEQUAL": "INEQ", "xROOT": "ˣ√", "10^x": "10ˣ", "e^x": "eˣ"}
# Face, top rim, lettering, hovered face, depressed face.
_GRAPHITE = ("#41474f", "#697079", "#f7f5eb", "#525b65", "#2f414d")
_IVORY = ("#e6e2d5", "#faf8ec", "#24272b", "#f7f2e3", "#c1c1b6")
_CYAN = ("#77c8dc", "#a9e3ed", "#122f3a", "#95d8e6", "#59a9bd")
_GREEN = ("#a7ca91", "#d0e6bc", "#263624", "#bddba9", "#89ad76")


def _palette(label):
    if label in ("2ND", "ENTER"):
        return _CYAN
    if label == "ALPHA":
        return _GREEN
    if label.isdigit() or label in (".", "(-)"):
        return _IVORY
    return _GRAPHITE


def _round(canvas, x, y, w, h, r, **options):
    right, bottom = x + w, y + h
    return canvas.create_polygon(
        x+r, y, right-r, y, right, y, right, y+r, right, bottom-r,
        right, bottom, right-r, bottom, x+r, bottom, x, bottom,
        x, bottom-r, x, y+r, x, y, smooth=True, splinesteps=8, **options)


def _wheel(canvas):
    """Recessed circular bezel around the four rockers."""
    for radius, dy, fill, rim in ((46, 1, "#171a1f", "#373c43"),
                                  (44, 0, "#242930", "#687480")):
        canvas.create_oval(305-radius, 96+dy-radius, 305+radius, 96+dy+radius,
                           fill=fill, outline=rim)


def _rocker(app, key, tag):
    # Rotate one curved paddle and its arrow about the hub. The broad bands
    # for hit testing meet edge to edge rather than overlapping diagonally.
    cx, cy = 305, 96
    turns = ("UP", "RIGHT", "DOWN", "LEFT").index(key.label)

    def rotate(points, drop=0):
        coords = []
        for x, y in points:
            for _ in range(turns):
                x, y = -y, x
            coords.extend((cx + x, cy + y + drop))
        return coords

    paddle = ((-20, -32), (-18, -36), (0, -44), (18, -36), (20, -32),
              (17, -25), (11, -18), (0, -16), (-11, -18), (-17, -25))
    canvas = app.keypad
    canvas.create_polygon(*rotate(paddle, 2), smooth=True, fill="#131619")
    item = canvas.create_polygon(*rotate(paddle), smooth=True, fill=_GRAPHITE[0],
                                 outline="#86909b", tags=tag)
    canvas.create_polygon(*rotate(((-8, -24), (0, -34), (8, -24))),
                          fill=_GRAPHITE[2], tags=tag)
    if key.second:
        # Silkscreen beside the bezel, clear of the moving paddle.
        y = 57 if key.label == "UP" else 121
        canvas.create_text(264, y, text=key.second, anchor="e", font=_LEGEND, fill=_SECOND)
        end_y = y + (4 if turns == 0 else 6)
        canvas.create_line(266, y, 271, y, 276, end_y, fill=_SECOND)
    boxes = ((-26, -44, 52, 27), (15, -17, 30, 34),
             (-26, 17, 52, 28), (-45, -17, 30, 34))
    dx, dy, w, h = boxes[turns]
    return item, (cx + dx, cy + dy, w, h)


def draw_keypad(app):
    canvas = app.keypad
    _wheel(canvas)
    app._keypad_states = {}
    for i, key in enumerate(KEYS):
        label = key.label
        tag = f"keycap{i}"
        face, rim, ink, _, _ = _palette(label)
        if label in ("UP", "RIGHT", "DOWN", "LEFT"):
            app.key_items[label], app.key_rects[label] = _rocker(app, key, tag)
            continue

        row, col = divmod(i, 5)
        if 9 <= i <= 11:  # ALPHA, x/T, STAT flank the rocker.
            row, col = 2, i - 9
        x, y = 9 + 75 * col, 17 + 47 * row
        w, h = 66, 24 if row == 0 else 26
        radius = 8 if row == 0 else 10
        app.key_rects[label] = (x, y, w, h + 3)
        _round(canvas, x, y+2, w, h+2, radius, fill="#14171b", outline="#191c20")
        app.key_items[label] = _round(canvas, x, y, w, h, radius,
                                      fill=face, outline=rim, tags=tag)
        if key.second:
            secondary_item = canvas.create_text(
                x+1 if key.alpha else x+w/2, y-8, text=_SHORT.get(key.second, key.second),
                anchor="w" if key.alpha else "center", font=_LEGEND, fill=_SECOND)
        if key.alpha:
            canvas.create_text(x+w-1, y-8, text="SPC" if key.alpha == "SPACE" else key.alpha,
                               anchor="e", font=_LEGEND, fill=_ALPHA)
        size = 17 if label.isdigit() or len(label) == 1 else 12
        primary_item = canvas.create_text(x+w/2, y+h/2, text=label, fill=ink,
                                          font=("Helvetica", -size, "bold"), tags=tag)
        if row == 0:
            app.legend_items[label] = primary_item, secondary_item


def paint_keys(app, hover=None):
    """Move the cap (but not its well or silkscreen) on the first/last hold."""
    for i, key in enumerate(KEYS):
        label = key.label
        state = 2 if app.key_state.counts.get(label) else int(label == hover)
        old = app._keypad_states.get(label, 0)
        if old == state:
            continue
        app._keypad_states[label] = state
        if (state == 2) != (old == 2):
            app.keypad.move(f"keycap{i}", 0, 2 if state == 2 else -2)
        palette = _palette(label)
        fill = (palette[0], palette[3], palette[4])[state]
        app.keypad.itemconfigure(app.key_items[label], fill=fill)
