# evo-emulator

A QEMU emulator for the TI-84 Evo family of graphing calculators. The desktop
app shows the calculator's own display alongside a clickable keypad. You can
also use your keyboard, pause execution, and capture the screen at its native
320 × 240 resolution.

![TI-84 Evo running OS 7.1.0.4421 with 2+3 evaluated to 5 on the left and the clickable keypad on the right](docs/desktop.png)

The emulator runs unmodified calculator firmware on QEMU's Cortex-M33 core.
It starts at BL2, approximating the state left by the missing on-chip ROM
and BL1. It does not reproduce every hardware detail or timing characteristic.

## Supported firmware

| Calculator | OS versions |
|---|---|
| TI-84 Evo | 7.0.0.3996, 7.1.0.4421 |
| TI-84 Evo-T | 7.0.0.3996, 7.1.0.4421 |
| TI-83 Evo | 7.0.0.3996, 7.1.0.4421 |
| TI-84 Evo S | 7.1.0.4404 |

**Firmware is not included.** You need a complete 16 MiB flash image and
matching security-bank and SFDP files. A TI update bundle alone is not enough.
The [offline composer](qemu/firmware-composer.md) can combine a compatible
flash image with a supported update bundle.

## Build and run

On Linux, install Python 3.11 or later with Tk and venv, Git, GNU `timeout`,
a C toolchain, Ninja, Meson, pkg-config, and the development headers for
GLib, pixman and libfdt.

```bash
bash qemu/build.sh "$HOME/evo-qemu"
./evo --qemu "$HOME/evo-qemu/build/qemu-system-arm"
```

The script fetches [QEMU 11.1.2](https://github.com/qemu/qemu/commit/4fc49f46dc95d4a27de2509e7fceb2931e91faeb),
applies the integration patch and builds `qemu-system-arm`. A stock QEMU
binary does not include this calculator.

Choose your firmware files, click **Save setup**, then **Start**. The app
remembers the files for the next launch. If the calculator starts at
Information, press **Enter**, then **0** at Self-Test. Select Calculator
on the Home screen and press **Enter**.

See the [desktop guide](qemu/desktop.md) for saved state, model presets and
screenshots, or the [key bindings](qemu/keypad.md) for keyboard shortcuts.

## Verification

With Xvfb and xauth installed, run the desktop tests without firmware:

```bash
(cd qemu && xvfb-run -a python3 -m unittest test_desktop_ui test_desktop_keys test_desktop_settings)
```

The machine tests use the custom QEMU build and `binutils-arm-none-eabi`:

```bash
python3 qemu/test_machine.py --qemu "$HOME/evo-qemu/build/qemu-system-arm"
```

## Licensing

Unless otherwise indicated by an SPDX header, repository files are MIT
licensed. The QEMU machine and peripheral sources and the upstream-derived
`qemu/integration.patch` are licensed under GPL-2.0-or-later. Upstream QEMU
retains its own licensing and corresponding-source obligations.
