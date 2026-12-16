<h1 align="center">evo-emulator</h1>

<p align="center">Run TI-84 Evo firmware on your Linux desktop.</p>

<p align="center">
  <a href="https://www.qemu.org/"><img alt="QEMU 11.1.2" src="https://img.shields.io/badge/QEMU-11.1.2-ff8c00"></a>&nbsp;
  <a href="#supported-firmware"><img alt="7 supported firmware builds" src="https://img.shields.io/badge/firmware-7_builds-brightgreen"></a>&nbsp;
  <a href="#licensing"><img alt="MIT and GPL-2.0-or-later" src="https://img.shields.io/badge/license-MIT_%2B_GPLv2%2B-blue"></a>&nbsp;
  <img alt="Made with vibes" src="https://img.shields.io/badge/made_with-vibes-ff69b4">
</p>

---

Press **GRAPH** and the calculator's own firmware plots the curve. The
desktop app sends key presses and displays the resulting pixels. There's
no second implementation of the calculator's menus, math or graphing engine.

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/desktop.png">
    <img src="docs/desktop.gif" alt="TI-84 Evo OS 7.1 evaluating 2+3, plotting y=x², tracing the curve and opening its table" width="412">
  </picture>
</p>

## How it works

QEMU provides the Cortex-M33 CPU, interrupts and Arm TrustZone. This project
adds the [Evo board](qemu/ti84-evo.c), its peripherals and a
[small integration patch](qemu/integration.patch). The build fetches upstream
QEMU rather than carrying a fork in this repository.

The emulator runs unmodified firmware starting at BL2. It approximates the
state left by the missing boot ROM and BL1, so hardware timing and startup
behavior can differ from a physical calculator.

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

Click the keypad or use your [keyboard](qemu/keypad.md). Open **View** to
enlarge the display. The [desktop guide](qemu/desktop.md) covers saved state,
model presets and screenshots.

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
