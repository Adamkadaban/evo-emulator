<h1 align="center">evo-emulator</h1>

<p align="center">Run TI-84 Evo firmware on your Linux or Windows desktop.</p>

<p align="center">
  <a href="https://www.qemu.org/"><img alt="QEMU 11.1.2" src="https://img.shields.io/badge/QEMU-11.1.2-ff8c00"></a>&nbsp;
  <a href="#supported-firmware"><img alt="7 supported firmware builds" src="https://img.shields.io/badge/firmware-7_builds-brightgreen"></a>&nbsp;
  <a href="#licensing"><img alt="MIT and GPL-2.0-or-later" src="https://img.shields.io/badge/license-MIT_%2B_GPLv2%2B-blue"></a>&nbsp;
  <img alt="Made with vibes" src="https://img.shields.io/badge/made_with-vibes-ff69b4">
</p>

---

A hardware-level emulator for the TI-84 Evo family, built on QEMU. Instead of
reimplementing the calculator's OS in software, it boots the real, unmodified
ARM firmware directly on an emulated Cortex-M33, so every menu, calculation,
graph, and Python script runs on the calculator's own firmware.

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/desktop.png">
    <img src="docs/desktop.gif" alt="TI-84 Evo OS 7.1 evaluating 2+3, plotting y=x², tracing the curve and opening its table" width="412">
  </picture>
</p>

## How it works

QEMU handles the Cortex-M33 CPU, interrupts, and Arm TrustZone. This project
adds the [Evo board model](qemu/ti84-evo.c), its custom peripherals, and a
[small integration patch](qemu/integration.patch). The build script fetches
upstream QEMU rather than carrying a fork in this repository.

Emulation starts at BL2 and approximates the state left by the missing boot ROM
and BL1, so startup behavior and hardware timing can differ from a physical
calculator.

## Supported firmware

| Calculator | OS versions |
|---|---|
| TI-84 Evo | 7.0.0.3996, 7.1.0.4421 |
| TI-84 Evo-T | 7.0.0.3996, 7.1.0.4421 |
| TI-83 Evo | 7.0.0.3996, 7.1.0.4421 |
| TI-84 Evo S | 7.1.0.4404 |

**Firmware is not included.** You need a complete 16 MiB flash image along with
its matching security-bank and SFDP files. A TI update bundle alone is not
enough, though the [offline composer](docs/firmware-composer.md) can combine a
compatible flash image with a supported update bundle.

[rEVOluTIon](https://github.com/Adamkadaban/rEVOluTIon#dump-readable-flash)
can dump the readable OS, app, and platform regions from your calculator over
USB without an SPI flash programmer. This partial dump omits BL2 and does
not replace the complete flash image, security banks, or SFDP file required
to run the emulator.

## Build and run

On **Windows x64**, follow the [MSYS2 UCRT64 instructions](docs/desktop.md#windows-x64)
to build and run the native desktop app without WSL.

On Linux, install Python 3.11+ with Tk and venv, Git, GNU `timeout`, a C
toolchain, Ninja, Meson, pkg-config, and development headers for GLib, pixman,
and libfdt.

```bash
bash qemu/build.sh "$HOME/evo-qemu"
./evo --qemu "$HOME/evo-qemu/build/qemu-system-arm"
```

The build script fetches
[QEMU 11.1.2](https://github.com/qemu/qemu/commit/4fc49f46dc95d4a27de2509e7fceb2931e91faeb),
applies `qemu/integration.patch`, and compiles `qemu-system-arm`. A stock QEMU
binary will not work because it does not include the `ti84-evo` machine.

In the Setup dialog, select your firmware files, click **Save setup**, and
click **Start**. The app remembers your paths for future runs. If the
calculator boots to the Information screen, press **Enter**, then **0** at
Self-Test, and **Enter** on Calculator from the Home screen.

Click the on-screen keypad or use your [keyboard](docs/keypad.md). Open
**View** to switch display layouts. See the [desktop guide](docs/desktop.md)
for saved state, model presets, and screenshots.

## Repository layout

- `qemu/`: Custom QEMU machine/peripheral C sources, upstream patch, and `build.sh`
- `python/`: Desktop GUI, firmware composer, and headless CLI runners
- `profiles/`: Virtual board and peripheral JSON profiles
- `docs/`: User guides and README media
- `tests/`: Automated test suites, guest test harnesses, and fixtures
- `evo`: Top-level launcher for the desktop app

## Tests

With `xvfb` and `xauth` installed, run the desktop UI tests without firmware:

```bash
(cd tests && xvfb-run -a python3 -m unittest test_desktop_ui test_desktop_keys test_desktop_settings)
```

Run the machine tests using your custom QEMU build and `binutils-arm-none-eabi`:

```bash
python3 tests/test_machine.py --qemu "$HOME/evo-qemu/build/qemu-system-arm"
```

## Licensing

Unless noted otherwise by an SPDX header, repository files are MIT licensed.
The QEMU machine and peripheral sources and `qemu/integration.patch` are
licensed under GPL-2.0-or-later. Upstream QEMU retains its own licensing and
corresponding-source obligations.
