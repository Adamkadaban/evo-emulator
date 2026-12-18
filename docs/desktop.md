# Desktop app

Run `./evo` from the repository root to open the calculator in a single window
with its native display and clickable keypad.

The Linux frontend requires Python 3.11+ with Tk (`python3-tk` on
Debian/Ubuntu), GNU `timeout`, and the
[custom QEMU build](../README.md#build-and-run).

## Windows x64

Install [MSYS2](https://www.msys2.org/) on Windows 10 (1809 or newer) or
Windows 11. Open **MSYS2 UCRT64** and run `pacman -Syu`. If prompted to close
the terminal, reopen UCRT64 and run `pacman -Syu` again.

Install the build tools, native Windows Python, Tk and Windows process bindings:

```bash
pacman -S --needed git diffutils make bison flex \
  mingw-w64-ucrt-x86_64-{gcc,glib2,pixman,pkgconf,ninja,meson,dtc} \
  mingw-w64-ucrt-x86_64-{python,python-setuptools,python-wheel,python-pip,python-pywin32,tk}
```

From the repository root in UCRT64, build once in a short path without spaces
and launch the app:

```bash
bash qemu/build.sh /c/evo-qemu
python3 evo --qemu /c/evo-qemu/build/qemu-system-arm.exe
```

After saving setup, run `python3 evo` from UCRT64. This shell puts the native
QEMU DLLs on `PATH`. Settings, working flash images and logs live under
`%LOCALAPPDATA%\evo` by default. Use a short, private `--data-dir` if the
session socket path exceeds 103 bytes. The `--install` shortcut and the
headless runners below are Linux-only.

## First run

Setup asks for four files:

- The custom `qemu-system-arm` binary
- A complete 16 MiB main flash image (original or composed offline)
- The matching 768-byte security-bank file
- The matching 256-byte SFDP file

Picking a main flash file auto-fills sibling `security-banks.bin` and
`sfdp.bin` paths if those fields are empty. Your choices are saved to
`$XDG_CONFIG_HOME/evo/settings.json` (usually `~/.config/evo/settings.json`)
on Linux or `%LOCALAPPDATA%\evo\settings.json` on Windows.

You can also configure paths from the command line:

```sh
./evo --configure --qemu /absolute/qemu-system-arm \
  --flash /absolute/main-array.bin --security /absolute/security-banks.bin \
  --sfdp /absolute/sfdp.bin
```

After that, `./evo` launches straight into the saved configuration. Useful
flags:

- `./evo --setup` opens the app without starting the firmware so you can change
  settings first.
- `--config` and `--data-dir` override the default config and data locations.
- `./evo --install` links `~/.local/bin/evo` so you can run `evo` from any
  directory (keep `~/.local/bin` on your `PATH` and keep this checkout in
  place). It will not overwrite an existing unrelated command.

## Prepared boards

If you prepared boards with the
[offline composer](firmware-composer.md#regional-matrix), launch them directly
by preset name from the repository root:

```sh
./evo --board 84US-7.1.0.4421 --volatile
./evo --board 84EU-7.0.0.3996 --volatile
./evo --board 83FR-7.1.0.4421 --volatile
./evo --board 84SG-7.1.0.4404 --volatile
```

Run `./evo --help` for the full list of presets. By default, `--board` looks
for:

- `firmware/boards/<board>/flash.bin`
- `firmware/runtime/qemu-system-arm` (with `pc-bios/keymaps/en-us` beside it)
- `firmware/hardware/security-banks.bin` and `firmware/hardware/sfdp.bin`

Override any of those with `--qemu`, `--security`, or `--sfdp`. Each board
preset stores its own settings file next to `settings.json`.

Pass `--volatile` to discard flash writes on stop and start fresh each time.
Omit it to keep flash writes between sessions.

If the firmware boots into the Information screen, press **Enter**, then **0**
at Self-Test, then **Enter** on Calculator from the Home screen. Press **F9**
for **ON**. Use **Pause** to freeze execution, **Capture** to save a native PNG
screenshot, and **Stop** before opening **Setup**.

For headless debugging, `python/run_virtual.py --observe-guest` captures UART
logs and guest execution state:

```sh
python3 python/run_virtual.py --headless --observe-guest --seconds 30 \
  --qemu firmware/runtime/qemu-system-arm \
  --flash firmware/boards/84US-7.1.0.4421/flash.bin \
  --security firmware/hardware/security-banks.bin \
  --sfdp firmware/hardware/sfdp.bin --output runs/boot-01
```

Use a fresh output directory for each run. When the 30-second timeout expires,
the command exits with code `124`; check `result.json`, `invocation.json`, and
`uart.log` inside the output directory.
`guest_observation.last_reset` retains the latest QEMU reset event even
when newer trace entries push it out of `records`. Its reason describes
the QEMU request, not a measured hardware reset cause.

## Display and input

The default **View > Calculator** layout places the native 320 × 240 display
above the keypad. **View > Wide** offers 2× and 3× scales with the keypad
beside the display. On smaller monitors, Evo automatically picks the largest
integer scale that fits and switches to a side-by-side layout if needed.

Click the keypad or use your [keyboard](keypad.md). Hover over any key to see
its shortcut, or open **View > Keyboard shortcuts** to rebind keys. Letter keys
press the matching calculator buttons rather than typing host text, and shifted
punctuation maps to the corresponding calculator key without leaving Shift
held.

Losing window focus or clicking **Pause** releases any held keys. **Capture**
saves the current native 320 × 240 framebuffer as a PNG. Because all screens
come directly from the firmware, follow whichever startup or diagnostic menu
the firmware displays.

## Saved state and sessions

**Keep firmware flash writes** is enabled by default. Evo creates a separate
working NOR image under `$XDG_DATA_HOME/evo/states` (usually
`~/.local/share/evo/states`) on Linux or `%LOCALAPPDATA%\evo\states` on
Windows, keyed by the hashes of your input files. Your
original firmware files stay read-only, and corrupt state files are never
silently replaced.

**Closing the window is not a RAM snapshot.** Unsaved RAM is lost when QEMU
stops. Use the calculator's own sleep flow (**2ND** then **ON**) for
firmware-controlled sleep.
In QEMU, a system or watchdog reset retains SRAM until firmware overwrites
it. Starting a new process creates zeroed SRAM. These are emulator behaviors,
not measurements of the calculator's power-on state.

Sessions are capped at one hour, with a warning during the final minute. Logs
and run metadata are written under the app's `runs` directory; inspect logs and
screenshots before sharing them, as they may contain data from your flash
image.

The lower-level `python/run_virtual.py` script remains available directly if
you need custom board flags or an external VNC viewer.

## USB comparison

On Linux, compare a TI-84 Evo running OS 7.0 with the virtual board using
the matching calculator's USB `descriptors` file. Replace `3-9` with its
USB bus and port path, or use a saved copy of the file.

```sh
python3 tests/run_usb.py --qemu "$HOME/evo-qemu/build/qemu-system-arm" \
  --flash firmware/boards/84US-7.0.0.3996/flash.bin \
  --security firmware/hardware/security-banks.bin \
  --sfdp firmware/hardware/sfdp.bin --output runs/usb-01 \
  --compare-usb-descriptors /sys/bus/usb/devices/3-9/descriptors
```

Use a new output directory. The runner reads the reference once, then
disconnects and reconnects only the virtual cable. `usb_descriptor_matches`
in `result.json` reports both comparisons. A mismatch fails the run.
Matching descriptors do not establish that hardware reset timing matches.

Add `--memory-summary` to record guest free RAM and archive space in
`result.json` after the startup exercise and before any optional upload.
`memory_summary.object_layout_sha256` hashes sorted triples of object type,
archive flag, and byte size, including duplicates. It excludes names and
contents. A match means the directories have the same size distribution,
not that the heaps or raw RAM are identical. Compare runs at the same point
in the same OS build: opening Python can move files between archive and RAM.
For a physical comparison, `evo_transfer.memory_summary(transport)` accepts
the same frame transport as `list_directory`. The directory request can
return the calculator to its home screen. The runner itself uses QEMU only.

With the virtual USB host and extended GPIO profile, attaching the cable
pulls logical input 9 low to signal charging. Set the `/machine` QMP
property `x-usb-charging` to `false` to release that input without
disconnecting USB. OS 7.0 can report either state while connected. This
models the firmware indication, not battery chemistry or a physical pinout.

## Desktop tests

To check the native Windows build without calculator firmware, run this from
UCRT64. It boots a synthetic test image, connects to the display, sends input,
pauses and resumes execution, then reopens the same working flash image.

```bash
python3 tests/test_desktop_backend.py --qemu /c/evo-qemu/build/qemu-system-arm.exe
```

On Linux, run the backend and UI tests with:

```sh
python3 tests/test_desktop_backend.py --qemu /absolute/qemu-system-arm \
  --flash /absolute/main-array.bin --security /absolute/security-banks.bin \
  --sfdp /absolute/sfdp.bin
(cd tests && xvfb-run -a python3 -m unittest \
  test_desktop_ui test_desktop_keys test_desktop_settings)
```

The GUI tests require Tk, `xvfb`, and `xauth`. Without firmware flags,
`test_desktop_backend.py` still runs its non-firmware transport and lifecycle
checks.
