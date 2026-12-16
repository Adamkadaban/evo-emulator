# Preparing firmware

The composer creates an emulator image from a compatible 16 MiB flash
image and an unmodified TI update bundle. It never connects to a calculator.
The output is for emulation only. It retains data from the original flash
image, so do not share the output directory or its reports.

## One calculator

For example, to prepare TI-84 Evo OS 7.1 from the repository root:

```sh
mkdir -p -m 700 firmware/boards
python3 qemu/compose_firmware.py \
  --seed "$HOME/evo-inputs/main-array.bin" \
  --bundle "$HOME/evo-inputs/TI84Evo_Bundle_7.1.0.4421.84b2" \
  --output-dir firmware/boards/84US-7.1.0.4421
```

The output directory must not exist yet. Its parent must be owned by you,
not writable by others, and outside the input directories. Use paths without
symlinks or `..`. Only use `flash.bin` if the command succeeds. Select it
with the matching security-bank and SFDP files in [Setup](desktop.md#first-run).

## Regional matrix

To prepare all seven boards, put the [catalogued bundles](firmware_catalog.py)
in a single directory with their original filenames. Start with an empty
`firmware/boards` directory instead of running the single-board example.

```sh
mkdir -p -m 700 firmware/boards
python3 qemu/firmware_matrix.py --prepare-only \
  --seed "$HOME/evo-inputs/main-array.bin" \
  --bundles "$HOME/evo-inputs/bundles" --output "$PWD/firmware/boards"
```

See [Prepared boards](desktop.md#prepared-boards) for file locations and
launch commands. To also exercise each firmware build, replace `--prepare-only`
with `--qemu`, `--security` and `--sfdp` followed by their respective paths.
