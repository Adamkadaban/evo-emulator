# Preparing firmware

The offline composer builds an emulator flash image from a compatible 16 MiB
flash dump and an unmodified TI update bundle. The output is for emulation only
and retains data from the original flash dump, so do not share the output
directory or its reports.

## Single calculator

To prepare TI-84 Evo OS 7.1 from the repository root:

```sh
mkdir -p -m 700 firmware/boards
python3 python/compose_firmware.py \
  --seed "$HOME/evo-inputs/main-array.bin" \
  --bundle "$HOME/evo-inputs/TI84Evo_Bundle_7.1.0.4421.84b2" \
  --output-dir firmware/boards/84US-7.1.0.4421
```

For safety, the output directory must not exist yet, its parent must be owned
by you and not writable by others, and paths must stay outside the input
directories without symlinks or `..`. Once the command finishes, select the
resulting `flash.bin` alongside its matching security-bank and SFDP files in
[Setup](desktop.md#first-run).

## Regional matrix

To prepare all seven supported builds at once, place the
[catalogued bundles](../python/firmware_catalog.py) in a single directory using
their original filenames and start with an empty `firmware/boards` directory:

```sh
mkdir -p -m 700 firmware/boards
python3 python/firmware_matrix.py --prepare-only \
  --seed "$HOME/evo-inputs/main-array.bin" \
  --bundles "$HOME/evo-inputs/bundles" --output "$PWD/firmware/boards"
```

See [Prepared boards](desktop.md#prepared-boards) for default paths and launch
commands. To also run automated firmware UI checks against each prepared build,
replace `--prepare-only` with `--qemu`, `--security`, and `--sfdp`.
