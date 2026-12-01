# MiWiFi-Firmwire-Analysis

[简体中文](README.zh-CN.md) | English

Run `inspect_miwifi_bin.py` with Python 3. It uses only the standard library.

## Run

Run from the script directory:

```text
python inspect_miwifi_bin.py "path\to\firmware.bin"
python inspect_miwifi_bin.py "path\to\firmware.bin" --json
python inspect_miwifi_bin.py "path\to\firmware.bin" --no-color
python inspect_miwifi_bin.py "path\to\firmware.bin" --export "output_directory"
python inspect_miwifi_bin.py "path\to\firmware.bin" --extract "output_directory"
```

The entry script imports the adjacent `miwifi_inspector` package, so it can
also be launched by absolute path from another working directory.

- `--export DIR` exports analysis data into a new directory and does not
  silently overwrite an existing directory.
- `--extract DIR` extracts only blob payloads; it cannot be combined with `--export`.
- `--include-full-blobs` adds complete blob copies when used with `--export`.
- Without `--export` or `--extract`, firmware files are opened read-only and
  no analysis outputs are written.

## Analysis content

The package separates its parsing and reporting responsibilities into modules:

- `cli.py`: command-line options and dispatch.
- `firmware.py`: MiRom header, blob, signature, and top-level parsing.
- `certificates.py`: DER and X.509 metadata parsing.
- `formats.py`: SquashFS and ELF validation, and content-type detection.
- `report.py`: human-readable output and terminal color policy.
- `common.py`: shared format constants.

## UBI volume reassembly

`ubi.py` handles UBI geometry and logical volume reassembly.

## Export contents

`export.py` handles optional metadata and payload export.

- `--export DIR` exports analysis data into a new directory.
- `--extract DIR` extracts only blob payloads; it cannot be combined with `--export`.
- `--include-full-blobs` adds complete blob copies when used with `--export`.
- Without `--export` or `--extract`, firmware files are opened read-only and
  no analysis outputs are written.

## Report colors

Human-readable output uses distinct colors for section headings and opening
summary lines, with additional semantic highlights for field names, statuses,
formats, offsets, and hashes. Colors are only applied to supported interactive
terminals and do not change the report text. UBI volume-name summaries are
highlighted more strongly than image-level details, while Note lines are dimmed.
Redirected output is plain text. Set `NO_COLOR` to any value or pass
`--no-color` to disable color. JSON and exported `report.txt` never contain
ANSI escape sequences.

## Errors and exit status

The inspector requires a complete MiRomHdr with `HDR1` magic and validates all
blob and signature ranges before payload parsing or output-directory creation.
Structural failures stop processing; `--json` returns a structured error object
and the command exits nonzero. A CRC32/JAMCRC mismatch is reported as an
explicit warning.

| Exit code | Meaning |
|---|---|
| `0` | Valid input with no warnings |
| `1` | CRC32/JAMCRC mismatch warning |
| `2` | Structural, input, or processing error |
