"""Command-line interface for the firmware inspector."""

import argparse
import csv
import json
import struct
import sys

from .export import export_firmware, extract_blob_payloads
from .firmware import FirmwareStructureError, inspect_firmware
from .report import color_enabled, colorize_report, human_report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read Xiaomi MiWiFi BIN headers, blob metadata, and UBI geometry."
    )
    parser.add_argument("bin_file", help="Firmware BIN to inspect (opened read-only)")
    parser.add_argument("--json", action="store_true", help="Emit the report as JSON")
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI colors in the human-readable report"
    )
    parser.add_argument(
        "--extract", metavar="DIR",
        help="Extract only in-bounds blob payloads into a new DIR (legacy option)"
    )
    parser.add_argument(
        "--export", metavar="DIR",
        help="Export metadata, blobs, certificates, UBI volumes, signature and logs into a new DIR"
    )
    parser.add_argument(
        "--include-full-blobs", action="store_true",
        help="Also write each complete blob (header plus payload); requires --export"
    )
    args = parser.parse_args(argv)
    if args.export and args.extract:
        parser.error("--export and --extract cannot be used together.")
    if args.include_full_blobs and not args.export:
        parser.error("--include-full-blobs requires --export.")
    try:
        result = inspect_firmware(args.bin_file)
        export_info = None
        if args.export:
            export_info = export_firmware(
                args.bin_file, result, args.export, args.include_full_blobs
            )
        if args.extract:
            extract_blob_payloads(args.bin_file, result, args.extract)
        if args.json:
            output = dict(result)
            if export_info:
                output["export_result"] = export_info
            print(json.dumps(output, indent=2, ensure_ascii=False))
        else:
            print(colorize_report(
                human_report(result),
                color_enabled(sys.stdout, disabled=args.no_color),
            ))
            if export_info:
                print("\nExport complete: %s (%s files plus manifest.json)" %
                      (export_info["directory"], format(export_info["file_count"], ",")))
        if result["errors"]:
            return 2
        return 1 if result.get("warnings") else 0
    except FirmwareStructureError as error:
        if args.json:
            print(json.dumps({
                "error": str(error),
                "error_type": "FirmwareStructureError",
                "issues": error.issues,
            }, indent=2, ensure_ascii=False))
        else:
            print("Error: %s" % error, file=sys.stderr)
        return 2
    except (OSError, ValueError, struct.error, csv.Error) as error:
        if args.json:
            print(json.dumps({
                "error": str(error),
                "error_type": type(error).__name__,
            }, indent=2, ensure_ascii=False))
        else:
            print("Error: %s" % error, file=sys.stderr)
        return 2
