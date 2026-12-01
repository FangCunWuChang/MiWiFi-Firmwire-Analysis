"""Top-level Xiaomi BIN firmware parsing."""

import os
import struct

from .common import (
    BLOB_HEADER_SIZE,
    MAX_TEXT_OUTPUT,
    MIROM_HEADER_SIZE,
)

from .certificates import scan_certificates
from .formats import inspect_binary_format
from .ubi import decode_name, jamcrc_file, inspect_ubi, reassemble_ubi_volume


class FirmwareStructureError(ValueError):
    """Raised when BIN offsets or declared sizes are unsafe to parse."""

    def __init__(self, issues):
        self.issues = list(issues)
        super().__init__(
            "Invalid Xiaomi MiWiFi BIN structure: " + "; ".join(self.issues)
        )


def validate_firmware_structure(data):
    """Validate all top-level ranges before parsing payloads or exporting files."""
    file_size = len(data)
    if file_size < MIROM_HEADER_SIZE:
        raise FirmwareStructureError([
            "MiRomHdr at 0x0: expected at least 0x%X bytes; actual file size is 0x%X." %
            (MIROM_HEADER_SIZE, file_size)
        ])

    actual_magic = data[:4]
    if actual_magic != b"HDR1":
        raise FirmwareStructureError([
            "MiRomHdr.magic at 0x0: expected b'HDR1' (48 44 52 31); actual %r (%s)." %
            (actual_magic, actual_magic.hex(" "))
        ])

    signature_offset = struct.unpack_from("<I", data, 4)[0]
    file_offsets = struct.unpack_from("<8I", data, 16)
    blob_headers = []
    ranges = []
    issues = []

    for slot, offset in enumerate(file_offsets):
        if offset == 0:
            continue
        field_offset = 16 + slot * 4
        if offset < MIROM_HEADER_SIZE:
            issues.append(
                "MiRomHdr.file_offsets[%d] at 0x%X: expected 0 or an offset >= 0x%X; "
                "actual 0x%X." %
                (slot, field_offset, MIROM_HEADER_SIZE, offset)
            )
            continue
        if offset + BLOB_HEADER_SIZE > file_size:
            max_header_offset = file_size - BLOB_HEADER_SIZE
            issues.append(
                "blob slot %d header at file offset 0x%X: expected a complete 0x%X-byte "
                "header within file size 0x%X (offset <= 0x%X); actual offset 0x%X." %
                (slot, offset, BLOB_HEADER_SIZE, file_size,
                 max_header_offset, offset)
            )
            continue

        blob_magic, reserved, flashaddr, payload_size, mtdid, unknown, raw_name = (
            struct.unpack_from("<HHIIHH32s", data, offset)
        )
        payload_start = offset + BLOB_HEADER_SIZE
        payload_end = payload_start + payload_size
        if payload_end > file_size:
            available_size = file_size - payload_start
            issues.append(
                "blob slot %d payload_size at file offset 0x%X: expected <= 0x%X bytes "
                "(payload end <= 0x%X); actual 0x%X bytes (end 0x%X)." %
                (slot, offset + 8, available_size, file_size,
                 payload_size, payload_end)
            )
            continue

        blob_headers.append({
            "slot": slot,
            "offset": offset,
            "header_magic": blob_magic,
            "reserved": reserved,
            "flash_address": flashaddr,
            "payload_size": payload_size,
            "mtd_id": mtdid,
            "unknown": unknown,
            "name": decode_name(raw_name),
            "payload_offset": payload_start,
            "payload_end": payload_end,
        })
        ranges.append((offset, payload_end, "blob slot %d" % slot))

    signature = None
    if signature_offset:
        if signature_offset < MIROM_HEADER_SIZE:
            issues.append(
                "MiRomHdr.signature_offset at 0x4: expected 0 or an offset >= 0x%X; "
                "actual 0x%X." % (MIROM_HEADER_SIZE, signature_offset)
            )
        elif signature_offset + 16 > file_size:
            max_signature_offset = file_size - 16
            issues.append(
                "signature header at file offset 0x%X: expected a complete 0x10-byte "
                "header within file size 0x%X (offset <= 0x%X); actual offset 0x%X." %
                (signature_offset, file_size, max_signature_offset, signature_offset)
            )
        else:
            signature_size, pad0, pad1, pad2 = struct.unpack_from(
                "<IIII", data, signature_offset
            )
            signature_content_offset = signature_offset + 16
            signature_end = signature_content_offset + signature_size
            if signature_end > file_size:
                available_size = file_size - signature_content_offset
                issues.append(
                    "signature.size at file offset 0x%X: expected <= 0x%X bytes "
                    "(end <= 0x%X); actual 0x%X bytes (end 0x%X)." %
                    (signature_offset, available_size, file_size,
                     signature_size, signature_end)
                )
            else:
                signature = {
                    "offset": signature_offset,
                    "size": signature_size,
                    "padding": [pad0, pad1, pad2],
                    "content_in_bounds": True,
                }
                ranges.append((signature_offset, signature_end, "signature"))

    ranges.sort(key=lambda item: (item[0], item[1]))
    for index, left in enumerate(ranges):
        for right in ranges[index + 1:]:
            if right[0] >= left[1]:
                break
            issues.append(
                "%s range [0x%X, 0x%X) overlaps %s range [0x%X, 0x%X); "
                "expected non-overlapping structures." %
                (right[2], right[0], right[1], left[2], left[0], left[1])
            )

    if issues:
        raise FirmwareStructureError(issues)
    return {
        "file_offsets": list(file_offsets),
        "blobs": blob_headers,
        "signature": signature,
    }


def inspect_firmware(path):
    with open(path, "rb") as file_obj:
        data = file_obj.read()
        file_size = len(data)
        layout = validate_firmware_structure(data)

        magic, signature_offset, expected_crc, rom_type, model = struct.unpack_from(
            "<IIIHh", data, 0
        )
        file_offsets = layout["file_offsets"]
        actual_crc = jamcrc_file(file_obj, 12)

        result = {
            "path": os.path.abspath(path),
            "file_size": file_size,
            "header": {
                "magic": struct.pack("<I", magic).decode("ascii", "replace"),
                "magic_hex": "0x%08X" % magic,
                "signature_offset": signature_offset,
                "crc32_expected": expected_crc,
                "crc32_actual": actual_crc,
                "crc32_matches": expected_crc == actual_crc,
                "rom_type": rom_type,
                "model": model,
                "file_offsets": list(file_offsets),
            },
            "blobs": [],
            "signature": layout["signature"],
            "errors": [],
            "warnings": [],
        }
        if expected_crc != actual_crc:
            result["warnings"].append(
                "CRC32/JAMCRC mismatch at MiRomHdr.crc32sum (0x8): expected "
                "0x%08X; actual 0x%08X." % (expected_crc, actual_crc)
            )

        for parsed_blob in layout["blobs"]:
            index = parsed_blob["slot"]
            payload_start = parsed_blob["payload_offset"]
            payload_end = parsed_blob["payload_end"]
            payload_size = parsed_blob["payload_size"]
            name = parsed_blob["name"]
            blob = {
                "slot": index,
                "offset": parsed_blob["offset"],
                "header_magic": parsed_blob["header_magic"],
                "reserved": parsed_blob["reserved"],
                "flash_address": parsed_blob["flash_address"],
                "payload_size": payload_size,
                "mtd_id": parsed_blob["mtd_id"],
                "unknown": parsed_blob["unknown"],
                "name": name,
                "payload_offset": payload_start,
                "payload_end": payload_end,
                "payload_in_bounds": True,
                "preview_hex": data[payload_start:min(payload_start + 32, payload_end)].hex(" "),
            }
            payload = data[payload_start:payload_end]
            blob["content_format"] = inspect_binary_format(payload)
            if name.lower() == "root.ubi":
                blob["ubi"] = inspect_ubi(payload, len(payload))
                if blob["ubi"]["recognized"]:
                    blob["content_format"] = {
                        "format": "UBI image",
                        "status": "valid",
                        "extension": ".ubi",
                        "evidence": (
                            "%s EC headers recognized; PEB size=%d, VID offset=0x%X, "
                            "data offset=0x%X" %
                            (blob["ubi"]["ec_headers"], blob["ubi"]["peb_size"],
                             blob["ubi"]["vid_header_offset"], blob["ubi"]["data_offset"])
                        ),
                    }
                    for volume in blob["ubi"]["volumes"]:
                        reassembly = reassemble_ubi_volume(
                            path, blob, blob["ubi"], volume, payload
                        )
                        volume["content_format"] = reassembly["content_format"]
                        volume["reassembly_summary"] = {
                            key: value for key, value in reassembly.items()
                            if key not in ("content", "source_map", "block_notes")
                        }
            if "xiaoqiang_version" in name.lower():
                text = payload[:MAX_TEXT_OUTPUT].decode("utf-8", "replace")
                blob["version_text"] = text
                blob["version_text_truncated"] = len(payload) > MAX_TEXT_OUTPUT
            certificates = scan_certificates(payload, payload_start)
            if certificates:
                blob["certificates"] = certificates
            result["blobs"].append(blob)

    return result
