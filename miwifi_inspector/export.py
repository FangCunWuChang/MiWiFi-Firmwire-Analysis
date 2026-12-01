"""Optional read-only analysis export and payload extraction."""

import base64
import csv
import datetime
import hashlib
import io
import json
import os
import re

from .common import (
    BLOB_HEADER_SIZE,
)

from .certificates import format_name
from .report import human_report
from .ubi import reassemble_ubi_volume


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def safe_component(value):
    component = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip(" .")
    if not component or component in (".", ".."):
        component = "unnamed"
    if component.upper() in {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }:
        component = "_" + component
    return component[:80]


class ExportWriter:
    def __init__(self, output_dir, input_path):
        self.root = os.path.abspath(output_dir)
        parent = os.path.dirname(self.root)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        os.mkdir(self.root)
        os.makedirs(os.path.join(self.root, "logs"))
        self.log_path = os.path.join(self.root, "logs", "steps.jsonl")
        self.entries = []
        self.log_event("export", "started", input_path=input_path)

    def destination(self, relative_path):
        parts = relative_path.replace("\\", "/").split("/")
        if not parts or any(part in ("", ".", "..") for part in parts):
            raise ValueError("Unsafe export path: %r" % relative_path)
        path = os.path.abspath(os.path.join(self.root, *parts))
        if os.path.commonpath((self.root, path)) != self.root:
            raise ValueError("Export path escapes output directory.")
        directory = os.path.dirname(path)
        if directory and not os.path.isdir(directory):
            os.makedirs(directory, exist_ok=True)
        return path

    def log_event(self, stage, status, **details):
        event = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "stage": stage,
            "status": status,
        }
        event.update(details)
        with open(self.log_path, "a", encoding="utf-8", newline="\n") as log:
            log.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")

    def _register(self, relative_path, category, file_format, size, digest, source):
        entry = {
            "path": relative_path.replace("\\", "/"),
            "category": category,
            "format": file_format,
            "size_bytes": size,
            "sha256": digest,
            "source": source,
        }
        self.entries.append(entry)
        return entry

    def write_bytes(
        self, relative_path, content, category, file_format, source=None,
        log_stage="write-generated",
    ):
        destination = self.destination(relative_path)
        digest = hashlib.sha256(content).hexdigest()
        created = False
        try:
            with open(destination, "xb") as output:
                created = True
                output.write(content)
        except OSError as error:
            if created and os.path.exists(destination):
                os.remove(destination)
            self.log_event(
                log_stage, "failed", output_path=relative_path,
                byte_count=len(content), reason=str(error), source=source,
            )
            raise
        entry = self._register(
            relative_path, category, file_format, len(content), digest, source
        )
        self.log_event(
            log_stage, "written", output_path=relative_path,
            byte_count=len(content), sha256=digest, source=source,
        )
        return entry

    def write_range(
        self, input_path, start, length, relative_path, category, file_format,
        source_extra=None, log_stage="copy-range",
    ):
        if start < 0 or length < 0:
            raise ValueError("Invalid source byte range.")
        source = {
            "file": os.path.abspath(input_path),
            "start_offset": start,
            "end_offset_exclusive": start + length,
            "length_bytes": length,
        }
        if source_extra:
            source.update(source_extra)
        destination = self.destination(relative_path)
        digest = hashlib.sha256()
        copied = 0
        created = False
        try:
            with open(input_path, "rb") as input_file:
                input_file.seek(start)
                with open(destination, "xb") as output:
                    created = True
                    remaining = length
                    while remaining:
                        chunk = input_file.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise OSError(
                                "Source ended before requested range at 0x%X." %
                                (start + copied)
                            )
                        output.write(chunk)
                        digest.update(chunk)
                        copied += len(chunk)
                        remaining -= len(chunk)
        except OSError as error:
            if created and os.path.exists(destination):
                os.remove(destination)
            self.log_event(
                log_stage, "failed", input_range=source,
                output_path=relative_path, byte_count=copied, reason=str(error),
            )
            raise
        sha256 = digest.hexdigest()
        self._register(
            relative_path, category, file_format, copied, sha256, source
        )
        self.log_event(
            log_stage, "written", input_range=source,
            output_path=relative_path, byte_count=copied, sha256=sha256,
        )
        return {"path": relative_path.replace("\\", "/"), "sha256": sha256}

    def skip(self, stage, reason, **details):
        self.log_event(stage, "skipped", reason=reason, **details)


def csv_bytes(fieldnames, rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return stream.getvalue().encode("utf-8")


def source_range_for_blob(blob):
    return {
        "blob_slot": blob["slot"],
        "blob_name": blob["name"],
        "blob_header_offset": blob["offset"],
        "payload_offset": blob["payload_offset"],
        "payload_size": blob["payload_size"],
    }


def export_firmware(input_path, result, output_dir, include_full_blobs=False):
    input_path = os.path.abspath(input_path)
    source_sha256 = sha256_file(input_path)
    writer = ExportWriter(output_dir, input_path)
    writer.log_event(
        "input", "hashed", byte_count=result["file_size"], sha256=source_sha256
    )
    try:
        whole_file_range = {
            "file": input_path,
            "start_offset": 0,
            "end_offset_exclusive": result["file_size"],
            "length_bytes": result["file_size"],
        }
        writer.log_event(
            "metadata-parse", "completed", input_range=whole_file_range,
            reason="header, blobs, certificates, UBI and signature metadata parsed",
        )
        writer.write_bytes(
            "README.txt",
            (
                "Read-only MiWiFi firmware analysis export\n"
                "==========================================\n\n"
                "The source BIN was read, not modified or executed.\n"
                "See report.txt and metadata.json for the parsed summary.\n"
                "manifest.json lists every exported file except itself; each entry "
                "contains its format, size, SHA-256 and source range or derivation.\n"
                "logs/steps.jsonl records export stages, writes, skips and failures.\n\n"
                "The saved report.txt is plain UTF-8 without terminal color codes; "
                "ANSI colors apply only to interactive CLI output.\n"
                "Blob payloads are copied separately from their 0x30-byte headers. "
                "Optional full blob copies are made only with --include-full-blobs.\n"
                "Each UBI image is preserved as image.ubi with PEB maps, volume tables, "
                "and one reassembled file per volume. LEBs are ordered by logical "
                "eraseblock number. Static volume LEBs use VID data_size; dynamic "
                "volumes concatenate each usable LEB area because VID data_size is not "
                "an actual-used-length measure. Missing LEBs are filled with 0xFF and "
                "marked incomplete in per-volume metadata, the manifest, and logs. "
                "Duplicate LEBs are listed; the highest VID sequence_number is selected, "
                "and conflicting equal-sequence copies make the result incomplete. "
                "reserved_pebs describes capacity, not current file length. SquashFS "
                "output is named .squashfs and trimmed to bytes_used only when its "
                "superblock fields validate; validated ELF and common compression "
                "signatures receive matching file extensions, while raw/unknown data "
                "remains .bin. "
                "Dynamic logical extent is inferred from the highest valid observed LEB; "
                "trailing absent LEBs cannot be inferred from reserved_pebs alone. "
                "Content format labels use validated signatures/headers where applicable. "
                "ELF table/segment ranges are bounds-checked before details are reported; "
                "malformed ELF is identified as invalid/truncated. Common compression "
                "labels are signature-based only; streams are not decompressed. No ELF "
                "is executed.\n\n"
                "EC/VID/data CRCs are reported but not verified.\n\n"
                "Certificates are emitted as DER and PEM. Signature header/content are "
                "copied as raw bytes; no signature is generated or altered. Certificate "
                "reports and certificates/manifest.json include decoded declared X.509 "
                "constraints, key usage, extended usage, SAN, critical markers and "
                "algorithm/key metadata. Missing extensions are shown as not declared; "
                "no purpose is inferred from names or file locations. These declarations "
                "do not verify trust, chains, or signatures.\n"
            ).encode("utf-8"),
            "readme", "UTF-8 text",
            {"derived_from": "export layout and parser semantics"},
        )
        writer.write_bytes(
            "report.txt", (human_report(result) + "\n").encode("utf-8"),
            "report", "UTF-8 text", {"derived_from": "parsed firmware metadata"},
        )
        writer.write_bytes(
            "metadata.json",
            (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
            "metadata", "JSON",
            {"derived_from": "parsed firmware headers and payload metadata"},
        )

        blob_rows = []
        for blob in result["blobs"]:
            component = "slot_%02d_%s" % (
                blob["slot"], safe_component(blob["name"])
            )
            prefix = "blobs/" + component
            header_path = prefix + "/header.bin"
            writer.write_range(
                input_path, blob["offset"], BLOB_HEADER_SIZE, header_path,
                "blob-header", "MiRom blob header (raw 0x30 bytes)",
            )
            payload_path = prefix + "/payload.bin"
            if blob["payload_in_bounds"]:
                writer.write_range(
                    input_path, blob["payload_offset"], blob["payload_size"],
                    payload_path, "blob-payload", "raw blob payload",
                )
                if include_full_blobs:
                    writer.write_range(
                        input_path, blob["offset"],
                        BLOB_HEADER_SIZE + blob["payload_size"],
                        prefix + "/full_blob.bin", "blob",
                        "raw blob header followed by payload",
                    )
                else:
                    writer.skip(
                        "full-blob", "not requested; use --include-full-blobs",
                        blob_slot=blob["slot"],
                    )
            else:
                writer.skip(
                    "blob-payload", "declared payload extends beyond input EOF",
                    blob_slot=blob["slot"], source_range={
                        "start_offset": blob["payload_offset"],
                        "declared_length": blob["payload_size"],
                    },
                )
                writer.skip(
                    "full-blob", "payload out of bounds; full blob not copied",
                    blob_slot=blob["slot"],
                )
                payload_path = None

            if "version_text" in blob and blob["payload_in_bounds"]:
                writer.write_range(
                    input_path, blob["payload_offset"], blob["payload_size"],
                    prefix + "/xiaoqiang_version.txt", "text-segment",
                    "raw UTF-8 text segment",
                )
            blob_rows.append({
                "slot": blob["slot"],
                "name": blob["name"],
                "header_offset": blob["offset"],
                "payload_offset": blob["payload_offset"],
                "payload_size": blob["payload_size"],
                "payload_in_bounds": blob["payload_in_bounds"],
                "content_format": json.dumps(
                    blob.get("content_format"), ensure_ascii=False
                ),
                "header_file": header_path,
                "payload_file": payload_path,
            })

        blob_fields = [
            "slot", "name", "header_offset", "payload_offset", "payload_size",
            "payload_in_bounds", "content_format", "header_file", "payload_file",
        ]
        writer.write_bytes(
            "blobs/index.csv", csv_bytes(blob_fields, blob_rows),
            "index", "CSV",
            {"derived_from": "MiRomHdr file offset table"},
        )

        certificates = {}
        for blob in result["blobs"]:
            for certificate in blob.get("certificates", []):
                digest = certificate["sha256"]
                entry = certificates.setdefault(digest, {
                    key: value for key, value in certificate.items()
                    if key != "occurrences"
                })
                for occurrence in certificate["occurrences"]:
                    entry.setdefault("occurrences", []).append({
                        **occurrence,
                        "blob_slot": blob["slot"],
                        "blob_name": blob["name"],
                    })
        writer.log_event(
            "certificate-parse", "completed",
            input_range=whole_file_range,
            unique_certificates=len(certificates),
            occurrences=sum(len(item["occurrences"]) for item in certificates.values()),
        )

        certificate_rows = []
        certificate_records = []
        for digest, certificate in sorted(certificates.items()):
            occurrences = certificate["occurrences"]
            primary = occurrences[0]
            ranges = [
                {
                    "file": input_path,
                    "start_offset": item["file_offset"],
                    "length_bytes": certificate["der_length"],
                }
                for item in occurrences
            ]
            der_path = "certificates/cert_%s.der" % digest
            der_result = writer.write_range(
                input_path, primary["file_offset"], certificate["der_length"],
                der_path, "certificate", "DER X.509 certificate",
                {"occurrences": ranges},
            )
            if der_result["sha256"] != digest:
                raise ValueError("Certificate SHA-256 mismatch for %s." % digest)
            with open(writer.destination(der_path), "rb") as der_file:
                der_content = der_file.read()
            pem_content = (
                b"-----BEGIN CERTIFICATE-----\n" +
                base64.encodebytes(der_content) +
                b"-----END CERTIFICATE-----\n"
            )
            pem_path = "certificates/cert_%s.pem" % digest
            writer.write_bytes(
                pem_path, pem_content, "certificate", "PEM X.509 certificate",
                {"derived_from": der_path, "der_sha256": digest},
            )
            record = dict(certificate)
            record.update({
                "der_file": der_path,
                "pem_file": pem_path,
                "occurrences": occurrences,
            })
            certificate_records.append(record)
            certificate_rows.append({
                "sha256": digest,
                "serial_number": certificate["serial_number"],
                "subject": format_name(certificate["subject"]),
                "issuer": format_name(certificate["issuer"]),
                "not_before": certificate["not_before"],
                "not_after": certificate["not_after"],
                "der_length": certificate["der_length"],
                "signature_algorithm": json.dumps(
                    certificate["signature_algorithm"], ensure_ascii=False
                ),
                "public_key": json.dumps(certificate["public_key"], ensure_ascii=False),
                "basic_constraints": json.dumps(
                    certificate["basic_constraints"], ensure_ascii=False
                ),
                "key_usage": json.dumps(certificate["key_usage"], ensure_ascii=False),
                "extended_key_usage": json.dumps(
                    certificate["extended_key_usage"], ensure_ascii=False
                ),
                "subject_alt_names": json.dumps(
                    certificate["subject_alt_names"], ensure_ascii=False
                ),
                "critical_extensions": json.dumps(
                    certificate["critical_extensions"], ensure_ascii=False
                ),
                "unknown_critical_extensions": json.dumps(
                    certificate["unknown_critical_extensions"], ensure_ascii=False
                ),
                "extensions": json.dumps(certificate["extensions"], ensure_ascii=False),
                "extension_parse_error": certificate["extension_parse_error"],
                "usage_interpretation": certificate["usage_interpretation"],
                "der_file": der_path,
                "pem_file": pem_path,
                "occurrences": json.dumps(occurrences, ensure_ascii=False),
            })
        if certificate_records:
            writer.write_bytes(
                "certificates/manifest.json",
                (json.dumps(certificate_records, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                "certificate-index", "JSON",
                {"derived_from": "structurally parsed DER/PEM certificates in blob payloads"},
            )
            writer.write_bytes(
                "certificates/manifest.csv",
                csv_bytes(
                    ["sha256", "serial_number", "subject", "issuer", "not_before",
                     "not_after", "der_length", "signature_algorithm", "public_key",
                     "basic_constraints", "key_usage", "extended_key_usage",
                     "subject_alt_names", "critical_extensions",
                     "unknown_critical_extensions", "extensions",
                     "extension_parse_error", "usage_interpretation",
                     "der_file", "pem_file", "occurrences"],
                    certificate_rows,
                ),
                "certificate-index", "CSV",
                {"derived_from": "structurally parsed DER/PEM certificates in blob payloads"},
            )
        else:
            writer.skip("certificates", "no structurally valid certificates detected")

        for blob in result["blobs"]:
            ubi = blob.get("ubi")
            if not ubi:
                continue
            ubi_component = "slot_%02d_%s" % (
                blob["slot"], safe_component(blob["name"])
            )
            ubi_prefix = "ubi/" + ubi_component
            if not blob["payload_in_bounds"]:
                writer.skip(
                    "ubi-image", "declared UBI payload extends beyond input EOF",
                    blob_slot=blob["slot"],
                )
                continue
            writer.write_range(
                input_path, blob["payload_offset"], blob["payload_size"],
                ubi_prefix + "/image.ubi", "ubi-image", "raw UBI image",
            )
            writer.write_bytes(
                ubi_prefix + "/metadata.json",
                (json.dumps(ubi, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                "ubi-metadata", "JSON",
                source_range_for_blob(blob),
            )
            if not ubi["recognized"]:
                writer.skip(
                    "ubi-volume-split", ubi["reason"], blob_slot=blob["slot"]
                )
                continue
            writer.log_event(
                "ubi-parse", "completed",
                input_range={
                    "file": input_path,
                    "start_offset": blob["payload_offset"],
                    "end_offset_exclusive": blob["payload_end"],
                    "length_bytes": blob["payload_size"],
                },
                blob_slot=blob["slot"],
                peb_size=ubi["peb_size"],
                ec_headers=ubi["ec_headers"],
                volume_count=len(ubi["volumes"]),
            )

            writer.write_bytes(
                ubi_prefix + "/volume_table.json",
                (json.dumps({
                    "records": ubi["volume_table"],
                    "layout_copies": ubi["layout_volume_table_copies"],
                }, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                "ubi-volume-table", "JSON",
                source_range_for_blob(blob),
            )
            table_fields = [
                "volume_id", "name", "type", "type_name", "reserved_pebs",
                "alignment", "data_pad", "flags", "autoresize",
                "skip_crc_check", "update_marker", "name_length",
            ]
            writer.write_bytes(
                ubi_prefix + "/volume_table.csv",
                csv_bytes(table_fields, ubi["volume_table"]),
                "ubi-volume-table", "CSV",
                source_range_for_blob(blob),
            )
            table_copy_paths = {}
            for copy_index, table_copy in enumerate(ubi["layout_volume_table_copies"]):
                if table_copy["length"] != 128 * 172:
                    writer.skip(
                        "ubi-volume-table-raw",
                        "volume table copy is truncated (%d of %d bytes)" %
                        (table_copy["length"], 128 * 172),
                        peb_index=table_copy["peb_index"],
                    )
                relative = "%s/volume_table_copy_%d.raw" % (ubi_prefix, copy_index)
                writer.write_range(
                    input_path,
                    blob["payload_offset"] + table_copy["data_offset"],
                    table_copy["length"],
                    relative,
                    "ubi-volume-table",
                    "raw UBI volume table bytes",
                )
                table_copy_paths[table_copy["peb_index"]] = relative

            volume_by_id = {volume["volume_id"]: volume for volume in ubi["volumes"]}
            reassembled = {}
            reassembly_records = []
            for volume in ubi["volumes"]:
                vol_component = "vol_%08X_%s" % (
                    volume["volume_id"], safe_component(volume["name"] or "unnamed")
                )
                reassembly = reassemble_ubi_volume(input_path, blob, ubi, volume)
                relative = "%s/volumes/%s/%s%s" % (
                    ubi_prefix, vol_component, safe_component(volume["name"] or "volume"),
                    reassembly["extension"],
                )
                summary = {
                    key: value for key, value in reassembly.items()
                    if key not in ("content", "source_map", "block_notes")
                }
                summary["output_file"] = relative
                reassembled[volume["volume_id"]] = {
                    "relative_path": relative,
                    "summary": summary,
                    "block_notes": reassembly["block_notes"],
                }
                writer.write_bytes(
                    relative, reassembly["content"], "ubi-volume",
                    reassembly["file_format"],
                    {
                        "ubi_image": ubi_component,
                        "volume_id": volume["volume_id"],
                        "volume_name": volume["name"],
                        "source_map": reassembly["source_map"],
                        "reassembly_policy": reassembly["data_semantics"],
                        "complete": reassembly["complete"],
                        "missing_lebs": reassembly["missing_lebs"],
                        "invalid_blocks": reassembly["invalid_blocks"],
                        "duplicates": reassembly["duplicates"],
                        "format_evidence": reassembly["content_format"],
                    },
                    log_stage="ubi-volume-reassembly",
                )
                volume_metadata = dict(volume)
                volume_metadata.pop("leb_blocks", None)
                volume_metadata["reassembly"] = summary
                writer.write_bytes(
                    "%s/volumes/%s/metadata.json" % (ubi_prefix, vol_component),
                    (json.dumps(volume_metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                    "ubi-volume-metadata", "JSON",
                    {"derived_from": "volume table, VID headers, and logical LEB reassembly",
                     "ubi_image": ubi_component},
                )
                reassembly_records.append({
                    "volume_id": volume["volume_id"],
                    "name": volume["name"],
                    **summary,
                })
                writer.log_event(
                    "ubi-volume-reassembly",
                    "completed" if reassembly["complete"] else "incomplete",
                    blob_slot=blob["slot"],
                    volume_id=volume["volume_id"],
                    volume_name=volume["name"],
                    output_path=relative,
                    output_format=reassembly["file_format"],
                    output_file_bytes=reassembly["output_file_bytes"],
                    assembled_capacity_bytes=reassembly["assembled_capacity_bytes"],
                    source_data_bytes=reassembly["source_data_bytes"],
                    missing_lebs=reassembly["missing_lebs"],
                    invalid_blocks=reassembly["invalid_blocks"],
                    duplicates=reassembly["duplicates"],
                    reason=(
                        "all logical LEBs present and unambiguous"
                        if reassembly["complete"] else
                        "missing, invalid, or ambiguous LEBs; see per-volume metadata"
                    ),
                )

            peb_rows = []
            for peb in ubi["peb_map"]:
                row = dict(peb)
                row["bin_peb_offset"] = blob["payload_offset"] + peb["peb_offset"]
                row["bin_vid_offset"] = (
                    blob["payload_offset"] + peb["peb_offset"] + ubi["vid_header_offset"]
                    if peb["vid_present"] else None
                )
                row["bin_data_offset"] = (
                    blob["payload_offset"] + peb["data_area_offset"]
                    if peb["ec_present"] else None
                )
                row["volume_name"] = None
                row["selected_for_reassembly"] = False
                row["reassembly_status"] = None
                row["volume_output_file"] = None
                if peb["vid_present"]:
                    volume = volume_by_id.get(peb["volume_id"])
                    if volume:
                        row["volume_name"] = volume["name"]
                    reassembly_info = reassembled.get(peb["volume_id"])
                    if reassembly_info:
                        row["volume_output_file"] = reassembly_info["relative_path"]
                        row["reassembly_status"] = reassembly_info["block_notes"].get(
                            peb.get("peb_index"), "not selected"
                        )
                        row["selected_for_reassembly"] = (
                            row["reassembly_status"] == "selected for logical volume"
                        )
                peb_rows.append(row)

            peb_columns = [
                "peb_index", "peb_offset", "bin_peb_offset", "ec_present",
                "ec_version", "erase_counter", "image_sequence", "ec_header_crc",
                "vid_present", "vid_offset", "bin_vid_offset", "vid_version",
                "volume_id", "volume_name", "volume_type", "copy_flag", "compat",
                "logical_eraseblock", "data_size", "used_ebs", "data_pad",
                "data_crc", "sequence_number", "vid_header_crc",
                "data_area_offset", "bin_data_offset", "data_area_size",
                "usable_data_size", "selected_for_reassembly",
                "reassembly_status", "volume_output_file",
            ]
            writer.write_bytes(
                ubi_prefix + "/peb_map.csv", csv_bytes(peb_columns, peb_rows),
                "ubi-peb-map", "CSV",
                source_range_for_blob(blob),
            )
            writer.write_bytes(
                ubi_prefix + "/peb_map.json",
                (json.dumps(peb_rows, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                "ubi-peb-map", "JSON",
                source_range_for_blob(blob),
            )
            writer.write_bytes(
                ubi_prefix + "/reassembly.json",
                (json.dumps({
                    "ordering": "logical_eraseblock ascending",
                    "missing_leb_fill_byte": 255,
                    "dynamic_volume_policy": (
                        "Concatenate each usable LEB area; VID data_size is not treated "
                        "as actual-used length. SquashFS bytes_used trims only after "
                        "superblock validation."
                    ),
                    "reserved_pebs_semantics": (
                        "Volume capacity only; not used as the current logical file length."
                    ),
                    "volumes": reassembly_records,
                }, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                "ubi-reassembly-index", "JSON",
                source_range_for_blob(blob),
            )

        signature = result.get("signature")
        if signature and signature["content_in_bounds"]:
            writer.write_range(
                input_path, signature["offset"], 16,
                "signature/header.bin", "signature-header",
                "raw 16-byte signature header",
            )
            writer.write_range(
                input_path, signature["offset"] + 16, signature["size"],
                "signature/content.bin", "signature-content",
                "raw signature content; not modified or verified",
            )
            writer.write_bytes(
                "signature/metadata.json",
                (json.dumps(signature, indent=2) + "\n").encode("utf-8"),
                "signature-metadata", "JSON",
                {"derived_from": "signature header"},
            )
        elif signature:
            writer.skip(
                "signature", "signature content extends beyond input EOF",
                signature=signature,
            )
        else:
            writer.skip("signature", "no complete signature header was parsed")

        source_sha_after = sha256_file(input_path)
        if source_sha_after != source_sha256:
            writer.log_event(
                "input-integrity", "failed", before=source_sha256,
                after=source_sha_after, reason="source BIN changed during export",
            )
            raise ValueError("Source BIN SHA-256 changed during export.")
        writer.log_event(
            "input-integrity", "passed", before=source_sha256,
            after=source_sha_after, reason="source BIN unchanged",
        )
        writer.log_event(
            "export", "completed", output_file_count=len(writer.entries)
        )
        log_size = os.path.getsize(writer.log_path)
        writer._register(
            "logs/steps.jsonl", "step-log", "JSON Lines",
            log_size, sha256_file(writer.log_path),
            {"derived_from": "export step events"},
        )
        manifest = {
            "manifest_version": 1,
            "input": {
                "path": input_path,
                "size_bytes": result["file_size"],
                "sha256": source_sha256,
            },
            "options": {"include_full_blobs": include_full_blobs},
            "files": writer.entries,
            "manifest_note": (
                "manifest.json is not listed in its own files array because a self-hash "
                "would be recursive."
            ),
        }
        manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        manifest_path = writer.destination("manifest.json")
        try:
            with open(manifest_path, "xb") as output:
                output.write(manifest_bytes)
        except OSError as error:
            if os.path.exists(manifest_path):
                os.remove(manifest_path)
            writer.log_event(
                "manifest", "failed", output_path="manifest.json",
                byte_count=len(manifest_bytes), reason=str(error),
            )
            raise
        return {
            "directory": writer.root,
            "manifest": manifest_path,
            "file_count": len(writer.entries),
            "source_sha256": source_sha256,
        }
    except Exception as error:
        writer.log_event("export", "failed", reason=str(error))
        raise


def extract_blob_payloads(input_path, result, output_dir):
    output_dir = os.path.abspath(output_dir)
    parent = os.path.dirname(output_dir)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    os.mkdir(output_dir)
    for blob in result["blobs"]:
        if not blob["payload_in_bounds"]:
            continue
        filename = "%02d_%08x_%s.bin" % (
            blob["slot"], blob["offset"], safe_component(blob["name"])
        )
        destination = os.path.join(output_dir, filename)
        with open(input_path, "rb") as source, open(destination, "xb") as output:
            source.seek(blob["payload_offset"])
            remaining = blob["payload_size"]
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise OSError("Source ended before blob payload was fully copied.")
                output.write(chunk)
                remaining -= len(chunk)
