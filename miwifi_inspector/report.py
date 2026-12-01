"""Human-readable report formatting and optional terminal colors."""

import os
import re

from .common import (
    MAX_TEXT_OUTPUT,
)

from .certificates import format_name


def format_bytes(value):
    return "%s bytes (0x%X)" % (format(value, ","), value)


def format_counts(counts, prefix=""):
    return ", ".join(
        "%s%s=%s" % (prefix, key, format(value, ","))
        if prefix else "%s: %s" % (key, format(value, ","))
        for key, value in counts.items()
    ) or "none"


def format_certificate_field(field):
    if field["status"] in ("not_declared", "decode_error"):
        detail = field.get("error")
        return field["display"] + (": " + detail if detail else "")
    return None


def format_certificate_usage(certificate):
    rows = []
    basic = certificate["basic_constraints"]
    missing = format_certificate_field(basic)
    if missing:
        rows.append("Basic Constraints: " + missing)
    else:
        constraints = basic["constraints"]
        rows.append(
            "Basic Constraints: CA=%s%s" %
            ("yes" if constraints["ca"] else "no",
             "; path length=%s" % constraints["path_length"]
             if constraints["path_length"] is not None else "")
        )
        if constraints.get("warning"):
            rows.append("Basic Constraints warning: " + constraints["warning"])

    key_usage = certificate["key_usage"]
    missing = format_certificate_field(key_usage)
    rows.append(
        "Key Usage: " + missing if missing else
        "Key Usage: " + (", ".join(key_usage["usages"]) or "declared; no bits set")
    )

    extended = certificate["extended_key_usage"]
    missing = format_certificate_field(extended)
    if missing:
        rows.append("Extended Key Usage: " + missing)
    else:
        rows.append(
            "Extended Key Usage: " + (
                "; ".join("%s (%s)" % (usage["name"], usage["oid"])
                          for usage in extended["purposes"])
                or "declared; no purposes listed"
            )
        )

    sans = certificate["subject_alt_names"]
    missing = format_certificate_field(sans)
    if missing:
        rows.append("Subject Alternative Name: " + missing)
    else:
        values = []
        for name in sans["names"]:
            value = name.get("value", "hex:" + name.get("value_hex", ""))
            values.append("%s=%s" % (name["type"], value))
        rows.append(
            "Subject Alternative Name: " + (", ".join(values) or "declared; empty")
        )
    return rows


def elf_table_summary(table):
    if table is None:
        return "none"
    return "0x%X..0x%X; count=%s; entry_size=%s" % (
        table["offset"], table["end_offset_exclusive"],
        format(table["count"], ","), table["entry_size"],
    )


def append_elf_report(lines, elf, indent):
    if elf["status"] != "valid":
        lines.append(indent + "ELF status: invalid/truncated: " + elf["reason"])
        return
    lines.append(
        "%sELF: %s, %s-endian; %s (%d); %s (%d); entry=0x%X; flags=0x%X" %
        (indent, elf["class"], elf["endian"], elf["type_name"], elf["type"],
         elf["machine_name"], elf["machine"], elf["entry"], elf["flags"])
    )
    lines.append(indent + "ELF offsets are relative to this blob payload or UBI volume file.")
    lines.append(
        "%sProgram header table: %s" %
        (indent, elf_table_summary(elf["program_header_table"]))
    )
    if elf["program_header_table"]:
        lines.append(indent + "Program segments:")
        for segment in elf["program_segments"]:
            lines.append(
                "%s  [%d] %s off=0x%X vaddr=0x%X filesz=0x%X "
                "memsz=0x%X flags=%s align=0x%X" %
                (indent, segment["index"], segment["type_name"],
                 segment["offset"], segment["virtual_address"],
                 segment["file_size"], segment["memory_size"],
                 segment["flags_text"], segment["alignment"])
            )
        if elf["program_segments_omitted"]:
            lines.append(
                "%s  ... %s more segments omitted from text summary" %
                (indent, format(elf["program_segments_omitted"], ","))
            )
    lines.append(
        "%sSection header table: %s" %
        (indent, elf_table_summary(elf["section_header_table"]))
    )
    if elf["section_header_table"]:
        lines.append(indent + "Section summary (index, type, offset, address, size, flags, alignment):")
        for section in elf["section_headers"]:
            lines.append(
                "%s  [%d] %s off=0x%X addr=0x%X size=0x%X "
                "flags=0x%X align=0x%X" %
                (indent, section["index"], section["type_name"],
                 section["offset"], section["address"], section["size"],
                 section["flags"], section["alignment"])
            )
        if elf["section_headers_omitted"]:
            lines.append(
                "%s  ... %s more sections omitted from text summary" %
                (indent, format(elf["section_headers_omitted"], ","))
            )
    lines.append(indent + "ELF evidence: " + elf["evidence"])


def append_format_report(lines, analysis, indent):
    lines.append(
        "%sContent format: %s (%s); evidence: %s" %
        (indent, analysis["format"], analysis["status"], analysis["evidence"])
    )
    if analysis.get("elf"):
        append_elf_report(lines, analysis["elf"], indent)


def human_report(result):
    header = result["header"]
    lines = [
        "=== Firmware ===",
        "File: %s" % result["path"],
        "Size: %s" % format_bytes(result["file_size"]),
        "",
        "=== Xiaomi header ===",
        "Magic: %r (%s); ROM type=%d; model=%d" % (
            header["magic"], header["magic_hex"], header["rom_type"], header["model"]
        ),
        "CRC32/JAMCRC: stored=0x%08X, calculated=0x%08X (%s)" % (
            header["crc32_expected"], header["crc32_actual"],
            "match" if header["crc32_matches"] else "MISMATCH"
        ),
        "Signature header offset: 0x%X" % header["signature_offset"],
        "Blob offsets: %s" % ", ".join(
            "0x%X" % offset if offset else "-" for offset in header["file_offsets"]
        ),
        "",
        "=== Blob summary ===",
    ]

    for blob in result["blobs"]:
        lines.append(
            "  [%d] %s @ 0x%X: payload 0x%X bytes @ 0x%X; flash=0x%X; MTD=%d; %s" %
            (blob["slot"], blob["name"], blob["offset"], blob["payload_size"],
             blob["payload_offset"], blob["flash_address"], blob["mtd_id"],
             "in bounds" if blob["payload_in_bounds"] else "OUT OF BOUNDS")
        )
        if blob["preview_hex"]:
            lines.append("      Preview: %s" % blob["preview_hex"])
        if blob.get("content_format"):
            append_format_report(lines, blob["content_format"], "      ")

    versions = [blob for blob in result["blobs"] if "version_text" in blob]
    if versions:
        lines.extend(["", "=== Version metadata ==="])
        for blob in versions:
            lines.append("  %s:" % blob["name"])
            text = blob["version_text"].rstrip()
            lines.extend("    " + line for line in (text.splitlines() or [""]))
            if blob["version_text_truncated"]:
                lines.append("    [truncated at %d bytes]" % MAX_TEXT_OUTPUT)

    certificate_blobs = [
        blob for blob in result["blobs"] if blob.get("certificates")
    ]
    lines.extend(["", "=== X.509 certificates ==="])
    if not certificate_blobs:
        lines.append("  No structurally valid DER/PEM certificates detected.")
    for blob in certificate_blobs:
        lines.append("  In %s (slot %d):" % (blob["name"], blob["slot"]))
        for index, certificate in enumerate(blob["certificates"], 1):
            lines.append("    Certificate %d (%s; %d bytes)" %
                         (index, certificate["sha256"], certificate["der_length"]))
            lines.append("      Subject: %s" % format_name(certificate["subject"]))
            lines.append("      Issuer:  %s" % format_name(certificate["issuer"]))
            lines.append("      Valid:   %s to %s" %
                         (certificate["not_before"], certificate["not_after"]))
            lines.append("      Serial:  %s" % certificate["serial_number"])
            signature_algorithm = certificate["signature_algorithm"]
            lines.append(
                "      Signature algorithm: %s (%s)" %
                (signature_algorithm["name"], signature_algorithm["oid"])
            )
            public_key = certificate["public_key"]
            key_size = (
                "%s bits" % format(public_key["key_size_bits"], ",")
                if public_key["key_size_bits"] is not None else "size unknown"
            )
            curve = (
                "; curve=%s" % public_key["curve"]
                if public_key.get("curve") else ""
            )
            lines.append(
                "      Public key: %s; %s%s (%s)" %
                (public_key["name"], key_size, curve, public_key["oid"])
            )
            lines.append("      Declared X.509 usage (not validation):")
            lines.extend(
                "        " + row for row in format_certificate_usage(certificate)
            )
            extension_markers = [
                "%s (%s; critical=%s)" %
                (extension["name"], extension["oid"],
                 "yes" if extension["critical"] else "no")
                for extension in certificate["extensions"]
            ]
            extension_summary = (
                "未能可靠解码: " + certificate["extension_parse_error"]
                if certificate["extension_parse_error"] else
                ", ".join(extension_markers) or "未声明"
            )
            lines.append("      Extensions: " + extension_summary)
            if certificate["unknown_critical_extensions"]:
                lines.append(
                    "      Unknown critical extensions: " +
                    ", ".join(item["oid"]
                              for item in certificate["unknown_critical_extensions"])
                )
            for occurrence in certificate["occurrences"]:
                lines.append(
                    "      At BIN 0x%X (payload +0x%X, %s)" %
                    (occurrence["file_offset"], occurrence["payload_offset"],
                     occurrence["encoding"])
                )
    if certificate_blobs:
        lines.append(
            "  Note: declared certificate usage is descriptive only; certificate trust, "
            "chain, and signatures are not verified."
        )

    ubi_blobs = [blob for blob in result["blobs"] if "ubi" in blob]
    if ubi_blobs:
        lines.extend(["", "=== UBI image details ==="])
    for blob in ubi_blobs:
        ubi = blob["ubi"]
        lines.append("  %s @ BIN 0x%X:" % (blob["name"], blob["payload_offset"]))
        if not ubi["recognized"]:
            lines.append("    Not recognized: %s" % ubi["reason"])
            continue
        lines.append(
            "    Geometry: PEB=%s; VID offset=0x%X; data offset=0x%X; LEB=%s" %
            (format_bytes(ubi["peb_size"]), ubi["vid_header_offset"],
             ubi["data_offset"], format_bytes(ubi["leb_size"]))
        )
        lines.append(
            "    EC headers: %s / %s PEB slots; versions: %s" %
            (format(ubi["ec_headers"], ","), format(ubi["peb_slots"], ","),
             format_counts(ubi["ec_version_counts"], prefix="v"))
        )
        ec = ubi["ec_erase_counter"]
        if ec:
            lines.append(
                "    Erase counter: min=%s, max=%s, mean=%.2f" %
                (format(ec["min"], ","), format(ec["max"], ","), ec["mean"])
            )
        lines.append("    Image sequence counts: %s" %
                     format_counts(ubi["ec_image_sequence_counts"]))
        lines.append("    VID header versions: %s" %
                     format_counts(ubi["vid_version_counts"], prefix="v"))
        lines.append("    Volumes:")
        if not ubi["volumes"]:
            lines.append("      No VID volume headers found.")
        for volume in ubi["volumes"]:
            volume_id = volume["volume_id"]
            display_name = volume["name"] or "(name unavailable)"
            type_name = volume["type_name"] or "unknown"
            lines.append(
                "      ID 0x%X - %s; UBI volume type=%s" %
                (volume_id, display_name, type_name)
            )
            table = volume["table_record"]
            if table:
                lines.append(
                    "        Table: reserved_pebs=%s; alignment=%s; data_pad=%s; "
                    "flags=0x%02X; autoresize=%s; skip_crc_check=%s; update_marker=%s" %
                    (format(table["reserved_pebs"], ","), format(table["alignment"], ","),
                     format(table["data_pad"], ","), table["flags"],
                     "yes" if table["autoresize"] else "no",
                     "yes" if table["skip_crc_check"] else "no", table["update_marker"])
                )
            else:
                lines.append("        Table: no CRC-validated volume-table record.")
            lnum_range = (
                "%s..%s" % (volume["logical_eraseblock_min"],
                            volume["logical_eraseblock_max"])
                if volume["observed_lebs"] else "none"
            )
            lines.append(
                "        Observed: PEBs=%s; unique LEBs=%s (lnum %s)" %
                (format(volume["observed_pebs"], ","), format(volume["observed_lebs"], ","),
                 lnum_range)
            )
            if volume["usable_leb_size"] is not None:
                lines.append(
                    "        Capacity: observed=%s; reserved=%s" %
                    (format_bytes(volume["observed_capacity_bytes"]),
                     format_bytes(volume["reserved_capacity_bytes"])
                     if volume["reserved_capacity_bytes"] is not None else "unknown")
                )
            lines.append(
                "        VID data_size sum=%s bytes (%s nonzero headers); used_ebs values=%s; "
                "data_pad values=%s" %
                (format(volume["vid_data_size_bytes"], ","),
                 format(volume["vid_data_size_entries"], ","),
                 volume["vid_used_ebs_values"], volume["vid_data_pad_values"])
            )
            sqnum_min = volume["vid_sequence_number_min"]
            sqnum_max = volume["vid_sequence_number_max"]
            sqnum_range = (
                "%s..%s" % (sqnum_min, sqnum_max)
                if sqnum_min is not None else "none"
            )
            lines.append(
                "        VID fields: copy_flag=%s; compat=%s; data_crc nonzero=%s; "
                "sqnum=%s" %
                ("{" + format_counts(volume["vid_copy_flag_counts"]) + "}",
                 "{" + format_counts(volume["vid_compat_counts"]) + "}",
                 format(volume["vid_data_crc_nonzero"], ","), sqnum_range)
            )
            lines.append("        VID types: %s" % format_counts(volume["vid_type_counts"]))
            if volume.get("content_format"):
                append_format_report(
                    lines, volume["content_format"], "        "
                )
            reassembly = volume.get("reassembly_summary")
            if reassembly:
                lines.append(
                    "        Reassembly: %s; LEBs=%s/%s; output=%s" %
                    ("complete" if reassembly["complete"] else "INCOMPLETE",
                     format(reassembly["selected_lebs"], ","),
                     format(reassembly["expected_lebs"], ","),
                     format_bytes(reassembly["output_file_bytes"]))
                )
        lines.append(
            "    Note: data_size is the sum of raw VID fields (dynamic volumes may store zero); "
            "capacity is geometry-derived, not filesystem usage. Volume-table records are "
            "shown only when their record CRC matches; EC/VID header CRCs are not verified."
        )

    if result["signature"] is not None:
        signature = result["signature"]
        lines.extend([
            "",
            "=== Signature metadata ===",
            "Offset: 0x%X; size=%s; padding=%s; content %s" %
            (signature["offset"], format_bytes(signature["size"]), signature["padding"],
             "in bounds" if signature["content_in_bounds"] else "OUT OF BOUNDS"),
        ])
    warnings = result.get("warnings", [])
    if result["errors"] or warnings:
        lines.extend(["", "=== Warnings ==="])
        lines.extend("  Error: " + error for error in result["errors"])
        lines.extend("  Warning: " + warning for warning in warnings)
    return "\n".join(lines)


def color_enabled(stream, disabled=False, environ=None):
    """Return whether ANSI output is safe for the current interactive terminal."""
    env = os.environ if environ is None else environ
    if disabled or "NO_COLOR" in env:
        return False
    try:
        if not stream.isatty():
            return False
    except (AttributeError, OSError):
        return False
    if os.name == "nt":
        return bool(
            env.get("WT_SESSION")
            or env.get("ANSICON")
            or env.get("ConEmuANSI", "").lower() == "on"
            or env.get("TERM_PROGRAM") in ("vscode", "Windows_Terminal")
        )
    return env.get("TERM", "") != "dumb"


_ANSI_RESET = "\x1b[0m"
_SECTION_COLORS = {
    "Firmware": "1;96",
    "Xiaomi header": "1;95",
    "Blob summary": "1;94",
    "Version metadata": "1;93",
    "X.509 certificates": "1;92",
    "UBI image details": "1;36",
    "Signature metadata": "1;35",
    "Warnings": "1;91",
}
_SEMANTIC_COLORS = {
    "field": "1;37",
    "value": "96",
    "offset": "36",
    "hash": "95",
    "format": "94",
    "success": "32",
    "warning": "33",
    "error": "31",
}
_UBI_VOLUME_COLOR = "1;93"
_NOTE_COLOR = "2;37"
_SECTION_SUMMARY_PREFIXES = {
    "Firmware": ("File:", "Size:"),
    "Xiaomi header": (
        "Magic:", "CRC32/JAMCRC:", "Signature header offset:", "Blob offsets:"
    ),
    "Blob summary": ("  [",),
    "X.509 certificates": ("  In ", "    Certificate "),
    "UBI image details": ("    Geometry:",),
    "Signature metadata": ("Offset:",),
}
_REPORT_TOKEN = re.compile(
    r"(?P<hash>(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f]))|"
    r"(?P<offset>\b0x[0-9A-Fa-f]+\b)|"
    r"(?P<error>\b(?:out of bounds|mismatch|invalid(?:/truncated)?|"
    r"incomplete|failed|error|not recognized)\b)|"
    r"(?P<warning>\b(?:warning|unknown|not declared|skipped|unverified)\b)|"
    r"(?P<success>\b(?:valid|validated|match|complete|passed|recognized|in bounds)\b)|"
    r"(?P<format>\b(?:ELF(?:32|64)?|SquashFS(?: 4\.x)?|gzip|XZ|Zstandard|"
    r"LZ4(?: frame)?|bzip2|ZIP(?: archive)?|raw/unknown|UBI image)\b)|"
    r"(?P<label>^[ \t]*[^:\n]{1,64}:)|"
    r"(?P<key>\b[A-Za-z][A-Za-z0-9_/-]*(?==))|"
    r"(?P<value>(?<=\=)[A-Za-z][A-Za-z0-9_./+-]*)",
    re.IGNORECASE,
)


def _color_span(text, color):
    return "\x1b[%sm%s%s" % (color, text, _ANSI_RESET)


def _is_section_summary(section, line):
    if any(line.startswith(prefix) for prefix in _SECTION_SUMMARY_PREFIXES.get(section, ())):
        return True
    if section == "Version metadata":
        return line.startswith("  ") and not line.startswith("    ") and line.endswith(":")
    if section == "UBI image details":
        return line.startswith("  ") and " @ BIN " in line
    if section == "Warnings":
        return bool(line.strip())
    return False


def _colorize_line(line, summary_color=None):
    rendered = []
    cursor = 0
    for match in _REPORT_TOKEN.finditer(line):
        plain = line[cursor:match.start()]
        if plain:
            rendered.append(
                _color_span(plain, summary_color) if summary_color else plain
            )
        role = match.lastgroup
        if role in ("label", "key"):
            color = summary_color or _SEMANTIC_COLORS["field"]
        else:
            color = _SEMANTIC_COLORS.get(role)
        token = match.group()
        rendered.append(_color_span(token, color) if color else token)
        cursor = match.end()
    remainder = line[cursor:]
    if remainder:
        rendered.append(
            _color_span(remainder, summary_color) if summary_color else remainder
        )
    return "".join(rendered)


def colorize_report(report, enabled):
    """Color section leads and semantic tokens without changing visible text."""
    if not enabled:
        return report
    rendered = []
    section = None
    for line in report.splitlines():
        heading = re.fullmatch(r"=== (.+) ===", line)
        if heading:
            section = heading.group(1)
            color = _SECTION_COLORS.get(section)
            rendered.append(_color_span(line, color) if color else line)
            continue
        content_evidence = re.match(
            r"^(?P<core>\s*Content format:.*?;\s*evidence:)(?P<detail>\s*.+)$",
            line,
            re.IGNORECASE,
        )
        if content_evidence:
            rendered.append(
                _colorize_line(content_evidence.group("core")) +
                _color_span(content_evidence.group("detail"), _NOTE_COLOR)
            )
            continue
        evidence = re.match(
            r"^(?P<core>\s*ELF evidence:.*?)(?P<separator>;\s*)"
            r"(?P<detail>each segment and file-backed section lies within the input\.?)$",
            line,
            re.IGNORECASE,
        )
        if evidence:
            core = evidence.group("core") + evidence.group("separator")
            rendered.append(
                _colorize_line(core) +
                _color_span(evidence.group("detail"), _NOTE_COLOR)
            )
            continue
        if re.match(r"^\s*Note:", line, re.IGNORECASE):
            rendered.append(_color_span(line, _NOTE_COLOR))
            continue
        if section == "UBI image details" and line.startswith("      ID 0x"):
            rendered.append(_colorize_line(line, _UBI_VOLUME_COLOR))
            continue
        summary_color = (
            _SECTION_COLORS.get(section)
            if _is_section_summary(section, line) else None
        )
        rendered.append(_colorize_line(line, summary_color))
    return "\n".join(rendered)
