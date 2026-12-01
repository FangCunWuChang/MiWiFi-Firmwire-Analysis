"""Public API for the MiWiFi firmware inspector."""

from .certificates import (
    der_tlv, der_children, der_oid_contents, der_oid, der_string, der_name, der_time,
    parse_x509_certificate, scan_certificates, format_name,
    valid_algorithm_identifier, der_integer, algorithm_identifier_info,
    decode_bit_string, decode_key_usage, decode_san_general_name,
    decode_extended_key_usage, decode_basic_constraints, decode_subject_alt_name,
    parse_x509_extensions, extension_field, public_key_info,
)
from .formats import parse_squashfs_superblock, parse_elf, inspect_binary_format
from .ubi import (
    jamcrc_file, ubi_crc_matches, decode_name, ubi_volume_type_name,
    parse_volume_table_record, inspect_ubi, read_volume_leb, reassemble_ubi_volume,
)
from .firmware import (
    FirmwareStructureError, validate_firmware_structure, inspect_firmware,
)
from .report import (
    format_bytes, format_counts, format_certificate_field, format_certificate_usage,
    elf_table_summary, append_elf_report, append_format_report, human_report,
    color_enabled, colorize_report,
)
from .export import (
    sha256_file, safe_component, ExportWriter, csv_bytes, source_range_for_blob,
    export_firmware, extract_blob_payloads,
)
from .cli import main
from .common import (
    MIROM_HEADER_SIZE, BLOB_HEADER_SIZE, UBI_EC_MAGIC, UBI_VID_MAGIC,
    UBI_LAYOUT_VOLUME_ID, UBI_PEB_CANDIDATES, MAX_TEXT_OUTPUT,
    MAX_CERTIFICATE_SIZE, PEM_BEGIN, PEM_END, NAME_OIDS,
    X509_EXTENSION_NAMES, EXTENDED_KEY_USAGE_NAMES, KEY_USAGE_NAMES,
    SIGNATURE_ALGORITHM_NAMES, PUBLIC_KEY_ALGORITHM_NAMES, EC_CURVE_BITS,
    ELF_TYPE_NAMES, ELF_MACHINE_NAMES, ELF_PROGRAM_TYPE_NAMES,
    ELF_SECTION_TYPE_NAMES,
)

__all__ = [
    "der_tlv", "der_children", "der_oid_contents", "der_oid", "der_string",
    "der_name", "der_time", "parse_x509_certificate", "scan_certificates",
    "format_name", "valid_algorithm_identifier", "der_integer",
    "algorithm_identifier_info", "decode_bit_string", "decode_key_usage",
    "decode_san_general_name", "decode_extended_key_usage",
    "decode_basic_constraints", "decode_subject_alt_name",
    "parse_x509_extensions", "extension_field", "public_key_info",
    "parse_squashfs_superblock", "parse_elf", "inspect_binary_format",
    "jamcrc_file", "ubi_crc_matches", "decode_name", "ubi_volume_type_name",
    "parse_volume_table_record", "inspect_ubi", "read_volume_leb",
    "reassemble_ubi_volume", "FirmwareStructureError",
    "validate_firmware_structure", "inspect_firmware", "format_bytes",
    "format_counts", "format_certificate_field", "format_certificate_usage",
    "elf_table_summary", "append_elf_report", "append_format_report",
    "human_report", "color_enabled", "colorize_report", "sha256_file",
    "safe_component", "ExportWriter", "csv_bytes", "source_range_for_blob",
    "export_firmware", "extract_blob_payloads", "main",
    "MIROM_HEADER_SIZE", "BLOB_HEADER_SIZE", "UBI_EC_MAGIC", "UBI_VID_MAGIC",
    "UBI_LAYOUT_VOLUME_ID", "UBI_PEB_CANDIDATES", "MAX_TEXT_OUTPUT",
    "MAX_CERTIFICATE_SIZE", "PEM_BEGIN", "PEM_END", "NAME_OIDS",
    "X509_EXTENSION_NAMES", "EXTENDED_KEY_USAGE_NAMES", "KEY_USAGE_NAMES",
    "SIGNATURE_ALGORITHM_NAMES", "PUBLIC_KEY_ALGORITHM_NAMES",
    "EC_CURVE_BITS", "ELF_TYPE_NAMES", "ELF_MACHINE_NAMES",
    "ELF_PROGRAM_TYPE_NAMES", "ELF_SECTION_TYPE_NAMES",
]
