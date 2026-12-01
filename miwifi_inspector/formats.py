"""SquashFS, ELF, and signature-based content format inspection."""

import struct

from .common import (
    ELF_MACHINE_NAMES,
    ELF_PROGRAM_TYPE_NAMES,
    ELF_SECTION_TYPE_NAMES,
    ELF_TYPE_NAMES,
)


def parse_squashfs_superblock(data):
    """Return validated SquashFS evidence or None for an unrecognized volume."""
    if len(data) < 96:
        return None
    if data[:4] == b"hsqs":
        endian = "<"
    elif data[:4] == b"sqsh":
        endian = ">"
    else:
        return None
    major, minor = struct.unpack_from(endian + "HH", data, 28)
    block_size, block_log = struct.unpack_from(endian + "IH", data, 12)[0], \
        struct.unpack_from(endian + "H", data, 22)[0]
    bytes_used = struct.unpack_from(endian + "Q", data, 40)[0]
    if major != 4 or minor > 1:
        return None
    if block_size == 0 or block_log > 20 or (1 << block_log) != block_size:
        return None
    if bytes_used < 96 or bytes_used > len(data):
        return None
    return {
        "magic": data[:4].decode("ascii"),
        "byte_order": "little" if endian == "<" else "big",
        "major": major,
        "minor": minor,
        "block_size": block_size,
        "block_log": block_log,
        "bytes_used": bytes_used,
        "evidence": "SquashFS magic, version 4.x, block-size fields, and in-range bytes_used",
    }


def parse_elf(data):
    """Parse ELF headers and tables after validating every referenced range."""
    if not data.startswith(b"\x7fELF"):
        return None

    def invalid(reason, elf_class=None, endian=None):
        return {
            "status": "invalid",
            "reason": reason,
            "class": elf_class,
            "endian": endian,
            "evidence": "ELF magic 7F 45 4C 46",
        }

    if len(data) < 16:
        return invalid("truncated ELF identification")
    elf_class_value, data_encoding, ident_version = data[4], data[5], data[6]
    elf_class = {1: "ELF32", 2: "ELF64"}.get(elf_class_value)
    endian = {1: "little", 2: "big"}.get(data_encoding)
    if elf_class is None:
        return invalid("unsupported ELF class %d" % elf_class_value)
    if endian is None:
        return invalid("unsupported ELF byte order %d" % data_encoding, elf_class)
    if ident_version != 1:
        return invalid("unsupported ELF identification version %d" % ident_version,
                       elf_class, endian)

    byte_order = "<" if endian == "little" else ">"
    is_64 = elf_class_value == 2
    header_size = 64 if is_64 else 52
    if len(data) < header_size:
        return invalid("ELF header truncated (%d of %d bytes)" %
                       (len(data), header_size), elf_class, endian)

    elf_type, machine, elf_version = struct.unpack_from(byte_order + "HHI", data, 16)
    if is_64:
        entry, phoff, shoff = struct.unpack_from(byte_order + "QQQ", data, 24)
        flags = struct.unpack_from(byte_order + "I", data, 48)[0]
        ehsize, phentsize, phnum_raw, shentsize, shnum_raw, shstrndx_raw = \
            struct.unpack_from(byte_order + "HHHHHH", data, 52)
        phdr_size, shdr_size = 56, 64
    else:
        entry, phoff, shoff = struct.unpack_from(byte_order + "III", data, 24)
        flags = struct.unpack_from(byte_order + "I", data, 36)[0]
        ehsize, phentsize, phnum_raw, shentsize, shnum_raw, shstrndx_raw = \
            struct.unpack_from(byte_order + "HHHHHH", data, 40)
        phdr_size, shdr_size = 32, 40
    if elf_version != 1:
        return invalid("unsupported ELF header version %d" % elf_version,
                       elf_class, endian)
    if ehsize < header_size or ehsize > len(data):
        return invalid("invalid ELF header size %d" % ehsize, elf_class, endian)

    section_count = shnum_raw
    phnum = phnum_raw
    shstrndx = shstrndx_raw
    section_zero = None

    def section_header(index):
        offset = shoff + index * shentsize
        if is_64:
            name, section_type = struct.unpack_from(byte_order + "II", data, offset)
            sh_flags, address, file_offset, size = struct.unpack_from(
                byte_order + "QQQQ", data, offset + 8
            )
            link, info = struct.unpack_from(byte_order + "II", data, offset + 40)
            alignment, entry_size = struct.unpack_from(
                byte_order + "QQ", data, offset + 48
            )
        else:
            name, section_type = struct.unpack_from(byte_order + "II", data, offset)
            sh_flags, address, file_offset, size = struct.unpack_from(
                byte_order + "IIII", data, offset + 8
            )
            link, info = struct.unpack_from(byte_order + "II", data, offset + 24)
            alignment, entry_size = struct.unpack_from(
                byte_order + "II", data, offset + 32
            )
        return {
            "index": index,
            "name_index": name,
            "type": section_type,
            "type_name": ELF_SECTION_TYPE_NAMES.get(
                section_type, "SHT_UNKNOWN_0x%X" % section_type
            ),
            "flags": sh_flags,
            "address": address,
            "offset": file_offset,
            "size": size,
            "link": link,
            "info": info,
            "alignment": alignment,
            "entry_size": entry_size,
        }

    section_range = None
    sections = []
    section_count_total = 0
    if shoff == 0:
        if shnum_raw != 0:
            return invalid("section count is nonzero but section table offset is zero",
                           elf_class, endian)
        if shstrndx_raw != 0:
            return invalid("section-name index exists without a section table",
                           elf_class, endian)
        if shstrndx_raw == 0xFFFF or phnum_raw == 0xFFFF:
            return invalid("extended ELF counts require section header zero",
                           elf_class, endian)
    else:
        if shentsize < shdr_size or shoff + shentsize > len(data):
            return invalid("section header zero is truncated or has invalid entry size",
                           elf_class, endian)
        section_zero = section_header(0)
        if section_zero["type"] != 0:
            return invalid("section header zero is not SHT_NULL", elf_class, endian)
        if section_count == 0:
            section_count = section_zero["size"]
        if phnum == 0xFFFF:
            phnum = section_zero["info"]
        if shstrndx == 0xFFFF:
            shstrndx = section_zero["link"]
        if section_count < 1:
            return invalid("extended section count is zero", elf_class, endian)
        section_end = shoff + shentsize * section_count
        if section_end > len(data):
            return invalid("section header table exceeds file bounds", elf_class, endian)
        if shstrndx != 0 and shstrndx >= section_count:
            return invalid("section-name string table index is out of range",
                           elf_class, endian)
        section_range = {
            "offset": shoff,
            "end_offset_exclusive": section_end,
            "entry_size": shentsize,
            "count": section_count,
        }
        section_count_total = section_count
        for index in range(section_count):
            section = section_zero if index == 0 else section_header(index)
            if section["alignment"] and \
                    section["alignment"] & (section["alignment"] - 1):
                return invalid("section %d has non-power-of-two alignment" % index,
                               elf_class, endian)
            if section["type"] != 8 and section["type"] != 0 and \
                    section["offset"] + section["size"] > len(data):
                return invalid("section %d exceeds file bounds" % index,
                               elf_class, endian)
            if index < 64:
                sections.append(section)

    if phnum_raw == 0xFFFF and shoff == 0:
        return invalid("extended program count cannot be resolved", elf_class, endian)
    program_range = None
    segments = []
    if phnum:
        if phentsize < phdr_size:
            return invalid("program header entry size is too small", elf_class, endian)
        program_end = phoff + phentsize * phnum
        if phoff < header_size or program_end > len(data):
            return invalid("program header table exceeds file bounds", elf_class, endian)
        program_range = {
            "offset": phoff,
            "end_offset_exclusive": program_end,
            "entry_size": phentsize,
            "count": phnum,
        }
        for index in range(phnum):
            offset = phoff + index * phentsize
            if is_64:
                segment_type, segment_flags = struct.unpack_from(
                    byte_order + "II", data, offset
                )
                file_offset, virtual_address, _physical_address, file_size, \
                    memory_size, alignment = struct.unpack_from(
                        byte_order + "QQQQQQ", data, offset + 8
                    )
            else:
                segment_type, file_offset, virtual_address, _physical_address, \
                    file_size, memory_size, segment_flags, alignment = \
                    struct.unpack_from(byte_order + "IIIIIIII", data, offset)
            if file_offset + file_size > len(data):
                return invalid("program segment %d exceeds file bounds" % index,
                               elf_class, endian)
            if segment_type == 1 and file_size > memory_size:
                return invalid("PT_LOAD segment %d has filesz greater than memsz" % index,
                               elf_class, endian)
            if alignment > 1 and alignment & (alignment - 1):
                return invalid("program segment %d has non-power-of-two alignment" % index,
                               elf_class, endian)
            if index < 256:
                flag_text = "".join(
                    letter for bit, letter in ((4, "R"), (2, "W"), (1, "X"))
                    if segment_flags & bit
                ) or "-"
                segments.append({
                    "index": index,
                    "type": segment_type,
                    "type_name": ELF_PROGRAM_TYPE_NAMES.get(
                        segment_type, "PT_UNKNOWN_0x%X" % segment_type
                    ),
                    "offset": file_offset,
                    "virtual_address": virtual_address,
                    "file_size": file_size,
                    "memory_size": memory_size,
                    "flags": segment_flags,
                    "flags_text": flag_text,
                    "alignment": alignment,
                })
    elif phoff > len(data):
        return invalid("empty program header table offset exceeds file bounds",
                       elf_class, endian)

    return {
        "status": "valid",
        "class": elf_class,
        "endian": endian,
        "type": elf_type,
        "type_name": ELF_TYPE_NAMES.get(elf_type, "ET_UNKNOWN_0x%X" % elf_type),
        "machine": machine,
        "machine_name": ELF_MACHINE_NAMES.get(machine, "EM_UNKNOWN_0x%X" % machine),
        "entry": entry,
        "flags": flags,
        "header_size": ehsize,
        "program_header_table": program_range,
        "program_segments": segments,
        "program_segments_omitted": max(0, phnum - len(segments)),
        "section_header_table": section_range,
        "section_headers": sections,
        "section_headers_omitted": max(0, section_count_total - len(sections)),
        "evidence": (
            "ELF identification, header, and all program/section table ranges validated; "
            "each segment and file-backed section lies within the input."
        ),
    }


def inspect_binary_format(data):
    elf = parse_elf(data)
    if elf is not None:
        valid = elf["status"] == "valid"
        return {
            "format": "ELF" if valid else "Invalid/truncated ELF",
            "status": elf["status"],
            "extension": ".elf" if valid else ".bin",
            "evidence": elf["evidence"] if valid else elf["reason"],
            "elf": elf,
        }
    if data.startswith(b"UBI#"):
        return {
            "format": "Invalid/unrecognized UBI image",
            "status": "invalid",
            "extension": ".bin",
            "evidence": "UBI EC magic present but valid UBI geometry was not established",
        }
    if data.startswith((b"hsqs", b"sqsh")):
        squashfs = parse_squashfs_superblock(data)
        if squashfs:
            return {
                "format": "SquashFS 4.x",
                "status": "valid",
                "extension": ".squashfs",
                "evidence": squashfs["evidence"],
                "squashfs": squashfs,
            }
        return {
            "format": "Invalid/truncated SquashFS",
            "status": "invalid",
            "extension": ".bin",
            "evidence": "SquashFS magic present but superblock validation failed",
        }
    compression_formats = (
        (b"\x1f\x8b\x08", "gzip", ".gz"),
        (b"\xfd7zXZ\x00", "XZ", ".xz"),
        (b"\x28\xb5\x2f\xfd", "Zstandard", ".zst"),
        (b"\x04\x22\x4d\x18", "LZ4 frame", ".lz4"),
        (b"BZh", "bzip2", ".bz2"),
        (b"PK\x03\x04", "ZIP archive", ".zip"),
    )
    for magic, name, extension in compression_formats:
        if data.startswith(magic):
            return {
                "format": name + " compressed data",
                "status": "signature_detected",
                "extension": extension,
                "evidence": "leading signature bytes %s" % magic.hex(" "),
            }
    return {
        "format": "raw/unknown",
        "status": "unknown",
        "extension": ".bin",
        "evidence": "no recognized file signature",
    }
