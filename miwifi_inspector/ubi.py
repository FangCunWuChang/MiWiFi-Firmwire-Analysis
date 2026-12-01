"""UBI geometry parsing and logical-volume reassembly."""

import collections
import struct
import zlib

from .common import (
    UBI_EC_MAGIC,
    UBI_LAYOUT_VOLUME_ID,
    UBI_PEB_CANDIDATES,
    UBI_VID_MAGIC,
)

from .formats import inspect_binary_format


def jamcrc_file(file_obj, start):
    """Calculate reflected CRC-32/JAMCRC over the file from start to EOF."""
    crc = 0
    file_obj.seek(start)
    while True:
        chunk = file_obj.read(1024 * 1024)
        if not chunk:
            break
        crc = zlib.crc32(chunk, crc)
    return crc ^ 0xFFFFFFFF


def ubi_crc_matches(data, stored):
    # UBI's kernel CRC helper is commonly exposed as a seeded CRC-32.
    candidates = (
        zlib.crc32(data),
        zlib.crc32(data, 0xFFFFFFFF),
        zlib.crc32(data) ^ 0xFFFFFFFF,
        zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF,
    )
    return stored in candidates


def decode_name(raw):
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def ubi_volume_type_name(volume_type):
    return {1: "dynamic", 2: "static"}.get(volume_type, "unknown")


def parse_volume_table_record(record, volume_id):
    if len(record) < 172:
        return None
    name_len = struct.unpack_from(">H", record, 14)[0]
    if name_len == 0 or name_len > 128:
        return None
    stored_crc = struct.unpack_from(">I", record, 168)[0]
    if not ubi_crc_matches(record[:168], stored_crc):
        return None
    name_bytes = record[16:16 + name_len]
    if b"\0" in name_bytes:
        return None
    flags = record[144]
    volume_type = record[12]
    return {
        "volume_id": volume_id,
        "name": name_bytes.decode("utf-8", "replace"),
        "reserved_pebs": struct.unpack_from(">I", record, 0)[0],
        "alignment": struct.unpack_from(">I", record, 4)[0],
        "data_pad": struct.unpack_from(">I", record, 8)[0],
        "type": volume_type,
        "type_name": ubi_volume_type_name(volume_type),
        "update_marker": record[13],
        "name_length": name_len,
        "flags": flags,
        "autoresize": bool(flags & 0x01),
        "skip_crc_check": bool(flags & 0x02),
    }


def inspect_ubi(payload, expected_size):
    """Inspect UBI EC/VID headers and validated names when geometry is clear."""
    candidates = []
    for peb_size in UBI_PEB_CANDIDATES:
        ec_headers = []
        for relative in range(0, max(0, expected_size - 63), peb_size):
            if payload[relative:relative + 4] != UBI_EC_MAGIC:
                continue
            vid_offset, data_offset = struct.unpack_from(">II", payload, relative + 16)
            if 32 <= vid_offset < data_offset < peb_size:
                ec_headers.append({
                    "offset": relative,
                    "vid_offset": vid_offset,
                    "data_offset": data_offset,
                    "version": payload[relative + 4],
                    "erase_counter": struct.unpack_from(">Q", payload, relative + 8)[0],
                    "image_sequence": struct.unpack_from(">I", payload, relative + 24)[0],
                })
        if ec_headers:
            candidates.append((len(ec_headers), peb_size, ec_headers))

    if not candidates:
        return {"recognized": False, "reason": "No valid UBI EC headers found."}

    count, peb_size, ec_headers = max(
        candidates,
        key=lambda item: (
            item[0] == expected_size // item[1],
            item[0],
            item[1],
        ),
    )
    geometry = collections.Counter(
        (header["vid_offset"], header["data_offset"]) for header in ec_headers
    )
    vid_offset, data_offset = geometry.most_common(1)[0][0]
    selected_ec_headers = [
        header for header in ec_headers
        if (header["vid_offset"], header["data_offset"]) == (vid_offset, data_offset)
    ]
    ec_versions = collections.Counter(header["version"] for header in selected_ec_headers)
    erase_counters = [header["erase_counter"] for header in selected_ec_headers]
    image_sequences = collections.Counter(
        header["image_sequence"] for header in selected_ec_headers
    )
    volume_counts = collections.Counter()
    volume_types = collections.defaultdict(collections.Counter)
    vid_versions = collections.Counter()
    volume_stats = {}
    layout_records = {}
    layout_table_copies = []
    peb_map = []
    selected_peb_offsets = {header["offset"] for header in selected_ec_headers}
    ec_headers_by_offset = {header["offset"]: header for header in selected_ec_headers}
    peb_slots = expected_size // peb_size
    leb_size = peb_size - data_offset

    for peb_index in range(peb_slots):
        base = peb_index * peb_size
        ec_header = ec_headers_by_offset.get(base)
        row = {
            "peb_index": peb_index,
            "peb_offset": base,
            "ec_present": ec_header is not None,
            "ec_version": ec_header["version"] if ec_header else None,
            "erase_counter": ec_header["erase_counter"] if ec_header else None,
            "image_sequence": ec_header["image_sequence"] if ec_header else None,
            "ec_header_crc": struct.unpack_from(">I", payload, base + 60)[0]
            if ec_header else None,
            "vid_offset": vid_offset,
            "data_offset": data_offset,
            "vid_present": False,
            "data_area_offset": base + data_offset,
            "data_area_size": leb_size,
            "usable_data_size": None,
        }
        if ec_header is None:
            peb_map.append(row)
            continue
        if base + vid_offset + 64 > expected_size:
            peb_map.append(row)
            continue
        vid = payload[base + vid_offset:base + vid_offset + 64]
        if vid[:4] != UBI_VID_MAGIC:
            peb_map.append(row)
            continue
        version = vid[4]
        volume_type = vid[5]
        copy_flag = vid[6]
        compat = vid[7]
        volume_id = struct.unpack_from(">I", vid, 8)[0]
        logical_eraseblock = struct.unpack_from(">I", vid, 12)[0]
        data_size = struct.unpack_from(">I", vid, 20)[0]
        used_ebs = struct.unpack_from(">I", vid, 24)[0]
        data_pad = struct.unpack_from(">I", vid, 28)[0]
        data_crc = struct.unpack_from(">I", vid, 32)[0]
        sequence_number = struct.unpack_from(">Q", vid, 40)[0]
        row.update({
            "vid_present": True,
            "vid_version": version,
            "volume_type": volume_type,
            "copy_flag": copy_flag,
            "compat": compat,
            "volume_id": volume_id,
            "logical_eraseblock": logical_eraseblock,
            "data_size": data_size,
            "used_ebs": used_ebs,
            "data_pad": data_pad,
            "data_crc": data_crc,
            "sequence_number": sequence_number,
            "vid_header_crc": struct.unpack_from(">I", vid, 52)[0],
            "usable_data_size": max(0, leb_size - data_pad),
        })
        volume_counts[volume_id] += 1
        volume_types[volume_id][volume_type] += 1
        vid_versions[version] += 1
        stats = volume_stats.setdefault(volume_id, {
            "volume_id": volume_id,
            "observed_pebs": 0,
            "logical_eraseblocks": set(),
            "vid_data_size_bytes": 0,
            "vid_data_size_entries": 0,
            "vid_used_ebs_values": set(),
            "vid_data_pad_values": set(),
            "vid_versions": collections.Counter(),
            "vid_type_counts": collections.Counter(),
            "vid_copy_flag_counts": collections.Counter(),
            "vid_compat_counts": collections.Counter(),
            "vid_data_crc_nonzero": 0,
            "vid_sequence_numbers": set(),
            "leb_blocks": [],
            "leb_blocks": [],
        })
        stats["observed_pebs"] += 1
        stats["logical_eraseblocks"].add(logical_eraseblock)
        stats["vid_data_size_bytes"] += data_size
        if data_size:
            stats["vid_data_size_entries"] += 1
        stats["vid_used_ebs_values"].add(used_ebs)
        stats["vid_data_pad_values"].add(data_pad)
        stats["vid_versions"][version] += 1
        stats["vid_type_counts"][volume_type] += 1
        stats["vid_copy_flag_counts"][copy_flag] += 1
        stats["vid_compat_counts"][compat] += 1
        if data_crc:
            stats["vid_data_crc_nonzero"] += 1
        stats["vid_sequence_numbers"].add(sequence_number)
        if volume_id == UBI_LAYOUT_VOLUME_ID:
            table_start = base + data_offset
            table_end = min(table_start + 128 * 172, expected_size)
            table = payload[table_start:table_end]
            layout_table_copies.append({
                "peb_index": peb_index,
                "peb_offset": base,
                "data_offset": table_start,
                "length": table_end - table_start,
            })
            for record_offset in range(0, len(table) - 171, 172):
                volume_id_in_table = record_offset // 172
                record = parse_volume_table_record(
                    table[record_offset:record_offset + 172], volume_id_in_table
                )
                if record:
                    layout_records[record["volume_id"]] = record
        volume_stats[volume_id]["leb_blocks"].append(row)
        peb_map.append(row)

    volumes = []
    volume_ids = sorted(set(volume_stats) | set(layout_records))
    for volume_id in volume_ids:
        table_record = layout_records.get(volume_id)
        stats = volume_stats.get(volume_id, {})
        data_pad_values = sorted(stats.get("vid_data_pad_values", set()))
        data_pad = (
            table_record["data_pad"] if table_record
            else data_pad_values[0] if len(data_pad_values) == 1
            else None
        )
        usable_leb_size = max(0, leb_size - data_pad) if data_pad is not None else None
        lnums = sorted(stats.get("logical_eraseblocks", set()))
        observed_pebs = stats.get("observed_pebs", 0)
        volume_type_counts = stats.get("vid_type_counts", collections.Counter())
        volume_type = (
            table_record["type"] if table_record
            else volume_type_counts.most_common(1)[0][0] if volume_type_counts
            else None
        )
        volumes.append({
            "volume_id": volume_id,
            "name": table_record["name"] if table_record else (
                "layout volume" if volume_id == UBI_LAYOUT_VOLUME_ID else None
            ),
            "type": volume_type,
            "type_name": ubi_volume_type_name(volume_type) if volume_type is not None else None,
            "table_record": table_record,
            "observed_pebs": observed_pebs,
            "observed_lebs": len(lnums),
            "logical_eraseblock_min": lnums[0] if lnums else None,
            "logical_eraseblock_max": lnums[-1] if lnums else None,
            "vid_data_size_bytes": stats.get("vid_data_size_bytes", 0),
            "vid_data_size_entries": stats.get("vid_data_size_entries", 0),
            "vid_used_ebs_values": sorted(stats.get("vid_used_ebs_values", set())),
            "vid_data_pad_values": data_pad_values,
            "vid_copy_flag_counts": {
                str(flag): amount for flag, amount in sorted(
                    stats.get("vid_copy_flag_counts", {}).items()
                )
            },
            "vid_compat_counts": {
                str(compat): amount for compat, amount in sorted(
                    stats.get("vid_compat_counts", {}).items()
                )
            },
            "vid_data_crc_nonzero": stats.get("vid_data_crc_nonzero", 0),
            "leb_blocks": stats.get("leb_blocks", []),
            "vid_sequence_number_min": min(stats["vid_sequence_numbers"])
            if stats.get("vid_sequence_numbers") else None,
            "vid_sequence_number_max": max(stats["vid_sequence_numbers"])
            if stats.get("vid_sequence_numbers") else None,
            "usable_leb_size": usable_leb_size,
            "observed_capacity_bytes": (
                observed_pebs * usable_leb_size if usable_leb_size is not None else None
            ),
            "reserved_capacity_bytes": (
                table_record["reserved_pebs"] * usable_leb_size
                if table_record and usable_leb_size is not None else None
            ),
            "vid_versions": {
                str(version): amount
                for version, amount in sorted(stats.get("vid_versions", {}).items())
            },
            "vid_type_counts": {
                str(kind): amount
                for kind, amount in sorted(volume_type_counts.items())
            },
        })

    return {
        "recognized": True,
        "peb_size": peb_size,
        "vid_header_offset": vid_offset,
        "data_offset": data_offset,
        "leb_size": leb_size,
        "peb_slots": peb_slots,
        "ec_headers": len(selected_ec_headers),
        "ec_version_counts": {
            str(version): amount for version, amount in sorted(ec_versions.items())
        },
        "ec_erase_counter": {
            "min": min(erase_counters),
            "max": max(erase_counters),
            "mean": sum(erase_counters) / len(erase_counters),
        } if erase_counters else None,
        "ec_image_sequence_counts": {
            "0x%08X" % sequence: amount
            for sequence, amount in sorted(image_sequences.items())
        },
        "vid_version_counts": {
            str(version): amount for version, amount in sorted(vid_versions.items())
        },
        "volume_counts": dict(sorted(volume_counts.items())),
        "volume_types": {
            str(volume_id): {str(kind): amount for kind, amount in sorted(types.items())}
            for volume_id, types in sorted(volume_types.items())
        },
        "volume_table": [layout_records[key] for key in sorted(layout_records)],
        "layout_volume_table_copies": layout_table_copies,
        "peb_map": peb_map,
        "volumes": volumes,
    }


def read_volume_leb(input_path, blob, ubi, peb, length, payload_data=None):
    source_offset = blob["payload_offset"] + peb["data_area_offset"]
    if length < 0 or length > ubi["leb_size"]:
        raise ValueError("Invalid LEB length for volume %s." % peb["volume_id"])
    if source_offset < blob["payload_offset"] or \
            source_offset + length > blob["payload_offset"] + blob["payload_size"]:
        raise ValueError(
            "LEB source range exceeds UBI blob at PEB %s." % peb["peb_index"]
        )
    if payload_data is not None:
        relative_offset = peb["data_area_offset"]
        if relative_offset + length > len(payload_data):
            raise ValueError(
                "LEB source range exceeds the supplied UBI payload at PEB %s." %
                peb["peb_index"]
            )
        content = payload_data[relative_offset:relative_offset + length]
    else:
        with open(input_path, "rb") as source:
            source.seek(source_offset)
            content = source.read(length)
    if len(content) != length:
        raise OSError("Short read while reassembling PEB %s." % peb["peb_index"])
    return content


def reassemble_ubi_volume(input_path, blob, ubi, volume, payload_data=None):
    """Build one logical volume file and retain explicit completeness evidence."""
    volume_type = volume.get("type")
    leb_size = ubi["leb_size"]
    usable_leb_size = volume.get("usable_leb_size")
    blocks = list(volume.get("leb_blocks", []))
    valid_by_lnum = collections.defaultdict(list)
    invalid_blocks = []
    block_notes = {}
    table_record = volume.get("table_record") or {}
    reserved_pebs = table_record.get("reserved_pebs")
    logical_limit = (
        reserved_pebs if isinstance(reserved_pebs, int) and reserved_pebs > 0
        else ubi.get("peb_slots", 0)
    )
    seen_lnums = [
        block.get("logical_eraseblock") for block in blocks
        if isinstance(block.get("logical_eraseblock"), int)
        and 0 <= block.get("logical_eraseblock") < logical_limit
    ]
    max_lnum = max(seen_lnums) if seen_lnums else -1

    used_ebs_values = volume.get("vid_used_ebs_values") or []
    reported_used_ebs = (
        used_ebs_values[0]
        if volume_type == 2 and len(used_ebs_values) == 1 and used_ebs_values[0] > 0
        else None
    )
    if reported_used_ebs is not None and logical_limit and \
            reported_used_ebs > logical_limit:
        invalid_blocks.append({
            "reason": "static used_ebs exceeds available volume LEB capacity",
            "used_ebs": reported_used_ebs,
            "logical_limit": logical_limit,
        })
        reported_used_ebs = logical_limit
    expected_lebs = max(max_lnum + 1, reported_used_ebs or 0)
    if volume_type == 2 and len(used_ebs_values) > 1:
        invalid_blocks.append({
            "reason": "static volume has inconsistent used_ebs values",
            "values": used_ebs_values,
        })

    for block in blocks:
        lnum = block.get("logical_eraseblock")
        reason = None
        if not isinstance(lnum, int) or lnum < 0:
            reason = "invalid logical eraseblock number"
        elif logical_limit and lnum >= logical_limit:
            reason = "logical eraseblock exceeds available volume LEB capacity"
        elif reported_used_ebs is not None and lnum >= reported_used_ebs:
            reason = "logical eraseblock is outside static used_ebs extent"
        elif block.get("data_pad", 0) > leb_size:
            reason = "data_pad exceeds LEB size"
        elif volume_type == 2 and block.get("data_size", 0) == 0:
            reason = "static volume LEB has zero VID data_size"
        elif volume_type == 2 and block.get("data_size", 0) > \
                leb_size - block.get("data_pad", 0):
            reason = "static VID data_size exceeds usable LEB size"
        elif block.get("data_area_offset", -1) < 0:
            reason = "invalid data-area offset"
        if reason:
            invalid_blocks.append({
                "peb_index": block.get("peb_index"),
                "logical_eraseblock": lnum,
                "reason": reason,
            })
            block_notes[block.get("peb_index")] = reason
        else:
            valid_by_lnum[lnum].append(block)

    selected = {}
    duplicate_details = []
    unresolved_duplicates = []
    for lnum, candidates in sorted(valid_by_lnum.items()):
        candidates.sort(key=lambda item: (
            item.get("sequence_number", 0), item.get("peb_index", 0)
        ))
        chosen = candidates[-1]
        if len(candidates) > 1:
            top_sequence = chosen.get("sequence_number", 0)
            top_candidates = [
                candidate for candidate in candidates
                if candidate.get("sequence_number", 0) == top_sequence
            ]
            chosen_data = read_volume_leb(
                input_path, blob, ubi, chosen,
                chosen["data_size"] if volume_type == 2 else
                chosen["usable_data_size"], payload_data,
            )
            equivalent = True
            for candidate in top_candidates[:-1]:
                candidate_data = read_volume_leb(
                    input_path, blob, ubi, candidate,
                    candidate["data_size"] if volume_type == 2 else
                    candidate["usable_data_size"], payload_data,
                )
                if candidate_data != chosen_data:
                    equivalent = False
                    break
            detail = {
                "logical_eraseblock": lnum,
                "peb_indices": [item["peb_index"] for item in candidates],
                "selected_peb_index": chosen["peb_index"],
                "selection": "highest VID sequence_number",
                "same_sequence_payloads_identical": equivalent,
                "complete": equivalent,
            }
            duplicate_details.append(detail)
            if not equivalent:
                unresolved_duplicates.append(detail)
            for candidate in candidates:
                if candidate is not chosen:
                    block_notes[candidate.get("peb_index")] = (
                        "duplicate LEB; selected PEB %s by highest sequence_number" %
                        chosen.get("peb_index")
                    )
        selected[lnum] = chosen
        block_notes[chosen.get("peb_index")] = "selected for logical volume"

    missing_lnums = sorted(set(range(expected_lebs)) - set(selected))
    if missing_lnums:
        invalid_blocks.extend({
            "logical_eraseblock": lnum,
            "reason": "missing LEB; erased-byte fill (0xFF) inserted",
        } for lnum in missing_lnums)

    chunks = []
    source_map = []
    actual_source_bytes = 0
    for lnum in range(expected_lebs):
        peb = selected.get(lnum)
        if peb is None:
            fill_size = (
                usable_leb_size
                if usable_leb_size is not None and 0 <= usable_leb_size <= leb_size
                else leb_size
            )
            chunks.append(b"\xFF" * fill_size)
            source_map.append({
                "logical_eraseblock": lnum,
                "source": "missing",
                "fill_byte": 255,
                "length_bytes": fill_size,
            })
            continue
        if volume_type == 2:
            data_length = peb["data_size"]
        else:
            data_length = peb["usable_data_size"]
        content = read_volume_leb(
            input_path, blob, ubi, peb, data_length, payload_data
        )
        chunks.append(content)
        actual_source_bytes += data_length
        source_map.append({
            "logical_eraseblock": lnum,
            "source": "firmware BIN",
            "peb_index": peb["peb_index"],
            "source_offset": blob["payload_offset"] + peb["data_area_offset"],
            "length_bytes": data_length,
            "data_pad": peb.get("data_pad", 0),
            "vid_data_size": peb.get("data_size"),
            "sequence_number": peb.get("sequence_number"),
        })

    assembled = b"".join(chunks)
    content_format = inspect_binary_format(assembled)
    squashfs = content_format.get("squashfs")
    if squashfs and content_format["status"] == "valid":
        content = assembled[:squashfs["bytes_used"]]
        extension = content_format["extension"]
        file_format = content_format["format"]
        logical_file_length = squashfs["bytes_used"]
        trim_bytes = len(assembled) - len(content)
    else:
        content = assembled
        extension = content_format["extension"]
        file_format = content_format["format"]
        logical_file_length = None
        trim_bytes = 0

    complete = not missing_lnums and not invalid_blocks and not unresolved_duplicates
    return {
        "content": content,
        "extension": extension,
        "file_format": file_format,
        "complete": complete,
        "expected_lebs": expected_lebs,
        "logical_extent_basis": (
            "VID used_ebs for static volumes, bounded by reserved/available LEB capacity"
            if volume_type == 2 else
            "highest observed valid logical eraseblock + 1; reserved_pebs is only capacity"
        ),
        "selected_lebs": len(selected),
        "missing_lebs": missing_lnums,
        "invalid_blocks": invalid_blocks,
        "duplicates": duplicate_details,
        "unresolved_duplicates": unresolved_duplicates,
        "logical_file_length_bytes": logical_file_length,
        "assembled_capacity_bytes": len(assembled),
        "source_data_bytes": actual_source_bytes,
        "output_file_bytes": len(content),
        "trimmed_trailing_bytes": trim_bytes,
        "squashfs": squashfs,
        "content_format": content_format,
        "source_map": source_map,
        "block_notes": block_notes,
        "data_semantics": (
            "Static LEBs use each VID data_size; dynamic LEBs use the full usable "
            "LEB area. Dynamic data_size is not an actual-used-length measure. "
            "Missing LEBs are represented by 0xFF and make the result incomplete. "
            "reserved_pebs is volume capacity, not the current logical file length."
        ),
    }
