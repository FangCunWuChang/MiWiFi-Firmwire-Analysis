"""DER and X.509 certificate metadata parsing."""

import base64
import binascii
import datetime
import hashlib
import ipaddress
import re
import struct

from .common import (
    EC_CURVE_BITS,
    EXTENDED_KEY_USAGE_NAMES,
    KEY_USAGE_NAMES,
    MAX_CERTIFICATE_SIZE,
    NAME_OIDS,
    PEM_BEGIN,
    PEM_END,
    PUBLIC_KEY_ALGORITHM_NAMES,
    SIGNATURE_ALGORITHM_NAMES,
    X509_EXTENSION_NAMES,
)


def der_tlv(data, offset, limit=None):
    """Read one bounded, definite-length DER tag-value record."""
    if limit is None:
        limit = len(data)
    if offset >= limit:
        raise ValueError("Missing DER tag.")
    tag = data[offset]
    cursor = offset + 1
    if tag & 0x1F == 0x1F:
        tag_bytes = 0
        while True:
            if cursor >= limit or tag_bytes >= 5:
                raise ValueError("Invalid high-tag-number DER value.")
            octet = data[cursor]
            cursor += 1
            tag_bytes += 1
            if not octet & 0x80:
                break

    if cursor >= limit:
        raise ValueError("Missing DER length.")
    first_length = data[cursor]
    cursor += 1
    if first_length == 0x80:
        raise ValueError("Indefinite lengths are not valid DER.")
    if first_length & 0x80:
        length_bytes = first_length & 0x7F
        if length_bytes == 0 or length_bytes > 4 or cursor + length_bytes > limit:
            raise ValueError("Invalid DER length.")
        if data[cursor] == 0:
            raise ValueError("Non-minimal DER length.")
        length = int.from_bytes(data[cursor:cursor + length_bytes], "big")
        if length < 128:
            raise ValueError("Non-minimal DER length.")
        cursor += length_bytes
    else:
        length = first_length
    value_end = cursor + length
    if value_end > limit:
        raise ValueError("DER value extends beyond its container.")
    return tag, cursor, value_end, value_end


def der_children(data, node):
    _, value_start, value_end, _ = node
    children = []
    cursor = value_start
    while cursor < value_end:
        child = der_tlv(data, cursor, value_end)
        children.append(child)
        cursor = child[3]
    return children


def der_oid_contents(encoded):
    if not encoded:
        raise ValueError("Expected a non-empty ASN.1 object identifier.")
    subidentifiers = []
    value = 0
    for octet in encoded:
        value = (value << 7) | (octet & 0x7F)
        if not octet & 0x80:
            subidentifiers.append(value)
            value = 0
    if encoded[-1] & 0x80:
        raise ValueError("Truncated ASN.1 object identifier.")
    first = subidentifiers.pop(0)
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subidentifiers)
    return ".".join(str(arc) for arc in arcs)


def der_oid(data, node):
    tag, start, end, _ = node
    if tag != 0x06:
        raise ValueError("Expected an ASN.1 object identifier.")
    return der_oid_contents(data[start:end])


def der_string(data, node):
    tag, start, end, _ = node
    value = data[start:end]
    codecs = {
        0x0C: "utf-8",
        0x12: "ascii",
        0x13: "ascii",
        0x14: "latin-1",
        0x16: "ascii",
        0x1A: "ascii",
        0x1C: "utf-32-be",
        0x1E: "utf-16-be",
    }
    if tag not in codecs:
        raise ValueError("Unsupported ASN.1 name string tag 0x%02X." % tag)
    return value.decode(codecs[tag], "strict")


def der_name(data, node):
    if node[0] != 0x30:
        raise ValueError("Expected an X.509 distinguished name.")
    attributes = []
    for rdn in der_children(data, node):
        if rdn[0] != 0x31:
            raise ValueError("Invalid relative distinguished name.")
        for attribute in der_children(data, rdn):
            if attribute[0] != 0x30:
                raise ValueError("Invalid distinguished-name attribute.")
            parts = der_children(data, attribute)
            if len(parts) != 2:
                raise ValueError("Invalid distinguished-name attribute pair.")
            oid = der_oid(data, parts[0])
            attributes.append({
                "oid": oid,
                "name": NAME_OIDS.get(oid, oid),
                "value": der_string(data, parts[1]),
            })
    return attributes


def der_time(data, node):
    tag, start, end, _ = node
    text = data[start:end].decode("ascii", "strict")
    if tag == 0x17:
        formats = ("%y%m%d%H%M%SZ", "%y%m%d%H%MZ")
        for fmt in formats:
            try:
                parsed = datetime.datetime.strptime(text, fmt)
                return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                pass
    elif tag == 0x18:
        normalized = text.replace(",", ".")
        if normalized.endswith("Z"):
            base, separator, fraction = normalized[:-1].partition(".")
            try:
                parsed = datetime.datetime.strptime(base, "%Y%m%d%H%M%S")
                rendered = parsed.strftime("%Y-%m-%dT%H:%M:%S")
                if separator:
                    rendered += "." + fraction
                return rendered + "Z"
            except ValueError:
                pass
    raise ValueError("Unsupported or invalid X.509 validity time.")


def parse_x509_certificate(der):
    """Return basic metadata only for a structurally valid DER X.509 certificate."""
    if not der or len(der) > MAX_CERTIFICATE_SIZE:
        return None
    try:
        outer = der_tlv(der, 0)
        if outer[0] != 0x30 or outer[3] != len(der):
            return None
        certificate_parts = der_children(der, outer)
        if (len(certificate_parts) != 3 or
                [part[0] for part in certificate_parts] != [0x30, 0x30, 0x03]):
            return None
        if (not valid_algorithm_identifier(der, certificate_parts[1]) or
                certificate_parts[2][2] - certificate_parts[2][1] < 2):
            return None
        signature_bits = der[certificate_parts[2][1]:certificate_parts[2][2]]
        if len(signature_bits) < 2 or signature_bits[0] > 7:
            return None

        tbs_parts = der_children(der, certificate_parts[0])
        index = 1 if tbs_parts and tbs_parts[0][0] == 0xA0 else 0
        required = tbs_parts[index:index + 6]
        if len(required) != 6 or [part[0] for part in required] != [
            0x02, 0x30, 0x30, 0x30, 0x30, 0x30
        ]:
            return None
        if (not valid_algorithm_identifier(der, required[1]) or
                der[required[1][1]:required[1][3]] !=
                der[certificate_parts[1][1]:certificate_parts[1][3]]):
            return None
        public_key_parts = der_children(der, required[5])
        if (len(public_key_parts) != 2 or
                not valid_algorithm_identifier(der, public_key_parts[0]) or
                public_key_parts[1][0] != 0x03):
            return None
        serial_bytes = der[required[0][1]:required[0][2]]
        if not serial_bytes or serial_bytes[0] & 0x80:
            return None

        validity = der_children(der, required[3])
        if len(validity) != 2:
            return None
        subject_attributes = der_name(der, required[4])
        issuer_attributes = der_name(der, required[2])
        try:
            extensions = parse_x509_extensions(der, tbs_parts[index + 6:])
            extension_parse_error = None
        except (ValueError, UnicodeError, IndexError, struct.error) as error:
            extensions = []
            extension_parse_error = str(error)

        if extension_parse_error:
            extension_failure = {
                "status": "decode_error",
                "display": "未能可靠解码",
                "error": extension_parse_error,
            }
            basic_constraints = dict(extension_failure)
            key_usage = dict(extension_failure)
            extended_key_usage = dict(extension_failure)
            subject_alt_names = dict(extension_failure)
        else:
            basic_constraints = extension_field(
                extensions, "2.5.29.19", None, "constraints"
            )
            key_usage = extension_field(
                extensions, "2.5.29.15", None, "usages"
            )
            extended_key_usage = extension_field(
                extensions, "2.5.29.37", None, "purposes"
            )
            subject_alt_names = extension_field(
                extensions, "2.5.29.17", None, "names"
            )
        critical_extensions = [
            {"oid": extension["oid"], "name": extension["name"]}
            for extension in extensions if extension["critical"]
        ]
        unknown_critical_extensions = [
            extension for extension in critical_extensions
            if extension["name"] == "Unknown extension"
        ]
        signature_algorithm = algorithm_identifier_info(
            der, certificate_parts[1], SIGNATURE_ALGORITHM_NAMES
        )
        public_key = public_key_info(der, public_key_parts[0], public_key_parts[1])
        return {
            "subject": subject_attributes,
            "issuer": issuer_attributes,
            "not_before": der_time(der, validity[0]),
            "not_after": der_time(der, validity[1]),
            "serial_number": format(int.from_bytes(serial_bytes, "big"), "X"),
            "sha256": hashlib.sha256(der).hexdigest(),
            "der_length": len(der),
            "signature_algorithm": signature_algorithm,
            "public_key": public_key,
            "extensions": extensions,
            "extension_parse_error": extension_parse_error,
            "basic_constraints": basic_constraints,
            "key_usage": key_usage,
            "extended_key_usage": extended_key_usage,
            "subject_alt_names": subject_alt_names,
            "critical_extensions": critical_extensions,
            "unknown_critical_extensions": unknown_critical_extensions,
            "usage_interpretation": (
                "Declared X.509 fields only; certificate trust, chain, and signatures "
                "are not verified."
            ),
        }
    except (ValueError, UnicodeError, IndexError, struct.error):
        return None


def scan_certificates(payload, file_payload_offset):
    """Find strict DER/PEM X.509 structures; coalesce repeated identical certs."""
    certificates = {}

    def add_certificate(der, relative_offset, encoding):
        info = parse_x509_certificate(der)
        if info is None:
            return
        digest = info["sha256"]
        certificate = certificates.setdefault(digest, info)
        certificate.setdefault("occurrences", []).append({
            "encoding": encoding,
            "payload_offset": relative_offset,
            "file_offset": file_payload_offset + relative_offset,
        })

    cursor = 0
    while True:
        start = payload.find(PEM_BEGIN, cursor)
        if start < 0:
            break
        end = payload.find(PEM_END, start + len(PEM_BEGIN))
        if end < 0:
            cursor = start + len(PEM_BEGIN)
            continue
        body = payload[start + len(PEM_BEGIN):end]
        try:
            der = base64.b64decode(re.sub(br"\s+", b"", body), validate=True)
            add_certificate(der, start, "PEM")
        except (ValueError, binascii.Error):
            pass
        cursor = end + len(PEM_END)

    cursor = 0
    while True:
        start = payload.find(b"\x30", cursor)
        if start < 0:
            break
        cursor = start + 1
        try:
            outer = der_tlv(payload, start)
            length = outer[3] - start
            if outer[0] == 0x30 and 128 <= length <= MAX_CERTIFICATE_SIZE:
                info = parse_x509_certificate(payload[start:outer[3]])
                if info is not None:
                    add_certificate(payload[start:outer[3]], start, "DER")
                    cursor = outer[3]
        except ValueError:
            pass
    return list(certificates.values())


def format_name(attributes):
    return ", ".join("%s=%s" % (attribute["name"], attribute["value"])
                     for attribute in attributes)


def valid_algorithm_identifier(data, node):
    if node[0] != 0x30:
        return False
    parts = der_children(data, node)
    return 1 <= len(parts) <= 2 and parts[0][0] == 0x06


def der_integer(data, node):
    if node[0] != 0x02 or node[1] == node[2]:
        raise ValueError("Expected a non-empty ASN.1 integer.")
    encoded = data[node[1]:node[2]]
    if encoded[0] & 0x80:
        raise ValueError("Negative ASN.1 integer is not supported here.")
    return int.from_bytes(encoded, "big")


def algorithm_identifier_info(data, node, known_names):
    parts = der_children(data, node)
    oid = der_oid(data, parts[0])
    return {
        "oid": oid,
        "name": known_names.get(oid, "Unknown algorithm"),
    }


def decode_bit_string(data, node):
    if node[0] != 0x03 or node[1] == node[2]:
        raise ValueError("Expected a non-empty ASN.1 bit string.")
    unused_bits = data[node[1]]
    bits = data[node[1] + 1:node[2]]
    if unused_bits > 7 or (not bits and unused_bits):
        raise ValueError("Invalid unused-bit count in ASN.1 bit string.")
    if bits and unused_bits and bits[-1] & ((1 << unused_bits) - 1):
        raise ValueError("Nonzero padding bits in ASN.1 bit string.")
    return unused_bits, bits


def decode_key_usage(value):
    node = der_tlv(value, 0)
    if node[3] != len(value):
        raise ValueError("Trailing data after Key Usage bit string.")
    unused_bits, bits = decode_bit_string(value, node)
    bit_length = len(bits) * 8 - unused_bits
    return [
        name for index, name in enumerate(KEY_USAGE_NAMES)
        if index < bit_length and bits[index // 8] & (0x80 >> (index % 8))
    ]


def decode_san_general_name(data, node):
    names = {
        0x80: "otherName",
        0x81: "rfc822Name",
        0x82: "dNSName",
        0xA0: "otherName",
        0xA3: "x400Address",
        0xA4: "directoryName",
        0xA5: "ediPartyName",
        0x86: "uniformResourceIdentifier",
        0x87: "iPAddress",
        0x88: "registeredID",
    }
    kind = names.get(node[0], "tag_0x%02X" % node[0])
    raw = data[node[1]:node[2]]
    if node[0] in (0x81, 0x82, 0x86):
        value = raw.decode("ascii", "strict")
    elif node[0] == 0x87:
        value = str(ipaddress.ip_address(raw))
    elif node[0] == 0xA4:
        directory_name = der_tlv(data, node[1], node[2])
        if directory_name[0] != 0x30 or directory_name[3] != node[2]:
            raise ValueError("Invalid directoryName in Subject Alternative Name.")
        value = format_name(der_name(data, directory_name))
    elif node[0] == 0x88:
        value = der_oid_contents(raw)
    else:
        value = None
    result = {"type": kind}
    if value is not None:
        result["value"] = value
    else:
        result["value_hex"] = raw.hex()
    return result


def decode_extended_key_usage(value):
    sequence = der_tlv(value, 0)
    if sequence[0] != 0x30 or sequence[3] != len(value):
        raise ValueError("Invalid Extended Key Usage sequence.")
    usages = []
    for node in der_children(value, sequence):
        oid = der_oid(value, node)
        usages.append({
            "oid": oid,
            "name": EXTENDED_KEY_USAGE_NAMES.get(oid, "Unknown purpose"),
        })
    return usages


def decode_basic_constraints(value):
    sequence = der_tlv(value, 0)
    if sequence[0] != 0x30 or sequence[3] != len(value):
        raise ValueError("Invalid Basic Constraints sequence.")
    parts = der_children(value, sequence)
    ca = False
    path_length = None
    index = 0
    if parts and parts[0][0] == 0x01:
        if parts[0][2] - parts[0][1] != 1:
            raise ValueError("Invalid Basic Constraints CA boolean.")
        boolean_value = value[parts[0][1]]
        if boolean_value not in (0, 0xFF):
            raise ValueError("Non-canonical Basic Constraints CA boolean.")
        ca = boolean_value != 0
        index = 1
    if index < len(parts):
        path_length = der_integer(value, parts[index])
        index += 1
    if index != len(parts):
        raise ValueError("Invalid Basic Constraints fields.")
    result = {"ca": ca, "path_length": path_length}
    if path_length is not None and not ca:
        result["warning"] = (
            "pathLenConstraint is present while cA is false or omitted"
        )
    return result


def decode_subject_alt_name(value):
    sequence = der_tlv(value, 0)
    if sequence[0] != 0x30 or sequence[3] != len(value):
        raise ValueError("Invalid Subject Alternative Name sequence.")
    return [decode_san_general_name(value, node)
            for node in der_children(value, sequence)]


def parse_x509_extensions(data, nodes):
    wrappers = [node for node in nodes if node[0] == 0xA3]
    if len(wrappers) > 1:
        raise ValueError("Multiple X.509 extensions containers.")
    if not wrappers:
        return []
    wrapper_children = der_children(data, wrappers[0])
    if len(wrapper_children) != 1 or wrapper_children[0][0] != 0x30:
        raise ValueError("Invalid X.509 extensions container.")
    extensions = []
    for extension_node in der_children(data, wrapper_children[0]):
        parts = der_children(data, extension_node)
        if extension_node[0] != 0x30 or len(parts) not in (2, 3):
            raise ValueError("Invalid X.509 extension record.")
        oid = der_oid(data, parts[0])
        index = 1
        critical = False
        if parts[index][0] == 0x01:
            if parts[index][2] - parts[index][1] != 1:
                raise ValueError("Invalid X.509 extension critical flag.")
            critical = data[parts[index][1]] != 0
            index += 1
        if index != len(parts) - 1 or parts[index][0] != 0x04:
            raise ValueError("Invalid X.509 extension value.")
        value = data[parts[index][1]:parts[index][2]]
        record = {
            "oid": oid,
            "name": X509_EXTENSION_NAMES.get(oid, "Unknown extension"),
            "critical": critical,
            "value_length": len(value),
            "decoded": False,
        }
        try:
            if oid == "2.5.29.19":
                record["value"] = decode_basic_constraints(value)
                record["decoded"] = True
            elif oid == "2.5.29.15":
                record["value"] = decode_key_usage(value)
                record["decoded"] = True
            elif oid == "2.5.29.37":
                record["value"] = decode_extended_key_usage(value)
                record["decoded"] = True
            elif oid == "2.5.29.17":
                record["value"] = decode_subject_alt_name(value)
                record["decoded"] = True
            else:
                record["decode_status"] = "not decoded by this inspector"
        except (ValueError, UnicodeError, ipaddress.AddressValueError, IndexError) as error:
            record["decode_status"] = "decode error: %s" % error
        extensions.append(record)
    return extensions


def extension_field(extensions, oid, key, declared_value):
    records = [extension for extension in extensions if extension["oid"] == oid]
    if not records:
        return {"status": "not_declared", "display": "未声明"}
    record = records[0]
    if not record.get("decoded"):
        return {
            "status": "decode_error",
            "display": "未能可靠解码",
            "error": record.get("decode_status", "not decoded"),
        }
    value = record["value"]
    return {
        "status": "declared",
        declared_value: (
            value.get(key) if key is not None and isinstance(value, dict) else value
        ),
    }


def public_key_info(data, algorithm_node, key_node):
    algorithm = algorithm_identifier_info(
        data, algorithm_node, PUBLIC_KEY_ALGORITHM_NAMES
    )
    parameters = der_children(data, algorithm_node)
    curve_oid = None
    if len(parameters) > 1 and parameters[1][0] == 0x06:
        curve_oid = der_oid(data, parameters[1])
        curve = EC_CURVE_BITS.get(curve_oid)
        if curve:
            algorithm["curve_oid"] = curve_oid
            algorithm["curve"] = curve[0]

    key_size_bits = None
    try:
        _, key_bytes = decode_bit_string(data, key_node)
        if algorithm["oid"] == "1.2.840.113549.1.1.1":
            rsa = der_tlv(key_bytes, 0)
            if rsa[0] != 0x30 or rsa[3] != len(key_bytes):
                raise ValueError("Invalid RSA public-key sequence.")
            rsa_parts = der_children(key_bytes, rsa)
            if len(rsa_parts) != 2:
                raise ValueError("Invalid RSA public-key fields.")
            key_size_bits = der_integer(key_bytes, rsa_parts[0]).bit_length()
        elif algorithm["oid"] == "1.2.840.10040.4.1":
            dsa_value = der_tlv(key_bytes, 0)
            if dsa_value[3] != len(key_bytes):
                raise ValueError("Invalid DSA public-key integer.")
            key_size_bits = der_integer(key_bytes, dsa_value).bit_length()
        elif curve_oid in EC_CURVE_BITS:
            key_size_bits = EC_CURVE_BITS[curve_oid][1]
        elif algorithm["oid"] == "1.3.101.112":
            key_size_bits = len(key_bytes) * 8
        elif algorithm["oid"] == "1.3.101.113":
            key_size_bits = len(key_bytes) * 8
    except (ValueError, IndexError):
        pass
    algorithm["key_size_bits"] = key_size_bits
    return algorithm
