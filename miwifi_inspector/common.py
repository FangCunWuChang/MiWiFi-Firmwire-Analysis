"""Format constants shared by the inspector modules."""

MIROM_HEADER_SIZE = 0x30

BLOB_HEADER_SIZE = 0x30

UBI_EC_MAGIC = b"UBI#"

UBI_VID_MAGIC = b"UBI!"

UBI_LAYOUT_VOLUME_ID = 0x7FFFEFFF

UBI_PEB_CANDIDATES = (0x10000, 0x20000, 0x40000, 0x80000, 0x100000)

MAX_TEXT_OUTPUT = 4096

MAX_CERTIFICATE_SIZE = 1024 * 1024

PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"

PEM_END = b"-----END CERTIFICATE-----"

NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.42": "GN",
    "2.5.4.43": "initials",
    "2.5.4.46": "dnQualifier",
}

X509_EXTENSION_NAMES = {
    "2.5.29.14": "Subject Key Identifier",
    "2.5.29.15": "Key Usage",
    "2.5.29.17": "Subject Alternative Name",
    "2.5.29.18": "Issuer Alternative Name",
    "2.5.29.19": "Basic Constraints",
    "2.5.29.30": "Name Constraints",
    "2.5.29.31": "CRL Distribution Points",
    "2.5.29.32": "Certificate Policies",
    "2.5.29.35": "Authority Key Identifier",
    "2.5.29.37": "Extended Key Usage",
    "2.5.29.29": "Certificate Issuer",
    "1.3.6.1.5.5.7.1.1": "Authority Information Access",
}

EXTENDED_KEY_USAGE_NAMES = {
    "1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication",
    "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing",
    "1.3.6.1.5.5.7.3.4": "E-mail Protection",
    "1.3.6.1.5.5.7.3.8": "Time Stamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    "2.5.29.37.0": "Any Extended Key Usage",
}

KEY_USAGE_NAMES = (
    "Digital Signature",
    "Content Commitment",
    "Key Encipherment",
    "Data Encipherment",
    "Key Agreement",
    "Certificate Signing",
    "CRL Signing",
    "Encipher Only",
    "Decipher Only",
)

SIGNATURE_ALGORITHM_NAMES = {
    "1.2.840.113549.1.1.5": "SHA-1 with RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA-256 with RSA",
    "1.2.840.113549.1.1.12": "SHA-384 with RSA",
    "1.2.840.113549.1.1.13": "SHA-512 with RSA",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

PUBLIC_KEY_ALGORITHM_NAMES = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

EC_CURVE_BITS = {
    "1.2.840.10045.3.1.7": ("secp256r1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}

ELF_TYPE_NAMES = {
    0: "ET_NONE",
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

ELF_MACHINE_NAMES = {
    3: "Intel 80386",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}

ELF_PROGRAM_TYPE_NAMES = {
    0: "PT_NULL",
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
}

ELF_SECTION_TYPE_NAMES = {
    0: "SHT_NULL",
    1: "SHT_PROGBITS",
    2: "SHT_SYMTAB",
    3: "SHT_STRTAB",
    4: "SHT_RELA",
    5: "SHT_HASH",
    6: "SHT_DYNAMIC",
    7: "SHT_NOTE",
    8: "SHT_NOBITS",
    9: "SHT_REL",
    11: "SHT_DYNSYM",
    14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY",
    16: "SHT_PREINIT_ARRAY",
    17: "SHT_GROUP",
    18: "SHT_SYMTAB_SHNDX",
}

__all__ = ['MIROM_HEADER_SIZE', 'BLOB_HEADER_SIZE', 'UBI_EC_MAGIC', 'UBI_VID_MAGIC', 'UBI_LAYOUT_VOLUME_ID', 'UBI_PEB_CANDIDATES', 'MAX_TEXT_OUTPUT', 'MAX_CERTIFICATE_SIZE', 'PEM_BEGIN', 'PEM_END', 'NAME_OIDS', 'X509_EXTENSION_NAMES', 'EXTENDED_KEY_USAGE_NAMES', 'KEY_USAGE_NAMES', 'SIGNATURE_ALGORITHM_NAMES', 'PUBLIC_KEY_ALGORITHM_NAMES', 'EC_CURVE_BITS', 'ELF_TYPE_NAMES', 'ELF_MACHINE_NAMES', 'ELF_PROGRAM_TYPE_NAMES', 'ELF_SECTION_TYPE_NAMES']
