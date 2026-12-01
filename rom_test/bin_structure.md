# MiWiFi RN04 firmware BIN structure

Target: `miwifi_rn04_all_53307_1.0.99.bin`  
Size: 59,403,628 bytes (`0x38A6D6C`)

All ranges below are start-inclusive and end-exclusive. The 48-byte records are container entries, not payload. Parsing the records shows `0xFFFF` at `+0x0C` and values `3`, `3`, `1`, and `2` at `+0x0E`; the latter behaves as the blob type/selector.

## Xiaomi header and CRC32

The firmware begins with a Xiaomi `HDR1` header. The field values and offsets observed in this image are:

| Offset | Field | Value |
|---|---|---|
| `0x00` | magic | `HDR1` |
| `0x04` | `signature_offset` | `0x038A6C5C` (start of the final 272-byte record) |
| `0x08` | stored CRC32, little-endian | `0x6E8F43F1` |
| `0x0C` | `romType` (`uint16_t`) | `0` |
| `0x0E` | `model` (`int16_t`) | `0x0062` |
| `0x10` | `fileOffs[8]` | `0x90`, `0x2C0`, `0x86BFC`, `0x1C66C2C`, then four zero entries |

The reverse-engineered `MiRomHdr` definition in [mkxqimage_rev](https://github.com/NyaMisty/mkxqimage_rev/blob/master/mkxqimage.c) matches the first `0x30` bytes: `magic`, `rsaLen`, `crc32sum`, `romType`, `model`, and `fileOffs[8]`. The first four file offsets are populated and the remaining four are zero. Bytes `0x30–0x8F` are zero before the first blob at `0x90`; they are outside that source struct.

The supplied calculation matches the stored CRC exactly. It starts at file offset `0x0C` and processes `file_size - 12` bytes through EOF, so it excludes the first 12 bytes (magic, `signature_offset`, and the CRC field itself) and includes the final signature header and 256-byte content. The matching CRC variant is reflected CRC-32/JAMCRC: initial state `0xFFFFFFFF`, reflected polynomial `0xEDB88320`, and no final XOR. Per byte, XOR it into the low end of the state, then repeat eight times: shift right one bit and XOR `0xEDB88320` when the shifted-out bit was 1. This yields `0x6E8F43F1`; the conventional zlib CRC-32 result over the same bytes is its complement, `0x9170BC0E`.

This confirms the header CRC formula for this image. CRC32 detects accidental corruption but does not authenticate the firmware or establish the validity of the separate 256-byte trailer content.

## Structure sketches (observed layout)

The following C-style layout sketches match the source fields and observed offsets. `MiRomHdr` uses 4-byte alignment in the decompiled source; the remaining fields also have their natural 4-byte alignment. Integer fields on disk are little-endian. Only four of the eight `fileOffs` entries are populated in this sample. These notes are not a vendor specification.

```c
#include <stdint.h>
typedef struct __attribute__((aligned(4))) {
    uint32_t magic;             /* LE 0x31524448; bytes HDR1 */
    uint32_t rsaLen;            /* 0x038A6C5C */
    uint32_t crc32sum;          /* 0x6E8F43F1 */
    uint16_t romType;           /* 0 */
    int16_t  model;             /* 0x0062 */
    uint32_t fileOffs[8];       /* four offsets, then four zeros */
} MiRomHdr;                      /* 0x30 bytes */

typedef struct {
    uint16_t magic;             /* 0xBABE; bytes BE BA */
    uint16_t rsvd0;             /* 0 */
    uint32_t flashaddr;         /* 0xFFFFFFFF in all four records */
    uint32_t filesize;          /* payload byte count */
    uint16_t mtdid;             /* 0xFFFF in all four records */
    uint16_t unk5;              /* observed values: 3, 3, 1, 2 */
    char     name[32];          /* NUL-padded */
} MiRomFile;                     /* 0x30 bytes */

typedef struct {
    uint32_t size;              /* 0x100 */
    uint32_t padding[3];        /* all zero in this image */
    uint8_t  content[0x100];    /* 256 bytes */
} XiaomiSignatureHeader;         /* 0x110 bytes */

```

## Outer container

Each observed entry is `0x30` bytes and matches `MiRomFile`: the first four bytes are `magic=0xBABE` and `rsvd0=0`; `flashaddr` at `+0x04` is `0xFFFFFFFF`; `filesize` is at `+0x08`; `mtdid` at `+0x0C` is `0xFFFF`; `unk5` at `+0x0E` varies as `3`, `3`, `1`, `2`; and the NUL-padded name begins at `+0x10`. The proposed structure had the 16-bit fields at `+0x0C` and `+0x0E` semantically reversed; the source itself names the varying field `unk5`, so calling it a type remains an interpretation.

| Record offset | Name | `mtdid` (`+0x0C`) | `unk5` (`+0x0E`) | Payload length | Payload range | Notes |
|---|---|---:|---:|---:|---|---|
| `0x90` | `xiaoqiang_version` | `0xFFFF` | `3` | `0x1FF` (511 B) | `0xC0–0x2BF` | One byte remains before the next record at `0x2C0`. |
| `0x2C0` | `uboot.bin` | `0xFFFF` | `3` | `0x8690C` (551,180 B) | `0x2F0–0x86BFC` | ELF signature at payload start `0x2F0`. |
| `0x86BFC` | `root.ubi` | `0xFFFF` | `1` | `0x1BE0000` (29,229,056 B) | `0x86C2C–0x1C66C2C` | First UBI image; size equals 223 × `0x20000` PEBs. |
| `0x1C66C2C` | `root.ubi` | `0xFFFF` | `2` | `0x1C40000` (29,622,272 B) | `0x1C66C5C–0x38A6C5C` | Second UBI image; size equals 113 × `0x40000` PEBs. |

The 48 bytes at `0x1C66C2C–0x1C66C5C` are the second `root.ubi` entry, not an empty gap. A matching entry precedes the first UBI at `0x86BFC`.

## `xiaoqiang_version` payload

The blob payload occupies `[0xC0, 0x2BF)` in the BIN (511 bytes). It is ASCII UCI configuration text with no NUL padding. An exact byte-for-byte extraction is saved as `xiaoqiang_version.txt` beside this report.

## UBI 1 — payload at `0x86C2C`

- Geometry: PEB `0x20000` (131,072 B), VID offset `0x800`, data offset `0x1000`, LEB `0x1F000` (126,976 B).
- 223 PEBs total: 2 layout PEBs, 28 `kernel` PEBs, 193 dynamic `ubi_rootfs` PEBs.
- Physical `ubi_rootfs` data begins at `0x447C2C`.
- Extracted volume sizes: `kernel` 3,553,774 B; `ubi_rootfs` 24,506,368 B.
- `ubi_rootfs` is SquashFS v4/XZ: `bytes_used=24,319,232`, 5,816 inodes, 256 KiB block size.

## UBI 2 — payload at `0x1C66C5C`

- Geometry: PEB `0x40000` (262,144 B), VID offset `0x1000`, data offset `0x2000`, LEB `0x3E000` (253,952 B).
- 113 PEBs total: 2 layout PEBs, 14 `kernel` PEBs, 97 dynamic `ubi_rootfs` PEBs.
- Physical `ubi_rootfs` data begins at `0x2068C5C`.
- Extracted volume sizes: `kernel` 3,553,774 B; `ubi_rootfs` 24,633,344 B.
- `ubi_rootfs` is SquashFS v4/XZ: `bytes_used=24,319,232`, 5,816 inodes, 256 KiB block size.
- The kernel volume contains a verified FDT v17 candidate of 54,993 B. The two extracted kernel volume images have matching SHA-256 hashes.

## Kernel volume internal layout

Both UBI images contain the same extracted `kernel.volume.bin`: 3,553,774 B (`0x3639EE`), SHA-256 `04f92d4a11238bfb55e545741a9da99cc705bd281bb61e7b553065ecbdad3003`. All offsets below are zero-based and relative to this extracted volume; ranges are start-inclusive and end-exclusive.

`readelf` parses an ELF32 little-endian `ET_EXEC` header with `EM_386`, entry point `0`, program-header table at `0x34`, three program headers, and no section table. The program headers are:

| Header | File range | File size | Virtual/physical address | Memory size | Flags / alignment |
|---|---|---:|---|---:|---|
| `PT_NULL` | `0x000000–0x000094` | `0x94` | `0` / `0` | `0` | none / `0` |
| `PT_NULL` | `0x001000–0x0023B8` | `0x13B8` | `0` / `0` | `0x13B8` | none / `0x1000` |
| `PT_LOAD` | `0x003000–0x3609EE` | `0x35D9EE` | `0x44000000` / `0x44000000` | `0x35D9EE` | `RW` / `0x1000` |

The `EM_386` machine value, zero entry point, absence of sections, and non-executable `PT_LOAD` flags are unusual for a router kernel. These are recorded ELF-header values only; they do not establish that the volume is a conventional runnable kernel or explain its boot semantics. The final `0x3000` bytes (`0x3609EE–0x3639EE`) are outside the `PT_LOAD` file range.

### Embedded data locations

- **FDT candidate:** `0x352DE0–0x3604B1` (`0xD6D1`, 54,993 B), inside the `PT_LOAD` range. Its header reports FDT version 17 (last compatible version 16), structure block `0x38` / `0xC610`, strings block `0xC648` / `0x1089`, and reservation map offset `0x28`. The extracted candidate is saved as `device_tree_candidate.dtb` in each UBI image's `kernel_files` directory.
- **Certificate copies:** the same three DER certificates occur at `0x1208` (1,044 B), `0x161C` (1,086 B), and `0x1A5A` (1,035 B), and again at `0x361BF6`, `0x36200A`, and `0x362448` respectively. The offsets and hashes are also recorded in `certificates/manifest.csv`.
- The first certificate set lies within the second `PT_NULL` file range; the second set lies in the `0x3000`-byte tail outside `PT_LOAD`. Other bytes in the ELF ranges are not assigned further meanings here.

## BIN trailer

The second UBI payload ends at `0x38A6C5C`. The final `0x110` (272) bytes are outside its PEB range:

- The 16-byte signature header matches the proposed layout: little-endian `size=0x100`, three zero `uint32_t` padding words, then 256 bytes of content. Its total size is `0x110` (272 B).
- The 256-byte content is high-entropy.

### Signature verification in `mkxqimage_rev`

The reverse-engineered [mkxqimage_rev source](https://github.com/NyaMisty/mkxqimage_rev/blob/master/mkxqimage.c) identifies the intended verification sequence: `load_image` seeks to `rsaLen` (`0x038A6C5C` here), reads the 16-byte signature header, then reads `size` bytes of signature content. `init_pkey` selects `/usr/share/xiaoqiang/public.pem` normally, or `public_ssh.pem` when `romType == 12`; this image has `romType == 0`, so it selects `public.pem`. It initializes `EVP_sha1()`, hashes the byte range `[0x0C, rsaLen)`, and calls `EVP_VerifyFinal`. With the generic RSA key and no padding override in this code, OpenSSL uses RSA PKCS#1 v1.5 with SHA-1. Thus this source's signature formula is SHA-1 over bytes `[12, signature_offset)`, verified as an RSA PKCS#1 v1.5 signature; the 16-byte signature header and 256-byte signature content are excluded from the signed message. The CRC check is separate and covers `[12, EOF)`.

Applying that exact method to this firmware with `public.pem` extracted from both rootfs archives did **not** verify. The code therefore documents an algorithm used by that `mkxqimage_rev` build, but does not prove that this 1.0.99 image was signed with the same key or format. The three embedded X.509 certificates are not substituted for `public.pem`; their earlier verification attempts also failed. The trailer's actual signature remains unverified.

## Extracted artifacts

The exact UBI images, split volumes, kernel files, rootfs archives, and extraction logs are under `ubi_images` in `01_ubi1_0x86C2C` and `02_ubi2_0x1C66C5C`. The rootfs archives preserve the extracted filesystem tree; `/dev/console` could not be created without elevated privileges. The expanded kernel payload was not exported because the scan found possible key-like data in it; its contents were not inspected.
