# MiWiFi RN04 固件 BIN 结构

目标文件：`miwifi_rn04_all_53307_1.0.99.bin`  
大小：59,403,628 字节（`0x38A6D6C`）

以下所有范围均为起始位置包含、结束位置不包含。每条 48 字节记录都是容器条目，而不是负载。解析记录可见 `0xFFFF` 位于 `+0x0C`，数值 `3`、`3`、`1` 和 `2` 则位于 `+0x0E`；后者的行为类似 blob 类型/选择器。

## Xiaomi 头部与 CRC32

固件以 Xiaomi `HDR1` 头部开始。本镜像中观察到的字段值及偏移如下：

| 偏移 | 字段 | 值 |
|---|---|---|
| `0x00` | magic | `HDR1` |
| `0x04` | `signature_offset` | `0x038A6C5C`（最后一条 272 字节记录的起始位置） |
| `0x08` | 已存储的 CRC32，小端序 | `0x6E8F43F1` |
| `0x0C` | `romType`（`uint16_t`） | `0` |
| `0x0E` | `model`（`int16_t`） | `0x0062` |
| `0x10` | `fileOffs[8]` | `0x90`、`0x2C0`、`0x86BFC`、`0x1C66C2C`，随后是四个零值条目 |

[mkxqimage_rev](https://github.com/NyaMisty/mkxqimage_rev/blob/master/mkxqimage.c) 中逆向得到的 `MiRomHdr` 定义与开头 `0x30` 字节相符：`magic`、`rsaLen`、`crc32sum`、`romType`、`model` 和 `fileOffs[8]`。前四个文件偏移已填充，其余四个为零。偏移范围 `0x30–0x8F` 内的字节均为零；该范围位于第一个 blob 的偏移 `0x90` 之前，不属于该来源结构体。

给定的计算结果与已存储 CRC 完全一致。计算从文件偏移 `0x0C` 开始，处理直到 EOF 的 `file_size - 12` 字节，因此排除开头 12 字节（magic、`signature_offset` 和 CRC 字段本身），并包含末尾签名头及 256 字节内容。匹配的 CRC 变体是反射式 CRC-32/JAMCRC：初始状态 `0xFFFFFFFF`、反射多项式 `0xEDB88320`，且不执行最终异或。对于每个字节，将其异或到状态的低位端，然后重复八次：右移一位；如果移出的位为 1，则异或 `0xEDB88320`。结果为 `0x6E8F43F1`；对相同字节使用常规 zlib CRC-32 得到的结果是它的按位补数 `0x9170BC0E`。

这确认了此镜像的头部 CRC 计算公式。CRC32 可检测意外损坏，但不能对固件进行身份验证，也不能证明独立的 256 字节尾部内容有效。

## 结构示意（观察到的布局）

以下 C 风格布局示意与源字段及观察到的偏移相符。反编译源代码中的 `MiRomHdr` 使用 4 字节对齐；其余字段也按各自自然的 4 字节对齐。磁盘上的整数均为小端序。本样本的八个 `fileOffs` 条目中只有四个已填充。这些说明并非厂商规范。

```c
#include <stdint.h>
typedef struct __attribute__((aligned(4))) {
    uint32_t magic;             /* LE 0x31524448；字节为 HDR1 */
    uint32_t rsaLen;            /* 0x038A6C5C */
    uint32_t crc32sum;          /* 0x6E8F43F1 */
    uint16_t romType;           /* 0 */
    int16_t  model;             /* 0x0062 */
    uint32_t fileOffs[8];       /* 四个偏移，随后四个零值 */
} MiRomHdr;                      /* 0x30 字节 */

typedef struct {
    uint16_t magic;             /* 0xBABE；字节为 BE BA */
    uint16_t rsvd0;             /* 0 */
    uint32_t flashaddr;         /* 四条记录中均为 0xFFFFFFFF */
    uint32_t filesize;          /* 负载字节数 */
    uint16_t mtdid;             /* 四条记录中均为 0xFFFF */
    uint16_t unk5;              /* 观察到的值：3、3、1、2 */
    char     name[32];          /* NUL 填充 */
} MiRomFile;                     /* 0x30 字节 */

typedef struct {
    uint32_t size;              /* 0x100 */
    uint32_t padding[3];        /* 本镜像中均为零 */
    uint8_t  content[0x100];    /* 256 字节 */
} XiaomiSignatureHeader;         /* 0x110 字节 */

```

## 外层容器

每个观察到的条目长 `0x30` 字节，与 `MiRomFile` 相符：前四个字节为 `magic=0xBABE` 和 `rsvd0=0`；`flashaddr` 位于 `+0x04`，其值为 `0xFFFFFFFF`；`filesize` 位于 `+0x08`；`mtdid` 位于 `+0x0C`，其值为 `0xFFFF`；`unk5` 位于 `+0x0E`，观察值依次为 `3`、`3`、`1`、`2`；以 NUL 填充的名称从 `+0x10` 开始。此前提出的结构将 `+0x0C` 与 `+0x0E` 处的两个 16 位字段在语义上颠倒了；源代码本身将变化的字段命名为 `unk5`，因此把它称为类型仍属于一种解释。

| 记录偏移 | 名称 | `mtdid`（`+0x0C`） | `unk5`（`+0x0E`） | 负载长度 | 负载范围 | 说明 |
|---|---|---:|---:|---:|---|---|
| `0x90` | `xiaoqiang_version` | `0xFFFF` | `3` | `0x1FF`（511 B） | `0xC0–0x2BF` | 下一个位于 `0x2C0` 的记录之前还剩一个字节。 |
| `0x2C0` | `uboot.bin` | `0xFFFF` | `3` | `0x8690C`（551,180 B） | `0x2F0–0x86BFC` | 负载起始位置 `0x2F0` 处有 ELF 签名。 |
| `0x86BFC` | `root.ubi` | `0xFFFF` | `1` | `0x1BE0000`（29,229,056 B） | `0x86C2C–0x1C66C2C` | 第一个 UBI 镜像；大小等于 223 × `0x20000` 个 PEB。 |
| `0x1C66C2C` | `root.ubi` | `0xFFFF` | `2` | `0x1C40000`（29,622,272 B） | `0x1C66C5C–0x38A6C5C` | 第二个 UBI 镜像；大小等于 113 × `0x40000` 个 PEB。 |

位于 `0x1C66C2C–0x1C66C5C` 的 48 字节是第二个 `root.ubi` 条目，并非空隙。第一个 UBI 位于 `0x86BFC`，其前面也有一个匹配的条目。

## `xiaoqiang_version` 负载

该 blob 负载在 BIN 中占据 `[0xC0, 0x2BF)`（511 字节）。它是 ASCII UCI 配置文本，没有 NUL 填充。逐字节精确提取的内容保存在本报告旁的 `xiaoqiang_version.txt` 中。

## UBI 1 — 负载位于 `0x86C2C`

- 几何参数：PEB `0x20000`（131,072 B），VID 偏移 `0x800`，数据偏移 `0x1000`，LEB `0x1F000`（126,976 B）。
- 总计 223 个 PEB：2 个布局 PEB、28 个 `kernel` PEB、193 个动态 `ubi_rootfs` PEB。
- `ubi_rootfs` 的物理数据从 `0x447C2C` 开始。
- 提取卷大小：`kernel` 3,553,774 B；`ubi_rootfs` 24,506,368 B。
- `ubi_rootfs` 为 SquashFS v4/XZ：`bytes_used=24,319,232`，5,816 个 inode，块大小为 256 KiB。

## UBI 2 — 负载位于 `0x1C66C5C`

- 几何参数：PEB `0x40000`（262,144 B），VID 偏移 `0x1000`，数据偏移 `0x2000`，LEB `0x3E000`（253,952 B）。
- 总计 113 个 PEB：2 个布局 PEB、14 个 `kernel` PEB、97 个动态 `ubi_rootfs` PEB。
- `ubi_rootfs` 的物理数据从 `0x2068C5C` 开始。
- 提取卷大小：`kernel` 3,553,774 B；`ubi_rootfs` 24,633,344 B。
- `ubi_rootfs` 为 SquashFS v4/XZ：`bytes_used=24,319,232`，5,816 个 inode，块大小为 256 KiB。
- kernel 卷包含一个已验证的 FDT v17 候选数据，大小为 54,993 B。两个提取出的 kernel 卷镜像具有相同的 SHA-256 哈希。

## Kernel 卷内部布局

两个 UBI 镜像都包含相同的提取文件 `kernel.volume.bin`：3,553,774 B（`0x3639EE`），SHA-256 为 `04f92d4a11238bfb55e545741a9da99cc705bd281bb61e7b553065ecbdad3003`。以下所有偏移均以此提取卷为基准，从零开始；范围为起始位置包含、结束位置不包含。

`readelf` 将其解析为 ELF32 小端序 `ET_EXEC` 头部，`EM_386`，入口点为 `0`，程序头表位于 `0x34`，共有三个程序头，且没有节表。程序头如下：

| 头类型 | 文件范围 | 文件大小 | 虚拟/物理地址 | 内存大小 | 标志 / 对齐 |
|---|---|---:|---|---:|---|
| `PT_NULL` | `0x000000–0x000094` | `0x94` | `0` / `0` | `0` | 无 / `0` |
| `PT_NULL` | `0x001000–0x0023B8` | `0x13B8` | `0` / `0` | `0x13B8` | 无 / `0x1000` |
| `PT_LOAD` | `0x003000–0x3609EE` | `0x35D9EE` | `0x44000000` / `0x44000000` | `0x35D9EE` | `RW` / `0x1000` |

对于路由器内核而言，`EM_386` 机器值、零入口点、没有节以及 `PT_LOAD` 标志不含执行权限都很不寻常。此处仅记录 ELF 头中的值；它们不能证明该卷是常规可运行内核，也不能解释其启动语义。最后的 `0x3000` 字节（`0x3609EE–0x3639EE`）位于 `PT_LOAD` 文件范围之外。

### 嵌入数据位置

- **FDT 候选数据：**`0x352DE0–0x3604B1`（`0xD6D1`，54,993 B），位于 `PT_LOAD` 范围内。其头部报告 FDT 版本 17（最后兼容版本为 16）、结构块 `0x38` / `0xC610`、字符串块 `0xC648` / `0x1089`，以及保留区映射偏移 `0x28`。提取出的候选文件名为 `device_tree_candidate.dtb`，保存在每个 UBI 镜像的 `kernel_files` 目录下。
- **证书副本：**同一组三张 DER 证书分别出现在 `0x1208`（1,044 B）、`0x161C`（1,086 B）和 `0x1A5A`（1,035 B），并再次出现在 `0x361BF6`、`0x36200A` 和 `0x362448`。偏移和哈希也记录在 `certificates/manifest.csv` 中。
- 第一组证书位于第二个 `PT_NULL` 文件范围内；第二组位于 `0x3000` 字节的尾部、`PT_LOAD` 范围之外。此处未进一步判定 ELF 范围内其他字节的含义。

## BIN 尾部

第二个 UBI 负载结束于 `0x38A6C5C`。最后的 `0x110`（272）字节位于其 PEB 范围之外：

- 16 字节签名头与提出的布局相符：小端序 `size=0x100`，三个为零的 `uint32_t` 填充字，随后是 256 字节内容。总大小为 `0x110`（272 B）。
- 256 字节内容具有高熵。

### `mkxqimage_rev` 中的签名验证

逆向得到的 [mkxqimage_rev 源码](https://github.com/NyaMisty/mkxqimage_rev/blob/master/mkxqimage.c)指出了预期的验证顺序：`load_image` 跳转到 `rsaLen`（此处为 `0x038A6C5C`），读取 16 字节签名头，然后读取 `size` 字节签名内容。`init_pkey` 通常选择 `/usr/share/xiaoqiang/public.pem`；另一个选项是 `public_ssh.pem`，用于 `romType == 12` 的情况。本镜像的 `romType == 0`，因此选择 `public.pem`。该函数初始化 `EVP_sha1()`，对字节范围 `[0x0C, rsaLen)` 进行哈希，然后调用 `EVP_VerifyFinal`。此代码使用通用 RSA 密钥且没有覆盖填充方式，因此 OpenSSL 使用带 SHA-1 的 RSA PKCS#1 v1.5。由此，该源码中的签名公式是对字节 `[12, signature_offset)` 计算 SHA-1，并将其作为 RSA PKCS#1 v1.5 签名进行验证；16 字节签名头和 256 字节签名内容均不包含在签名消息中。CRC 校验是独立的，覆盖 `[12, EOF)`。

使用从两个 rootfs 归档中提取的 `public.pem`，严格按照上述方法处理此固件时，验证**未通过**。因此，该源码仅记录了此 `mkxqimage_rev` 构建版本采用的算法，并不能证明此 1.0.99 镜像使用了相同密钥或格式。这里没有用三个嵌入式 X.509 证书替代 `public.pem`；此前对这些证书进行的验证尝试也均失败。尾部签名的实际有效性仍未验证。
