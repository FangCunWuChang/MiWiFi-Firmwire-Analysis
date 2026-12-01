# MiWiFi 固件 BIN 分析器

[English](README.md) | 简体中文

这是一个仅使用 Python 3 标准库的 Xiaomi MiWiFi 固件分析工具。默认只读输入 BIN，不修改固件、不执行固件或 ELF，也不会写出分析文件。

## 运行

从脚本所在目录运行：

```text
python inspect_miwifi_bin.py "path\to\firmware.bin"
python inspect_miwifi_bin.py "path\to\firmware.bin" --json
python inspect_miwifi_bin.py "path\to\firmware.bin" --no-color
python inspect_miwifi_bin.py "path\to\firmware.bin" --export "output_directory"
python inspect_miwifi_bin.py "path\to\firmware.bin" --extract "output_directory"
```

入口脚本会导入相邻的 `miwifi_inspector` 包，因此也可以从其他工作目录通过脚本绝对路径启动。无需安装第三方依赖。

- 不带 `--export` 或 `--extract` 时只读取 BIN，不创建输出文件。
- `--export DIR` 会将分析结果与相关原始数据导出到一个新的目录；目录已存在时不会静默覆盖。
- `--extract DIR` 是仅导出各 blob 负载的兼容选项，不能与 `--export` 同时使用。
- `--include-full-blobs` 可与 `--export` 一起使用，额外保存包含 0x30 字节头部的完整 blob 副本。

## 分析内容

- **BIN 结构与校验**：解析 MiRomHdr、blob 头与负载范围、文件偏移及签名头/签名内容范围；计算 CRC32/JAMCRC。仅输出签名元数据和原始签名数据，不验证签名。
- **格式识别**：按可验证的签名或结构识别 SquashFS、ELF 及常见压缩格式；无法可靠识别的数据标记为 raw/unknown，并说明检测依据。
- **ELF 报告**：对符合 ELF 格式的数据报告 class、字节序、类型、机器架构、入口地址以及程序/节表范围和数量；表项范围通过边界校验后才报告 segment/section 摘要。损坏或截断的 ELF 会明确标记，不会被加载或执行。
- **X.509 证书**：报告 subject、issuer、有效期、序列号、SHA-256，以及证书实际声明的 Basic Constraints、Key Usage、Extended Key Usage、SAN、关键扩展、签名/公钥算法和密钥信息。未声明的扩展标为“未声明”；不根据名称或文件位置推断用途。证书声明用途不代表证书链可信，也不表示已完成验签。
- **UBI**：汇总 EC/VID 头、PEB/LEB 几何、卷表及可观察到的卷信息；区分 UBI 卷表中的 dynamic/static 类型与卷内容格式。卷内容格式仅在对应结构验证通过时标注。

## UBI 卷重组说明

导出时每个 UBI 镜像保留为 `image.ubi`，并按逻辑 LEB 顺序为每卷生成一个重组文件及映射/卷表元数据，而不是为每个 PEB/LEB 分别生成数据文件。

- static 卷按 VID 头中的 `data_size` 处理；dynamic 卷按每个有效 LEB 的可用数据区顺序拼接。dynamic 卷的 `data_size` 不是实际文件系统使用量。
- 动态卷的逻辑范围依据观察到的最高有效 LEB 推定；仅凭 `reserved_pebs` 无法推断尾部未出现的 LEB。
- 缺失 LEB 会以 `0xFF` 填补并在元数据、manifest 和日志中标记为不完整。重复 LEB 会记录；选择 VID `sequence_number` 较高的副本，相同序号但内容冲突时标记为不完整。
- `reserved_pebs` 表示预留容量，不代表卷文件长度或文件系统实际已用空间。SquashFS 仅在 superblock 字段校验通过后输出为 `.squashfs`，并按有效的 `bytes_used` 裁剪；其他格式使用有依据的扩展名，未知内容保存为 `.bin`。

## 导出内容

`--export` 生成易读报告、JSON 元数据和文件清单，并保存处理日志。导出包通常包括：

- `report.txt`、`metadata.json`：人类可读摘要及机器可读解析结果。
- `manifest.json`：导出文件的来源、范围/推导依据、格式、大小和 SHA-256。
- `logs/steps.jsonl`：阶段、输入范围、输出路径、字节数、哈希以及跳过/失败原因。
- 每个 blob 的原始头和负载；可选完整 blob 副本。
- 证书 DER/PEM 与证书元数据；签名头和签名内容的原始副本及元数据。
- UBI 原始镜像、卷表/LEB 映射及每个卷的逻辑重组文件。
- 可识别的文本段（例如 `xiaoqiang_version`）。
- `README.md` 和本文件 `README.zh-CN.md`。

卷重组的洞填充、重复映射、格式识别及完整性限制会记录在相关元数据、manifest 或日志中。SHA-256 用于标识导出字节，不代表签名验证或可信性判断。

## 报告颜色

交互终端的人类可读报告会按章节、状态和数据类型使用颜色；UBI 卷摘要比镜像级摘要更醒目，说明性 Note 和重复的 ELF 范围校验说明会降低强调。自动模式仅在受支持的交互终端启用颜色；设置 `NO_COLOR` 或使用 `--no-color` 可禁用。重定向输出、JSON 与导出的 `report.txt` 不含 ANSI 颜色控制码。

## 错误与退出状态

解析前会检查 MiRomHdr 最小长度、`HDR1` magic、blob 头/负载及签名范围，并拒绝不安全的结构重叠。结构错误会停止处理、给出具体字段和偏移信息，不打印 traceback；`--json` 错误路径仍输出合法 JSON 对象。结构预检通过前不会创建 `--export` 或 `--extract` 输出目录。

| 退出码 | 含义 |
| --- | --- |
| `0` | 解析成功且没有警告 |
| `1` | 存在 CRC32/JAMCRC 不匹配警告 |
| `2` | BIN 结构错误、输入错误或其他处理错误 |

CRC 不匹配与结构损坏分开处理：CRC 不匹配会明确警告并返回 `1`；不安全的结构错误会终止解析并返回 `2`。
