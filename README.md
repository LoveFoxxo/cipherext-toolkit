# CipherExt Toolkit

三个可独立审计、自动化测试和命令行调用的文件工具：

- **`cxvault`**：流式认证加解密。
- **`cxpack`**：确定性压缩与有界安全解压。
- **`cxsign`**：Ed25519 签名、验签、文件摘要与公钥指纹。

它们也已集成进 [CipherExt 的 Tkinter 工作台](https://github.com/LoveFoxxo/veracrypt-cipher-ext)。

> 当前为工程验证版本，不声称与 OpenSSL 具有同等成熟度、审计历史或认证资质。算法来自公开标准和 `cryptography` 库；`CEVT1`、`CEKEY1`、`CEPUBLIC1` 与签名 JSON 是本项目新增的容器／工程格式，仍需独立审计和互操作验证。

## 安装与快速开始

要求 Python 3.11+；自动安装依赖 `cryptography>=43`。

```sh
python -m pip install -e .

cxvault keygen secret.cekey
cxvault encrypt --key-file secret.cekey input.bin input.cevt
cxvault decrypt --key-file secret.cekey input.cevt restored.bin

cxpack pack directory archive.tar.xz
cxpack unpack archive.tar.xz restored

cxsign keygen private.pem public.cepub
cxsign sign artifact.bin artifact.cesig.json private.pem
cxsign verify artifact.bin artifact.cesig.json public.cepub
```

不使用密钥文件时，`cxvault` 在终端无回显读取密码。`cxsign keygen` 要求两次输入相同私钥密码。自动化可通过受保护的标准输入提供密码，密码不作为命令行参数；不要在 shell 历史、CI 日志或进程参数中放真实密码。

所有输出默认禁止覆盖。普通文件经同目录临时文件写入、`fsync` 后发布；失败和取消会清理部分输出。`cxsign verify` 对无效签名返回退出码 `2`，其他操作错误返回 `1`。

## 1. `cxvault`：认证加解密

### 格式与参数

| 项目 | 当前规范 |
| --- | --- |
| 容器 | `CEVT`，版本 `1`，大端固定头 |
| 加密 | AES-256-GCM，每块带 16 字节认证标签 |
| 密码派生 | Argon2id；64 MiB、3 次迭代、4 通道、16 字节随机盐、32 字节密钥 |
| 分块 | 默认 4 MiB；接受 4 KiB–64 MiB；容器记录分块大小和明文总长度 |
| 密钥文件 | `CEKEY1`＋Base64 编码的 32 字节随机密钥 |
| 认证关联数据 | 完整头部、块序号、块长度、final 标记 |

每个分块使用随机 12 字节前缀与块序号派生唯一 nonce。解密拒绝错误凭据、篡改、截断、尾随数据和格式异常；加密检查输入在读取期间是否缩短或增长。空文件也会生成一个经认证的空分块。

```sh
# 密码模式：按终端提示输入
cxvault encrypt input.bin input.cevt
cxvault decrypt input.cevt restored.bin

# 脚本模式：密码仅从 stdin 读取
cxvault encrypt --password-stdin input.bin input.cevt
```

### 公开标准

- [NIST SP 800-38D：Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 9106：Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106.html)

## 2. `cxpack`：压缩与安全解压

- 输入可为普通文件或目录；拒绝符号链接和特殊文件。
- 使用 USTAR，按路径排序；`mtime`、UID、GID、用户名和组名归零，文件／目录权限规范化。
- 外层使用 XZ／LZMA，默认 preset `6`。
- 解压只接受普通文件和目录；拒绝绝对路径、`..`、反斜杠、驱动器冒号、链接、特殊成员和重复成员。
- 默认上限：2 GiB 解压总量、100,000 个成员、200 倍扩展比；可通过 CLI 调低／调整。
- 解压先写入随机临时目录，全部成功后移动到目标；失败时删除临时目录。

```sh
cxpack unpack archive.tar.xz restored \
  --max-bytes 2147483648 --max-members 100000 --max-ratio 200
```

USTAR 固有限制仍适用，包括路径和单文件大小限制；本工具不把它包装成无限格式。

公开格式依据：

- [The Open Group POSIX `pax`／`ustar` 格式说明](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/pax.html)
- [The `.xz` File Format 1.2.1](https://tukaani.org/xz/xz-file-format.txt)

## 3. `cxsign`：签名、验签与指纹

- Ed25519 PureEdDSA；签名对象是由 `schema`、文件 basename、大小和 SHA-256 组成的规范化 UTF-8 JSON 声明。
- 私钥保存为带密码的 PKCS#8 PEM；公钥保存为 `CEPUBLIC1`＋Base64。
- 公钥指纹为 `SHA256:`＋对 32 字节原始公钥计算的 URL-safe Base64 SHA-256（无尾部 `=`）。
- 签名 JSON 含声明、签名、公钥及其指纹和 UTC 时间。
- **验签必须提供外部可信公钥。** 签名文件自带的公钥只用于一致性检查，不能单独建立信任。文件名、大小、内容、签名或可信公钥不匹配都会失败。

公开标准：[RFC 8032：Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)。

## 自动化测试

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
python -m compileall -q src tests experiments
```

13 项测试覆盖密码／密钥文件往返、空文件、跨块、篡改、截断、尾随、取消、禁止覆盖、归档穿越与链接拒绝、确定性压缩、签名验签和错误公钥。该套件已在本机 Python 3.12 和服务器 Python 3.13 实际通过。

## 真实实验与文件操作记录

复现实验（工作目录必须不存在）：

```sh
PYTHONPATH=src python experiments/run_experiments.py \
  --work-dir ./experiment-output --output-dir ./experiment-results
```

本次实际运行记录于 2026-12-01，环境为 Windows 11、Python 3.12.16、cryptography 47.0.0；19 项操作全部符合预期，总运行约 1.212 秒。测试密码为进程内随机值，未写入任何报告。

| 实测案例 | 输入字节 | 输出字节 | 实测结果 |
| --- | ---: | ---: | --- |
| 空文件加密／解密 | 0 | 74 | SHA-256 往返一致 |
| 重复数据加密／解密 | 2,228,224 | 2,228,298 | 往返一致；49.392／47.983 ms |
| 5 MiB＋123 字节随机跨块文件 | 5,243,003 | 5,243,093 | 往返一致；54.827／54.134 ms |
| 8 MiB＋4 字节跨块文件 | 8,388,612 | 8,388,718 | 往返一致；60.129／60.015 ms |
| 随机密钥文件模式 | 5,243,003 | 5,243,093 | 往返一致 |
| 篡改密文 | 5,243,093 | 0 | 预期拒绝，未留下输出 |
| 同目录连续压缩两次 | 1,108,593 | 1,050,064 | 两份 XZ 的 SHA-256 完全相同 |
| 解压逐文件比对 | 1,050,064 | 1,108,593 | 所有源／恢复文件 SHA-256 一致 |
| Ed25519 签名／验签 | 5,243,003 | JSON 签名 | 原件通过；改文件返回 `valid:false` |

这些耗时仅为当次功能实验观察，不是 OpenSSL 对照基准或性能承诺。

原始证据：

- [完整实验结果与环境](experiments/results.json)
- [逐操作文件日志](experiments/file-operations.jsonl)
- [计时 CSV](experiments/timings.csv)
- [证据哈希清单](experiments/manifest.json)
- [可复现实验脚本](experiments/run_experiments.py)
- [Tkinter 集成实测报告](docs/experiments-tkinter-file-operations.json)

## 真实 Tkinter 文件操作截图

以下截图来自主仓库的真实桌面脚本，8 个界面流程通过；不是合成示意图，未显示密码。

| 加解密往返与解密哈希 | 目录解压与归档哈希 |
| --- | --- |
| ![真实加解密操作](docs/screenshots/tkinter-vault-roundtrip.png) | ![真实压缩解压操作](docs/screenshots/tkinter-pack-roundtrip.png) |

| 外部公钥验签通过 | 原生算法自检通过 |
| --- | --- |
| ![真实验签操作](docs/screenshots/tkinter-sign-verified.png) | ![原生算法自检](docs/screenshots/tkinter-native-self-test.png) |

## 论文与研究源码记录

用户提供的五份原始数学文稿、固定 SHA-256 和安全边界见 [研究材料索引](docs/research/README.md)。它们是未证明的研究草稿，不是当前工具的安全依据。本仓库可执行源码位于 `src/cipherext/`，实验脚本位于 `experiments/`，测试位于 `tests/`。

## 已知限制

- 未完成第三方安全审计、形式化验证、模糊测试全覆盖或侧信道评估。
- 密码和密钥的 Python／库内部副本不能承诺在所有运行时中被彻底擦除；界面只清理其可控缓冲区与输入框。
- 不承诺旧版容器、未来格式或其他软件的即插即用兼容。
- Windows 的 VeraCrypt 驱动挂载桥尚未验证；主界面只启用原生算法自检和文件工具。

许可：Apache-2.0。上游 VeraCrypt／TrueCrypt 衍生主仓库另受其 `src/License.txt` 约束。
