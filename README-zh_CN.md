# kdfuncs

密钥派生工具集。提供 **`kdp`**：用主密钥经 PBKDF2 / Argon2id、HKDF-Expand
与字符集（默认 **base85**，或 BIP-39 词）生成站点密码。

## 概念

- **PASSPHRASE** — 解锁保险库（`login` / `passphrase`）。
- **Profile** — 命名配置：charset、strategy、type、length、年/月盐标记，以及加密主密钥 **PASSWORD**。
- **SALT** — `generate` 的站点标签；实际盐可能附加 `@YYYY` / `@MM` / `@YYYYMM` 与 `@seq`。

无参数运行 `kdp` 进入交互 shell（`kdp>`），支持 Tab 补全。

## 快速开始

```bash
kdp login alice
kdp passphrase
kdp add personal               # 默认：base85、-Ap、pbkdf2、length 20
kdp use personal
kdp generate example.com
```

保险库：`~/.config/kdp/<USER>/`。  
会话：`$XDG_RUNTIME_DIR/kdp/session`。

## 实际盐（effective salt）

| 配置档标志 | 首次 | 策略重试（`seq=2`） |
|------------|------|---------------------|
| （无） | `example.com` | `example.com@2` |
| `-y` | `example.com@2026` | `example.com@2026@2` |
| `-m`（不带年） | `example.com@02` | `example.com@02@2` |
| `-y -m` | `example.com@202603` | `example.com@202603@2` |

### `generate` 输出与 lookback

```bash
kdp generate -c example.com              # 打印到 stdout（默认 -b 复制到剪贴板）
kdp generate -b example.com              # 复制到剪贴板
kdp generate -s example.com              # 复制到主键选择区
kdp generate -c -b example.com           # 同时打印并复制

# 配置档带 -y；当前年 2026，N=3：
kdp generate -c -n 3 example.com
# 2026  <password>
# 2025  <password>
# 2024  <password>

# 仅 -m（12 个月循环，盐不含年）；当前月 02，N=3：
kdp generate -c -n 3 example.com
# 02  <password>
# 01  <password>
# 12  <password>

# -y -m；当前 2026-02，N=3：
kdp generate -c -n 3 example.com
# 2026-02  <password>
# 2026-01  <password>
# 2025-12  <password>
```

（lookback 短选项为 `-n/--lookback`；`-b` 留给 `--copy`。）

## 示例场景

### 首次建库

```bash
kdp login alice
kdp passphrase
kdp add personal
kdp ls
# * personal  charset=base85  strategy=Ap  type=pbkdf2  length=20 date=-
```

### 日常生成

```bash
kdp login alice
kdp use personal
kdp generate github.com
kdp logout
```

### 按年 / 按月轮换盐

```bash
kdp add -y yearly masterpass          # 盐带 @YYYY
kdp add -m monthly masterpass         # 盐带 @MM（12 个月循环）
kdp use monthly
kdp generate banking.example          # 例如 banking.example@03
```

### BIP-39 词（关闭策略）

```bash
kdp add -c bip39 -0 -l 6 mnemonic
kdp use mnemonic
kdp generate wallet.backup
```

### 其它字符集

```bash
kdp add -c owasp95 -Ap -l 24 banking
kdp add -c base58 -A only58           # 不要 -p：base58 无标点
```

### 交互 shell

```bash
$ kdp
kdp> login alice
kdp> ls
kdp> generate example.com
kdp> exit
```

## 算法原理

1. 用会话 PASSPHRASE 解密当前 profile 的 PASSWORD。
2. 构造实际盐：`SALT[@YYYY|@MM|@YYYYMM][@seq]`。
3. **DK**（9 字节）：PBKDF2-HMAC-SHA256（100000）或 Argon2id（t=3, m=65536, p=4）。
4. **HKDF-Expand-SHA256**（`info=kdp-password-v1`）得到 OKM。
5. 按 charset 编码；策略失败则增大 `seq` 重试。

## 命令

| 命令 | 作用 |
|------|------|
| *(无参数)* | 交互 shell |
| `login` / `logout` / `passphrase` | 会话 / 解锁 |
| `add [OPTIONS] PROFILE [PASSWORD]` | 创建/更新配置档 |
| `remove` / `ls` / `use` | 配置档管理 |
| `generate SALT` | 派生站点密码 |
| `decode MNEMONIC...` | 规范化 BIP-39 |

**`add` 选项：** `-c/--charset`、`-t/--type`、`-l/--length`、`-y/--year`、`-m/--month`，  
以及策略标志 `-0/-A/-a/-u/-n/-p`（默认 **-Ap**）。已无单独的 `-s/--strategy`。

默认配置档：charset **base85**，strategy **Ap**，type **pbkdf2**，length **20**。

## 构建

```bash
sudo apt install meson ninja-build gcc pkg-config asciidoctor \
    libbas-c-dev libssl-dev libargon2-dev libreadline-dev
meson setup /build && ninja -C /build && meson test -C /build
```

## 许可证

Copyright (C) 2026 Lenik <kdfuncs@bodz.net> — **AGPL-3.0-or-later**。
