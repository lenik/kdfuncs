# kdfuncs

密钥派生工具集。提供 **`kdp`**：用主密钥经 PBKDF2 或 Argon2id、HKDF-Expand
与字符集（默认 **base85**，或 BIP-39 词）派生站点密码。

## 概念

- **PASSPHRASE（保护口令）** — 解锁保险库（`login` 创建或校验；登录后用 `passphrase` 修改）。
- **Profile（配置档）** — 命名配置：字符集、策略、类型、长度、年/月盐标记，以及加密的主密钥 **PASSWORD**。
- **SALT** — 派生用的站点标签；实际盐可能附加 `@YYYY` / `@MM` / `@YYYYMM` 与 `@seq`。

默认界面为 **TUI**（`kdp` / `kdp -t`）。`kdp -g` 打开 wxWidgets GUI，`kdp -i` 进入 readline shell。
`kdp SALT...` 派生后退出（默认剪贴板；`-c` 输出到标准输出）。
可重复的 `-p/--passphrase` 提供解锁候选（允许空口令）。

## 快速开始

```bash
kdp login alice                 # 新用户：设置解锁口令
kdp add personal                # 默认：base85、-Ap、pbkdf2、长度 20
kdp use personal
kdp -c example.com              # 一次派生到 stdout
kdp                             # TUI
kdp -i                          # shell
```

保险库：`~/.config/kdp/<USER>/`。  
会话：`$XDG_RUNTIME_DIR/kdp/session`。  
生成的密码：`$XDG_RUNTIME_DIR/kdp/passwords/<USER>/<PROFILE>/<SALT>`（`logout` 时清除）。

## 实际盐

| 配置档标志 | 首次 | 策略重试（`seq=2`） |
|------------|------|---------------------|
| （无） | `example.com` | `example.com@2` |
| `-y` | `example.com@2026` | `example.com@2026@2` |
| `-m`（不带年） | `example.com@02` | `example.com@02@2` |
| `-y -m` | `example.com@202603` | `example.com@202603@2` |

### 生成输出与 lookback

```bash
kdp -c example.com                       # 顶级：stdout
kdp generate -c example.com
kdp generate -b example.com              # 剪贴板
kdp generate -s example.com              # 主键选择区

# 仅 -m（12 个月循环，盐不含年）；当前月 02，N=3：
kdp generate -c -n 3 example.com
```

## 示例

### 首次设置

```bash
kdp login alice                  # 创建保险库并设置解锁口令
kdp add personal
kdp ls
```

### 日常派生

```bash
kdp login alice
kdp example.com                  # 剪贴板
kdp -c example.com other.org     # stdout，每盐一行
kdp logout
```

### TUI

左栏：用户树（配置档为子节点），末尾为 `*新用户*` / `*new user*`。  
`Enter` 激活用户/配置档（不提示口令），并加载该用户的盐列表到右栏。  
右栏：按用户保存的盐列表（`a`/`Insert` 添加，`d`/`Delete` 删除，`Enter` 复制）。  
左栏 `a`/`Insert` 添加配置档（在 `*new user*` 上则创建用户）。  
`e` 编辑配置档参数。  
`1` 切换显示派生密码；`0`/`2`–`9` 设置 lookback _N_（`0`=10）。  
`--color=auto`（默认）在终端支持时启用 CSI 高亮。  
`Tab` 切换栏；`?` 帮助；`q` 退出。

### 修改解锁口令

```bash
kdp login alice
kdp passphrase                   # 仅用于修改（非首次设置）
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

### 交互式 shell

```bash
$ kdp -i
kdp> login alice
kdp> ls
kdp> generate example.com
kdp> exit
```

## 算法

1. 用会话 PASSPHRASE 的包装密钥解密当前配置档 PASSWORD。
2. 构造实际盐：`SALT[@YYYY|@MM|@YYYYMM][@seq]`。
3. **DK**（9 字节）：PBKDF2-HMAC-SHA256（100000）或 Argon2id（t=3, m=65536, p=4）。
4. **HKDF-Expand-SHA256**（`info=kdp-password-v1`）→ 供 `length` 个符号的 OKM。
5. 按配置档字符集编码；策略失败则递增 `seq` 重试。

## 命令

| 命令 | 作用 |
|------|------|
| （无参数） | TUI（`-i` 进入 shell） |
| `kdp SALT...` | 派生并退出 |
| `login` / `logout` / `passphrase` | 会话 / 保险库解锁 |
| `add [OPTIONS] PROFILE [PASSWORD]` | 创建/更新配置档 |
| `remove` / `ls` / `use` | 配置档管理 |
| `generate SALT` | 派生站点密码 |
| `decode MNEMONIC...` | 规范化 BIP-39 |

**全局选项：** `-c/--console`、`-i/--interactive`、`-t/--tui`。

**`add` 选项：** `-c/--charset`、`-t/--type`、`-l/--length`、`-y/--year`、`-m/--month`，  
策略标志 `-0/-A/-a/-u/-n/-p`（默认 **-Ap**）。

默认配置档：字符集 **base85**，策略 **Ap**，类型 **pbkdf2**，长度 **20**。

## 构建

```bash
sudo apt install meson ninja-build gcc pkg-config asciidoctor \
    libbas-c-dev libssl-dev libargon2-dev libreadline-dev libncurses-dev
meson setup /build && ninja -C /build && meson test -C /build
```

## 许可证

Copyright (C) 2026 Lenik <kdfuncs@bodz.net> — **AGPL-3.0-or-later**。
