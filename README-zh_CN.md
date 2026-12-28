# kdfuncs

密钥派生工具集。提供 **`kdp`**：用主密钥经 PBKDF2 或 Argon2id、HKDF-Expand
与字符集（默认 **base85**，或 BIP-39 词）派生站点密码。

![kdp 图形界面](docs/images/gui-zh_CN.png)

## 概念

- **PASSPHRASE（保护口令）** — 解锁保险库（`login` 创建或校验；登录后用 `passphrase` 修改）。
- **Profile（配置档）** — 命名配置：字符集、策略、类型、长度、年/月盐标记，以及加密的主密钥 **PASSWORD**。
- **SALT** — 派生用的站点标签；实际盐可能附加 `@YYYY` / `@MM` / `@YYYYMM`。

默认界面为 **TUI**（`kdp` / `kdp -t`）。`kdp -g` 打开 wxWidgets GUI，`kdp -i` 进入 readline shell。
`kdp SALT...` 派生后退出（默认剪贴板；`-c` 输出到标准输出）。
可重复的 `-P/--passphrase` 提供解锁候选（允许空口令）。
`-P/--passphrase` 与 `-Q/--master-password` 分别是解锁口令和配置档主密码的通用选项。
`--passphrase-fd FD` 和 `--master-password-fd FD` 从文件描述符读取一行，避免秘密出现在进程列表中。

新用户会自动创建一个 `default` 配置档，其主密码就是该用户的解锁口令。
之后修改解锁口令不会改变这个主密码。可用 `kdp add -Q PASSWORD default` 另设主密码。
用户和配置档都可以附带可选的提示文本（`-r/--hint`），以明文保存，并在解锁或列出时显示。
TUI、GUI 和 shell 会记住每个已解锁用户的口令，直到注销或退出。
会话默认 8 小时后过期，可用 `kdp login -w DURATION` 或 `KDP_TIMEOUT` 修改，`0` 表示不过期。过期的会话由后台进程清除。
交互式输入新口令或新主密码时需要输入两次确认。

## 快速开始

```bash
kdp login alice                 # 新用户：设置解锁口令并创建 "default"
kdp add -Q masterpass default   # 设置主密码（base85、-Ap、pbkdf2、12）
kdp -c example.com              # 一次派生到 stdout
kdp generate -c example.com     # 使用子命令，效果相同
kdp                             # TUI
kdp -i                          # shell
```

保险库：`~/.config/kdp/<USER>/vault`（上一版本保留为 `vault.bak`）。  
会话：`$XDG_RUNTIME_DIR/kdp/session`（保存派生出的保险库密钥）。  
最近使用的盐：`$XDG_RUNTIME_DIR/kdp/salts/<USER>`（`logout` 时清除）。

## 实际盐

| 配置档标志 | 实际盐 |
|------------|--------|
| （无） | `example.com` |
| `-y` | `example.com@2026` |
| `-m`（不带年） | `example.com@02` |
| `-y -m` | `example.com@202603` |

盐中的 `%` 和 `@` 会转义为 `%25` 和 `%40`。

### 生成输出与 lookback

```bash
kdp -c example.com                       # 顶级：stdout
kdp generate -c example.com
kdp generate -b example.com              # 剪贴板
kdp generate -s example.com              # 主键选择区

# 仅 -m（12 个月循环，盐不含年）；当前月 02，N=3：
kdp generate -c -n 3 example.com
```

剪贴板只复制最近的一个密码，不带日期标签，并在 30 秒后清除（`KDP_CLIPBOARD_TIMEOUT`）。

## 示例

### 首次设置

```bash
kdp login alice -r "my hint"     # 创建保险库并设置解锁口令
kdp add -Q masterpass -r "key hint" default
kdp ls
kdp status                       # 当前登录和配置档（未登录时退出码为 1）
kdp users                        # 所有用户
```

### 日常派生

```bash
kdp login alice
kdp example.com                  # 剪贴板
kdp -c example.com other.org     # stdout，每盐一行
kdp logout
```

### 自动化

`generate` 可以为单次运行指定用户、口令、配置档和主密码，而不改变登录会话或当前配置档：

```bash
kdp generate -c -u alice -P unlock -p default example.com
kdp generate -c -u alice -p default -Q masterpass example.com

# 不在命令行上暴露秘密
kdp generate -c -u alice --passphrase-fd 3 -p default example.com 3<passfile
kdp generate -c -u alice -p default --master-password-fd 0 example.com <masterfile
KDP_PASSPHRASE=unlock kdp ls
```

环境变量：

- `KDP_PASSPHRASE` — 候选解锁口令，相当于全局 `-P`。
- `KDP_MASTER_PASSWORD` — 仅用于生成的主密码。
- `KDP_TIMEOUT` — 默认会话时长（`8h`；`0` 表示不过期）。
- `KDP_CLIPBOARD_TIMEOUT` — 清除已复制密码前的等待时间（`30s`；`0` 表示不清除）。

### TUI

![kdp 终端界面](docs/images/tui-zh_CN.png)

左栏：用户树（配置档为子节点），末尾为 `*新用户*` / `*new user*`。  
`Enter` 激活用户/配置档（不提示口令），并加载该用户的盐列表到右栏。  
右栏：按用户保存的盐列表（`a`/`Insert` 添加，`d`/`Delete` 删除，`Enter` 复制）。  
左栏 `a`/`Insert` 添加配置档（在 `*new user*` 上则创建用户）。  
删除配置档或用户前会要求确认。  
`e` 编辑配置档参数（含主密码和提示）或用户提示。  
`L` 注销并忘记所有已记住的口令。`+` 表示已解锁的用户。  
`1` 切换显示派生密码；`0`/`2`–`9` 设置 lookback _N_（`0`=10）。  
`--color=auto`（默认）在终端支持时启用 CSI 高亮。  
`Tab` 切换栏；`?` 帮助；`q` 退出。

### GUI

`kdp -g` 打开图形界面（需要 wxWidgets 3.2 或更高版本）。
侧栏列出用户以及所选用户的配置档；右键单击条目可编辑或删除。
在搜索框中输入可筛选盐，或输入新的盐并按 `Enter` 添加。
双击盐即可复制其密码。工具栏可切换密码显示、回溯、缩放以及网格或列表视图。
调色板按钮可从已安装的 `vibe-themes-gtk` 软件包中选择配色主题，分为 Persona、Vibe、Festival 和 Country 四组。默认主题为内置的 Light Tomboy。
语言按钮可切换界面语言。`F1` 列出键盘快捷键。
GUI 偏好保存在 `~/.config/kdp/.gui`。

![在 GUI 中编辑配置档](docs/images/gui-profile-zh_CN.png)

![使用深色 Tomboy 主题的 GUI 列表视图](docs/images/gui-dark-zh_CN.png)

### 修改解锁口令

```bash
kdp login alice
kdp passphrase                   # 仅用于修改（非首次设置）
kdp passphrase -N newpass        # 也可用 --new-passphrase-fd FD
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
kdp> g example.com               # shell 中支持无歧义前缀
kdp> exit
```

## 算法

1. 用会话 PASSPHRASE 的包装密钥解密当前配置档 PASSWORD。
2. 构造实际盐：`SALT[@YYYY|@MM|@YYYYMM]`（转义 `%` 和 `@`）。
3. **DK**（32 字节）：PBKDF2-HMAC-SHA256（100000）或 Argon2id（t=3, m=65536, p=4）。
4. **HKDF-Expand-SHA256**（`info=kdp-password-v3:seq`）→ 供 `length` 个符号的 OKM。
5. 按配置档字符集编码；策略失败则递增 `seq` 重复第 4 步。

旧版本创建的配置档继续使用原来的派生方式（9 字节 DK 的 v1 或 v2），密码保持不变。
`ls` 会将其标记为 `legacy` 或 `v2`。可用 `kdp add --kdf-version N PROFILE` 或 `--legacy` 创建。
`owasp95` 字符集的修复会改变使用该字符集派生的密码。

## 命令

| 命令 | 作用 |
|------|------|
| （无参数） | TUI（`-i` 进入 shell） |
| `kdp SALT...` | 派生并退出 |
| `login` / `logout` / `passphrase` | 会话 / 保险库解锁 |
| `status` | 显示当前登录和配置档（未登录时退出码为 1） |
| `users` | 列出用户 |
| `add [OPTIONS] PROFILE [PASSWORD]` | 创建/更新配置档 |
| `remove [-f] PROFILE` | 删除配置档（终端下会要求确认） |
| `ls` / `use` | 列出 / 选择配置档 |
| `generate [OPTIONS] SALT...` | 派生站点密码 |
| `decode MNEMONIC...` | 规范化 BIP-39 |

命令行上必须使用完整命令名。交互式 shell 中还可使用无歧义的前缀（`g` 即 `generate`，`s` 即 `status`）。
每个命令都支持 `-h/--help`，也可用 `kdp help COMMAND`。
若盐与命令名相似，请使用 `kdp -- SALT`。

**全局选项：** `-c/--console`、`-i/--interactive`、`-t/--tui`、`-g/--gui`、`-P/--passphrase`、`--passphrase-fd`、`-Q/--master-password`、`--master-password-fd`、`--color[=WHEN]`。

**`add` 选项：** `-c/--charset`、`-t/--type`、`-l/--length`、`-y/--year`、`-m/--month`、`--no-year`、`--no-month`、  
`-P/--passphrase`、`--passphrase-fd`、`-Q/--master-password`、`--master-password-fd`、`--legacy`、`--kdf-version`、`-r/--hint`，  
策略标志 `-0/-A/-a/-u/-n/-p`（默认 **-Ap**）。

默认配置档：字符集 **base85**，策略 **Ap**，类型 **pbkdf2**，长度 **12**。

## 构建

```bash
sudo apt install meson ninja-build gcc pkg-config asciidoctor \
    libbas-c-dev libssl-dev libargon2-dev libreadline-dev libncurses-dev
meson setup /build && ninja -C /build && meson test -C /build
```

## 许可证

Copyright (C) 2026 Lenik <kdfuncs@bodz.net> — **AGPL-3.0-or-later**。

GUI 图标来自 [Tabler Icons](https://github.com/tabler/tabler-icons)，Copyright (c) 2020-2026 Paweł Kuna，MIT 许可证。
