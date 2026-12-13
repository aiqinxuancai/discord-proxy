<div align="center">

# Discord Proxy (`version.dll`)

**无需全局代理，为 Discord 桌面端提供开箱即用的局部代理与语音频道 UDP 加速方案**

[![Release](https://img.shields.io/github/v/release/aiqinxuancai/discord-proxy?style=flat-square&color=5865F2)](https://github.com/aiqinxuancai/discord-proxy/releases)
[![Downloads](https://img.shields.io/github/downloads/aiqinxuancai/discord-proxy/total?style=flat-square&color=3BA55C)](https://github.com/aiqinxuancai/discord-proxy/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20x86-0078D6?style=flat-square&logo=windows)](https://github.com/aiqinxuancai/discord-proxy/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/aiqinxuancai/discord-proxy/msbuild.yml?style=flat-square)](https://github.com/aiqinxuancai/discord-proxy/actions)

[配套一键启动器 DiscordProxyStart](https://github.com/aiqinxuancai/DiscordProxyStart) · [下载最新 Release](https://github.com/aiqinxuancai/discord-proxy/releases) · [反馈问题](https://github.com/aiqinxuancai/discord-proxy/issues)

</div>

---

## ✨ 核心特性

- **零全局入侵**：通过 `version.dll` 透明转发与局部 Hook，仅接管 Discord 及其子进程网络流量，不修改 Windows 系统代理。
- **全面兼容 Discord `1.0.9273+` 更新器**：
  - 自动拦截 `updater.node` 读取 `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` 环境变量；
  - 屏蔽系统代理 `ProxyEnable` 对更新器配置的抢占覆盖；
  - 当配置为 `SOCKS5` 代理时，自动将更新器的 HTTP `CONNECT` 透明转换为 RFC 1928/1929 `SOCKS5` 协议（含对端校验与认证支持）。
- **语音 UDP 双线路引擎（解决语音频道卡连接 / 5000ms 爆红）**：
  - **线路 2 — 真 SOCKS5 UDP ASSOCIATE**：深度兼容 `discord_voice.node`（`libuv`）异步重叠 I/O（IOCP / `GQCSEx` / 事件 / APC / 同步），支持 `BND.ADDR=0.0.0.0` 与 RFC 1929 鉴权，直接将语音 UDP 流量经由 SOCKS5 节点转发。
  - **线路 1 — UDP 首包 DPI 前导 / 诱饵**：当代理为 HTTP 或 SOCKS5 服务端不支持 UDP 时，在 `auto` 模式下自动平滑回退，在首包前发射自定义二进制前导（`udp_payload.bin`）与轻量非 STUN/DTLS 诱饵包，绕过常见 UDP DPI 干扰。
- **按需激活 & 零跨进程污染**：启动阶段单线程一次性安装 Hook 并固定模块生命周期，仅在对应进程加载 `updater.node` / `discord_voice.node` 时激活相应拦截，并通过 `DISCORD_PROXY_URL` 自动向 Renderer 语音子进程传递代理配置（含鉴权信息）。

---

## 🧭 工作原理

```mermaid
flowchart LR
    A["Discord 启动 (Update.exe / Discord.exe)"] --> B["加载 version.dll (CLI / Env / proxy.ini)"]
    B --> C["主进程与浏览器 (--proxy-server)"]
    B --> D["updater.node (ALL_PROXY + SOCKS5 CONNECT)"]
    B --> E["Renderer / discord_voice.node (DISCORD_PROXY_URL)"]
    E --> F{"UDP 模式 (默认 auto)"}
    F -->|"SOCKS5 且支持 UDP"| G["线路 2: IOCP 安全 SOCKS5 UDP ASSOCIATE"]
    F -->|"HTTP 代理 / 不支持 UDP (REP=0x07)"| H["线路 1: UDP 首包自定义前导 + 内置诱饵"]
```

---

## 🚀 快速开始

### 方式一：使用配套启动器（推荐）

无需手动复制 DLL 或编辑快捷方式，推荐使用配套项目 **[DiscordProxyStart](https://github.com/aiqinxuancai/DiscordProxyStart)**：
- 自动识别 Discord 架构（x64 / x86）并部署对应的 `version.dll`；
- 在 Discord 自动更新时保持 DLL 同步；
- 自动支持带用户名密码认证的代理地址（HTTP / SOCKS5）。

👉 **[前往 DiscordProxyStart 发布页](https://github.com/aiqinxuancai/DiscordProxyStart/releases)**

---

### 方式二：手动配置

1. **下载对应架构的 DLL**  
   前往 [Releases 页面](https://github.com/aiqinxuancai/discord-proxy/releases)，根据你的 Discord 客户端架构下载 `x64.zip`（现代 Windows 默认 64 位）或 `x86.zip`，解压出 `version.dll`。

2. **放置 `version.dll`**  
   将 `version.dll` 复制到 `Discord.exe` 所在目录（通常位于 `%LocalAppData%\Discord\app-1.0.xxxx\`）。

   <details>
   <summary>查看放置位置示意图</summary>

   ![DLL copy](images/1.png)

   </details>

3. **配置代理地址（任选其一）**

   - **方式 A：修改桌面快捷方式（经典方式）**  
     右键点击 Discord 桌面快捷方式 → **属性** → 在“目标”末尾加一个空格并追加参数（注意快捷方式目标应指向 `Update.exe`）：
     ```text
     C:\Users\<用户名>\AppData\Local\Discord\Update.exe --processStart Discord.exe --a=--proxy-server=socks5://127.0.0.1:10808
     ```
     <details>
     <summary>查看快捷方式属性示意图</summary>

     ![Shortcut properties](images/2.png)

     </details>

   - **方式 B：在 `version.dll` 同目录创建 `proxy.ini`**（支持带账号密码的代理与 UDP 高级参数）
     ```ini
     [Config]
     Proxy=socks5://127.0.0.1:10808

     [UDP]
     Mode=auto
     ; PayloadFile=udp_payload.bin
     DecoyCount=1
     ```

   - **方式 C：环境变量**  
     支持通过 `DISCORD_PROXY_URL`、`ALL_PROXY`、`HTTPS_PROXY` 或 `HTTP_PROXY` 传入代理地址。

> **支持协议格式**：`http://`、`socks://`、`socks5://`、`socks5h://`（均支持 `user:password@host:port`；`https://` 仅作为 HTTP 代理的兼容别名解析，不提供 TLS 代理传输。注意 Chromium 原生 `--proxy-server` 参数不支持内嵌密码，带认证代理建议配合 `DiscordProxyStart` 或 `proxy.ini` / 环境变量使用）。

---

## 🎙️ 语音频道 UDP 加速配置

默认 **`Mode=auto`** 开箱即用，无需手动配置即可自动生效。如需自定义，可在 `version.dll` 同目录编辑 **`proxy.ini`** 的 `[UDP]` 节（推荐，覆盖所有 Discord 多进程），或使用对应的环境变量（优先级更高，通过启动器/子进程链自动透传）：

| `proxy.ini` `[UDP]` 键 | 对应环境变量 | 默认值 | 一句话说明 |
| :--- | :--- | :---: | :--- |
| `Mode` | `DISCORD_PROXY_UDP_MODE` | `auto` | 工作模式：`auto` / `socks5` / `dpi` / `off`（运行期修改仅对新创建的语音 UDP Socket 生效；`off` 需启动前配置） |
| `DecoyCount` | `DISCORD_PROXY_UDP_DECOY_COUNT` | `1` | 走 DPI 路线时每个新语音流发送的内置伪装包数（`0`~`8`，填 `0` 关闭，支持热更新） |
| `PayloadFile` | `DISCORD_PROXY_UDP_PAYLOAD` | 同目录 `udp_payload.bin` | 可选自定义二进制前导包路径（≤1200 字节，文件内容与路径均支持热更新） |

**`Mode` 模式选择速查：**
- **`auto`（默认，推荐）**：配置了 `socks5://` 且服务端支持 UDP 时走 **线路 2（SOCKS5 UDP 代理）**；若代理为 `http://` 或服务端不支持 UDP（`REP=0x07`），自动回退到 **线路 1（UDP 首包 DPI 前导/诱饵）**。
- **`socks5`**：仅走 **线路 2（SOCKS5 UDP 代理）**；失败直接直连，不发送 DPI 伪装包。
- **`dpi`**：仅走 **线路 1（直连 + 首包前导/诱饵）**，不通过 SOCKS5 转发语音。
- **`off`**：彻底关闭 UDP Hook（需重启 Discord 生效）。

<details>
<summary><b>什么是自定义二进制前导包（<code>udp_payload.bin</code>）？怎么写？</b></summary>

- **作用**：当语音走直连（`Mode=dpi`，或 `auto` 回退到线路 1）时，Discord 语音首包（74 字节 IP Discovery / STUN 握手）可能被中间设备（DPI）识别并限速/丢包。前导包是一份**原始二进制字节文件**，每次建立新语音 UDP 流（或空闲 60 秒后重连）时，`version.dll` 会先把文件里的字节原样发给语音服务器，再发真正的握手包，用来干扰首包特征识别（Discord 服务端会安全忽略未知前导字节）。
- **是否必须**：**不是必须**。默认内置诱饵包（`DecoyCount=1`）已开箱即用；仅当你需要自定义特定字节序列（或复用已验证有效的 UDP 载荷样本）时才需要准备。
- **格式要求**：
  - 必须是**原始二进制字节**（不要把 `"0xC0 0x01"` 当纯文本保存）；
  - 建议大小 **32 ~ 512 字节**，最大读取 **1200 字节**（超出部分会自动截断以防分片）；
  - 避免以 `00 01 00 46`（IP Discovery）或偏移 4 字节为 `21 12 A4 42`（STUN 魔数）的内容开头。
- **怎么制作（任选一种）**：
  1. **使用已有样本**：将 Wireshark 导出的原始 UDP Payload 字节（Raw bytes）直接保存为 `udp_payload.bin`。
  2. **PowerShell 一行生成 64 字节随机前导包**：
     ```powershell
     $b = New-Object byte[] 64; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [IO.File]::WriteAllBytes("udp_payload.bin", $b)
     ```
  3. **PowerShell 按指定十六进制字节写入**（或用 HxD / VS Code Hex Editor 编辑）：
     ```powershell
     [IO.File]::WriteAllBytes("udp_payload.bin", [byte[]](0xC0,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F))
     ```
- **怎么使用**：将 `udp_payload.bin` 放到 `version.dll` 同目录（或通过 `PayloadFile=` 指定路径）即可热加载生效；若只想发自定义前导包而不叠加内置诱饵，可将 `DecoyCount=0`。

</details>

> **提示**：UDP 引擎仅作用于公网 IPv4 语音流量，自动放行局域网/回环地址、已 `connect()` 的 UDP Socket，以及 DNS `53` / DHCP `67/68` / NTP `123` / QUIC `443` / mDNS `5353` 等常见基础设施端口。如使用 [DiscordProxyStart](https://github.com/aiqinxuancai/DiscordProxyStart)，直接在启动器的 `Config.ini` 填写 `[UDP]` 即可自动同步到 Discord 目录。

---

## 🛠️ 从源码编译

需要 **Visual Studio 2022**（`v143` 工具集）或 **Visual Studio 2026**（`v145` 工具集）及 MSVC C++ 桌面开发组件：

```powershell
# Visual Studio 2022 (默认 v143 工具集)
msbuild version.sln /p:Configuration=Release /p:Platform=x64
msbuild version.sln /p:Configuration=Release /p:Platform=Win32

# Visual Studio 2026 (如本机仅安装 v145 工具集)
msbuild version.sln /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v145
msbuild version.sln /p:Configuration=Release /p:Platform=Win32 /p:PlatformToolset=v145
```

编译产物位于 `x64\Release\version.dll`（64 位）与 `Release\version.dll`（32 位）。

---

## ❓ 常见问题

<details>
<summary><b>1. 配置后 Discord 依然无法连接或卡在检查更新？</b></summary>

- 若采用快捷方式配置，请确认目标指向 `Update.exe`（而非直接指向 `Discord.exe`）。
- 若使用 Clash / Mihomo / v2rayN 等规则分流客户端，请确保 `discord.com`、`discordapp.com`、`discordapp.net`、`discord.gg`、`updates.discord.com` 未被规则误判为直连或拦截。
- 请确认所填端口与代理软件实际监听的混合端口 / HTTP / SOCKS5 端口一致。

</details>

<details>
<summary><b>2. 进语音频道卡在「RTC 连接中」或延迟 5000ms 爆红？</b></summary>

- **优先方案（线路 2）**：改用 `socks5://127.0.0.1:<端口>`，并在代理客户端中确保已开启 **UDP 转发**（例如 Xray / Clash 的 UDP 开关）。
- **回退方案（线路 1）**：如果代理不支持 UDP，可保持 `Mode=auto` 或设为 `Mode=dpi`，也可在 `version.dll` 同目录放入自定义 `udp_payload.bin`（≤ 1200 字节）配合使用。

</details>

<details>
<summary><b>3. 配置加载的优先级是什么？</b></summary>

1. 命令行 `--proxy-server=` / `--a=--proxy-server=`（若父进程已通过 `DISCORD_PROXY_URL` 传递同地址的带认证配置，会自动保留认证信息）
2. 进程环境变量：`DISCORD_PROXY_URL` → `ALL_PROXY` → `HTTPS_PROXY` → `HTTP_PROXY`
3. `version.dll` 同目录或当前工作目录下的 `proxy.ini`（`[Config] Proxy=...`）

</details>
