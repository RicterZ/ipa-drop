# ipa-drop

面向免费 Apple 个人账号（7 天描述文件）的 iOS 自研应用**脱离 Xcode 的后台自动续签与无线/有线/Tailscale 远程推送工具**。纯 Python 标准库实现，零第三方 Python 依赖。

默认使用开源 [plumesign (Impactor CLI)](https://github.com/claration/Impactor) 直连 Apple GSA/Anisette 接口完成签名，**不再依赖 Xcode 账号登录态**（解决 Xcode 频繁自动掉线的问题）；后台 macOS LaunchAgent 定时检查，快过期前自动静默续签并通过 `devicectl`（锁屏时自动回退 `ideviceinstaller`）推送到在线设备，还支持在设备离开局域网时通过 **Tailscale CoreDevice 桥接**远程推送。

## 核心特性

- **脱离 Xcode 签名**：默认使用 `plumesign` 持久保存 Apple ID 会话并自动申请 7 天描述文件（保留原 Bundle ID，覆盖安装不丢 App 数据）；也支持切换回 `xcode` 自动签名后端。
- **签名与推送解耦**：签名无需设备在线或解锁；产物保存在 `.build/<app>/signed/signed.ipa`，后台每次检查机会式静默推送到在线设备，离线/锁屏温和跳过等待下轮重试。
- **锁屏回退安装**：当 `devicectl` 因设备锁屏无法挂载 DDI 时，自动尝试通过 `ideviceinstaller`（USB / Wi-Fi Sync）完成安装。
- **Tailscale / VPN 远程安装桥接**：设备连回局域网时自动采集并缓存 `_remotepairing._tcp` Bonjour 元数据（仅存于本地 `.state/state.json`，不提交 Git）；离开局域网且 Tailscale 在线时，自动拉起本地-only `dns-sd -P` + `asyncio` TCP 转发，并通过 `remotepairingd` 日志动态跟踪 CoreDevice 隧道端口，无需硬编码端口段。
- **零配置发现**：自动扫描 `ipas/` 目录、自动发现已配对物理 iPhone/iPad、自动探测默认出口网卡与 Tailscale iOS 节点。
- **到期提醒与并发锁**：文件锁防止定时任务重入；签名失败或设备旧版临期未同步时发送带冷却的 macOS 系统通知。

## 环境要求

- macOS + Xcode Command Line Tools（提供 `xcrun devicectl`、`codesign`、`ditto`、`dns-sd`）
- Python 3.11+（仅使用标准库，含 `tomllib`）
- 签名后端（二选一）：
  - **推荐**：下载 [claration/Impactor Releases](https://github.com/claration/Impactor/releases) 中的 `plumesign-macos-universal`，放置到 `.bin/plumesign` 并 `chmod +x .bin/plumesign`（或安装到 `PATH`）
  - 备用：使用本机已登录 Apple Account 的 Xcode（`backend = "xcode"`）
- 可选依赖：
  - `brew install ideviceinstaller`：用于锁屏无法挂载 DDI 时的回退安装
  - [Tailscale](https://tailscale.com/)：用于跨网络远程 CoreDevice 桥接安装

## 快速开始

```sh
# 1. 从模板初始化本地配置（config.toml 已被 .gitignore 忽略）
./ipa-drop init

# 2. 发现已配对设备、缓存局域网 Bonjour 元数据并查看 Tailscale iOS 节点
./ipa-drop discover

# 3. 登录一次 Apple ID（会话由 plumesign 持久化保存，不依赖 Xcode）
./ipa-drop login

# 4. 将 .ipa 或 .app 放入 ipas/ 目录（或在 config.toml 中配置 [apps.<name>]）
cp /path/to/MyApp.ipa ipas/

# 5. 查看当前账号、应用有效期、设备同步状态和后台任务状态
./ipa-drop status

# 6. 立即执行一次检查、续签与推送
./ipa-drop sync

# 7. 安装后台自动续签服务（macOS LaunchAgent，默认每 30 分钟自动检查）
./ipa-drop daemon install
```

## 常用命令

```sh
./ipa-drop init                       # 从 config.example.toml 初始化本地 config.toml
./ipa-drop discover                   # 发现已配对设备、采集 Bonjour 缓存与 Tailscale 节点，输出配置参考
./ipa-drop login [-u <email>]         # 登录 Apple ID（首次需完成 2FA，之后持久有效）
./ipa-drop account                    # 查看当前 plumesign 登录的 Apple ID
./ipa-drop status                     # 状态总览（账号、后台任务、应用有效期、设备推送记录）
./ipa-drop sync [apps...]             # 智能续签并推送到在线设备
./ipa-drop sync --force               # 强制重签并强制重新推送
./ipa-drop sync --device MyPhone      # 仅推送到指定设备（名称、别名或 UDID）
./ipa-drop sync --dry-run             # 仅检查，不实际签名或推送
./ipa-drop sign [apps...] [--force]   # 仅签名（无需设备在线或解锁）
./ipa-drop install [apps...]          # 仅将已签名 IPA 推送到设备（不重签）
./ipa-drop devices                    # 列出已配对物理 iPhone / iPad 并刷新局域网 Bonjour 缓存
./ipa-drop relay MyPhone [--ip IP]    # 手动为 Tailscale/VPN 远程设备启动临时 CoreDevice 桥接
./ipa-drop daemon install             # 安装并启动后台 LaunchAgent
./ipa-drop daemon uninstall           # 卸载后台 LaunchAgent
./ipa-drop daemon status              # 查看后台任务状态
./ipa-drop daemon logs [-n 60]        # 查看后台运行日志
```

## 配置说明

完整配置模板见 `config.example.toml`（运行 `./ipa-drop init` 复制为本地 `config.toml`）：

| 配置节 | 关键字段 | 说明 |
| --- | --- | --- |
| `[signing]` | `backend`, `team_id`, `plumesign_bin`, `preserve_bundle_id`, `renew_before_days`, `min_valid_days`, `warn_before_days`, `timeout_seconds` | `plumesign` 后端下 `team_id` 可留空；`xcode` 后端必填 10 位 Team ID |
| `[daemon]` | `label`, `interval_minutes`, `notify_on_success`, `notify_cooldown_hours` | 修改 `interval_minutes` 后需重新运行 `./ipa-drop daemon install` |
| `[devices]` | `only`, `exclude`, `install_timeout_seconds`, `[devices.aliases]` | 未配置 `only` 时自动发现全部已配对 iPhone/iPad；同名旧机可通过 `aliases` 锁定新机 UDID |
| `[devices.remote]` | `enabled`, `interface`, `auto_discover_tailscale`, `tunnel_port_window`, `ready_wait_seconds`, `[devices.remote.hosts]` | `interface = "auto"` 自动探测默认出口网卡；`hosts` 支持单个 IP 或候选 IP 列表 |
| `[apps]` | `scan_dir`, `[apps.<name>]` | 自动扫描 `ipas/` 下的 `.ipa`/`.app`；同名时 `ipas/<name>.ipa` 优先于显式 `path`；源文件变更自动触发重签 |

## Tailscale / VPN 远程推送说明

macOS 的 `remotepairingd` 与 `xcrun devicectl` 仅在本地局域网接口上通过 Bonjour（`_remotepairing._tcp`）发现设备，不跨 VPN 转发 mDNS 组播。`ipa-drop` 内置了透明桥接方案：

1. **首次缓存 Bonjour 元数据**：设备与 Mac 处于同一局域网 Wi-Fi 时，运行一次 `./ipa-drop discover`（或 `devices` / `sync`），会自动将 `_remotepairing._tcp` 发现元数据缓存到 `.state/state.json`（不提交 Git）。
2. **远程 IP 映射**：开启 `auto_discover_tailscale = true` 时会自动按名称匹配 Tailscale iOS 节点；若 Tailscale 节点名与设备名不同，可在 `config.toml` 的 `[devices.remote.hosts]` 中显式映射（如 `MyPhone = "100.64.0.10"`）。
3. **自动桥接推送**：设备离开局域网且 Tailscale 在线时，`sync` 会自动：
   - 用 `tailscale ping` 确认节点在线；
   - 在本机默认出口网卡（如 `en0`）上临时注册本地-only `dns-sd -P` 代理并启动仅接受本机连接的 `asyncio` TCP 转发；
   - 实时监听 `remotepairingd` 日志中的 `Got tunnel endpoint`，动态绑定并缓存最新隧道端口窗口；
   - 推送完成后立即停止代理并清理进程。
4. **使用前提与限制**：
   - iOS 侧建立 CoreDevice 动态隧道需要设备**连着外部 Wi-Fi/热点 + Tailscale 在线**（必要时解锁屏幕）；纯蜂窝或锁屏状态下可能被 iOS 拒绝隧道。
   - iOS 系统自带 L2TP（`ppp0`）默认不开放 `49152`/`62078` 端口，远程推送推荐使用 Tailscale。

## 目录结构

```text
ipa-drop
├── ipa-drop / ipa-drop.py   # CLI 入口
├── config.example.toml      # 脱敏配置模板（本地运行请复制为 config.toml）
├── ipa_drop/
│   ├── cli.py               # 子命令解析与状态展示
│   ├── config.py            # TOML 配置加载、应用发现与远程主机解析
│   ├── sync.py              # 核心续签与机会式推送引擎
│   ├── plumesign.py         # plumesign 脱离 Xcode 签名后端
│   ├── signer.py            # Xcode 备用签名后端与签名校验
│   ├── profile.py           # .mobileprovision 解析与缓存轮换
│   ├── device.py            # devicectl 设备发现与 ideviceinstaller 回退
│   ├── relay.py             # Tailscale/VPN Bonjour + asyncio TCP 桥接与节点发现
│   ├── daemon.py            # macOS LaunchAgent 管理
│   ├── state.py             # .state/state.json 原子状态存储
│   └── notify.py            # macOS 系统通知
└── tests/
    └── test_ipa_drop.py     # 单元测试
```

## 运行测试

```sh
python3 -m unittest discover -s tests -v
```
