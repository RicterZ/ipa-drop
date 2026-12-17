"""Command-line interface for ipa-drop."""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path
import shutil
import sys

from . import __version__
from .config import Config, load_config, resolve_app_targets, resolve_remote_hosts
from .daemon import daemon_status, install_daemon, log_path, uninstall_daemon
from .device import list_devices
from .plumesign import find_plumesign, has_logged_in_account, list_accounts, login_interactive
from .profile import earliest_expiry, inspect_ipa_profiles
from .relay import (
    BonjourRecord,
    RemoteRelay,
    capture_lan_bonjour,
    detect_default_interface,
    discover_tailscale_ios_peers,
    match_bonjour_to_devices,
    match_tailscale_peers_to_devices,
    pick_reachable_remote_ip,
)
from .state import StateStore, parse_iso, utc_now
from .sync import run_sync


def _fmt_remaining(expires: dt.datetime | None) -> str:
    if expires is None:
        return "未知"
    delta = expires - utc_now()
    hours = delta.total_seconds() / 3600.0
    local = expires.astimezone().strftime("%m-%d %H:%M")
    if hours <= 0:
        return f"已过期（{local}）"
    if hours < 24:
        return f"剩余 {hours:.1f} 小时（{local}）"
    return f"剩余 {hours / 24.0:.1f} 天（{local}）"


def _cmd_status(config: Config, _args: argparse.Namespace) -> int:
    state = StateStore(config.state_dir)
    team_label = config.signing.team_id or "自动"
    print(f"ipa-drop v{__version__}  (后端: {config.signing.backend} | Team: {team_label})")
    if config.signing.backend == "plumesign":
        try:
            binary = find_plumesign(config.signing.plumesign_bin, config.root)
            logged_in, detail = has_logged_in_account(binary)
            acct_str = f"已登录（{detail.splitlines()[0]}）" if logged_in else "未登录（请运行 ./ipa-drop login 完成一次登录）"
        except Exception as err:
            acct_str = f"不可用（{err}）"
        print(f"签名账号：{acct_str}")
    last_sync = parse_iso(state.data.get("last_sync"))
    print(f"上次同步：{last_sync.astimezone().strftime('%Y-%m-%d %H:%M:%S') if last_sync else '从未运行'}")

    dstat = daemon_status(config)
    if dstat["installed"] and dstat["loaded"]:
        daemon_str = f"运行中（每 {dstat['interval_minutes']} 分钟检查，上次退出码 {dstat['last_exit_code']}）"
    elif dstat["installed"]:
        daemon_str = "已安装但未加载"
    else:
        daemon_str = "未安装（运行 ./ipa-drop daemon install 开启后台自动续签）"
    print(f"后台任务：{daemon_str}")

    print("\n[应用签名状态]")
    if not config.apps:
        print("  （暂无纳管应用，可将 .ipa/.app 放入 ipas/ 目录或在 config.toml 中配置）")
    for name, entry in config.apps.items():
        ipa = config.signed_ipa(name)
        src_ok = "✓" if entry.source_path.exists() else "✗ 缺失"
        if ipa.is_file():
            profs = inspect_ipa_profiles(ipa)
            exp = earliest_expiry(profs)
            exp_str = _fmt_remaining(exp)
        else:
            exp_str = "尚未签名"
        err = state.get_app(name).get("last_sign_error")
        print(f"  - {name}: {exp_str}  [源: {src_ok}]")
        if err:
            print(f"      上次签名错误：{err}")

    print("\n[设备同步状态]")
    installs = state.data.get("installs", {})
    if not installs:
        print("  （尚无推送记录，运行 ./ipa-drop sync 开始同步）")
    else:
        for _, rec in sorted(installs.items()):
            exp = parse_iso(rec.get("expires_at"))
            status = rec.get("last_status", "unknown")
            icon = "✓" if status == "ok" else ("⏳" if status in {"offline", "locked"} else "✗")
            print(f"  {icon} {rec.get('app')} @ {rec.get('device_name', rec.get('udid'))}: {_fmt_remaining(exp)} [{status}]")
            if status != "ok" and rec.get("last_error"):
                first_line = str(rec["last_error"]).splitlines()[0][:120]
                print(f"      {first_line}")
    return 0


def _cmd_devices(config: Config, _args: argparse.Namespace) -> int:
    devices = list_devices(config.devices)
    if not devices:
        print("未找到已配对的物理 iPhone / iPad。")
        return 1
    state = StateStore(config.state_dir)
    if any(d.reachable for d in devices):
        try:
            lan_records = capture_lan_bonjour(timeout=1.2)
            for udid, rec in match_bonjour_to_devices(lan_records, devices).items():
                state.record_bonjour(udid, rec.to_dict())
        except Exception:
            pass
    for dev in devices:
        state_str = f"{dev.transport}/{dev.tunnel_state}"
        remote_ips = resolve_remote_hosts(config.devices, dev.name, dev.udid)
        remote_str = ""
        if remote_ips:
            has_cache = BonjourRecord.from_dict(state.get_bonjour(dev.udid)) is not None
            cache_flag = "Bonjour已缓存" if has_cache else "缺Bonjour缓存"
            remote_str = f"  [VPN: {', '.join(remote_ips)}, {cache_flag}]"
        print(f"  - {dev.name} ({dev.device_type})  UDID={dev.udid}  [{state_str}]{remote_str}")
    return 0


def _cmd_discover(config: Config, _args: argparse.Namespace) -> int:
    """Discover paired iOS devices, LAN Bonjour metadata, and Tailscale iOS peers."""
    state = StateStore(config.state_dir)
    default_iface = detect_default_interface()
    print(f"[本机网络] 默认出口网卡：{default_iface}（当前配置 interface = \"{config.devices.remote.interface}\"）")

    devices = list_devices(config.devices)
    print(f"\n[已配对物理 iOS 设备] ({len(devices)})")
    if not devices:
        print("  （未找到已配对的物理 iPhone / iPad，请先通过 USB 连接并信任本机）")

    lan_records = capture_lan_bonjour(timeout=1.5)
    matched_bonjour = match_bonjour_to_devices(lan_records, devices)
    for udid, rec in matched_bonjour.items():
        state.record_bonjour(udid, rec.to_dict())

    for dev in devices:
        cached = BonjourRecord.from_dict(state.get_bonjour(dev.udid))
        bonjour_status = "本次已采集" if dev.udid in matched_bonjour else ("已缓存" if cached else "未缓存（连局域网时自动采集）")
        print(
            f"  - {dev.name} ({dev.device_type})  UDID={dev.udid}  "
            f"[{dev.transport}/{dev.tunnel_state}]  Bonjour={bonjour_status}"
        )

    ts_peers = discover_tailscale_ios_peers()
    print(f"\n[Tailscale iOS 节点] ({len(ts_peers)})")
    if not ts_peers:
        print("  （未检测到 Tailscale CLI 或无 iOS 节点）")
    else:
        for peer in ts_peers:
            online_str = "在线" if peer.online else "离线"
            print(f"  - {peer.dns_name} ({peer.os})  IP={peer.ipv4}  [{online_str}]")

    if devices:
        print("\n[参考配置片段（可复制到 config.toml）]")
        print("[devices.aliases]")
        for dev in devices:
            print(f'"{dev.name}" = "{dev.udid}"')
        if ts_peers:
            auto_map = match_tailscale_peers_to_devices(ts_peers, devices)
            print("\n[devices.remote.hosts]")
            for dev in devices:
                ips = resolve_remote_hosts(config.devices, dev.name, dev.udid) or auto_map.get(dev.udid, [])
                if ips:
                    val = f'"{ips[0]}"' if len(ips) == 1 else "[" + ", ".join(f'"{x}"' for x in ips) + "]"
                    print(f'"{dev.name}" = {val}')
                else:
                    print(f'# "{dev.name}" = "100.x.y.z"')
    return 0


def _cmd_init(config: Config, args: argparse.Namespace) -> int:
    target = (args.config or (config.root / "config.toml")).resolve()
    example = (config.root / "config.example.toml").resolve()
    if target.exists() and not args.force:
        print(f"配置文件已存在：{target}（如需覆盖请加 --force）")
        return 0
    if not example.is_file():
        print(f"找不到模板文件：{example}", file=sys.stderr)
        return 1
    shutil.copyfile(example, target)
    print(f"已生成配置文件：{target}")
    print("下一步：运行 `./ipa-drop discover` 查看设备与 Tailscale 节点，按需修改 config.toml 后执行 `./ipa-drop login` 与 `./ipa-drop sync`。")
    return 0


def _cmd_relay(config: Config, args: argparse.Namespace) -> int:
    devices = list_devices(config.devices, [args.device])
    if not devices:
        print(f"未找到已配对设备：{args.device}", file=sys.stderr)
        return 1
    dev = devices[0]
    candidate_ips = [args.ip] if args.ip else resolve_remote_hosts(config.devices, dev.name, dev.udid)
    if not candidate_ips and config.devices.remote.auto_discover_tailscale:
        auto_map = match_tailscale_peers_to_devices(discover_tailscale_ios_peers(), [dev])
        candidate_ips = auto_map.get(dev.udid, [])
    if not candidate_ips:
        print(f"未配置 {dev.name} 的远程 IP，请传入 --ip 或在 config.toml 的 [devices.remote.hosts] 中配置。", file=sys.stderr)
        return 1
    state = StateStore(config.state_dir)
    bonjour = BonjourRecord.from_dict(state.get_bonjour(dev.udid))
    if not bonjour:
        print(f"缺少 {dev.name} 的 Bonjour 缓存记录。请在设备连回局域网 Wi-Fi 时运行一次 `./ipa-drop discover` 自动采集。", file=sys.stderr)
        return 1
    remote_ip = pick_reachable_remote_ip(candidate_ips, remote_port=bonjour.remote_port)
    if not remote_ip:
        remote_ip = candidate_ips[0]
        print(f"警告：{', '.join(candidate_ips)} 当前探活未响应，仍尝试桥接到 {remote_ip}...", flush=True)
    print(f"正在为 {dev.name}（{dev.udid}）启动 VPN 远程桥接 -> {remote_ip}（按 Ctrl-C 停止）...", flush=True)
    import time

    with RemoteRelay(
        remote_ip=remote_ip,
        bonjour=bonjour,
        interface=config.devices.remote.interface,
        tunnel_port_window=config.devices.remote.tunnel_port_window,
        ready_wait=config.devices.remote.ready_wait_seconds,
        on_tunnel_port=lambda p: state.update_tunnel_port(dev.udid, p),
    ) as relay:
        print(
            f"桥接已就绪：本地 {relay.local_ip}:{relay.local_ctrl_port} -> {remote_ip}:{bonjour.remote_port} "
            f"(接口 {relay.resolved_interface}, 最长持续 {args.duration}s)",
            flush=True,
        )
        try:
            time.sleep(args.duration)
        except KeyboardInterrupt:
            pass
    print("桥接已停止并清理 Bonjour 代理。", flush=True)
    return 0


def _cmd_sync(config: Config, args: argparse.Namespace) -> int:
    apps = resolve_app_targets(config, args.apps or None)
    if not apps:
        print("没有可处理的应用。请把 .ipa/.app 放入 ipas/ 或在 config.toml 中配置。")
        return 1
    report = run_sync(
        config,
        apps,
        device_filters=args.device,
        force_sign=args.force,
        force_install=args.force,
        dry_run=args.dry_run,
        daemon_mode=args.daemon,
    )
    if args.daemon:
        # In daemon mode, offline/locked devices are normal; only fail on real signing/install errors
        return 1 if report.has_hard_errors else 0
    return 1 if report.has_hard_errors else 0


def _cmd_sign(config: Config, args: argparse.Namespace) -> int:
    apps = resolve_app_targets(config, args.apps or None)
    report = run_sync(
        config,
        apps,
        force_sign=args.force,
        sign_only=True,
        dry_run=args.dry_run,
    )
    return 1 if report.sign_errors else 0


def _cmd_install(config: Config, args: argparse.Namespace) -> int:
    apps = resolve_app_targets(config, args.apps or None)
    report = run_sync(
        config,
        apps,
        device_filters=args.device,
        force_install=True,
        install_only=True,
        dry_run=args.dry_run,
    )
    return 1 if (report.sign_errors or report.install_errors) else 0


def _cmd_login(config: Config, args: argparse.Namespace) -> int:
    binary = find_plumesign(config.signing.plumesign_bin, config.root)
    return login_interactive(binary, email=args.email)


def _cmd_account(config: Config, _args: argparse.Namespace) -> int:
    binary = find_plumesign(config.signing.plumesign_bin, config.root)
    out = list_accounts(binary)
    print(out or "未登录任何 Apple ID（运行 ./ipa-drop login 登录）")
    return 0


def _cmd_daemon(config: Config, args: argparse.Namespace) -> int:
    action = args.action
    if action == "install":
        path = install_daemon(config)
        print(f"已安装并启动后台自动续签 LaunchAgent：{path}")
        print(f"检查频率：每 {config.daemon.interval_minutes} 分钟；日志：{log_path(config)}")
        return 0
    if action == "uninstall":
        removed = uninstall_daemon(config)
        print("已卸载后台任务。" if removed else "后台任务未安装。")
        return 0
    if action == "status":
        st = daemon_status(config)
        for k, v in st.items():
            print(f"  {k}: {v}")
        return 0
    if action == "logs":
        lp = log_path(config)
        if not lp.is_file():
            print(f"暂无日志：{lp}")
            return 0
        lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in lines[-args.lines :]:
            print(line)
        return 0
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ipa-drop",
        description="自动续签并推送个人开发的 iOS 应用到已配对设备（支持后台 LaunchAgent 与 Wi-Fi/USB）。",
    )
    parser.add_argument("--config", type=Path, help="指定配置文件路径（默认 ./config.toml）")
    parser.add_argument("--version", action="version", version=f"ipa-drop {__version__}")

    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="查看应用有效期、设备推送状态与后台任务状态")
    p_status.set_defaults(func=_cmd_status)

    p_sync = sub.add_parser("sync", help="智能检查：快过期时重签，并推送到在线设备")
    p_sync.add_argument("apps", nargs="*", help="指定应用名或 .ipa/.app 路径（默认全部）")
    p_sync.add_argument("--device", action="append", help="仅推送到指定设备名或 UDID（可多次指定）")
    p_sync.add_argument("--force", action="store_true", help="强制重签并强制重新推送")
    p_sync.add_argument("--dry-run", action="store_true", help="仅检查状态，不执行签名或推送")
    p_sync.add_argument("--daemon", action="store_true", help="后台模式（启用 macOS 系统通知）")
    p_sync.set_defaults(func=_cmd_sync)

    p_sign = sub.add_parser("sign", help="仅执行签名（无需设备连接或解锁）")
    p_sign.add_argument("apps", nargs="*", help="指定应用名或 .ipa/.app 路径（默认全部）")
    p_sign.add_argument("--force", action="store_true", help="即使未快过期也强制重签")
    p_sign.add_argument("--dry-run", action="store_true", help="仅检查是否需要重签")
    p_sign.set_defaults(func=_cmd_sign)

    p_install = sub.add_parser("install", help="仅推送已有签名包到设备（不重签）")
    p_install.add_argument("apps", nargs="*", help="指定应用名（默认全部）")
    p_install.add_argument("--device", action="append", help="指定设备名或 UDID（可多次指定）")
    p_install.add_argument("--dry-run", action="store_true", help="仅检查")
    p_install.set_defaults(func=_cmd_install)

    p_dev = sub.add_parser("devices", help="列出当前已配对的物理 iPhone / iPad（并自动刷新局域网 Bonjour 缓存）")
    p_dev.set_defaults(func=_cmd_devices)

    p_disc = sub.add_parser("discover", help="发现已配对设备、局域网 Bonjour 记录与 Tailscale iOS 节点，输出配置参考")
    p_disc.set_defaults(func=_cmd_discover)

    p_init = sub.add_parser("init", help="从 config.example.toml 初始化本地 config.toml")
    p_init.add_argument("--force", action="store_true", help="强制覆盖已存在的 config.toml")
    p_init.set_defaults(func=_cmd_init)

    p_relay = sub.add_parser("relay", help="手动为远程 VPN/Tailscale 设备启动临时 CoreDevice 桥接")
    p_relay.add_argument("device", help="设备名或 UDID")
    p_relay.add_argument("--ip", help="覆盖 config.toml 中的远程 VPN IP")
    p_relay.add_argument("--duration", type=int, default=600, help="最长保持时长（秒，默认 600）")
    p_relay.set_defaults(func=_cmd_relay)

    p_login = sub.add_parser("login", help="登录 Apple ID 到 plumesign（脱离 Xcode，持久保存会话）")
    p_login.add_argument("-u", "--email", help="Apple ID 邮箱（不填则交互式输入）")
    p_login.set_defaults(func=_cmd_login)

    p_acct = sub.add_parser("account", help="查看当前 plumesign 登录的 Apple ID")
    p_acct.set_defaults(func=_cmd_account)

    p_daemon = sub.add_parser("daemon", help="管理后台自动续签 LaunchAgent")
    p_daemon.add_argument("action", choices=["install", "uninstall", "status", "logs"], help="操作")
    p_daemon.add_argument("-n", "--lines", type=int, default=60, help="logs 显示行数")
    p_daemon.set_defaults(func=_cmd_daemon)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config(args.config)
    if not args.command:
        return _cmd_status(config, args)
    try:
        return args.func(config, args)
    except KeyboardInterrupt:
        return 130
    except Exception as err:
        print(f"错误：{err}", file=sys.stderr)
        return 1
