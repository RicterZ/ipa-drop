"""Core sync engine: smart re-signing and opportunistic Wi-Fi/USB device push."""
from __future__ import annotations

from dataclasses import dataclass, field
import datetime as dt
import fcntl
from pathlib import Path
import plistlib
import tempfile
import time

from .config import AppEntry, Config, resolve_remote_hosts
from .device import DeviceInfo, classify_install_error, install_app, list_devices
from .notify import send_notification
from .plumesign import find_plumesign, sign_with_plumesign
from .profile import earliest_expiry, inspect_ipa_profiles
from .relay import (
    BonjourRecord,
    RemoteRelay,
    capture_lan_bonjour,
    discover_tailscale_ios_peers,
    match_bonjour_to_devices,
    match_tailscale_peers_to_devices,
    pick_reachable_remote_ip,
)
from .signer import SignResult, sign_package, unpack_ipa, verify_signed_app
from .state import StateStore, file_sha256, parse_iso, source_fingerprint, utc_now


@dataclass
class SyncReport:
    signed: list[str] = field(default_factory=list)
    skipped_sign: list[str] = field(default_factory=list)
    sign_errors: dict[str, str] = field(default_factory=dict)
    installed: list[str] = field(default_factory=list)
    up_to_date: list[str] = field(default_factory=list)
    deferred: dict[str, str] = field(default_factory=dict)  # offline / locked
    install_errors: dict[str, str] = field(default_factory=dict)

    @property
    def has_hard_errors(self) -> bool:
        return bool(self.sign_errors or self.install_errors)


def _needs_resign(
    config: Config,
    state: StateStore,
    app: AppEntry,
    *,
    force: bool = False,
) -> tuple[bool, str, Path | None, dt.datetime | None, list[str]]:
    """Determine whether `app` needs to be re-signed right now.

    Returns (needs_sign, reason, existing_signed_ipa, existing_expiry, provisioned_devices).
    """
    signed_ipa = config.signed_ipa(app.name)
    if force:
        return True, "强制重签", signed_ipa if signed_ipa.is_file() else None, None, []
    if not signed_ipa.is_file():
        return True, "尚无已签名的 IPA", None, None, []

    profiles = inspect_ipa_profiles(signed_ipa)
    expiry = earliest_expiry(profiles)
    if expiry is None:
        return True, "已签名 IPA 缺少描述文件", signed_ipa, None, []

    # Check team match (only when team_id is explicitly configured)
    if config.signing.team_id and any(config.signing.team_id not in p.team_ids for p in profiles):
        return True, "Team ID 已变更", signed_ipa, expiry, []

    remaining_days = (expiry - utc_now()).total_seconds() / 86400.0
    if remaining_days < config.signing.renew_before_days:
        return (
            True,
            f"剩余有效期 {remaining_days:.1f} 天 < 阈值 {config.signing.renew_before_days} 天",
            signed_ipa,
            expiry,
            [],
        )

    # Check if source IPA/.app was updated since last sign
    prev = state.get_app(app.name)
    current_fp = source_fingerprint(app.source_path)
    if prev.get("source_fingerprint") and prev.get("source_fingerprint") != current_fp:
        return True, "源安装包已更新", signed_ipa, expiry, []

    device_sets = [set(p.devices) for p in profiles]
    common_devices = sorted(set.intersection(*device_sets)) if device_sets else []
    return False, f"有效期充足（剩余 {remaining_days:.1f} 天）", signed_ipa, expiry, common_devices


def _filter_devices_for_app(app: AppEntry, devices: list[DeviceInfo], aliases: dict[str, str]) -> list[DeviceInfo]:
    if not app.devices:
        return devices
    alias_map = {k.casefold(): v.casefold() for k, v in aliases.items()}
    wanted: set[str] = set()
    for name in app.devices:
        low = name.casefold()
        wanted.add(low)
        if low in alias_map:
            wanted.add(alias_map[low])
    return [
        d
        for d in devices
        if d.name.casefold() in wanted
        or d.udid.casefold() in wanted
        or d.identifier.casefold() in wanted
    ]


def _maybe_notify(
    state: StateStore,
    key: str,
    title: str,
    message: str,
    cooldown_hours: float,
    *,
    daemon_mode: bool,
) -> None:
    if not daemon_mode:
        return
    if state.should_notify(key, cooldown_hours):
        if send_notification(title, message):
            state.mark_notified(key)


def _format_local_time(value: dt.datetime) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M")


def run_sync(
    config: Config,
    apps: list[AppEntry],
    *,
    device_filters: list[str] | None = None,
    force_sign: bool = False,
    force_install: bool = False,
    sign_only: bool = False,
    install_only: bool = False,
    dry_run: bool = False,
    daemon_mode: bool = False,
) -> SyncReport:
    """Execute a full renewal & device sync cycle with a file lock to prevent overlaps."""
    config.state_dir.mkdir(parents=True, exist_ok=True)
    lock_file = (config.state_dir / "sync.lock").open("w")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("已有另一个 ipa-drop 同步进程正在运行，跳过本次。", flush=True)
        lock_file.close()
        return SyncReport()

    try:
        return _run_sync_locked(
            config,
            apps,
            device_filters=device_filters,
            force_sign=force_sign,
            force_install=force_install,
            sign_only=sign_only,
            install_only=install_only,
            dry_run=dry_run,
            daemon_mode=daemon_mode,
        )
    finally:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()


def _run_sync_locked(
    config: Config,
    apps: list[AppEntry],
    *,
    device_filters: list[str] | None,
    force_sign: bool,
    force_install: bool,
    sign_only: bool,
    install_only: bool,
    dry_run: bool,
    daemon_mode: bool,
) -> SyncReport:
    state = StateStore(config.state_dir)
    report = SyncReport()
    cooldown = config.daemon.notify_cooldown_hours

    # 1. Discover devices (non-fatal if sign_only)
    devices: list[DeviceInfo] = []
    if not sign_only:
        try:
            devices = list_devices(config.devices, device_filters)
        except Exception as err:
            print(f"[设备发现] 暂时无法获取设备列表：{err}", flush=True)
            devices = []
        if device_filters and not devices:
            raise RuntimeError(f"未找到匹配的已配对设备：{', '.join(device_filters)}")

    connected_udids = [d.udid for d in devices if d.reachable]

    # Opportunistically cache LAN Bonjour metadata for future VPN/Tailscale remote relays
    if not sign_only and not dry_run and connected_udids:
        try:
            lan_records = capture_lan_bonjour(timeout=1.2)
            for udid, rec in match_bonjour_to_devices(lan_records, devices).items():
                state.record_bonjour(udid, rec.to_dict())
        except Exception:
            pass

    auto_ts_hosts: dict[str, list[str]] = {}
    if not sign_only and not dry_run and config.devices.remote.enabled and config.devices.remote.auto_discover_tailscale:
        if any(not d.reachable for d in devices):
            try:
                auto_ts_hosts = match_tailscale_peers_to_devices(discover_tailscale_ios_peers(), devices)
            except Exception:
                auto_ts_hosts = {}

    # 2. Sign stage (decoupled from device lock/online state!)
    signed_ready: dict[str, tuple[Path, str, dt.datetime, list[str]]] = {}
    for app in apps:
        if not install_only and not app.source_path.exists():
            msg = f"找不到源安装包：{app.source_path}"
            print(f"[{app.name}] 签名跳过：{msg}", flush=True)
            report.sign_errors[app.name] = msg
            continue

        if install_only:
            ipa = config.signed_ipa(app.name)
            if not ipa.is_file():
                msg = f"找不到已签名的 IPA：{ipa}（请先执行 sign 或 sync）"
                print(f"[{app.name}] {msg}", flush=True)
                report.sign_errors[app.name] = msg
                continue
            profiles = inspect_ipa_profiles(ipa)
            expiry = earliest_expiry(profiles)
            if expiry is None or expiry <= utc_now():
                msg = f"已签名 IPA 已过期或缺少描述文件：{ipa}"
                print(f"[{app.name}] {msg}", flush=True)
                report.sign_errors[app.name] = msg
                continue
            device_sets = [set(p.devices) for p in profiles]
            common_devices = sorted(set.intersection(*device_sets)) if device_sets else []
            signed_ready[app.name] = (ipa, file_sha256(ipa), expiry, common_devices)
            continue

        needs, reason, existing_ipa, existing_expiry, common_devices = _needs_resign(
            config, state, app, force=force_sign
        )
        if not needs and existing_ipa and existing_expiry:
            print(f"[{app.name}] 无需重签：{reason}（有效至 {_format_local_time(existing_expiry)}）", flush=True)
            report.skipped_sign.append(app.name)
            sha = file_sha256(existing_ipa)
            # Ensure state has the baseline record even on first run after migration
            if not state.get_app(app.name).get("ipa_sha256"):
                state.record_sign(
                    app.name,
                    signed_ipa=existing_ipa,
                    ipa_sha256=sha,
                    source_fp=source_fingerprint(app.source_path),
                    bundle_ids=[],
                    expires_at=existing_expiry,
                    provisioned_devices=common_devices,
                )
            signed_ready[app.name] = (existing_ipa, sha, existing_expiry, common_devices)
            continue

        print(f"[{app.name}] 需要重签：{reason}（源：{app.source_path}）", flush=True)
        if dry_run:
            report.signed.append(app.name)
            continue

        try:
            if config.signing.backend == "plumesign":
                binary = find_plumesign(config.signing.plumesign_bin, config.root)
                result = sign_with_plumesign(
                    app.source_path,
                    config.signed_dir(app.name),
                    config.signing.team_id,
                    binary=binary,
                    min_valid_days=config.signing.min_valid_days,
                    preserve_bundle_id=config.signing.preserve_bundle_id,
                    timeout=config.signing.timeout_seconds,
                )
            elif config.signing.backend == "xcode":
                result = sign_package(
                    app.source_path,
                    config.signed_dir(app.name),
                    config.signing.team_id,
                    entitlements_dir=app.entitlements_dir,
                    min_valid_days=config.signing.min_valid_days,
                    register_udids=connected_udids,
                )
            else:
                raise RuntimeError(f"未知的签名后端：{config.signing.backend}（支持 plumesign / xcode）")
            sha = file_sha256(result.signed_ipa)
            state.record_sign(
                app.name,
                signed_ipa=result.signed_ipa,
                ipa_sha256=sha,
                source_fp=source_fingerprint(app.source_path),
                bundle_ids=result.bundle_ids,
                expires_at=result.expires_at,
                provisioned_devices=result.provisioned_devices,
            )
            state.clear_notification(f"sign:{app.name}")
            print(
                f"[{app.name}] 签名成功，有效至 {_format_local_time(result.expires_at)} "
                f"（包含 {len(result.provisioned_devices)} 台设备）",
                flush=True,
            )
            report.signed.append(app.name)
            signed_ready[app.name] = (
                result.signed_ipa,
                sha,
                result.expires_at,
                result.provisioned_devices,
            )
        except Exception as err:
            msg = str(err)
            print(f"[{app.name}] 签名失败：{msg}", flush=True)
            state.record_sign_error(app.name, msg)
            report.sign_errors[app.name] = msg
            _maybe_notify(
                state,
                f"sign:{app.name}",
                f"ipa-drop 签名失败：{app.name}",
                msg,
                cooldown,
                daemon_mode=daemon_mode,
            )

    if sign_only or dry_run:
        state.mark_sync()
        return report

    # 3. Install stage (per-app, per-device; offline/locked devices defer cleanly)
    for app in apps:
        if app.name not in signed_ready:
            continue
        signed_ipa, ipa_sha, ipa_expiry, provisioned_devices = signed_ready[app.name]
        target_devices = _filter_devices_for_app(app, devices, config.devices.aliases)
        if not target_devices:
            continue

        # Determine which devices actually need an install before unpacking the IPA
        pending_devices: list[DeviceInfo] = []
        for dev in target_devices:
            label = f"{app.name}@{dev.name}"
            if provisioned_devices and dev.udid not in provisioned_devices:
                msg = f"描述文件未包含设备 {dev.name}（{dev.udid}），请在设备解锁连接时执行一次 sign --force 注册设备"
                print(f"[{label}] 跳过：{msg}", flush=True)
                report.deferred[label] = msg
                continue

            prev_install = state.get_install(app.name, dev.udid)
            if not force_install and prev_install.get("ipa_sha256") == ipa_sha and prev_install.get("last_status") == "ok":
                print(f"[{label}] 已是最新签名，无需推送", flush=True)
                report.up_to_date.append(label)
                continue
            pending_devices.append(dev)

        if not pending_devices:
            continue

        with tempfile.TemporaryDirectory(prefix="ipa-drop-install-") as temp:
            unpacked_app = unpack_ipa(signed_ipa, Path(temp))
            info = plistlib.loads((unpacked_app / "Info.plist").read_bytes())
            bundle_id = str(info["CFBundleIdentifier"])

            for dev in pending_devices:
                label = f"{app.name}@{dev.name}"
                try:
                    verify_signed_app(
                        unpacked_app,
                        bundle_id,
                        config.signing.team_id,
                        min_valid_days=0.0,
                        required_udid=dev.udid,
                        check_certificate=False,
                    )
                    candidate_ips: list[str] = []
                    if not dev.reachable and config.devices.remote.enabled:
                        candidate_ips = resolve_remote_hosts(config.devices, dev.name, dev.udid)
                        for ip in auto_ts_hosts.get(dev.udid, []):
                            if ip not in candidate_ips:
                                candidate_ips.append(ip)
                    bonjour = BonjourRecord.from_dict(state.get_bonjour(dev.udid)) if candidate_ips else None
                    remote_ip = (
                        pick_reachable_remote_ip(candidate_ips, remote_port=bonjour.remote_port)
                        if (candidate_ips and bonjour)
                        else None
                    )
                    if remote_ip and bonjour:
                        print(f"[{label}] 局域网不可达，启用远程 VPN 桥接推送（{remote_ip}）...", flush=True)
                        prev_tunnel_port = bonjour.last_tunnel_port
                        with RemoteRelay(
                            remote_ip=remote_ip,
                            bonjour=bonjour,
                            interface=config.devices.remote.interface,
                            tunnel_port_window=config.devices.remote.tunnel_port_window,
                            ready_wait=config.devices.remote.ready_wait_seconds,
                            on_tunnel_port=lambda p, u=dev.udid: state.update_tunnel_port(u, p),
                        ) as relay:
                            try:
                                short_ver, build_ver = install_app(
                                    dev,
                                    unpacked_app,
                                    signed_ipa=signed_ipa,
                                    timeout=config.devices.install_timeout_seconds,
                                )
                            except Exception as first_err:
                                detected = relay.detected_tunnel_port
                                err_low = str(first_err).lower()
                                need_retry = (
                                    detected is not None
                                    and ("tunnel" in err_low or "remotepairingerror" in err_low)
                                    and (
                                        prev_tunnel_port is None
                                        or not (prev_tunnel_port <= detected <= prev_tunnel_port + config.devices.remote.tunnel_port_window)
                                    )
                                )
                                if not need_retry:
                                    raise
                                print(f"[{label}] 检测到新隧道端口 {detected}，已扩展转发窗口，重试一次...", flush=True)
                                time.sleep(1.0)
                                short_ver, build_ver = install_app(
                                    dev,
                                    unpacked_app,
                                    signed_ipa=signed_ipa,
                                    timeout=config.devices.install_timeout_seconds,
                                )
                    else:
                        print(f"[{label}] 正在推送安装（{dev.transport}/{dev.tunnel_state}）...", flush=True)
                        short_ver, build_ver = install_app(
                            dev,
                            unpacked_app,
                            signed_ipa=signed_ipa,
                            timeout=config.devices.install_timeout_seconds,
                        )
                    state.record_install_success(
                        app.name,
                        dev.udid,
                        dev.name,
                        ipa_sha256=ipa_sha,
                        expires_at=ipa_expiry,
                    )
                    state.clear_notification(f"warn:{app.name}:{dev.udid}")
                    print(
                        f"[{label}] 推送成功：{short_ver} ({build_ver})，有效至 {_format_local_time(ipa_expiry)}",
                        flush=True,
                    )
                    report.installed.append(label)
                except Exception as err:
                    err_text = str(err)
                    kind = classify_install_error(err_text)
                    state.record_install_failure(
                        app.name,
                        dev.udid,
                        dev.name,
                        status=kind,
                        error=err_text,
                    )
                    if kind in {"offline", "locked"}:
                        hint = "设备已锁屏，解锁后下次自动重试" if kind == "locked" else "设备未连接/离线，上线后下次自动重试"
                        print(f"[{label}] 暂缓安装（{hint}）", flush=True)
                        report.deferred[label] = hint
                    else:
                        print(f"[{label}] 安装失败：{err_text}", flush=True)
                        report.install_errors[label] = err_text

                    # Warn via macOS notification if device's previously installed build is expiring soon
                    prev = state.get_install(app.name, dev.udid)
                    installed_exp = parse_iso(prev.get("expires_at"))
                    if installed_exp is None or (installed_exp - utc_now()).total_seconds() / 86400.0 < config.signing.warn_before_days:
                        action_hint = "请解锁设备以便后台推送续签" if kind == "locked" else "请将设备连上同一 Wi-Fi 或 USB 以便推送续签"
                        _maybe_notify(
                            state,
                            f"warn:{app.name}:{dev.udid}",
                            f"ipa-drop 续签提醒：{app.name} → {dev.name}",
                            action_hint,
                            cooldown,
                            daemon_mode=daemon_mode,
                        )

    if daemon_mode and config.daemon.notify_on_success and report.installed:
        send_notification(
            "ipa-drop 自动续签完成",
            f"已推送：{', '.join(report.installed)}",
        )

    state.mark_sync()
    return report
