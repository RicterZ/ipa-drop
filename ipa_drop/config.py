"""Configuration loading and app input discovery."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT / "config.toml"


@dataclass
class SigningConfig:
    backend: str = "plumesign"  # "plumesign" (no Xcode) or "xcode"
    team_id: str = ""
    renew_before_days: float = 2.0
    min_valid_days: float = 5.0
    warn_before_days: float = 1.5
    entitlements_dir: Path | None = None
    plumesign_bin: Path | None = None
    preserve_bundle_id: bool = True
    timeout_seconds: int = 300


@dataclass
class DaemonConfig:
    label: str = "local.ipa-drop.agent"
    interval_minutes: int = 30
    notify_on_success: bool = False
    notify_cooldown_hours: float = 6.0


@dataclass
class RemoteRelayConfig:
    enabled: bool = True
    interface: str = "auto"  # "auto" or explicit interface name such as "en0"
    hosts: dict[str, list[str]] = field(default_factory=dict)  # device name/UDID -> candidate VPN IPs
    auto_discover_tailscale: bool = True
    tunnel_port_window: int = 60
    ready_wait_seconds: float = 3.0


@dataclass
class DevicesConfig:
    aliases: dict[str, str] = field(default_factory=dict)
    only: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    install_timeout_seconds: int = 180
    remote: RemoteRelayConfig = field(default_factory=RemoteRelayConfig)


@dataclass
class AppEntry:
    name: str
    source_path: Path
    entitlements_dir: Path | None = None
    devices: list[str] | None = None  # optional per-app device filter


@dataclass
class Config:
    root: Path
    signing: SigningConfig
    daemon: DaemonConfig
    devices: DevicesConfig
    scan_dir: Path
    state_dir: Path
    output_dir: Path
    apps: dict[str, AppEntry]

    def signed_dir(self, app_name: str) -> Path:
        return self.output_dir / app_name / "signed"

    def signed_ipa(self, app_name: str) -> Path:
        return self.signed_dir(app_name) / "signed.ipa"


def _resolve_path(base: Path, raw: str | None) -> Path | None:
    if not raw:
        return None
    p = Path(raw).expanduser()
    return p if p.is_absolute() else (base / p).resolve()


def load_config(config_path: Path | None = None) -> Config:
    path = (config_path or DEFAULT_CONFIG_PATH).resolve()
    base = path.parent
    raw: dict = {}
    if path.is_file():
        raw = tomllib.loads(path.read_text(encoding="utf-8"))

    signing_raw = raw.get("signing", {})
    default_ent_dir = _resolve_path(base, signing_raw.get("entitlements_dir"))
    if default_ent_dir is None and (base / "entitlements").is_dir():
        default_ent_dir = (base / "entitlements").resolve()

    plumesign_bin = _resolve_path(base, signing_raw.get("plumesign_bin"))
    if plumesign_bin is None:
        local_bin = base / ".bin/plumesign"
        if local_bin.is_file():
            plumesign_bin = local_bin.resolve()

    signing = SigningConfig(
        backend=str(signing_raw.get("backend", "plumesign")).lower(),
        team_id=str(signing_raw.get("team_id", "")).strip(),
        renew_before_days=float(signing_raw.get("renew_before_days", 2.0)),
        min_valid_days=float(signing_raw.get("min_valid_days", 5.0)),
        warn_before_days=float(signing_raw.get("warn_before_days", 1.5)),
        entitlements_dir=default_ent_dir,
        plumesign_bin=plumesign_bin,
        preserve_bundle_id=bool(signing_raw.get("preserve_bundle_id", True)),
        timeout_seconds=max(30, int(signing_raw.get("timeout_seconds", 300))),
    )

    daemon_raw = raw.get("daemon", {})
    daemon = DaemonConfig(
        label=str(daemon_raw.get("label", "local.ipa-drop.agent")),
        interval_minutes=max(5, int(daemon_raw.get("interval_minutes", 30))),
        notify_on_success=bool(daemon_raw.get("notify_on_success", False)),
        notify_cooldown_hours=float(daemon_raw.get("notify_cooldown_hours", 6.0)),
    )

    devices_raw = raw.get("devices", {})
    aliases = {
        str(k): str(v)
        for k, v in devices_raw.get("aliases", {}).items()
    }
    remote_raw = devices_raw.get("remote", {})
    remote_hosts: dict[str, list[str]] = {}
    for k, v in remote_raw.get("hosts", {}).items():
        if isinstance(v, list):
            ips = [str(item).strip() for item in v if str(item).strip()]
        else:
            ip = str(v).strip()
            ips = [ip] if ip else []
        if ips:
            remote_hosts[str(k)] = ips
    remote = RemoteRelayConfig(
        enabled=bool(remote_raw.get("enabled", True)),
        interface=str(remote_raw.get("interface", "auto")).strip() or "auto",
        hosts=remote_hosts,
        auto_discover_tailscale=bool(remote_raw.get("auto_discover_tailscale", True)),
        tunnel_port_window=max(10, int(remote_raw.get("tunnel_port_window", 60))),
        ready_wait_seconds=max(0.5, float(remote_raw.get("ready_wait_seconds", 3.0))),
    )
    devices = DevicesConfig(
        aliases=aliases,
        only=[str(x) for x in devices_raw.get("only", [])],
        exclude=[str(x) for x in devices_raw.get("exclude", [])],
        install_timeout_seconds=max(30, int(devices_raw.get("install_timeout_seconds", 180))),
        remote=remote,
    )

    apps_raw = raw.get("apps", {})
    scan_dir = _resolve_path(base, apps_raw.get("scan_dir", "ipas")) or (base / "ipas")
    state_dir = _resolve_path(base, raw.get("state_dir", ".state")) or (base / ".state")
    output_dir = _resolve_path(base, raw.get("output_dir", ".build")) or (base / ".build")

    apps: dict[str, AppEntry] = {}

    # 1. Explicit entries from [apps.<name>]
    for key, val in apps_raw.items():
        if not isinstance(val, dict):
            continue
        fallback = _resolve_path(base, val.get("path"))
        # Prefer ipas/<name>.ipa or ipas/<name>.app if present
        candidate_ipa = scan_dir / f"{key}.ipa"
        candidate_app = scan_dir / f"{key}.app"
        if candidate_ipa.is_file():
            source = candidate_ipa.resolve()
        elif candidate_app.is_dir():
            source = candidate_app.resolve()
        elif fallback is not None:
            source = fallback
        else:
            continue
        ent_dir = _resolve_path(base, val.get("entitlements_dir")) or default_ent_dir
        app_devices = [str(d) for d in val["devices"]] if "devices" in val else None
        apps[key] = AppEntry(
            name=key,
            source_path=source,
            entitlements_dir=ent_dir,
            devices=app_devices,
        )

    # 2. Auto-discovered packages from scan_dir (ipas/*.ipa and ipas/*.app)
    if scan_dir.is_dir():
        for entry in sorted(scan_dir.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.suffix.lower() not in {".ipa", ".app"}:
                continue
            if entry.suffix.lower() == ".ipa" and not entry.is_file():
                continue
            if entry.suffix.lower() == ".app" and not entry.is_dir():
                continue
            name = entry.stem
            if name not in apps:
                apps[name] = AppEntry(
                    name=name,
                    source_path=entry.resolve(),
                    entitlements_dir=default_ent_dir,
                )

    return Config(
        root=base,
        signing=signing,
        daemon=daemon,
        devices=devices,
        scan_dir=scan_dir,
        state_dir=state_dir,
        output_dir=output_dir,
        apps=apps,
    )


def resolve_app_targets(config: Config, names: list[str] | None = None) -> list[AppEntry]:
    """Resolve CLI app names or direct .ipa/.app paths into AppEntry objects."""
    if not names:
        return list(config.apps.values())
    resolved: list[AppEntry] = []
    for raw in names:
        if raw in config.apps:
            resolved.append(config.apps[raw])
            continue
        p = Path(raw).expanduser()
        if p.suffix.lower() in {".ipa", ".app"} and p.exists():
            resolved.append(
                AppEntry(
                    name=p.stem,
                    source_path=p.resolve(),
                    entitlements_dir=config.signing.entitlements_dir,
                )
            )
            continue
        raise RuntimeError(f"找不到应用或安装包：{raw}")
    return resolved


def resolve_remote_hosts(devices: DevicesConfig, device_name: str, udid: str) -> list[str]:
    """Resolve configured remote VPN/Tailscale candidate IPs for a device by UDID, name, or alias."""
    if not devices.remote.enabled or not devices.remote.hosts:
        return []
    hosts_cf = {k.casefold(): v for k, v in devices.remote.hosts.items()}
    if udid.casefold() in hosts_cf:
        return list(hosts_cf[udid.casefold()])
    if device_name.casefold() in hosts_cf:
        return list(hosts_cf[device_name.casefold()])
    for alias, alias_udid in devices.aliases.items():
        if alias_udid.casefold() == udid.casefold() and alias.casefold() in hosts_cf:
            return list(hosts_cf[alias.casefold()])
    return []


def resolve_remote_host(devices: DevicesConfig, device_name: str, udid: str) -> str | None:
    """Return the first configured remote VPN/Tailscale IP for a device, if any."""
    hosts = resolve_remote_hosts(devices, device_name, udid)
    return hosts[0] if hosts else None
