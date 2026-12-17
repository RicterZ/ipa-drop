"""devicectl wrapper for discovering paired physical iOS devices and installing apps."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

from .config import DevicesConfig
from .signer import ensure_developer_dir


@dataclass(frozen=True)
class DeviceInfo:
    name: str
    identifier: str  # CoreDevice UUID used by devicectl --device
    udid: str        # Hardware UDID used in ProvisionedDevices
    device_type: str
    transport: str   # wired | localNetwork | unknown
    tunnel_state: str  # connected | disconnected | unavailable | unknown
    paired: bool

    @property
    def reachable(self) -> bool:
        return self.paired and (
            self.tunnel_state == "connected" or self.transport in {"wired", "localNetwork"}
        )


def _devicectl_json(args: list[str], timeout: int = 120) -> dict:
    ensure_developer_dir()
    with tempfile.TemporaryDirectory(prefix="ipa-drop-dev-") as temp:
        out_path = Path(temp) / "out.json"
        proc = subprocess.run(
            ["xcrun", "devicectl", *args, "--json-output", str(out_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(err or f"devicectl 退出码 {proc.returncode}")
        if not out_path.is_file():
            raise RuntimeError("devicectl 未输出 JSON 结果")
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        return payload.get("result", payload)


def parse_devices(raw_devices: list[dict], config: DevicesConfig) -> list[DeviceInfo]:
    """Filter raw devicectl device dicts into paired physical iPhone/iPad devices."""
    alias_by_name = {k.casefold(): v.casefold() for k, v in config.aliases.items()}
    only_set = {x.casefold() for x in config.only}
    exclude_set = {x.casefold() for x in config.exclude}

    # Resolve alias names in `only` / `exclude` to UDIDs as well
    only_udids = {alias_by_name[x] for x in only_set if x in alias_by_name}
    exclude_udids = {alias_by_name[x] for x in exclude_set if x in alias_by_name}

    results: list[DeviceInfo] = []
    for raw in raw_devices:
        props = raw.get("properties", {})
        hardware = props.get("hardware", raw.get("hardwareProperties", {}))
        state = props.get("state", raw.get("deviceProperties", {}))
        conn = props.get("connection", raw.get("connectionProperties", {}))

        if hardware.get("reality") != "physical":
            continue
        dev_type = str(hardware.get("deviceType", ""))
        if dev_type not in {"iPhone", "iPad"}:
            continue
        paired = conn.get("pairingState") == "paired"
        if not paired:
            continue

        udid = str(hardware.get("udid", ""))
        name = str(state.get("name", udid))
        identifier = str(raw.get("identifier", ""))

        # If this device's name has an explicit alias UDID, skip retired same-name devices
        expected_udid = alias_by_name.get(name.casefold())
        if expected_udid and udid.casefold() != expected_udid:
            continue

        keys = {name.casefold(), udid.casefold(), identifier.casefold()}
        if exclude_set and (keys & (exclude_set | exclude_udids)):
            continue
        if only_set and not (keys & (only_set | only_udids)):
            continue

        results.append(
            DeviceInfo(
                name=name,
                identifier=identifier,
                udid=udid,
                device_type=dev_type,
                transport=str(conn.get("transportType") or "unknown"),
                tunnel_state=str(conn.get("tunnelState") or "unknown"),
                paired=paired,
            )
        )
    return results


def list_devices(config: DevicesConfig, filter_names: list[str] | None = None) -> list[DeviceInfo]:
    data = _devicectl_json(["list", "devices"], timeout=60)
    devices = parse_devices(data.get("devices", []), config)
    if not filter_names:
        return devices

    alias_by_name = {k.casefold(): v.casefold() for k, v in config.aliases.items()}
    wanted: set[str] = set()
    for item in filter_names:
        low = item.casefold()
        wanted.add(low)
        if low in alias_by_name:
            wanted.add(alias_by_name[low])

    matched = [
        d
        for d in devices
        if d.name.casefold() in wanted
        or d.udid.casefold() in wanted
        or d.identifier.casefold() in wanted
    ]
    return matched


def classify_install_error(message: str) -> str:
    lower = message.lower()
    if any(tok in lower for tok in ("locked", "unlock", "passcode", "devicelocked")):
        return "locked"
    if any(
        tok in lower
        for tok in (
            "not connected",
            "not currently reachable",
            "unavailable",
            "timed out",
            "timeout",
            "unreachable",
            "could not connect",
            "no route",
            "disconnected",
            "offline",
        )
    ):
        return "offline"
    return "error"


def _install_via_ideviceinstaller(udid: str, ipa_path: Path, timeout: int = 180) -> bool:
    """Fallback installer via libimobiledevice (usbmuxd USB / Wi-Fi sync).
    Does NOT require mounting the Developer Disk Image, so it works even while locked.
    """
    binary = shutil.which("ideviceinstaller")
    if not binary or not ipa_path.is_file():
        return False
    # Try USB first, then network (-n) for Wi-Fi Sync enabled devices
    for extra in ([], ["-n"]):
        proc = subprocess.run(
            [binary, *extra, "-u", udid, "install", str(ipa_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode == 0:
            return True
    return False


def install_app(
    device: DeviceInfo,
    app_path: Path,
    *,
    signed_ipa: Path | None = None,
    timeout: int = 180,
) -> tuple[str, str]:
    """Install a .app onto a paired device via devicectl, falling back to
    ideviceinstaller (no DDI required) when the device is locked for DDI mount.
    """
    info = plistlib.loads((app_path / "Info.plist").read_bytes())
    bundle_id = str(info["CFBundleIdentifier"])
    short_ver = str(info.get("CFBundleShortVersionString", ""))
    build_ver = str(info.get("CFBundleVersion", ""))

    used_fallback = False
    try:
        _devicectl_json(
            [
                "device",
                "install",
                "app",
                "--device",
                device.identifier,
                "--timeout",
                str(timeout),
                str(app_path),
            ],
            timeout=timeout + 30,
        )
    except Exception as err:
        # When CoreDevice fails to mount DDI because device is locked, try ideviceinstaller (no DDI needed)
        if signed_ipa and classify_install_error(str(err)) == "locked":
            if _install_via_ideviceinstaller(device.udid, signed_ipa, timeout=timeout):
                used_fallback = True
            else:
                raise
        else:
            raise

    if used_fallback:
        return short_ver, build_ver

    # Verify installed version on device (best-effort if device locks immediately after install)
    try:
        apps_result = _devicectl_json(
            ["device", "info", "apps", "--device", device.identifier, "--timeout", "60"],
            timeout=90,
        )
    except Exception as err:
        if classify_install_error(str(err)) == "locked":
            return short_ver, build_ver
        raise

    matches = [
        item
        for item in apps_result.get("apps", [])
        if item.get("bundleIdentifier") == bundle_id
    ]
    if len(matches) != 1:
        raise RuntimeError(f"安装后未在设备上找到应用：{bundle_id}")
    installed = matches[0]
    if str(installed.get("bundleVersion", "")) != build_ver or str(installed.get("version", "")) != short_ver:
        raise RuntimeError(
            f"设备上版本不匹配：期望 {short_ver} ({build_ver})，"
            f"实际 {installed.get('version')} ({installed.get('bundleVersion')})"
        )
    return short_ver, build_ver
