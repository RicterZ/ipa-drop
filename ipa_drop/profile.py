"""Provisioning profile parsing, inspection, and safe backup/rotation."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import datetime as dt
from pathlib import Path
import plistlib
import shutil
import subprocess
import zipfile

PROFILE_DIRS = (
    Path("Library/Developer/Xcode/UserData/Provisioning Profiles"),
    Path("Library/MobileDevice/Provisioning Profiles"),
)


@dataclass(frozen=True)
class ProfileInfo:
    path: str
    app_id: str
    team_ids: list[str]
    devices: list[str]
    created_at: dt.datetime
    expires_at: dt.datetime
    entitlements: dict

    @property
    def remaining(self) -> dt.timedelta:
        return self.expires_at - dt.datetime.now(dt.timezone.utc)

    @property
    def remaining_days(self) -> float:
        return self.remaining.total_seconds() / 86400.0


def _ensure_utc(value: dt.datetime) -> dt.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)


def decode_profile_bytes(raw: bytes) -> dict:
    """Extract the embedded XML plist from a CMS-signed .mobileprovision blob."""
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>")
    if start != -1 and end != -1 and end > start:
        return plistlib.loads(raw[start : end + len(b"</plist>")])
    # Fallback to `security cms -D` if plist is binary/non-standard
    result = subprocess.run(
        ["security", "cms", "-D"],
        input=raw,
        capture_output=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"无法解析描述文件：{result.stderr.decode(errors='replace').strip()}")
    return plistlib.loads(result.stdout)


def parse_profile_bytes(raw: bytes, label: str = "<memory>") -> ProfileInfo:
    data = decode_profile_bytes(raw)
    entitlements = data.get("Entitlements", {})
    return ProfileInfo(
        path=label,
        app_id=str(entitlements.get("application-identifier", "")),
        team_ids=[str(t) for t in data.get("TeamIdentifier", [])],
        devices=[str(d) for d in data.get("ProvisionedDevices", [])],
        created_at=_ensure_utc(data["CreationDate"]),
        expires_at=_ensure_utc(data["ExpirationDate"]),
        entitlements=entitlements,
    )


def parse_profile_file(path: Path) -> ProfileInfo:
    return parse_profile_bytes(path.read_bytes(), label=str(path))


def inspect_app_profiles(app_dir: Path) -> list[ProfileInfo]:
    """Read embedded.mobileprovision from a .app and all nested .appex bundles."""
    profiles: list[ProfileInfo] = []
    main_profile = app_dir / "embedded.mobileprovision"
    if main_profile.is_file():
        profiles.append(parse_profile_file(main_profile))
    for ext_profile in sorted(app_dir.glob("PlugIns/*.appex/embedded.mobileprovision")):
        profiles.append(parse_profile_file(ext_profile))
    return profiles


def inspect_ipa_profiles(ipa_path: Path) -> list[ProfileInfo]:
    """Inspect embedded provisioning profiles inside a .ipa without unpacking."""
    if not ipa_path.is_file():
        return []
    profiles: list[ProfileInfo] = []
    with zipfile.ZipFile(ipa_path) as archive:
        names = [
            name
            for name in sorted(archive.namelist())
            if name.endswith("/embedded.mobileprovision")
            and name.startswith("Payload/")
        ]
        for name in names:
            profiles.append(parse_profile_bytes(archive.read(name), label=f"{ipa_path}:{name}"))
    return profiles


def earliest_expiry(profiles: list[ProfileInfo]) -> dt.datetime | None:
    if not profiles:
        return None
    return min(p.expires_at for p in profiles)


def prune_old_backups(backup_root: Path, keep: int = 3) -> None:
    if not backup_root.is_dir():
        return
    dirs = sorted(
        (d for d in backup_root.iterdir() if d.is_dir()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in dirs[keep:]:
        shutil.rmtree(stale, ignore_errors=True)


@contextmanager
def rotate_cached_profiles(
    bundle_ids: list[str],
    team_id: str,
    backup_dir: Path,
    *,
    home: Path | None = None,
):
    """Move locally cached profiles for bundle_ids out of Xcode's cache so
    `-allowProvisioningUpdates` requests fresh 7-day profiles from Apple.
    Restores moved profiles if signing fails.
    """
    base_home = home or Path.home()
    target_app_ids = {f"{team_id}.{bid}" for bid in bundle_ids}
    moved: list[tuple[Path, Path]] = []
    try:
        for index, rel_dir in enumerate(PROFILE_DIRS):
            folder = base_home / rel_dir
            if not folder.is_dir():
                continue
            for profile_file in folder.glob("*.mobileprovision"):
                try:
                    info = parse_profile_file(profile_file)
                except Exception:
                    continue
                if info.app_id not in target_app_ids:
                    continue
                dest = backup_dir / str(index) / profile_file.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(profile_file), str(dest))
                moved.append((profile_file, dest))
        yield moved
    except BaseException:
        for original, saved in moved:
            if not original.exists() and saved.exists():
                original.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, original)
        raise
