"""Persistent state tracking for signed IPAs, device installs, and notification throttling."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def parse_iso(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_fingerprint(path: Path) -> str:
    """Compute a fast fingerprint of a .ipa file or .app directory to detect updates."""
    if path.is_file():
        st = path.stat()
        return f"file:{st.st_size}:{st.st_mtime_ns}"
    if path.is_dir():
        info = path / "Info.plist"
        info_mtime = info.stat().st_mtime_ns if info.is_file() else 0
        dir_mtime = path.stat().st_mtime_ns
        return f"dir:{dir_mtime}:{info_mtime}"
    return "missing"


class StateStore:
    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.path = state_dir / "state.json"
        self.data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"apps": {}, "installs": {}, "notifications": {}, "bonjour": {}, "last_sync": None}
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            loaded.setdefault("apps", {})
            loaded.setdefault("installs", {})
            loaded.setdefault("notifications", {})
            loaded.setdefault("bonjour", {})
            loaded.setdefault("last_sync", None)
            return loaded
        except (OSError, json.JSONDecodeError):
            return {"apps": {}, "installs": {}, "notifications": {}, "bonjour": {}, "last_sync": None}

    def save(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def get_app(self, app_name: str) -> dict[str, Any]:
        return self.data["apps"].get(app_name, {})

    def record_sign(
        self,
        app_name: str,
        *,
        signed_ipa: Path,
        ipa_sha256: str,
        source_fp: str,
        bundle_ids: list[str],
        expires_at: dt.datetime,
        provisioned_devices: list[str],
    ) -> None:
        self.data["apps"][app_name] = {
            "signed_ipa": str(signed_ipa),
            "ipa_sha256": ipa_sha256,
            "source_fingerprint": source_fp,
            "bundle_ids": bundle_ids,
            "signed_at": iso_now(),
            "expires_at": expires_at.astimezone(dt.timezone.utc).isoformat(timespec="seconds"),
            "provisioned_devices": provisioned_devices,
            "last_sign_error": None,
        }
        self.save()

    def record_sign_error(self, app_name: str, error: str) -> None:
        entry = self.data["apps"].setdefault(app_name, {})
        entry["last_sign_error"] = error
        entry["last_sign_error_at"] = iso_now()
        self.save()

    def _install_key(self, app_name: str, udid: str) -> str:
        return f"{app_name}::{udid}"

    def get_install(self, app_name: str, udid: str) -> dict[str, Any]:
        return self.data["installs"].get(self._install_key(app_name, udid), {})

    def record_install_success(
        self,
        app_name: str,
        udid: str,
        device_name: str,
        *,
        ipa_sha256: str,
        expires_at: dt.datetime,
    ) -> None:
        self.data["installs"][self._install_key(app_name, udid)] = {
            "app": app_name,
            "udid": udid,
            "device_name": device_name,
            "ipa_sha256": ipa_sha256,
            "expires_at": expires_at.astimezone(dt.timezone.utc).isoformat(timespec="seconds"),
            "installed_at": iso_now(),
            "last_status": "ok",
            "last_error": None,
        }
        self.save()

    def record_install_failure(
        self,
        app_name: str,
        udid: str,
        device_name: str,
        *,
        status: str,
        error: str,
    ) -> None:
        key = self._install_key(app_name, udid)
        entry = self.data["installs"].setdefault(key, {"app": app_name, "udid": udid})
        entry["device_name"] = device_name
        entry["last_status"] = status
        entry["last_error"] = error
        entry["last_attempt_at"] = iso_now()
        self.save()

    def should_notify(self, key: str, cooldown_hours: float) -> bool:
        last = parse_iso(self.data["notifications"].get(key))
        if last is None:
            return True
        return (utc_now() - last) >= dt.timedelta(hours=cooldown_hours)

    def mark_notified(self, key: str) -> None:
        self.data["notifications"][key] = iso_now()
        self.save()

    def clear_notification(self, key: str) -> None:
        if key in self.data["notifications"]:
            del self.data["notifications"][key]
            self.save()

    def mark_sync(self) -> None:
        self.data["last_sync"] = iso_now()
        self.save()

    def get_bonjour(self, udid: str) -> dict[str, Any]:
        return self.data["bonjour"].get(udid, {})

    def record_bonjour(self, udid: str, record: dict[str, Any]) -> None:
        existing = self.data["bonjour"].get(udid, {})
        merged = {**existing, **record, "updated_at": iso_now()}
        self.data["bonjour"][udid] = merged
        self.save()

    def update_tunnel_port(self, udid: str, port: int) -> None:
        entry = self.data["bonjour"].setdefault(udid, {})
        entry["last_tunnel_port"] = int(port)
        entry["updated_at"] = iso_now()
        self.save()
