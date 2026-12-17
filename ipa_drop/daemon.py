"""macOS LaunchAgent management for background automatic renewal."""
from __future__ import annotations

import os
from pathlib import Path
import plistlib
import subprocess
import sys

from .config import Config


def plist_path(config: Config, home: Path | None = None) -> Path:
    base = home or Path.home()
    return base / "Library/LaunchAgents" / f"{config.daemon.label}.plist"


def log_path(config: Config) -> Path:
    return config.state_dir / "daemon.log"


def build_agent_plist(config: Config, *, python_bin: str | None = None) -> dict:
    py = python_bin or sys.executable
    cli_script = str((config.root / "ipa-drop.py").resolve())
    log = str(log_path(config))
    return {
        "Label": config.daemon.label,
        "ProgramArguments": [py, cli_script, "sync", "--daemon"],
        "WorkingDirectory": str(config.root),
        "RunAtLoad": True,
        "StartInterval": config.daemon.interval_minutes * 60,
        "LimitLoadToSessionType": "Aqua",
        "ProcessType": "Background",
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "en_US.UTF-8",
            "PYTHONUNBUFFERED": "1",
        },
        "StandardOutPath": log,
        "StandardErrorPath": log,
    }


def install_daemon(config: Config) -> Path:
    config.state_dir.mkdir(parents=True, exist_ok=True)
    target = plist_path(config)
    target.parent.mkdir(parents=True, exist_ok=True)

    domain = f"gui/{os.getuid()}"
    # Unload existing agent if loaded
    subprocess.run(
        ["launchctl", "bootout", f"{domain}/{config.daemon.label}"],
        capture_output=True,
    )

    payload = build_agent_plist(config)
    with target.open("wb") as stream:
        plistlib.dump(payload, stream)

    proc = subprocess.run(
        ["launchctl", "bootstrap", domain, str(target)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"launchctl bootstrap 失败：{proc.stderr.strip() or proc.stdout.strip()}")
    return target


def uninstall_daemon(config: Config) -> bool:
    target = plist_path(config)
    domain = f"gui/{os.getuid()}"
    subprocess.run(
        ["launchctl", "bootout", f"{domain}/{config.daemon.label}"],
        capture_output=True,
    )
    if target.exists():
        target.unlink()
        return True
    return False


def daemon_status(config: Config) -> dict:
    target = plist_path(config)
    installed = target.is_file()
    domain = f"gui/{os.getuid()}"
    loaded = False
    last_exit: int | None = None
    if installed:
        proc = subprocess.run(
            ["launchctl", "print", f"{domain}/{config.daemon.label}"],
            capture_output=True,
            text=True,
        )
        loaded = proc.returncode == 0
        if loaded:
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("last exit code ="):
                    val = stripped.split("=", 1)[1].strip()
                    try:
                        last_exit = int(val)
                    except ValueError:
                        pass
    return {
        "label": config.daemon.label,
        "plist": str(target),
        "installed": installed,
        "loaded": loaded,
        "interval_minutes": config.daemon.interval_minutes,
        "last_exit_code": last_exit,
        "log": str(log_path(config)),
    }
