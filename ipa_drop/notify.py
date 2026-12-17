"""macOS user notifications via osascript (best-effort, never crashes callers)."""
from __future__ import annotations

import subprocess


def _escape_applescript(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def send_notification(title: str, message: str, *, subtitle: str = "") -> bool:
    parts = [f'display notification "{_escape_applescript(message)}" with title "{_escape_applescript(title)}"']
    if subtitle:
        parts.append(f'subtitle "{_escape_applescript(subtitle)}"')
    script = " ".join(parts)
    try:
        res = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            timeout=10,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
