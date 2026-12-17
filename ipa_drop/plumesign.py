"""Non-Xcode signing backend powered by claration/Impactor's `plumesign` CLI."""
from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

from .profile import earliest_expiry, inspect_ipa_profiles
from .signer import SignResult, unpack_ipa, verify_signed_app


def find_plumesign(configured: Path | None = None, root: Path | None = None) -> Path:
    candidates: list[Path] = []
    if configured:
        candidates.append(configured)
    if root:
        candidates.append(root / ".bin/plumesign")
    which = shutil.which("plumesign")
    if which:
        candidates.append(Path(which))
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise RuntimeError(
        "未找到 plumesign 可执行文件。请下载 plumesign-macos-universal 到 .bin/plumesign "
        "（https://github.com/claration/Impactor/releases）或在 config.toml 中配置 plumesign_bin。"
    )


def list_accounts(binary: Path) -> str:
    proc = subprocess.run(
        [str(binary), "account", "list"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0 and not output:
        raise RuntimeError(f"plumesign account list 失败（退出码 {proc.returncode}）")
    return output


def has_logged_in_account(binary: Path) -> tuple[bool, str]:
    try:
        out = list_accounts(binary)
    except Exception as err:
        return False, str(err)
    lower = out.lower()
    if not out or "no accounts" in lower or "no saved accounts" in lower or "not logged in" in lower:
        return False, out or "未登录"
    return True, out


def login_interactive(binary: Path, email: str | None = None) -> int:
    cmd = [str(binary), "account", "login"]
    if email:
        cmd += ["-u", email]
    return subprocess.run(cmd).returncode


def _summarize_plumesign_error(log_path: Path, returncode: int) -> str:
    text = log_path.read_text(errors="replace") if log_path.is_file() else ""
    lower = text.lower()
    if any(k in lower for k in ("no account", "not logged in", "login", "unauthorized", "invalid credentials", "session")):
        return f"plumesign Apple ID 未登录或会话失效，请运行 `./ipa-drop login` 重新登录。日志：{log_path}"
    if "maximum number of" in lower or "app id limit" in lower:
        return f"免费账号 7 天内 App ID 数量已达上限（10 个）。日志：{log_path}"
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    tail = lines[-1] if lines else f"plumesign 退出码 {returncode}"
    return f"plumesign 签名失败：{tail}（日志：{log_path}）"


def sign_with_plumesign(
    input_path: Path,
    output_dir: Path,
    team_id: str,
    *,
    binary: Path,
    min_valid_days: float = 5.0,
    preserve_bundle_id: bool = True,
    timeout: int = 300,
) -> SignResult:
    """Sign a .ipa or .app using plumesign (--apple-id) without Xcode."""
    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "sign.log"

    with tempfile.TemporaryDirectory(prefix="ipa-drop-plume-") as temp:
        ws = Path(temp)
        if input_path.is_dir():
            # Pack .app into a clean unsigned .ipa for plumesign
            payload = ws / "input/Payload"
            payload.mkdir(parents=True)
            app_copy = payload / input_path.name
            subprocess.run(["ditto", str(input_path), str(app_copy)], check=True)
            info = plistlib.loads((app_copy / "Info.plist").read_bytes())
            src_ipa = ws / "input.ipa"
            subprocess.run(["ditto", "-c", "-k", "--keepParent", str(payload), str(src_ipa)], check=True)
        else:
            src_ipa = input_path
            unpacked = unpack_ipa(input_path, ws / "inspect")
            info = plistlib.loads((unpacked / "Info.plist").read_bytes())

        bundle_id = str(info["CFBundleIdentifier"])
        candidate_ipa = ws / "signed.ipa"

        cmd = [
            str(binary),
            "sign",
            "--package",
            str(src_ipa),
            "--apple-id",
            "--output",
            str(candidate_ipa),
        ]
        if preserve_bundle_id:
            cmd += ["--custom-identifier", bundle_id]

        with log_path.open("wb") as log_file:
            proc = subprocess.run(
                cmd,
                cwd=str(ws),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        if proc.returncode != 0 or not candidate_ipa.is_file():
            raise RuntimeError(_summarize_plumesign_error(log_path, proc.returncode))

        # Verify resulting IPA structure, signature, and embedded provisioning profiles
        verify_app = unpack_ipa(candidate_ipa, ws / "verify")
        actual_info = plistlib.loads((verify_app / "Info.plist").read_bytes())
        actual_bundle_id = str(actual_info["CFBundleIdentifier"])
        profiles = verify_signed_app(
            verify_app,
            actual_bundle_id,
            team_id,
            min_valid_days=min_valid_days,
            check_certificate=False,
        )

        final_ipa = output_dir / "signed.ipa"
        os.replace(candidate_ipa, final_ipa)

    expires = earliest_expiry(profiles)
    assert expires is not None
    device_sets = [set(p.devices) for p in profiles]
    common_devices = sorted(set.intersection(*device_sets)) if device_sets else []
    bundle_ids = [p.app_id.split(".", 1)[1] if "." in p.app_id else p.app_id for p in profiles]

    return SignResult(
        signed_ipa=final_ipa,
        bundle_ids=bundle_ids,
        profiles=profiles,
        expires_at=expires,
        provisioned_devices=common_devices,
        log_path=log_path,
    )
