"""Re-sign iOS .ipa / .app bundles using Xcode automatic signing with generic/platform=iOS."""
from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import hashlib
import os
from pathlib import Path, PurePosixPath
import plistlib
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile

from .profile import (
    ProfileInfo,
    earliest_expiry,
    inspect_app_profiles,
    prune_old_backups,
    rotate_cached_profiles,
)


@dataclass
class SignResult:
    signed_ipa: Path
    bundle_ids: list[str]
    profiles: list[ProfileInfo]
    expires_at: dt.datetime
    provisioned_devices: list[str]
    log_path: Path


def ensure_developer_dir() -> str:
    if "DEVELOPER_DIR" in os.environ:
        return os.environ["DEVELOPER_DIR"]
    result = subprocess.run(["xcode-select", "-p"], capture_output=True, text=True)
    selected = result.stdout.strip() if result.returncode == 0 else ""
    if not selected or not (Path(selected) / "usr/bin/xcodebuild").exists():
        selected = "/Applications/Xcode.app/Contents/Developer"
    os.environ["DEVELOPER_DIR"] = selected
    return selected


def unpack_ipa(ipa_path: Path, destination: Path) -> Path:
    """Safely extract an IPA (validating paths and symlinks) and return the .app path."""
    with zipfile.ZipFile(ipa_path) as archive:
        for item in archive.infolist():
            rel = PurePosixPath(item.filename)
            if rel.is_absolute() or ".." in rel.parts or "\\" in item.filename:
                raise RuntimeError(f"不安全的 IPA 路径：{item.filename}")
            if (item.external_attr >> 16) & 0o170000 == 0o120000:
                link = archive.read(item).decode("utf-8")
                target = destination / rel.parent / link
                if Path(link).is_absolute() or not target.resolve().is_relative_to(destination.resolve()):
                    raise RuntimeError(f"不安全的 IPA 符号链接：{item.filename}")
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ditto", "-x", "-k", str(ipa_path), str(destination)], check=True)
    apps = list((destination / "Payload").glob("*.app"))
    if len(apps) != 1 or apps[0].is_symlink():
        raise RuntimeError("IPA 的 Payload 必须包含且仅包含一个 .app")
    return apps[0]


def _extract_entitlements(bundle: Path, bundle_id: str, entitlements_dir: Path | None) -> dict:
    if entitlements_dir:
        supplied = entitlements_dir / f"{bundle_id}.plist"
        if supplied.is_file():
            return plistlib.loads(supplied.read_bytes())

    result = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", str(bundle)],
        capture_output=True,
    )
    if result.returncode == 0 and result.stdout.strip():
        return plistlib.loads(result.stdout)

    archived = bundle / "archived-expanded-entitlements.xcent"
    if archived.is_file():
        return plistlib.loads(archived.read_bytes())

    return {}


def build_signing_project(
    app: Path,
    workspace: Path,
    team_id: str,
    entitlements_dir: Path | None = None,
) -> tuple[Path, str, list[str]]:
    """Create a minimal Xcode project that only copies & signs prebuilt bundles."""
    bundles = sorted(app.rglob("*.appex"), key=lambda p: (-len(p.parts), str(p))) + [app]
    if list(app.glob("Watch/*.app")) or list(app.glob("AppClips/*.app")):
        raise RuntimeError("暂不支持含 Watch App 或 App Clip 的安装包")

    objects: dict = {
        "PROJECT": {
            "isa": "PBXProject",
            "buildConfigurationList": "PCONFIGS",
            "compatibilityVersion": "Xcode 14.0",
            "mainGroup": "GROUP",
            "projectDirPath": "",
            "projectRoot": "",
            "targets": [],
        },
        "GROUP": {"isa": "PBXGroup", "children": [], "sourceTree": "<group>"},
        "PCONFIGS": {
            "isa": "XCConfigurationList",
            "buildConfigurations": ["PCONFIG"],
            "defaultConfigurationIsVisible": 0,
            "defaultConfigurationName": "Release",
        },
        "PCONFIG": {"isa": "XCBuildConfiguration", "name": "Release", "buildSettings": {}},
    }

    targets: dict[Path, str] = {}
    bundle_ids: list[str] = []

    for index, bundle in enumerate(bundles):
        info = plistlib.loads((bundle / "Info.plist").read_bytes())
        bundle_id = info["CFBundleIdentifier"]
        if bundle_id in bundle_ids:
            raise RuntimeError(f"重复的 Bundle ID：{bundle_id}")
        bundle_ids.append(bundle_id)

        target = f"TARGET{index}"
        targets[bundle] = target

        entitlements = _extract_entitlements(bundle, bundle_id, entitlements_dir)
        for key in ("application-identifier", "com.apple.developer.team-identifier", "get-task-allow"):
            entitlements.pop(key, None)
        ent_file = workspace / f"{target}.entitlements"
        ent_file.write_bytes(plistlib.dumps(entitlements))

        # Remove old profile and signature only from the temporary working copy
        (bundle / "embedded.mobileprovision").unlink(missing_ok=True)
        shutil.rmtree(bundle / "_CodeSignature", ignore_errors=True)

        destination = '"$TARGET_BUILD_DIR/$FULL_PRODUCT_NAME"'
        script = f"set -eu\n/usr/bin/ditto {shlex.quote(str(bundle))} {destination}\n"

        dependencies: list[str] = []
        children = [c for c in bundles if c != bundle and c.parent.parent == bundle]
        for child in children:
            dep = f"{target}DEP{targets[child]}"
            objects[dep] = {"isa": "PBXTargetDependency", "target": targets[child]}
            dependencies.append(dep)
            relative = child.relative_to(bundle)
            script += (
                f'/usr/bin/ditto "$BUILT_PRODUCTS_DIR/{targets[child]}.appex" '
                f'"$TARGET_BUILD_DIR/$FULL_PRODUCT_NAME"/{shlex.quote(str(relative))}\n'
            )

        # Re-sign embedded frameworks/dylibs inside-out before Xcode signs the outer bundle
        nested_code = [
            p
            for p in bundle.rglob("*")
            if p.suffix in {".framework", ".dylib"}
            and not any(parent.suffix == ".appex" for parent in p.relative_to(bundle).parents)
        ]
        for nested in sorted(nested_code, key=lambda p: len(p.parts), reverse=True):
            relative = nested.relative_to(bundle)
            script += (
                '/usr/bin/codesign --force --sign "$EXPANDED_CODE_SIGN_IDENTITY" '
                f'--timestamp=none "$TARGET_BUILD_DIR/$FULL_PRODUCT_NAME"/{shlex.quote(str(relative))}\n'
            )

        settings = {
            "SDKROOT": "iphoneos",
            "PRODUCT_NAME": target,
            "PRODUCT_BUNDLE_IDENTIFIER": bundle_id,
            "DEVELOPMENT_TEAM": team_id,
            "CODE_SIGN_STYLE": "Automatic",
            "CODE_SIGN_IDENTITY": "Apple Development",
            "CODE_SIGN_ENTITLEMENTS": str(ent_file),
            "GENERATE_INFOPLIST_FILE": "NO",
            "INFOPLIST_FILE": str(bundle / "Info.plist"),
            "IPHONEOS_DEPLOYMENT_TARGET": info.get("MinimumOSVersion", "17.0"),
            "TARGETED_DEVICE_FAMILY": ",".join(map(str, info.get("UIDeviceFamily", [1, 2]))),
            "ENABLE_USER_SCRIPT_SANDBOXING": "NO",
        }
        is_ext = bundle != app
        objects[target] = {
            "isa": "PBXNativeTarget",
            "name": target,
            "buildConfigurationList": target + "CONFIGS",
            "buildPhases": [target + "COPY"],
            "buildRules": [],
            "dependencies": dependencies,
            "productName": target,
            "productReference": target + "PRODUCT",
            "productType": (
                "com.apple.product-type.app-extension" if is_ext else "com.apple.product-type.application"
            ),
        }
        objects[target + "CONFIGS"] = {
            "isa": "XCConfigurationList",
            "buildConfigurations": [target + "CONFIG"],
            "defaultConfigurationIsVisible": 0,
            "defaultConfigurationName": "Release",
        }
        objects[target + "CONFIG"] = {
            "isa": "XCBuildConfiguration",
            "name": "Release",
            "buildSettings": settings,
        }
        objects[target + "PRODUCT"] = {
            "isa": "PBXFileReference",
            "explicitFileType": "wrapper.app-extension" if is_ext else "wrapper.application",
            "path": target + bundle.suffix,
            "sourceTree": "BUILT_PRODUCTS_DIR",
        }
        objects[target + "COPY"] = {
            "isa": "PBXShellScriptBuildPhase",
            "buildActionMask": 2147483647,
            "files": [],
            "inputPaths": [],
            "outputPaths": [],
            "runOnlyForDeploymentPostprocessing": 0,
            "shellPath": "/bin/sh",
            "shellScript": script,
        }
        objects["PROJECT"]["targets"].append(target)

    project = workspace / "Sign.xcodeproj"
    project.mkdir()
    (project / "project.pbxproj").write_bytes(
        plistlib.dumps(
            {
                "archiveVersion": "1",
                "objectVersion": "56",
                "classes": {},
                "objects": objects,
                "rootObject": "PROJECT",
            }
        )
    )

    scheme = ET.Element("Scheme", LastUpgradeVersion="1600", version="1.3")
    action = ET.SubElement(
        scheme,
        "BuildAction",
        parallelizeBuildables="YES",
        buildImplicitDependencies="YES",
    )
    entries = ET.SubElement(action, "BuildActionEntries")
    entry = ET.SubElement(
        entries,
        "BuildActionEntry",
        buildForTesting="NO",
        buildForRunning="YES",
        buildForProfiling="NO",
        buildForArchiving="YES",
        buildForAnalyzing="NO",
    )
    ET.SubElement(
        entry,
        "BuildableReference",
        BuildableIdentifier="primary",
        BlueprintIdentifier=targets[app],
        BuildableName=targets[app] + ".app",
        BlueprintName=targets[app],
        ReferencedContainer="container:Sign.xcodeproj",
    )
    schemes = project / "xcshareddata/xcschemes"
    schemes.mkdir(parents=True)
    ET.ElementTree(scheme).write(schemes / "Sign.xcscheme", encoding="utf-8", xml_declaration=True)
    return project, targets[app], bundle_ids


def _run_xcodebuild_gui(command: list[str], cwd: Path, log_path: Path, timeout: int = 900) -> int:
    """Fallback runner via launchctl gui/<uid> when invoked from SSH/non-Aqua sessions."""
    domain = f"gui/{os.getuid()}"
    label = f"local.ipa-drop.sign.{uuid.uuid4().hex[:12]}"
    with tempfile.TemporaryDirectory(prefix="ipa-drop-gui-") as temp:
        tmp = Path(temp)
        status = tmp / "exit"
        agent = tmp / "agent.plist"
        script = (
            shlex.join(command)
            + "\nresult=$?\n"
            + f'printf "%s\\n" "$result" > {shlex.quote(str(status) + ".tmp")}\n'
            + f'mv {shlex.quote(str(status) + ".tmp")} {shlex.quote(str(status))}\n'
            + 'exit "$result"'
        )
        with agent.open("wb") as stream:
            plistlib.dump(
                {
                    "Label": label,
                    "ProgramArguments": ["/bin/zsh", "-c", script],
                    "WorkingDirectory": str(cwd),
                    "RunAtLoad": True,
                    "EnvironmentVariables": {
                        "DEVELOPER_DIR": ensure_developer_dir(),
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
                    },
                    "StandardOutPath": str(log_path),
                    "StandardErrorPath": str(log_path),
                },
                stream,
            )
        log_path.write_text("", encoding="utf-8")
        try:
            subprocess.run(["launchctl", "bootstrap", domain, str(agent)], check=True)
            deadline = time.monotonic() + timeout
            while not status.exists():
                if time.monotonic() > deadline:
                    raise RuntimeError(f"签名超时（>{timeout}s），日志：{log_path}")
                time.sleep(0.5)
            return int(status.read_text().strip())
        finally:
            subprocess.run(["launchctl", "bootout", f"{domain}/{label}"], capture_output=True)


def _run_xcodebuild(command: list[str], cwd: Path, log_path: Path, timeout: int = 900) -> None:
    """Run xcodebuild directly in the current Aqua session, with GUI fallback for SSH."""
    env = os.environ.copy()
    env["DEVELOPER_DIR"] = ensure_developer_dir()

    # Over SSH without GUI session, jump straight to gui/<uid> session
    if os.environ.get("SSH_CONNECTION") and not os.environ.get("IPA_DROP_DIRECT_SIGN"):
        code = _run_xcodebuild_gui(command, cwd, log_path, timeout=timeout)
        if code != 0:
            raise RuntimeError(_summarize_sign_error(log_path, code))
        return

    with log_path.open("wb") as log_file:
        proc = subprocess.run(
            command,
            cwd=str(cwd),
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    if proc.returncode == 0:
        return

    # If direct run failed due to non-Aqua session (keychain or Xcode account access), retry once via gui/<uid>
    log_text = log_path.read_text(errors="replace")
    if "errSecInternalComponent" in log_text or "No Accounts" in log_text:
        code = _run_xcodebuild_gui(command, cwd, log_path, timeout=timeout)
        if code == 0:
            return
        raise RuntimeError(_summarize_sign_error(log_path, code))

    raise RuntimeError(_summarize_sign_error(log_path, proc.returncode))


def _summarize_sign_error(log_path: Path, returncode: int) -> str:
    text = log_path.read_text(errors="replace") if log_path.is_file() else ""
    if "errSecInternalComponent" in text:
        return f"签名无法访问登录钥匙串私钥（errSecInternalComponent），请确认 Mac 已解锁登录。日志：{log_path}"
    if "No Accounts" in text or "requires a provisioning profile" in text and "account" in text.lower():
        return f"Xcode Apple Account 登录态异常，请打开 Xcode → Settings → Accounts 重新登录。日志：{log_path}"
    if "Your maximum App ID limit" in text:
        return f"免费账号 7 天内创建的 App ID 数量已达上限（10 个）。日志：{log_path}"
    error_lines = [line.strip() for line in text.splitlines() if "error:" in line.lower()]
    tail = error_lines[-1] if error_lines else f"xcodebuild 退出码 {returncode}"
    return f"签名失败：{tail}（日志：{log_path}）"


def verify_signed_app(
    app_dir: Path,
    expected_bundle_id: str,
    team_id: str,
    *,
    min_valid_days: float = 0.0,
    required_udid: str | None = None,
    check_certificate: bool = True,
) -> list[ProfileInfo]:
    """Verify codesign integrity, active signing certificate, and embedded profiles."""
    info = plistlib.loads((app_dir / "Info.plist").read_bytes())
    actual_bundle = info["CFBundleIdentifier"]
    if actual_bundle != expected_bundle_id:
        raise RuntimeError(f"Bundle ID 不匹配：{actual_bundle} != {expected_bundle_id}")

    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_dir)], check=True, capture_output=True)

    if check_certificate:
        with tempfile.TemporaryDirectory(prefix="ipa-drop-cert-") as temp:
            prefix = Path(temp) / "cert"
            subprocess.run(
                ["codesign", "-d", f"--extract-certificates={prefix}", str(app_dir)],
                check=True,
                capture_output=True,
            )
            cert_file = Path(f"{prefix}0")
            fingerprint = hashlib.sha1(cert_file.read_bytes()).hexdigest().upper()
            identities = subprocess.run(
                ["security", "find-identity", "-v", "-p", "codesigning"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            matches = [line for line in identities.splitlines() if fingerprint in line]
            if not matches or any("CSSMERR_" in line for line in matches):
                raise RuntimeError(f"签名证书无效或已撤销：{fingerprint}")

    profiles = inspect_app_profiles(app_dir)
    if not profiles:
        raise RuntimeError(f"缺少 embedded.mobileprovision：{app_dir}")

    now = dt.datetime.now(dt.timezone.utc)
    for prof in profiles:
        if prof.expires_at <= now:
            raise RuntimeError(f"描述文件已过期：{prof.path}")
        if team_id and team_id not in prof.team_ids:
            raise RuntimeError(f"描述文件 Team ID 不匹配（期望 {team_id}）：{prof.path}")
        if required_udid and required_udid not in prof.devices:
            raise RuntimeError(f"描述文件未包含设备 {required_udid}：{prof.path}")
        if min_valid_days > 0 and prof.remaining_days < min_valid_days:
            raise RuntimeError(
                f"新描述文件剩余有效期仅 {prof.remaining_days:.1f} 天（低于 {min_valid_days} 天），"
                f"Apple 可能返回了旧有效期：{prof.path}"
            )
    return profiles


def sign_package(
    input_path: Path,
    output_dir: Path,
    team_id: str,
    *,
    entitlements_dir: Path | None = None,
    min_valid_days: float = 5.0,
    register_udids: list[str] | None = None,
) -> SignResult:
    """Re-sign a .ipa or .app into output_dir/signed.ipa without needing any unlocked device."""
    if not team_id:
        raise RuntimeError("使用 xcode 后端签名必须在 config.toml 的 [signing] 中配置 team_id")
    ensure_developer_dir()
    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "sign.log"
    backup_root = output_dir / "profile-backups"

    with tempfile.TemporaryDirectory(prefix="ipa-drop-sign-") as temp:
        workspace = Path(temp)
        if input_path.is_dir():
            app = workspace / "input" / input_path.name
            app.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["ditto", str(input_path), str(app)], check=True)
        else:
            app = unpack_ipa(input_path, workspace / "input")

        info = plistlib.loads((app / "Info.plist").read_bytes())
        executable = app / info["CFBundleExecutable"]
        if executable.parent != app or not executable.is_file():
            raise RuntimeError(f"安装包缺少有效可执行文件：{info.get('CFBundleExecutable')}")

        project, target, bundle_ids = build_signing_project(app, workspace, team_id, entitlements_dir)
        backup_dir = backup_root / dt.datetime.now().strftime("%Y%m%d-%H%M%S")

        with rotate_cached_profiles(bundle_ids, team_id, backup_dir):
            base_cmd = [
                "xcodebuild",
                "-project",
                str(project),
                "-scheme",
                "Sign",
                "-configuration",
                "Release",
                f"SYMROOT={workspace / 'build'}",
                "-sdk",
                "iphoneos",
                "-destination",
                "generic/platform=iOS",
                "-allowProvisioningUpdates",
                "build",
            ]
            _run_xcodebuild(base_cmd, workspace, log_path)
            signed_app = workspace / "build/Release-iphoneos" / f"{target}.app"

            # Optional: if caller passed connected device UDIDs not yet in the profile, register them
            if register_udids:
                current_profiles = inspect_app_profiles(signed_app)
                for udid in register_udids:
                    if any(udid not in p.devices for p in current_profiles):
                        reg_cmd = [
                            "xcodebuild",
                            "-project",
                            str(project),
                            "-scheme",
                            "Sign",
                            "-configuration",
                            "Release",
                            f"SYMROOT={workspace / 'build'}",
                            "-sdk",
                            "iphoneos",
                            "-destination",
                            f"id={udid}",
                            "-allowProvisioningUpdates",
                            "-allowProvisioningDeviceRegistration",
                            "build",
                        ]
                        try:
                            _run_xcodebuild(reg_cmd, workspace, log_path)
                            current_profiles = inspect_app_profiles(signed_app)
                        except RuntimeError:
                            # Device might be locked/offline; keep the valid generic build
                            pass

            profiles = verify_signed_app(
                signed_app,
                info["CFBundleIdentifier"],
                team_id,
                min_valid_days=min_valid_days,
            )

            payload = workspace / "package/Payload"
            payload.mkdir(parents=True)
            subprocess.run(["ditto", str(signed_app), str(payload / app.name)], check=True)
            candidate = workspace / "signed.ipa"
            subprocess.run(["ditto", "-c", "-k", "--keepParent", str(payload), str(candidate)], check=True)
            final_ipa = output_dir / "signed.ipa"
            os.replace(candidate, final_ipa)

    prune_old_backups(backup_root, keep=3)
    expires = earliest_expiry(profiles)
    assert expires is not None
    # Intersection of provisioned devices across app + extensions
    device_sets = [set(p.devices) for p in profiles]
    common_devices = sorted(set.intersection(*device_sets)) if device_sets else []

    return SignResult(
        signed_ipa=final_ipa,
        bundle_ids=bundle_ids,
        profiles=profiles,
        expires_at=expires,
        provisioned_devices=common_devices,
        log_path=log_path,
    )
