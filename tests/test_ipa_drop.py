"""Unit tests for ipa-drop (no Xcode signing or physical device writes)."""
from __future__ import annotations

import datetime as dt
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ipa_drop.config import DevicesConfig, RemoteRelayConfig, load_config, resolve_app_targets, resolve_remote_host, resolve_remote_hosts
from ipa_drop.daemon import build_agent_plist
from ipa_drop.device import DeviceInfo, classify_install_error, install_app, parse_devices
from ipa_drop.plumesign import find_plumesign, has_logged_in_account, sign_with_plumesign
from ipa_drop.profile import (
    earliest_expiry,
    inspect_ipa_profiles,
    parse_profile_bytes,
    prune_old_backups,
    rotate_cached_profiles,
)
from ipa_drop.relay import (
    BonjourRecord,
    TailscalePeer,
    is_tailscale_ip,
    match_bonjour_to_devices,
    match_tailscale_peers_to_devices,
    parse_dns_sd_browse,
    parse_dns_sd_lookup,
)
from ipa_drop.signer import build_signing_project, unpack_ipa
from ipa_drop.state import StateStore, utc_now
from ipa_drop.sync import _needs_resign, run_sync


def _make_fake_profile(
    app_id: str,
    team_id: str,
    devices: list[str],
    days_valid: float = 7.0,
) -> bytes:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    payload = {
        "CreationDate": now - dt.timedelta(minutes=5),
        "ExpirationDate": now + dt.timedelta(days=days_valid),
        "TeamIdentifier": [team_id],
        "ProvisionedDevices": devices,
        "Entitlements": {
            "application-identifier": f"{team_id}.{app_id}",
            "com.apple.developer.team-identifier": team_id,
            "get-task-allow": True,
        },
    }
    return b"CMS-HEADER" + plistlib.dumps(payload) + b"CMS-TRAILER"


def _make_fake_ipa(ipa_path: Path, bundle_id: str, team_id: str, devices: list[str], days_valid: float = 7.0) -> None:
    ipa_path.parent.mkdir(parents=True, exist_ok=True)
    info = plistlib.dumps(
        {
            "CFBundleIdentifier": bundle_id,
            "CFBundleExecutable": "Demo",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "10",
        }
    )
    prof = _make_fake_profile(bundle_id, team_id, devices, days_valid=days_valid)
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", info)
        zf.writestr("Payload/Demo.app/Demo", b"#!/bin/sh\n")
        zf.writestr("Payload/Demo.app/embedded.mobileprovision", prof)


class TestConfig(unittest.TestCase):
    def test_load_config_and_scan_dir_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ipas").mkdir()
            (root / "ipas/demo.ipa").write_bytes(b"zip")
            (root / "ipas/autoapp.ipa").write_bytes(b"zip")
            (root / "fallback.app").mkdir()
            (root / "config.toml").write_text(
                '[signing]\nteam_id = "TEAM123"\nrenew_before_days = 3.0\n'
                '[apps]\nscan_dir = "ipas"\n'
                '[apps.demo]\npath = "fallback.app"\n',
                encoding="utf-8",
            )
            cfg = load_config(root / "config.toml")
            self.assertEqual(cfg.signing.team_id, "TEAM123")
            self.assertEqual(cfg.signing.renew_before_days, 3.0)
            # ipas/demo.ipa takes priority over fallback.app
            self.assertEqual(cfg.apps["demo"].source_path, (root / "ipas/demo.ipa").resolve())
            # autoapp.ipa is auto-discovered
            self.assertIn("autoapp", cfg.apps)
            resolved = resolve_app_targets(cfg, ["demo"])
            self.assertEqual(len(resolved), 1)
            self.assertEqual(resolved[0].name, "demo")


class TestProfile(unittest.TestCase):
    def test_parse_and_inspect_ipa(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "test.ipa"
            _make_fake_ipa(ipa, "me.test.app", "TEAM1", ["UDID-1", "UDID-2"], days_valid=6.5)
            profiles = inspect_ipa_profiles(ipa)
            self.assertEqual(len(profiles), 1)
            self.assertEqual(profiles[0].app_id, "TEAM1.me.test.app")
            self.assertEqual(profiles[0].devices, ["UDID-1", "UDID-2"])
            self.assertGreater(profiles[0].remaining_days, 6.0)
            self.assertIsNotNone(earliest_expiry(profiles))

    def test_rotate_restores_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            prof_dir = home / "Library/Developer/Xcode/UserData/Provisioning Profiles"
            prof_dir.mkdir(parents=True)
            matching = prof_dir / "match.mobileprovision"
            other = prof_dir / "other.mobileprovision"
            matching.write_bytes(_make_fake_profile("me.test.app", "TEAM1", ["U1"]))
            other.write_bytes(_make_fake_profile("me.other.app", "TEAM1", ["U1"]))

            with self.assertRaises(RuntimeError):
                with rotate_cached_profiles(["me.test.app"], "TEAM1", home / "bak", home=home):
                    self.assertFalse(matching.exists())
                    self.assertTrue(other.exists())
                    raise RuntimeError("boom")

            # Restored after failure
            self.assertTrue(matching.exists())
            self.assertTrue(other.exists())

    def test_prune_old_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(6):
                d = root / f"bak-{i}"
                d.mkdir()
                (d / "f").write_text("x")
            prune_old_backups(root, keep=2)
            self.assertEqual(len(list(root.iterdir())), 2)


class TestDevices(unittest.TestCase):
    def test_parse_devices_filters_retired_alias_and_non_ios(self):
        raw = [
            {
                "identifier": "id-phone",
                "properties": {
                    "hardware": {"reality": "physical", "udid": "udid-phone", "deviceType": "iPhone"},
                    "state": {"name": "MyPhone"},
                    "connection": {"pairingState": "paired", "transportType": "localNetwork", "tunnelState": "connected"},
                },
            },
            {
                "identifier": "id-old-pad",
                "properties": {
                    "hardware": {"reality": "physical", "udid": "udid-old-pad", "deviceType": "iPad"},
                    "state": {"name": "MyPad"},
                    "connection": {"pairingState": "paired", "transportType": "localNetwork", "tunnelState": "disconnected"},
                },
            },
            {
                "identifier": "id-new-pad",
                "properties": {
                    "hardware": {"reality": "physical", "udid": "udid-new-pad", "deviceType": "iPad"},
                    "state": {"name": "MyPad"},
                    "connection": {"pairingState": "paired", "transportType": "wired", "tunnelState": "connected"},
                },
            },
            {
                "identifier": "id-sim",
                "properties": {
                    "hardware": {"reality": "simulated", "udid": "udid-sim", "deviceType": "iPhone"},
                    "state": {"name": "Sim"},
                    "connection": {"pairingState": "paired"},
                },
            },
            {
                "identifier": "id-tv",
                "properties": {
                    "hardware": {"reality": "physical", "udid": "udid-tv", "deviceType": "appleTV"},
                    "state": {"name": "TV"},
                    "connection": {"pairingState": "paired"},
                },
            },
        ]
        cfg = DevicesConfig(aliases={"MyPad": "udid-new-pad"})
        devs = parse_devices(raw, cfg)
        self.assertEqual([(d.name, d.udid) for d in devs], [("MyPhone", "udid-phone"), ("MyPad", "udid-new-pad")])
        self.assertTrue(devs[0].reachable)

    def test_classify_install_error(self):
        self.assertEqual(classify_install_error("Device is locked. Please unlock the device."), "locked")
        self.assertEqual(classify_install_error("Timed out waiting for device connection"), "offline")
        self.assertEqual(classify_install_error("Code signature invalid"), "error")

    def test_install_falls_back_to_ideviceinstaller_when_ddi_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "Demo.app"
            app.mkdir()
            (app / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "me.demo.app",
                        "CFBundleShortVersionString": "1.2.3",
                        "CFBundleVersion": "42",
                    }
                )
            )
            ipa = root / "signed.ipa"
            ipa.write_bytes(b"zip")
            dev = DeviceInfo(
                name="MyPhone Air",
                identifier="dev-id",
                udid="UDID-AIR",
                device_type="iPhone",
                transport="localNetwork",
                tunnel_state="disconnected",
                paired=True,
            )
            with (
                patch("ipa_drop.device._devicectl_json", side_effect=RuntimeError("The device is currently locked.")),
                patch("ipa_drop.device._install_via_ideviceinstaller", return_value=True) as mock_fb,
            ):
                ver, build = install_app(dev, app, signed_ipa=ipa)
                self.assertEqual((ver, build), ("1.2.3", "42"))
                mock_fb.assert_called_once()


class TestSignerProject(unittest.TestCase):
    def test_build_signing_project_with_extension_and_framework(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            app = ws / "Demo.app"
            ext = app / "PlugIns/DemoWidget.appex"
            fw = app / "Frameworks/Core.framework"
            ext.mkdir(parents=True)
            fw.mkdir(parents=True)
            (app / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleIdentifier": "me.demo.app", "CFBundleExecutable": "Demo"})
            )
            (ext / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleIdentifier": "me.demo.app.widget", "CFBundleExecutable": "DemoWidget"})
            )
            (app / "embedded.mobileprovision").write_bytes(b"old")
            proj, target, bids = build_signing_project(app, ws, "TEAM1")
            self.assertTrue((proj / "project.pbxproj").is_file())
            self.assertTrue((proj / "xcshareddata/xcschemes/Sign.xcscheme").is_file())
            self.assertEqual(bids, ["me.demo.app.widget", "me.demo.app"])
            self.assertEqual(target, "TARGET1")
            # Old embedded profile stripped from working copy
            self.assertFalse((app / "embedded.mobileprovision").exists())

    def test_unpack_ipa_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.ipa"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("../escape.txt", "boom")
            with self.assertRaises(RuntimeError):
                unpack_ipa(bad, Path(tmp) / "out")


class TestSyncAndDaemon(unittest.TestCase):
    def test_needs_resign_respects_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ipas").mkdir()
            src = root / "ipas/demo.ipa"
            _make_fake_ipa(src, "me.demo.app", "TEAM1", ["U1"], days_valid=7.0)
            (root / "config.toml").write_text(
                '[signing]\nteam_id = "TEAM1"\nrenew_before_days = 2.0\n[apps]\nscan_dir = "ipas"\n',
                encoding="utf-8",
            )
            cfg = load_config(root / "config.toml")
            state = StateStore(cfg.state_dir)
            app = cfg.apps["demo"]

            # Fresh signed IPA with 6 days left -> no resign needed
            signed = cfg.signed_ipa("demo")
            _make_fake_ipa(signed, "me.demo.app", "TEAM1", ["U1"], days_valid=6.0)
            needs, _, _, _, devs = _needs_resign(cfg, state, app)
            self.assertFalse(needs)
            self.assertEqual(devs, ["U1"])

            # Expiring in 1 day -> resign needed
            _make_fake_ipa(signed, "me.demo.app", "TEAM1", ["U1"], days_valid=1.0)
            needs, _, _, _, _ = _needs_resign(cfg, state, app)
            self.assertTrue(needs)

    def test_sync_defers_locked_device_without_hard_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ipas").mkdir()
            src = root / "ipas/demo.ipa"
            _make_fake_ipa(src, "me.demo.app", "TEAM1", ["U1"], days_valid=7.0)
            (root / "config.toml").write_text(
                '[signing]\nteam_id = "TEAM1"\nrenew_before_days = 2.0\n[apps]\nscan_dir = "ipas"\n',
                encoding="utf-8",
            )
            cfg = load_config(root / "config.toml")
            signed = cfg.signed_ipa("demo")
            _make_fake_ipa(signed, "me.demo.app", "TEAM1", ["U1"], days_valid=6.5)

            fake_dev = DeviceInfo(
                name="MyPhone",
                identifier="dev-1",
                udid="U1",
                device_type="iPhone",
                transport="localNetwork",
                tunnel_state="connected",
                paired=True,
            )
            with (
                patch("ipa_drop.sync.list_devices", return_value=[fake_dev]),
                patch("ipa_drop.sync.verify_signed_app", return_value=[]),
                patch("ipa_drop.sync.install_app", side_effect=RuntimeError("Device is locked")),
                patch("ipa_drop.sync.send_notification", return_value=True) as mock_notify,
            ):
                report = run_sync(cfg, list(cfg.apps.values()), daemon_mode=True)
                self.assertFalse(report.has_hard_errors)
                self.assertIn("demo@MyPhone", report.deferred)
                mock_notify.assert_called_once()

    def test_daemon_plist_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.toml").write_text("[daemon]\ninterval_minutes = 45\n", encoding="utf-8")
            cfg = load_config(root / "config.toml")
            plist = build_agent_plist(cfg, python_bin="/usr/bin/python3")
            self.assertEqual(plist["StartInterval"], 45 * 60)
            self.assertEqual(plist["LimitLoadToSessionType"], "Aqua")
            self.assertIn("--daemon", plist["ProgramArguments"])


class TestPlumesignBackend(unittest.TestCase):
    def test_find_plumesign_local_bin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / ".bin/plumesign"
            bin_path.parent.mkdir(parents=True)
            bin_path.write_text("#!/bin/sh\n")
            bin_path.chmod(0o755)
            self.assertEqual(find_plumesign(None, root), bin_path)

    def test_sign_with_plumesign_invokes_cli_and_verifies_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "demo.ipa"
            _make_fake_ipa(src, "me.demo.app", "TEAM1", ["U1"], days_valid=1.0)
            out_dir = root / "out"
            fake_bin = root / "plumesign"
            fake_bin.write_text("#!/bin/sh\n")
            fake_bin.chmod(0o755)

            real_run = __import__("subprocess").run

            def fake_run(cmd, **kwargs):
                # When plumesign is called, emit a freshly signed fake IPA to --output
                if str(cmd[0]) == str(fake_bin):
                    out_idx = cmd.index("--output") + 1
                    _make_fake_ipa(Path(cmd[out_idx]), "me.demo.app", "TEAM1", ["U1", "U2"], days_valid=6.9)
                    class Res:
                        returncode = 0
                    return Res()
                return real_run(cmd, **kwargs)

            with (
                patch("ipa_drop.plumesign.subprocess.run", side_effect=fake_run),
                patch("ipa_drop.plumesign.verify_signed_app") as mock_verify,
            ):
                mock_verify.side_effect = lambda app, bid, team, **kw: inspect_ipa_profiles(out_dir / "signed.ipa") if (out_dir / "signed.ipa").exists() else [
                    parse_profile_bytes(_make_fake_profile(bid, team, ["U1", "U2"], days_valid=6.9))
                ]
                res = sign_with_plumesign(src, out_dir, "TEAM1", binary=fake_bin, min_valid_days=5.0)
                self.assertEqual(res.signed_ipa, out_dir / "signed.ipa")
                self.assertTrue(res.signed_ipa.is_file())
                self.assertEqual(res.provisioned_devices, ["U1", "U2"])
                self.assertEqual(res.bundle_ids, ["me.demo.app"])


class TestRemoteRelay(unittest.TestCase):
    def test_classify_not_currently_reachable_as_offline(self):
        err = "ERROR: This device is not currently reachable. (com.apple.dt.CoreDeviceError error 1011 (0x3F3))"
        self.assertEqual(classify_install_error(err), "offline")

    def test_remote_config_parsing_and_host_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.toml").write_text(
                '[devices.aliases]\nMyPhone = "UDID-PHONE"\n'
                '[devices.remote]\ninterface = "auto"\ntunnel_port_window = 80\nready_wait_seconds = 2.0\n'
                '[devices.remote.hosts]\nMyPhone = ["100.64.0.10", "192.0.2.10"]\n',
                encoding="utf-8",
            )
            cfg = load_config(root / "config.toml")
            self.assertEqual(cfg.signing.team_id, "")
            self.assertTrue(cfg.devices.remote.enabled)
            self.assertEqual(cfg.devices.remote.interface, "auto")
            self.assertEqual(cfg.devices.remote.tunnel_port_window, 80)
            self.assertEqual(cfg.devices.remote.ready_wait_seconds, 2.0)
            self.assertEqual(resolve_remote_host(cfg.devices, "MyPhone", "UDID-PHONE"), "100.64.0.10")
            self.assertEqual(resolve_remote_hosts(cfg.devices, "OtherName", "UDID-PHONE"), ["100.64.0.10", "192.0.2.10"])
            self.assertEqual(resolve_remote_hosts(cfg.devices, "Unknown", "UDID-OTHER"), [])

    def test_parse_dns_sd_and_match_devices(self):
        browse = (
            "Timestamp     A/R    Flags  if Domain               Service Type         Instance Name\n"
            "22:05:21.627  Add        2  17 local.               _remotepairing._tcp. INST-1\n"
        )
        self.assertEqual(parse_dns_sd_browse(browse), ["INST-1"])

        lookup = (
            "22:05:38.466  INST-1._remotepairing._tcp.local. can be reached at MyPhone.local.:49152 (interface 17)\n"
            " identifier=INST-1 authTag=TESTTAG= ver=26 minVer=8 flags=0\n"
        )
        rec = parse_dns_sd_lookup("INST-1", lookup)
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.remote_port, 49152)
        self.assertEqual(rec.identifier, "INST-1")
        self.assertEqual(rec.auth_tag, "TESTTAG=")

        dev = DeviceInfo(
            name="MyPhone",
            identifier="CORE-1",
            udid="UDID-1",
            device_type="iPhone",
            transport="unknown",
            tunnel_state="unavailable",
            paired=True,
        )
        matched = match_bonjour_to_devices([rec], [dev])
        self.assertIn("UDID-1", matched)
        self.assertEqual(matched["UDID-1"].identifier, "INST-1")
        self.assertTrue(is_tailscale_ip("100.64.0.10"))
        self.assertFalse(is_tailscale_ip("192.0.2.10"))

        peers = [TailscalePeer(dns_name="myphone", host_name="MyPhone", ipv4="100.64.0.10", online=True)]
        ts_matched = match_tailscale_peers_to_devices(peers, [dev])
        self.assertEqual(ts_matched, {"UDID-1": ["100.64.0.10"]})

    def test_sync_uses_remote_relay_and_retries_on_new_tunnel_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ipas").mkdir()
            _make_fake_ipa(root / "ipas/demo.ipa", "me.demo.app", "TEAM1", ["UDID-1"], days_valid=6.5)
            (root / "config.toml").write_text(
                '[signing]\nteam_id = "TEAM1"\n'
                '[devices.remote]\ninterface = "auto"\ntunnel_port_window = 20\nauto_discover_tailscale = false\n'
                '[devices.remote.hosts]\nMyPhone = "100.64.0.10"\n',
                encoding="utf-8",
            )
            cfg = load_config(root / "config.toml")
            _make_fake_ipa(cfg.signed_ipa("demo"), "me.demo.app", "TEAM1", ["UDID-1"], days_valid=6.5)
            store = StateStore(cfg.state_dir)
            store.record_bonjour(
                "UDID-1",
                BonjourRecord(instance="INST-1", identifier="INST-1", auth_tag="TAG==").to_dict(),
            )

            offline_dev = DeviceInfo(
                name="MyPhone",
                identifier="CORE-1",
                udid="UDID-1",
                device_type="iPhone",
                transport="unknown",
                tunnel_state="unavailable",
                paired=True,
            )

            class FakeRelay:
                def __init__(self, **kwargs):
                    self.detected_tunnel_port = 64855
                    self.on_tunnel_port = kwargs.get("on_tunnel_port")

                def __enter__(self):
                    if self.on_tunnel_port:
                        self.on_tunnel_port(64855)
                    return self

                def __exit__(self, *args):
                    return False

            attempts = {"n": 0}

            def fake_install(dev, app_path, **kwargs):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise RuntimeError("The tunnel connection failed (RemotePairingError error 4)")
                return ("1.0.0", "10")

            with (
                patch("ipa_drop.sync.list_devices", return_value=[offline_dev]),
                patch("ipa_drop.sync.verify_signed_app", return_value=[]),
                patch("ipa_drop.sync.pick_reachable_remote_ip", return_value="100.64.0.10"),
                patch("ipa_drop.sync.RemoteRelay", FakeRelay),
                patch("ipa_drop.sync.install_app", side_effect=fake_install),
                patch("ipa_drop.sync.time.sleep", return_value=None),
            ):
                report = run_sync(cfg, list(cfg.apps.values()))
                self.assertFalse(report.has_hard_errors)
                self.assertEqual(report.installed, ["demo@MyPhone"])
                self.assertEqual(attempts["n"], 2)
                updated_store = StateStore(cfg.state_dir)
                self.assertEqual(updated_store.get_bonjour("UDID-1").get("last_tunnel_port"), 64855)


if __name__ == "__main__":
    unittest.main()
