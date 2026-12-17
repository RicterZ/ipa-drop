"""Transparent CoreDevice (_remotepairing._tcp) TCP + Bonjour relay for VPN / Tailscale devices.

macOS's `remotepairingd` and `xcrun devicectl` only discover and connect to iOS devices via
link-local Bonjour (`_remotepairing._tcp`) scoped to a local LAN interface (e.g. `en0`).
When an iPhone/iPad is reachable over a Layer-3 VPN (such as Tailscale), this module:
1. Publishes a temporary local-only Bonjour proxy advertisement (`dns-sd -i <ifindex> -P ...`)
   using the device's cached `_remotepairing._tcp` metadata.
2. Runs a local-only asyncio TCP relay on the Mac's LAN IP forwarding the control channel
   (`49152`) and dynamically allocated CoreDevice tunnel ports to the device's VPN IP.
3. Watches `remotepairingd` logs (`Got tunnel endpoint`) to dynamically bind new tunnel port
   windows without hardcoding static port ranges.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import Callable

from .device import DeviceInfo

DEFAULT_CONTROL_PORT = 49152
LOCAL_CONTROL_PORT_RANGE = range(49156, 49200)


@dataclass(frozen=True)
class TailscalePeer:
    dns_name: str
    host_name: str
    ipv4: str
    online: bool
    os: str = "iOS"


@dataclass(frozen=True)
class BonjourRecord:
    instance: str
    identifier: str
    auth_tag: str
    ver: str = "26"
    min_ver: str = "8"
    flags: str = "0"
    remote_port: int = DEFAULT_CONTROL_PORT
    hostname: str = ""
    last_tunnel_port: int | None = None

    def to_dict(self) -> dict:
        data: dict = {
            "instance": self.instance,
            "identifier": self.identifier,
            "auth_tag": self.auth_tag,
            "ver": self.ver,
            "min_ver": self.min_ver,
            "flags": self.flags,
            "remote_port": self.remote_port,
            "hostname": self.hostname,
        }
        if self.last_tunnel_port is not None:
            data["last_tunnel_port"] = self.last_tunnel_port
        return data

    @classmethod
    def from_dict(cls, raw: dict) -> BonjourRecord | None:
        if not raw:
            return None
        identifier = str(raw.get("identifier", "")).strip()
        auth_tag = str(raw.get("auth_tag", "")).strip()
        if not identifier or not auth_tag:
            return None
        instance = str(raw.get("instance") or identifier).strip()
        ltp = raw.get("last_tunnel_port")
        return cls(
            instance=instance,
            identifier=identifier,
            auth_tag=auth_tag,
            ver=str(raw.get("ver", "26")),
            min_ver=str(raw.get("min_ver", "8")),
            flags=str(raw.get("flags", "0")),
            remote_port=int(raw.get("remote_port", DEFAULT_CONTROL_PORT)),
            hostname=str(raw.get("hostname", "")),
            last_tunnel_port=int(ltp) if ltp is not None else None,
        )


def detect_default_interface() -> str:
    """Detect the active default-route network interface on macOS (fallback: en0)."""
    try:
        proc = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                m = re.match(r"^\s*interface:\s*(\S+)", line)
                if m:
                    return m.group(1).strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "en0"


def get_interface_ip_and_index(interface: str = "auto") -> tuple[str, int, str]:
    """Return (ipv4_address, if_index, resolved_interface) for the given local network interface."""
    resolved = detect_default_interface() if not interface or interface.lower() == "auto" else interface
    proc = subprocess.run(
        ["ipconfig", "getifaddr", resolved],
        capture_output=True,
        text=True,
        timeout=5,
    )
    ip = proc.stdout.strip()
    if proc.returncode != 0 or not ip:
        raise RuntimeError(f"无法获取网卡 {resolved} 的 IPv4 地址：{proc.stderr.strip() or '未连接'}")
    ifindex = socket.if_nametoindex(resolved)
    return ip, ifindex, resolved


def is_tailscale_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in ipaddress.ip_network("100.64.0.0/10")
    return addr in ipaddress.ip_network("fd7a:115c:a1e0::/48")


def find_tailscale_cli() -> str | None:
    which = shutil.which("tailscale")
    if which:
        return which
    app_cli = Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
    if app_cli.is_file() and os.access(app_cli, os.X_OK):
        return str(app_cli)
    return None


def check_remote_reachable(remote_ip: str, remote_port: int = DEFAULT_CONTROL_PORT, timeout: float = 4.0) -> bool:
    """Fast reachability check for a remote VPN/Tailscale iOS device."""
    if is_tailscale_ip(remote_ip):
        ts_cli = find_tailscale_cli()
        if ts_cli:
            try:
                proc = subprocess.run(
                    [ts_cli, "ping", f"--timeout={max(1, int(timeout))}s", "--c=1", remote_ip],
                    capture_output=True,
                    text=True,
                    timeout=timeout + 3,
                )
                return proc.returncode == 0 and "pong" in (proc.stdout + proc.stderr).lower()
            except (OSError, subprocess.SubprocessError):
                return False

    # Generic L3 VPN TCP connect probe
    sock = socket.socket(socket.AF_INET6 if ":" in remote_ip else socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((remote_ip, remote_port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def pick_reachable_remote_ip(
    candidate_ips: list[str],
    remote_port: int = DEFAULT_CONTROL_PORT,
    timeout: float = 4.0,
) -> str | None:
    """Return the first reachable IP from a list of candidate remote VPN/Tailscale IPs."""
    seen: set[str] = set()
    for ip in candidate_ips:
        if not ip or ip in seen:
            continue
        seen.add(ip)
        if check_remote_reachable(ip, remote_port=remote_port, timeout=timeout):
            return ip
    return None


def discover_tailscale_ios_peers(timeout: float = 5.0) -> list[TailscalePeer]:
    """Discover iOS/iPadOS peers from local `tailscale status --json`."""
    ts_cli = find_tailscale_cli()
    if not ts_cli:
        return []
    try:
        proc = subprocess.run(
            [ts_cli, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        payload = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []

    peers: list[TailscalePeer] = []
    for raw in (payload.get("Peer") or {}).values():
        os_name = str(raw.get("OS", ""))
        if os_name.lower() not in {"ios", "ipados"}:
            continue
        ips = [str(ip) for ip in raw.get("TailscaleIPs", []) if ":" not in str(ip)]
        if not ips:
            continue
        dns_name = str(raw.get("DNSName", "")).rstrip(".")
        short_dns = dns_name.split(".", 1)[0] if dns_name else ""
        host_name = str(raw.get("HostName", ""))
        peers.append(
            TailscalePeer(
                dns_name=short_dns or host_name,
                host_name=host_name,
                ipv4=ips[0],
                online=bool(raw.get("Online", False)),
                os=os_name,
            )
        )
    return sorted(peers, key=lambda p: (not p.online, p.dns_name.lower()))


def match_tailscale_peers_to_devices(
    peers: list[TailscalePeer],
    devices: list[DeviceInfo],
) -> dict[str, list[str]]:
    """Best-effort match Tailscale iOS peers to paired DeviceInfo objects by normalized name."""
    if not peers or not devices:
        return {}
    matched: dict[str, list[str]] = {}
    for dev in devices:
        dev_norm = _norm_host(dev.name)
        if not dev_norm:
            continue
        ips: list[str] = []
        for peer in peers:
            peer_norms = {_norm_host(peer.dns_name), _norm_host(peer.host_name)}
            if dev_norm in peer_norms:
                ips.append(peer.ipv4)
        if ips:
            matched[dev.udid] = ips
    return matched


def parse_dns_sd_browse(output: str) -> list[str]:
    """Parse `_remotepairing._tcp` instance names from `dns-sd -B` output."""
    instances: list[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        if "_remotepairing._tcp." not in line or " Add " not in line:
            continue
        parts = line.split("_remotepairing._tcp.", 1)
        if len(parts) != 2:
            continue
        name = parts[1].strip()
        if name and name not in seen:
            seen.add(name)
            instances.append(name)
    return instances


def parse_dns_sd_lookup(instance: str, output: str) -> BonjourRecord | None:
    """Parse `dns-sd -L` output for a `_remotepairing._tcp` service."""
    hostname = ""
    remote_port = DEFAULT_CONTROL_PORT
    kv: dict[str, str] = {}

    for line in output.splitlines():
        m = re.search(r"can be reached at\s+([^\s:]+):(\d+)", line)
        if m:
            hostname = m.group(1).strip()
            remote_port = int(m.group(2))
            continue
        if "identifier=" in line and "authTag=" in line:
            for token in line.strip().split():
                if "=" in token:
                    k, v = token.split("=", 1)
                    kv[k] = v

    if "identifier" not in kv or "authTag" not in kv:
        return None
    return BonjourRecord(
        instance=instance,
        identifier=kv["identifier"],
        auth_tag=kv["authTag"],
        ver=kv.get("ver", "26"),
        min_ver=kv.get("minVer", "8"),
        flags=kv.get("flags", "0"),
        remote_port=remote_port,
        hostname=hostname,
    )


def _run_dns_sd_timed(args: list[str], duration: float) -> str:
    proc = subprocess.Popen(
        ["/usr/bin/dns-sd", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        time.sleep(duration)
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    return out


def capture_lan_bonjour(timeout: float = 1.5) -> list[BonjourRecord]:
    """Capture currently advertised `_remotepairing._tcp` Bonjour records on the LAN."""
    try:
        browse_out = _run_dns_sd_timed(["-B", "_remotepairing._tcp", "local."], duration=timeout)
    except OSError:
        return []

    records: list[BonjourRecord] = []
    for instance in parse_dns_sd_browse(browse_out):
        try:
            lookup_out = _run_dns_sd_timed(["-L", instance, "_remotepairing._tcp", "local."], duration=1.0)
        except OSError:
            continue
        rec = parse_dns_sd_lookup(instance, lookup_out)
        if rec:
            records.append(rec)
    return records


def _norm_host(name: str) -> str:
    base = name.strip().rstrip(".")
    if base.lower().endswith(".local"):
        base = base[:-6]
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


def match_bonjour_to_devices(
    records: list[BonjourRecord],
    devices: list[DeviceInfo],
) -> dict[str, BonjourRecord]:
    """Match discovered `_remotepairing._tcp` records to known DeviceInfo objects by hostname."""
    by_norm: dict[str, DeviceInfo] = {}
    for dev in devices:
        norm = _norm_host(dev.name)
        if norm:
            by_norm[norm] = dev

    matched: dict[str, BonjourRecord] = {}
    for rec in records:
        if not rec.hostname:
            continue
        norm = _norm_host(rec.hostname)
        dev = by_norm.get(norm)
        if dev:
            matched[dev.udid] = rec
    return matched


class RemoteRelay:
    """Context manager running a local-only asyncio TCP + Bonjour proxy for a remote iOS device."""

    def __init__(
        self,
        *,
        remote_ip: str,
        bonjour: BonjourRecord,
        interface: str = "auto",
        tunnel_port_window: int = 60,
        ready_wait: float = 3.0,
        on_tunnel_port: Callable[[int], None] | None = None,
    ):
        self.remote_ip = remote_ip
        self.bonjour = bonjour
        self.interface = interface
        self.tunnel_port_window = max(10, tunnel_port_window)
        self.ready_wait = ready_wait
        self.on_tunnel_port = on_tunnel_port

        self.local_ip: str = ""
        self.ifindex: int = 0
        self.resolved_interface: str = interface
        self.local_ctrl_port: int = 0
        self.detected_tunnel_port: int | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready_event = threading.Event()
        self._stop_event: asyncio.Event | None = None
        self._startup_error: BaseException | None = None
        self._bound_ports: set[int] = set()
        self._servers: list[asyncio.AbstractServer] = []

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] != self.local_ip:
            writer.close()
            return
        local_port = writer.get_extra_info("sockname")[1]
        target_port = self.bonjour.remote_port if local_port == self.local_ctrl_port else local_port
        try:
            rr, rw = await asyncio.wait_for(
                asyncio.open_connection(self.remote_ip, target_port),
                timeout=6.0,
            )
            await asyncio.gather(self._pipe(reader, rw), self._pipe(rr, writer))
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    async def _bind_port_window(self, start_port: int) -> None:
        end_port = min(start_port + self.tunnel_port_window, 65535)
        for port in range(start_port, end_port + 1):
            if port in self._bound_ports or port == self.local_ctrl_port:
                continue
            try:
                srv = await asyncio.start_server(
                    self._handle_client,
                    self.local_ip,
                    port,
                    reuse_address=True,
                )
                self._servers.append(srv)
                self._bound_ports.add(port)
            except OSError:
                continue

    async def _watch_tunnel_log(self, log_proc: asyncio.subprocess.Process) -> None:
        if not log_proc.stdout:
            return
        pattern = re.compile(rf"{re.escape(self.local_ip)}%{re.escape(self.resolved_interface)}:(\d+)")
        try:
            while True:
                raw = await log_proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode(errors="replace")
                m = pattern.search(line)
                if m:
                    port = int(m.group(1))
                    self.detected_tunnel_port = port
                    if self.on_tunnel_port:
                        try:
                            self.on_tunnel_port(port)
                        except Exception:
                            pass
                    await self._bind_port_window(port)
        except asyncio.CancelledError:
            pass

    async def _run(self) -> None:
        self._stop_event = asyncio.Event()
        dns_proc: asyncio.subprocess.Process | None = None
        log_proc: asyncio.subprocess.Process | None = None
        watch_task: asyncio.Task | None = None
        try:
            self.local_ip, self.ifindex, self.resolved_interface = get_interface_ip_and_index(self.interface)

            # Bind control channel port
            for candidate in LOCAL_CONTROL_PORT_RANGE:
                try:
                    srv = await asyncio.start_server(
                        self._handle_client,
                        self.local_ip,
                        candidate,
                        reuse_address=True,
                    )
                    self._servers.append(srv)
                    self.local_ctrl_port = candidate
                    self._bound_ports.add(candidate)
                    break
                except OSError:
                    continue
            if not self.local_ctrl_port:
                raise RuntimeError("没有可用的本地控制通道端口（49156–49199）")

            # Pre-bind last known dynamic tunnel port window if available
            if self.bonjour.last_tunnel_port:
                await self._bind_port_window(self.bonjour.last_tunnel_port)

            # Start remotepairingd log stream to catch newly allocated tunnel ports
            log_proc = await asyncio.create_subprocess_exec(
                "/usr/bin/log",
                "stream",
                "--debug",
                "--info",
                "--style",
                "compact",
                "--predicate",
                'process == "remotepairingd" AND eventMessage CONTAINS "Got tunnel endpoint"',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            watch_task = asyncio.create_task(self._watch_tunnel_log(log_proc))

            # Register temporary local-only Bonjour proxy on the physical LAN interface
            suffix = int(time.time() * 100) % 100000
            proxy_host = f"ipadrop-relay-{suffix}.local"
            dns_proc = await asyncio.create_subprocess_exec(
                "/usr/bin/dns-sd",
                "-i",
                str(self.ifindex),
                "-P",
                self.bonjour.instance,
                "_remotepairing._tcp",
                "local.",
                str(self.local_ctrl_port),
                proxy_host,
                self.local_ip,
                f"identifier={self.bonjour.identifier}",
                f"authTag={self.bonjour.auth_tag}",
                f"ver={self.bonjour.ver}",
                f"minVer={self.bonjour.min_ver}",
                f"flags={self.bonjour.flags}",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )

            self._ready_event.set()
            await self._stop_event.wait()
        except BaseException as err:
            self._startup_error = err
            self._ready_event.set()
        finally:
            if watch_task:
                watch_task.cancel()
                try:
                    await watch_task
                except BaseException:
                    pass
            for proc in (dns_proc, log_proc):
                if proc and proc.returncode is None:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except asyncio.TimeoutExpired:
                        proc.kill()
                        await proc.wait()
            for srv in self._servers:
                srv.close()
            self._servers.clear()
            self._bound_ports.clear()
            current = asyncio.current_task()
            pending = [t for t in asyncio.all_tasks() if t is not current and not t.done()]
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._run())
        finally:
            loop.close()

    def __enter__(self) -> RemoteRelay:
        self._thread = threading.Thread(target=self._thread_main, daemon=True)
        self._thread.start()
        if not self._ready_event.wait(timeout=10.0):
            raise RuntimeError("启动远程桥接超时")
        if self._startup_error is not None:
            raise RuntimeError(f"启动远程桥接失败：{self._startup_error}") from self._startup_error
        if self.ready_wait > 0:
            time.sleep(self.ready_wait)
        return self

    def __exit__(self, *_exc) -> None:
        if self._loop and self._stop_event and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._stop_event.set)
        if self._thread:
            self._thread.join(timeout=5.0)
