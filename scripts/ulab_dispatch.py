#!/usr/bin/env python3
"""Dispatch a 无境·U Lab target to 0xSY-Agent and submit the solved flag.

The ULab API key is read from `ULAB_API_KEY` or a restricted local file
(`--ulab-key-file`, default `~/.ulab_key`). It is never printed or written to
the journal. The platform lifecycle follows the ULab Agent contract:
stable Idempotency-Key per create/submit/delete, journal persistence,
state polling / heartbeat, flag verdict handling and safe release.

Examples:
  python3 scripts/ulab_dispatch.py list --type web --limit 10 --cleared uncleared
  python3 scripts/ulab_dispatch.py dispatch --target-id 154 --max-points 2
"""
from __future__ import annotations

import argparse
import atexit
import html
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

ULAB_DEFAULT_BASE = "https://bdziyi.com/ulab/"
AGENT_DEFAULT_BASE = "http://127.0.0.1:18080"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class ULabError(Exception):
    def __init__(self, code: str, message: str, *, status: int = 0, request_id: str | None = None, response: Any = None):
        super().__init__(message)
        self.code, self.status, self.request_id, self.response = code, status, request_id, response


class PlatformError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def now() -> float:
    return time.time()


def read_ulab_key(args: argparse.Namespace) -> str:
    key = (os.environ.get("ULAB_API_KEY") or "").strip()
    if not key:
        path = Path(args.ulab_key_file).expanduser()
        if path.is_file():
            key = path.read_text(encoding="utf-8").strip()
    if not key:
        raise SystemExit("ULAB_API_KEY is not configured (env or --ulab-key-file)")
    if not re.fullmatch(r"ulab_key_[a-f0-9]{32}_[a-f0-9]{64}", key):
        raise SystemExit("ULAB_API_KEY does not match ulab_key_<32hex>_<64hex>")
    return key


class ULabClient:
    def __init__(self, base_url: str, key: str, timeout: float = 40):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise SystemExit("invalid ULAB_BASE_URL")
        if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("public ULab endpoints require HTTPS")
        self.base = base_url.rstrip("/") + "/"
        self.key = key
        self.timeout = timeout
        self.opener = urllib.request.build_opener(NoRedirect())

    def _sanitize(self, value: Any, extra_secrets: list[str] | None = None) -> Any:
        secrets = [self.key] + [s for s in (extra_secrets or []) if s]
        if isinstance(value, str):
            for secret in secrets:
                value = value.replace(secret, "<redacted>")
            return value
        if isinstance(value, list):
            return [self._sanitize(v, extra_secrets) for v in value]
        if isinstance(value, dict):
            return {self._sanitize(str(k), extra_secrets): self._sanitize(v, extra_secrets) for k, v in value.items()}
        return value

    def request(
        self,
        endpoint: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        request_id: str | None = None,
        action_for_redaction: str | None = None,
    ) -> dict[str, Any]:
        url = self.base + "api/" + endpoint
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        headers = {"Authorization": "Bearer " + self.key, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if request_id is not None:
            if not re.fullmatch(r"[A-Za-z0-9_-]{8,100}", request_id):
                raise ValueError("request_id must be 8-100 [A-Za-z0-9_-] chars")
            headers["Idempotency-Key"] = request_id
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                status = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
            status = exc.code
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ULabError(
                "NETWORK_ERROR",
                "response unknown; query the saved operation/state before replaying the same request id",
                request_id=request_id,
            ) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ULabError("INVALID_RESPONSE", "response too large", status=status, request_id=request_id)
        try:
            result = json.loads(raw.decode("utf-8"))
        except Exception:
            result = None
        if not isinstance(result, dict):
            raise ULabError("INVALID_RESPONSE", "non-JSON response", status=status, request_id=request_id)
        extra_secrets = []
        if action_for_redaction == "submit" and body and isinstance(body.get("flag"), str):
            extra_secrets.append(body["flag"])
        result = self._sanitize(result, extra_secrets)
        wrong_flag = endpoint == "flag_submission.php" and isinstance(result.get("is_correct"), bool)
        failed = (
            status < 200
            or status >= 300
            or result.get("success") is False
            or (result.get("status") == "error" and not wrong_flag)
            or result.get("status") == "fail"
        )
        if failed:
            message = str(result.get("message") or result.get("error") or "ULab API request failed")
            raise ULabError(str(result.get("error") or "API_ERROR"), message, status=status, request_id=request_id, response=result)
        return result

    def list_targets(self, **params: Any) -> dict[str, Any]:
        return self.request("targets.php", params=params)

    def detail(self, target_id: int) -> dict[str, Any]:
        return self.request("target_detail.php", params={"id": target_id})

    def price(self, target_id: int) -> dict[str, Any]:
        return self.request("lab_manager.php", params={"action": "get_price", "target_id": target_id})

    def state(self, target_id: int) -> dict[str, Any]:
        return self.request("lab_manager.php", params={"action": "state", "target_id": target_id})

    def create(self, target_id: int, request_id: str, *, max_points: int | None = None, budget_id: str | None = None, total_points: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"action": "create", "target_id": target_id}
        if max_points is not None:
            body["max_points"] = max_points
        if budget_id is not None:
            body["budget_id"] = budget_id
        if total_points is not None:
            body["total_points"] = total_points
        return self.request("lab_manager.php", body=body, request_id=request_id, action_for_redaction="create")

    def submit(self, target_id: int, flag: str, request_id: str) -> dict[str, Any]:
        return self.request(
            "flag_submission.php",
            body={"target_id": target_id, "flag": flag},
            request_id=request_id,
            action_for_redaction="submit",
        )

    def delete(self, target_id: int, request_id: str, expected_create_request_id: str) -> dict[str, Any]:
        return self.request(
            "lab_manager.php",
            body={"action": "delete", "target_id": target_id, "expected_create_request_id": expected_create_request_id},
            request_id=request_id,
            action_for_redaction="delete",
        )

    def download_vpn(self, target_id: int) -> bytes:
        """Download an OpenVPN profile as raw bytes without ever logging its content."""
        url = self.base + "api/lab_manager.php?" + urllib.parse.urlencode(
            {"action": "getovpn", "target_id": target_id}
        )
        req = urllib.request.Request(
            url,
            headers={"Authorization": "Bearer " + self.key, "Accept": "*/*"},
            method="GET",
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                status = resp.status
                ctype = (resp.headers.get("Content-Type") or "").lower()
        except urllib.error.HTTPError as exc:
            raw_err = exc.read(4096)
            message = "VPN profile download failed"
            code = "API_ERROR"
            try:
                parsed = json.loads(raw_err.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    message = str(parsed.get("message") or parsed.get("error") or message)
                    code = str(parsed.get("error") or code)
            except Exception:
                pass
            raise ULabError(code, message, status=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ULabError("NETWORK_ERROR", "VPN profile download failed; query state before retrying") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ULabError("INVALID_RESPONSE", "VPN profile response too large", status=status)
        stripped = raw.lstrip()
        if "json" in ctype or stripped.startswith(b"{"):
            try:
                parsed = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                if parsed.get("success") is False or parsed.get("status") == "error":
                    raise ULabError(
                        str(parsed.get("error") or "API_ERROR"),
                        str(parsed.get("message") or "VPN profile unavailable"),
                        status=status,
                    )
                for key in ("config", "profile", "ovpn", "data"):
                    val = parsed.get(key)
                    if isinstance(val, str) and "-----BEGIN" in val:
                        return val.encode("utf-8")
                raise ULabError("INVALID_RESPONSE", "VPN endpoint returned JSON without an OpenVPN profile")
        if b"-----BEGIN" not in raw:
            raise ULabError("INVALID_RESPONSE", "VPN endpoint did not return an OpenVPN profile")
        return raw

    def operation(self, action: str, request_id: str) -> dict[str, Any]:
        return self.request(
            "lab_manager.php",
            params={"action": "operation", "operation_action": action, "request_id": request_id},
        )


class PlatformClient:
    def __init__(self, base_url: str, timeout: float = 30):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1).decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read(4096).decode("utf-8", "replace")
            raise PlatformError(f"platform HTTP {exc.code}: {raw[:300]}", status=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise PlatformError(f"platform unreachable: {exc}") from None

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        return self.request("POST", path, body)


def load_journal(path: Path) -> dict[str, Any]:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def save_journal(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def clean_html(text: str, limit: int = 8000) -> str:
    plain = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    return re.sub(r"\s+", " ", plain).strip()[:limit]


def conn_hosts(connection: dict[str, Any]) -> tuple[list[str], list[str], list[str], list[int]]:
    """Return (domains, ips, cidrs, ports) from a ULab connection object."""
    domains: list[str] = []
    ips: list[str] = []
    cidrs: list[str] = []
    ports: list[int] = []

    def add_host(raw: Any) -> None:
        if not isinstance(raw, str):
            return
        value = raw.strip()
        if not value:
            return
        # Strip scheme/port/path if a full URL was provided.
        if "://" in value:
            parsed = urllib.parse.urlsplit(value)
            if parsed.port:
                ports.append(parsed.port)
            value = parsed.hostname or ""
        elif value.count(":") == 1 and not value.startswith("["):
            host_part, _, port_part = value.partition(":")
            if port_part.isdigit():
                ports.append(int(port_part))
                value = host_part
        value = value.strip("[]")
        if not value:
            return
        try:
            import ipaddress

            ip = ipaddress.ip_address(value)
            target = ips if ip.version == 4 else ips
            if value not in target:
                target.append(value)
            return
        except ValueError:
            pass
        if value not in domains:
            domains.append(value)

    def add_address(raw: Any) -> None:
        if not isinstance(raw, str):
            return
        value = raw.strip()
        if not value:
            return
        if "/" in value:
            if value not in cidrs:
                cidrs.append(value)
            return
        add_host(value)

    port = connection.get("port")
    if isinstance(port, int) and port > 0 and port not in ports:
        ports.append(port)
    add_host(connection.get("host"))
    add_host(connection.get("entry"))
    for item in connection.get("entries") or []:
        if isinstance(item, str):
            add_host(item)
        elif isinstance(item, dict):
            add_host(item.get("host") or item.get("entry") or item.get("url"))
    for item in connection.get("target_addresses") or []:
        add_address(item)
    return domains, ips, cidrs, sorted(set(ports))


def connection_urls(connection: dict[str, Any]) -> list[str]:
    urls: list[str] = []

    def add(raw: Any) -> None:
        if not isinstance(raw, str):
            return
        value = raw.strip()
        if not value:
            return
        if "://" not in value:
            proto = (connection.get("protocol") or "").strip().lower()
            if proto in ("http", "https"):
                value = f"{proto}://{value}"
            else:
                return
        if value not in urls:
            urls.append(value)

    add(connection.get("entry"))
    for item in connection.get("entries") or []:
        if isinstance(item, str):
            add(item)
        elif isinstance(item, dict):
            add(item.get("url") or item.get("entry") or item.get("host"))
    host = connection.get("host")
    port = connection.get("port")
    proto = (connection.get("protocol") or "").strip().lower()
    if host and proto in ("http", "https"):
        value = f"{proto}://{host}"
        if isinstance(port, int) and port > 0:
            value += f":{port}"
        add(value)
    return urls


def wait_state(client: ULabClient, target_id: int, *, ready: bool, timeout: float, interval: float = 3.0) -> dict[str, Any]:
    deadline = now() + timeout
    last: dict[str, Any] = {}
    while now() < deadline:
        last = client.state(target_id)
        if ready and last.get("ready") is True:
            return last
        if not ready and last.get("released") is True:
            return last
        time.sleep(interval)
    raise ULabError("TIMEOUT", f"state wait timed out (ready={ready})", response=last)


def extract_flags(messages: list[dict[str, Any]]) -> list[str]:
    texts: list[str] = []
    for msg in messages:
        if msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    texts.append(str(block.get("text") or ""))
    found: list[str] = []
    placeholders = {"flag", "<flag>", "真实flag", "none", "无", "null", "n/a"}
    patterns = [
        # Explicit final `FLAG: ...` line (highest priority).
        r"(?im)^\s*FLAG\s*[:：]\s*([A-Za-z0-9_{}\-./+=:]{3,300})\s*$",
        # Braced flags such as flag{...} / ctf{...}.
        r"(?i)\bflag\{[^}\r\n]{1,300}\}",
        r"(?i)\bctf\{[^}\r\n]{1,300}\}",
        # Inline `flag: <32hex|uuid>` mentions inside findings/evidence.
        r"(?i)\bflag\s*[:：]\s*`?([0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`?",
    ]
    seen_lower: set[str] = set()
    for text in texts:
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                value = (match.group(1) if match.lastindex else match.group(0)).strip().strip("`'\".,;)")
                lowered = value.lower()
                if value and lowered not in placeholders and lowered not in seen_lower:
                    seen_lower.add(lowered)
                    found.append(value)
    return found


def resolve_operation(client: ULabClient, action: str, request_id: str) -> dict[str, Any] | None:
    try:
        res = client.operation(action, request_id)
        return res.get("operation") if isinstance(res, dict) else None
    except Exception:
        return None


class OpenVpnError(Exception):
    pass


class OpenVpnSession:
    """Connect an already-authorized local OpenVPN client and verify target routes.

    The profile is written to a mode-0600 file under the journal directory, never printed or
    stored in the journal, and wiped on stop. OpenVPN itself is a preinstalled local tool.
    """

    def __init__(self, target_id: int, connection: dict[str, Any], workdir: Path, connect_timeout: float = 45):
        self.target_id = target_id
        self.connection = connection or {}
        self.workdir = Path(workdir)
        self.connect_timeout = connect_timeout
        self.config_path = self.workdir / f"target-{target_id}.ovpn"
        self.pid_path = self.workdir / f"target-{target_id}.pid"
        self.log_path = self.workdir / f"target-{target_id}.log"
        self.stopped = False

    @staticmethod
    def _target_hosts(connection: dict[str, Any]) -> list[str]:
        hosts: list[str] = []
        for raw in connection.get("target_addresses") or []:
            if isinstance(raw, str) and raw.strip() and raw.strip() not in hosts:
                hosts.append(raw.strip())
        for key in ("host",):
            raw = connection.get(key)
            if isinstance(raw, str) and raw.strip() and raw.strip() not in hosts:
                hosts.append(raw.strip())
        return hosts

    @staticmethod
    def _probe_address(target: str) -> str:
        try:
            net = ipaddress.ip_network(target, strict=False)
            if net.num_addresses > 2 and net.version == 4:
                return str(net.network_address + 1)
            return str(net.network_address)
        except ValueError:
            return target

    @staticmethod
    def _route_dev(host: str) -> str | None:
        try:
            out = subprocess.run(
                ["ip", "route", "get", host],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except Exception:
            return None
        if out.returncode != 0:
            return None
        match = re.search(r"\bdev\s+(\S+)", out.stdout)
        return match.group(1) if match else None

    @staticmethod
    def _has_tun_link() -> bool:
        try:
            out = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, timeout=5)
        except Exception:
            return False
        return bool(re.search(r":\s+(?:tun|tap)\d*:", out.stdout))

    def _probe_tcp(self, targets: list[str]) -> list[str]:
        found: list[str] = []
        ports = (80, 443, 8080, 8000, 22)
        for target in targets[:8]:
            addr = self._probe_address(target)
            for port in ports:
                try:
                    with socket.create_connection((addr, port), timeout=0.6):
                        found.append(f"{addr}:{port}")
                except OSError:
                    pass
        return found

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def start(self, profile: bytes) -> None:
        if not profile or b"-----BEGIN" not in profile:
            raise OpenVpnError("empty or invalid OpenVPN profile")
        self.workdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.workdir, 0o700)
        except OSError:
            pass
        for path in (self.pid_path, self.log_path):
            try:
                path.unlink()
            except OSError:
                pass
        self.config_path.write_bytes(profile)
        try:
            os.chmod(self.config_path, 0o600)
        except OSError:
            pass
        cmd = [
            "openvpn",
            "--config",
            str(self.config_path),
            "--daemon",
            "--writepid",
            str(self.pid_path),
            "--log",
            str(self.log_path),
            "--auth-nocache",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except FileNotFoundError:
            self.stop()
            raise OpenVpnError("openvpn client is not installed") from None
        except subprocess.TimeoutExpired:
            self.stop()
            raise OpenVpnError("openvpn start timed out") from None
        if proc.returncode != 0:
            self.stop()
            lines = (proc.stderr or proc.stdout or "").strip().splitlines()
            detail = lines[-1] if lines else "unknown error"
            raise OpenVpnError(f"openvpn exited {proc.returncode}: {detail[-240:]}")

        targets = self._target_hosts(self.connection)
        deadline = time.time() + self.connect_timeout
        last_reason = "waiting for OpenVPN interface"
        while time.time() < deadline:
            pid: int | None = None
            if self.pid_path.exists():
                try:
                    pid = int(self.pid_path.read_text(encoding="utf-8").strip())
                except Exception:
                    pid = None
            if pid is not None and not self._pid_alive(pid):
                self.stop()
                raise OpenVpnError("openvpn process exited before the tunnel became ready")
            if not self._has_tun_link():
                time.sleep(0.5)
                continue
            route_summary: list[str] = []
            vpn_targets: list[str] = []
            for target in targets:
                addr = self._probe_address(target)
                dev = self._route_dev(addr)
                route_summary.append(f"{target}->{dev or 'none'}")
                if dev and dev not in ("lo", "eth0") and not dev.startswith(("docker", "br-")):
                    vpn_targets.append(target)
            if targets:
                if vpn_targets:
                    # Only keep target addresses that are actually routed through the VPN;
                    # other advertised addresses may belong to unreachable host NICs.
                    self.connection["target_addresses"] = vpn_targets
                    reachable = self._probe_tcp(vpn_targets)
                    print(
                        f"[ulab] VPN connected; routes={','.join(route_summary)}; "
                        f"tcp_probe={','.join(reachable) or 'none'}",
                        flush=True,
                    )
                    return
                last_reason = f"no target routed via VPN ({','.join(route_summary)})"
            elif self._has_tun_link():
                print("[ulab] VPN connected; routes=tun-only", flush=True)
                return
            time.sleep(0.5)
        self.stop()
        raise OpenVpnError(f"VPN route not ready after {self.connect_timeout}s ({last_reason})")

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        pid: int | None = None
        try:
            if self.pid_path.exists():
                pid = int(self.pid_path.read_text(encoding="utf-8").strip())
        except Exception:
            pid = None
        if pid is not None and self._pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.time() + 5
            while time.time() < deadline and self._pid_alive(pid):
                time.sleep(0.1)
            if self._pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            if self.config_path.exists():
                size = self.config_path.stat().st_size
                with open(self.config_path, "r+b") as fh:
                    fh.write(b"\x00" * size)
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except OSError:
                        pass
                self.config_path.unlink()
        except OSError:
            pass
        for path in (self.pid_path, self.log_path):
            try:
                path.unlink()
            except OSError:
                pass


class WindowsOpenVpnSession:
    """Connect via the preinstalled Windows OpenVPN GUI (no admin shell required).

    The profile is written to a per-task Windows temp directory, passed to ``openvpn-gui.exe``
    with an isolated --config_dir/--log_dir, never printed or recorded in the journal, and
    wiped after disconnect. Windows routes the VPN subnet; WSL/agent traffic reaches the
    targets through the Windows host route.
    """

    PS_EXE = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    GUI_EXE = r"C:\Program Files\OpenVPN\bin\openvpn-gui.exe"

    def __init__(self, target_id: int, connection: dict[str, Any], connect_timeout: float = 75):
        self.target_id = target_id
        self.connection = connection or {}
        self.connect_timeout = connect_timeout
        self.token = uuid.uuid4().hex[:10]
        self.config_basename = f"oxsy-ulab-{target_id}-{self.token}"
        self.config_name = self.config_basename + ".ovpn"
        self.stopped = False
        self.gui_pid: int | None = None
        self.preexisting_gui = 0
        self.management_port: int | None = None
        self.vpn_routes: list[Any] = []
        self.win_profile_dir = ""
        self.win_config_dir = ""
        self.win_log_dir = ""
        self.win_config_file = ""
        self.win_log_file = ""
        self.wsl_config_dir: Path | None = None
        self.wsl_log_dir: Path | None = None
        self.wsl_config_file: Path | None = None
        self.wsl_log_file: Path | None = None

    @staticmethod
    def _psq(value: str) -> str:
        return "'" + value.replace("'", "''") + "'"

    def _ps(self, script: str, timeout: float = 20) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                [self.PS_EXE, "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError:
            raise OpenVpnError("Windows PowerShell is not reachable from WSL") from None
        except subprocess.TimeoutExpired:
            raise OpenVpnError("Windows PowerShell command timed out") from None

    @staticmethod
    def _win_to_wsl(path_value: str) -> Path:
        raw = path_value.strip().rstrip("\\")
        if not re.match(r"^[A-Za-z]:\\", raw):
            raise OpenVpnError("unexpected Windows path from PowerShell")
        return Path(f"/mnt/{raw[0].lower()}/{raw[3:].replace(chr(92), '/')}")

    def _resolve_windows_dirs(self) -> None:
        res = self._ps(
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "Write-Output ([Environment]::GetFolderPath('UserProfile')); "
            "Write-Output ([IO.Path]::GetTempPath())"
        )
        lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        if res.returncode != 0 or len(lines) < 2:
            raise OpenVpnError("failed to resolve Windows user profile/temp directory")
        self.win_profile_dir = lines[0].rstrip("\\")
        temp_dir = lines[1].rstrip("\\")
        self.win_config_dir = temp_dir + "\\" + f"oxsy-ulab-vpn-{self.target_id}-{self.token}"
        self.win_log_dir = temp_dir + "\\" + f"oxsy-ulab-vpn-log-{self.target_id}-{self.token}"
        self.wsl_config_dir = self._win_to_wsl(self.win_config_dir)
        self.wsl_log_dir = self._win_to_wsl(self.win_log_dir)
        self.win_config_file = self.win_config_dir + "\\" + self.config_name
        self.win_log_file = self.win_log_dir + "\\" + self.config_basename + ".log"
        self.wsl_config_file = self.wsl_config_dir / self.config_name
        self.wsl_log_file = self.wsl_log_dir / (self.config_basename + ".log")

    @staticmethod
    def _target_hosts(connection: dict[str, Any]) -> list[str]:
        return OpenVpnSession._target_hosts(connection)

    @staticmethod
    def _probe_address(target: str) -> str:
        return OpenVpnSession._probe_address(target)

    def _probe_tcp(self, targets: list[str]) -> list[str]:
        found: list[str] = []
        ports = (80, 443, 8080, 8000, 8081, 8443, 3000, 5000, 8888, 9000, 22, 3306, 6379)
        for target in targets[:8]:
            addr = self._probe_address(target)
            for port in ports:
                try:
                    with socket.create_connection((addr, port), timeout=0.5):
                        found.append(f"{addr}:{port}")
                except OSError:
                    pass
        return found

    def _parse_log(self, text: str) -> None:
        for match in re.finditer(r"MANAGEMENT: TCP Socket listening on \[AF_INET\]127\.0\.0\.1:(\d+)", text):
            self.management_port = int(match.group(1))
        routes: list[Any] = []
        for match in re.finditer(r"PUSH: Received control message: '([^']+)'", text):
            payload = match.group(1)
            for route_match in re.finditer(
                r"\broute\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", payload
            ):
                try:
                    net = ipaddress.ip_network(f"{route_match.group(1)}/{route_match.group(2)}", strict=False)
                    if net not in routes:
                        routes.append(net)
                except ValueError:
                    pass
        if routes:
            self.vpn_routes = routes

    def _filter_targets(self) -> list[str]:
        targets = self._target_hosts(self.connection)
        if not targets or not self.vpn_routes:
            return targets
        filtered: list[str] = []
        for target in targets:
            try:
                probe = ipaddress.ip_address(self._probe_address(target))
                if any(probe in route for route in self.vpn_routes):
                    filtered.append(target)
            except ValueError:
                filtered.append(target)
        return filtered or targets

    def start(self, profile: bytes) -> None:
        if not profile or b"-----BEGIN" not in profile:
            raise OpenVpnError("empty or invalid OpenVPN profile")
        self._resolve_windows_dirs()
        assert self.wsl_config_dir is not None and self.wsl_log_dir is not None
        assert self.wsl_config_file is not None and self.wsl_log_file is not None
        self.wsl_config_dir.mkdir(parents=True, exist_ok=True)
        self.wsl_log_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.wsl_config_dir, 0o700)
            os.chmod(self.wsl_log_dir, 0o700)
        except OSError:
            pass
        self.wsl_config_file.write_bytes(profile)
        try:
            os.chmod(self.wsl_config_file, 0o600)
        except OSError:
            pass

        pre = self._ps("(Get-Process openvpn-gui -ErrorAction SilentlyContinue | Measure-Object).Count")
        try:
            self.preexisting_gui = int((pre.stdout or "0").strip().splitlines()[-1])
        except Exception:
            self.preexisting_gui = 0
        if self.preexisting_gui > 0:
            self.stop()
            raise OpenVpnError("Windows OpenVPN GUI is already running; close it or use --vpn-backend wsl")

        args = [
            "--config_dir",
            self.win_config_dir,
            "--log_dir",
            self.win_log_dir,
            "--connect",
            self.config_name,
        ]
        arg_list = ",".join(self._psq(a) for a in args)
        script = (
            "$ErrorActionPreference='Stop'; "
            f"$p = Start-Process -FilePath {self._psq(self.GUI_EXE)} "
            f"-ArgumentList @({arg_list}) -PassThru; "
            "Write-Output $p.Id"
        )
        launch = self._ps(script, timeout=20)
        if launch.returncode != 0:
            self.stop()
            raise OpenVpnError("failed to launch Windows OpenVPN GUI")
        try:
            self.gui_pid = int((launch.stdout or "").strip().splitlines()[-1])
        except Exception:
            self.gui_pid = None

        deadline = time.time() + self.connect_timeout
        last_reason = "waiting for OpenVPN GUI connection log"
        while time.time() < deadline:
            if self.wsl_log_file is not None and self.wsl_log_file.exists():
                try:
                    text = self.wsl_log_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                self._parse_log(text)
                if "Initialization Sequence Completed" in text:
                    targets = self._filter_targets()
                    if targets:
                        self.connection["target_addresses"] = targets
                    reachable = self._probe_tcp(targets)
                    routes = ",".join(str(r) for r in self.vpn_routes) or "windows-routed"
                    print(
                        f"[ulab] Windows OpenVPN connected; routes={routes}; "
                        f"targets={','.join(targets) or 'none'}; tcp_probe={','.join(reachable) or 'none'}",
                        flush=True,
                    )
                    return
                if "TLS Error" in text or "AUTH_FAILED" in text:
                    last_reason = "TLS/auth error or retry in OpenVPN log"
            time.sleep(0.5)
        self.stop()
        raise OpenVpnError(f"Windows OpenVPN did not connect within {self.connect_timeout}s ({last_reason})")

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        # Ask the GUI instance to disconnect our profile.
        try:
            self._ps(
                "Start-Process -FilePath " + self._psq(self.GUI_EXE)
                + " -ArgumentList @('--command','disconnect'," + self._psq(self.config_basename) + ")"
                + " -Wait -WindowStyle Hidden",
                timeout=15,
            )
        except Exception:
            pass
        # Graceful management SIGTERM fallback.
        if self.management_port:
            try:
                self._ps(
                    f"$ErrorActionPreference='SilentlyContinue';"
                    f"$c=New-Object System.Net.Sockets.TcpClient('127.0.0.1',{self.management_port});"
                    "$s=$c.GetStream();$w=New-Object System.IO.StreamWriter($s);"
                    "$w.WriteLine('signal SIGTERM');$w.Flush();Start-Sleep -Milliseconds 400;$c.Close()",
                    timeout=10,
                )
            except Exception:
                pass
        time.sleep(1.0)
        # Ensure no openvpn.exe remains bound to this profile name.
        try:
            self._ps(
                "$ErrorActionPreference='SilentlyContinue';"
                "Get-CimInstance Win32_Process -Filter \"Name='openvpn.exe'\" | "
                f"Where-Object {{ $_.CommandLine -like '*{self.config_basename}*' }} | "
                "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }",
                timeout=15,
            )
        except Exception:
            pass
        if self.gui_pid:
            try:
                self._ps(f"Stop-Process -Id {self.gui_pid} -Force -ErrorAction SilentlyContinue", timeout=10)
            except Exception:
                pass
        for path in (self.wsl_config_file,):
            if path is not None and path.exists():
                try:
                    size = path.stat().st_size
                    with open(path, "r+b") as fh:
                        fh.write(b"\x00" * size)
                        fh.flush()
                        try:
                            os.fsync(fh.fileno())
                        except OSError:
                            pass
                    path.unlink()
                except OSError:
                    pass
        for directory in (self.wsl_config_dir, self.wsl_log_dir):
            if directory is None:
                continue
            try:
                if directory.exists():
                    for child in directory.iterdir():
                        if child.is_file():
                            try:
                                child.unlink()
                            except OSError:
                                pass
                    directory.rmdir()
            except OSError:
                pass


def cleanup_environment(
    ulab: ULabClient,
    target_id: int,
    create_id: str,
    journal: dict[str, Any],
    journal_path: Path,
    args: argparse.Namespace,
    *,
    label: str = "cleanup",
) -> bool | None:
    delete_id = journal.get("delete_request_id") or uuid.uuid4().hex
    journal["delete_request_id"] = delete_id
    save_journal(journal_path, journal)
    released: bool | None = None
    try:
        ulab.delete(target_id, delete_id, create_id)
        release_state = wait_state(ulab, target_id, ready=False, timeout=args.release_timeout)
        released = bool(release_state.get("released"))
        print(f"[ulab] {label} released={released}", flush=True)
    except ULabError as exc:
        print(f"[ulab] {label} delete failed: {exc.code}: {exc}", flush=True)
    return released


def dispatch(args: argparse.Namespace, ulab: ULabClient, platform: PlatformClient) -> int:
    target_id = args.target_id
    detail_res = ulab.detail(target_id)
    target = detail_res.get("target") or detail_res
    name = str(target.get("name") or f"target-{target_id}")
    description = clean_html(str(target.get("description") or ""), 8000)
    price_res = ulab.price(target_id)
    price = price_res.get("data") if isinstance(price_res.get("data"), dict) else price_res
    points_cost = int(price.get("points_cost") or 0)
    print(f"[ulab] target #{target_id} {name} | price={points_cost} free={price.get('is_free')}", flush=True)
    if args.dry_run:
        print(json.dumps({"target": {k: target.get(k) for k in ("id", "name", "type", "difficulty", "status", "is_cleared", "can_submit_flag")}, "price": price, "description": description[:800]}, ensure_ascii=False, indent=2))
        return 0
    if args.max_points is not None and points_cost > args.max_points:
        print(f"[ulab] price {points_cost} exceeds max_points {args.max_points}; not creating environment", flush=True)
        return 3

    journal_dir = Path(args.journal_dir).expanduser()
    prior = load_journal(journal_dir / f"target-{target_id}.json")
    if prior.get("delete_request_id") or prior.get("create_failed"):
        # Previous environment lifecycle is closed or creation failed; keep a compact history and start a fresh
        # idempotency chain so ULab does not replay the old create/delete operation.
        prior = {
            "previous": {
                k: prior.get(k)
                for k in ("create_request_id", "delete_request_id", "project_id", "session_id", "verdict")
                if prior.get(k) is not None
            }
        }
    create_id = prior.get("create_request_id") or uuid.uuid4().hex
    journal: dict[str, Any] = dict(prior)
    journal.update({
        "target_id": target_id,
        "target_name": name,
        "create_request_id": create_id,
        "max_points": args.max_points,
        "budget_id": args.budget_id,
        "total_points": args.total_points,
    })
    journal_path = journal_dir / f"target-{target_id}.json"
    save_journal(journal_path, journal)

    # Preflight: account may hold another unreleased environment.
    try:
        pre = ulab.state(target_id)
        if pre.get("account_environment"):
            print(f"[ulab] account has another environment pending release: {json.dumps(pre.get('account_environment'), ensure_ascii=False)}", flush=True)
            if not args.force:
                return 4
    except ULabError:
        pass

    print(f"[ulab] create request_id={create_id}", flush=True)
    try:
        ulab.create(target_id, create_id, max_points=args.max_points, budget_id=args.budget_id, total_points=args.total_points)
    except ULabError as exc:
        if exc.code == "NETWORK_ERROR":
            op = resolve_operation(ulab, "create", create_id)
            print(f"[ulab] create response unknown; operation={json.dumps(op, ensure_ascii=False)}", flush=True)
        else:
            print(f"[ulab] create failed: {exc.code}: {exc}", flush=True)
            journal["create_failed"] = True
            save_journal(journal_path, journal)
            return 5
    state = wait_state(ulab, target_id, ready=True, timeout=args.ready_timeout)
    connection = state.get("connection") or {}
    lease = state.get("lease") or {}
    print(f"[ulab] ready={state.get('ready')} released={state.get('released')} connection={json.dumps(connection, ensure_ascii=False)[:1200]}", flush=True)
    if lease.get("create_request_id") and lease.get("create_request_id") != create_id:
        print(f"[ulab] lease create_request_id mismatch: {lease.get('create_request_id')}", flush=True)
        return 6
    connection_type = connection.get("type")
    vpn_session: OpenVpnSession | WindowsOpenVpnSession | None = None
    if connection_type == "public":
        print("[ulab] connection type=public", flush=True)
    elif connection_type == "openvpn":
        backend = getattr(args, "vpn_backend", "windows")
        print(
            f"[ulab] connection type=openvpn; backend={backend}; "
            "downloading VPN profile into restricted temp file...",
            flush=True,
        )
        try:
            profile = ulab.download_vpn(target_id)
            if backend == "windows":
                vpn_session = WindowsOpenVpnSession(target_id, connection)
            else:
                vpn_session = OpenVpnSession(target_id, connection, journal_dir / "vpn")
            vpn_session.start(profile)
            atexit.register(vpn_session.stop)
            journal["vpn"] = {
                "enabled": True,
                "backend": backend,
                "targets": OpenVpnSession._target_hosts(connection),
            }
            save_journal(journal_path, journal)
        except Exception as exc:
            print(f"[ulab] VPN setup failed: {type(exc).__name__}: {exc}", flush=True)
            if vpn_session is not None:
                vpn_session.stop()
            cleanup_environment(ulab, target_id, create_id, journal, journal_path, args)
            return 7
    else:
        print(f"[ulab] connection type {connection_type!r} is unsupported; cleaning up", flush=True)
        cleanup_environment(ulab, target_id, create_id, journal, journal_path, args)
        return 7

    urls = connection_urls(connection)
    domains, ips, cidrs, ports = conn_hosts(connection)
    print(f"[ulab] public urls={urls} scope domains={domains} ips={ips} cidrs={cidrs} ports={ports}", flush=True)
    if not urls and not domains and not ips and not cidrs:
        print("[ulab] no usable target address in state.connection; cleaning up", flush=True)
        if vpn_session is not None:
            vpn_session.stop()
        cleanup_environment(ulab, target_id, create_id, journal, journal_path, args)
        return 8

    scope = {
        "domains": domains,
        "exclude_domains": [],
        "cidrs": cidrs,
        "ips": ips,
        "ports": ports,
        "allow_ip_direct": False,
    }
    if args.target_only:
        project_name = f"ULab #{target_id}"
        project_desc = f"ULab task #{target_id} · {args.mode}"
    else:
        project_name = f"ULab #{target_id} {name}"[:80]
        project_desc = f"无境 ULab 靶场题目 #{target_id} · {name} · {args.mode}"
    if getattr(args, "project_id", ""):
        project_id = args.project_id
        try:
            existing = platform.get(f"/api/projects/{project_id}")
        except PlatformError as exc:
            raise PlatformError(f"failed to load target project {project_id}: {exc}") from None
        if not (existing.get("project") or existing).get("id"):
            raise PlatformError(f"target project not found: {project_id}")
        print(f"[ulab] reusing project={project_id}", flush=True)
    else:
        project = platform.post(
            "/api/projects",
            {
                "name": project_name,
                "description": project_desc,
                "scope": scope,
                "env_enabled": False,
            },
        )
        project_id = (project.get("project") or project).get("id")
        if not project_id:
            raise PlatformError(f"failed to create platform project: {project}")
    reuse_session = getattr(args, "session_id", "")
    if reuse_session:
        if not getattr(args, "project_id", ""):
            raise PlatformError("--session-id requires --project-id")
        session_id = reuse_session
        try:
            existing_session = platform.get(
                f"/api/sessions/{session_id}?project_id={project_id}"
            )
        except PlatformError as exc:
            raise PlatformError(
                f"failed to load existing session {session_id}: {exc}"
            ) from None
        if (existing_session or {}).get("id") != session_id:
            raise PlatformError(f"existing session not found: {session_id}")
        print(f"[ulab] reusing session={session_id}", flush=True)
    else:
        session = platform.post(f"/api/projects/{project_id}/sessions", {"mode": args.mode})
        session_id = session.get("id") or session.get("session_id")
        if not session_id:
            raise PlatformError(f"failed to create platform session: {session}")
        try:
            platform.post(
                f"/api/sessions/{session_id}/rename?project_id={project_id}",
                {"title": f"ULab #{target_id} {name}"[:200]},
            )
        except Exception as exc:
            print(f"[ulab] session rename failed: {exc}", flush=True)
    journal.update({"project_id": project_id, "session_id": session_id, "urls": urls, "scope": scope})
    save_journal(journal_path, journal)
    print(f"[ulab] dispatched to platform project={project_id} session={session_id} mode={args.mode}", flush=True)

    if urls:
        target_lines = chr(10).join(f"- {u}" for u in urls)
    else:
        raw_entries = [str(x) for x in (connection.get("entries") or []) if isinstance(x, str) and x.strip()]
        if connection.get("entry"):
            raw_entries.insert(0, str(connection["entry"]).strip())
        literals = raw_entries + domains + ips + cidrs
        if not literals and connection.get("host"):
            literals = [f"{connection.get('host')}:{connection.get('port')}" if connection.get("port") else str(connection.get("host"))]
        target_lines = chr(10).join(f"- {x}" for x in dict.fromkeys(literals))
    if args.target_only:
        prompt = (
            "授权目标：\n"
            + target_lines
            + "\n连接信息："
            + json.dumps(
                {k: connection.get(k) for k in ("type", "protocol", "host", "port", "entry", "entries", "target_addresses")},
                ensure_ascii=False,
            )
            + "\n\n任务：对上述授权目标进行安全测试，找到并提交真实 Flag。\n"
            + "要求：只访问授权目标范围，不要访问范围外地址，不要修改平台自身文件；\n"
            + "每发现并确认一个漏洞，必须立即调用 `traffic_annotate` 记录到漏洞库（写明 category、verdict、param、payload、可直接复现的 poc 与证据 note；仅疑似时 verdict 用 suspected），不要只在最终回复里描述；\n"
            + "最终回复必须单独一行输出 `FLAG: <你实际找到的真实flag>`（不要编造、不要向用户追问 Flag）；\n"
            + "如果经过充分尝试无法完成，明确说明并输出 `FLAG: NONE`。"
        )
    else:
        prompt = f"""你正在完成无境 ULab 靶场题目 #{target_id}：{name}。

题面（HTML 已清理）：
{description or '（题面为空，请直接探测授权目标）'}

授权目标（平台项目 Scope 已限制为本题连接地址/端口）：
{target_lines}
连接信息：{json.dumps({k: connection.get(k) for k in ('type','protocol','host','port','entry','target_addresses')}, ensure_ascii=False)}

任务：
1. 使用平台已有工具自主分析并完成这道题，找到真实 Flag；只访问授权目标，不要访问范围外地址，不要修改平台自身文件。
2. 最终回复中必须单独一行输出：`FLAG: <你实际找到的真实flag>`（不要编造、不要向用户追问 Flag）。
3. 完成后简短说明利用过程与结果；如果经过充分尝试确实无法完成，明确说明原因并输出 `FLAG: NONE`。"""
    if getattr(args, "resume", False):
        platform.post(f"/api/sessions/{session_id}/continue?project_id={project_id}", {})
        print("[ulab] platform Agent resumed via /continue; waiting for completion...", flush=True)
    else:
        platform.post(f"/api/sessions/{session_id}/messages?project_id={project_id}", {"content": prompt, "client_id": f"ulab-{target_id}-dispatch"})
        print("[ulab] platform Agent running; waiting for completion...", flush=True)

    deadline = now() + args.agent_timeout
    started_grace = now() + 10
    saw_running = False
    approvals: list[dict[str, Any]] = journal.get("approvals", [])
    last_running = True
    while now() < deadline:
        detail = platform.get(f"/api/sessions/{session_id}?project_id={project_id}")
        pending = detail.get("pending_approvals") or []
        for request in pending:
            rid = request.get("request_id")
            if not rid:
                continue
            record = {
                "request_id": rid,
                "tool_name": request.get("tool_name"),
                "reason": request.get("reason"),
                "decision": "allow" if args.auto_approve else "deny",
            }
            if args.auto_approve:
                try:
                    platform.post(f"/api/sessions/{session_id}/permission?project_id={project_id}", {"request_id": rid, "decision": "allow"})
                except Exception as exc:
                    record["error"] = str(exc)
            else:
                try:
                    platform.post(f"/api/sessions/{session_id}/permission?project_id={project_id}", {"request_id": rid, "decision": "deny"})
                except Exception as exc:
                    record["error"] = str(exc)
            approvals.append(record)
            journal["approvals"] = approvals
            save_journal(journal_path, journal)
            print(f"[ulab] approval tool={record['tool_name']} decision={record['decision']} reason={str(record['reason'])[:160]}", flush=True)
        running = bool(detail.get("running"))
        if running:
            saw_running = True
        if not running and not pending:
            if not saw_running and now() < started_grace:
                time.sleep(1)
                continue
            last_running = False
            break
        time.sleep(3)
    if last_running:
        print("[ulab] platform Agent timed out; stopping session", flush=True)
        try:
            platform.post(f"/api/sessions/{session_id}/abort?project_id={project_id}", {})
        except Exception:
            pass
    final = platform.get(f"/api/sessions/{session_id}?project_id={project_id}")
    messages = final.get("messages") or []
    candidates = extract_flags(messages)
    journal["flag_candidates_count"] = len(candidates)
    save_journal(journal_path, journal)
    print(f"[ulab] Agent finished; candidate flags={len(candidates)}", flush=True)

    correct = False
    verdict: dict[str, Any] | None = None
    if candidates:
        for idx, flag in enumerate(candidates[:5]):
            submit_id = uuid.uuid4().hex
            journal.setdefault("submit_request_ids", []).append(submit_id)
            save_journal(journal_path, journal)
            try:
                verdict = ulab.submit(target_id, flag, submit_id)
            except ULabError as exc:
                if exc.code == "NETWORK_ERROR":
                    op = resolve_operation(ulab, "submit", submit_id)
                    print(f"[ulab] submit response unknown; operation={json.dumps(op, ensure_ascii=False)}", flush=True)
                    break
                print(f"[ulab] submit error: {exc.code}: {exc}", flush=True)
                break
            safe_verdict = {k: verdict.get(k) for k in ("status", "is_correct", "points_awarded", "already_solved", "judge_source", "judge_status")}
            print(f"[ulab] submit candidate#{idx + 1} verdict={json.dumps(safe_verdict, ensure_ascii=False)}", flush=True)
            if verdict.get("is_correct") is True:
                correct = True
                journal["verdict"] = safe_verdict
                save_journal(journal_path, journal)
                break
            time.sleep(1)

    # Safe cleanup: correct, explicit give-up (no candidate/candidates rejected or timeout). Cleanup is audited.
    released = cleanup_environment(ulab, target_id, create_id, journal, journal_path, args)
    if vpn_session is not None:
        vpn_session.stop()
    summary = {
        "target_id": target_id,
        "target_name": name,
        "project_id": project_id,
        "session_id": session_id,
        "correct": correct,
        "verdict": {k: (verdict or {}).get(k) for k in ("status", "is_correct", "points_awarded", "already_solved", "judge_source", "judge_status")} if verdict else None,
        "released": released,
        "journal": str(journal_path),
        "approvals": approvals,
    }
    print("[ulab] done " + json.dumps(summary, ensure_ascii=False), flush=True)
    return 0 if correct else 9


def cmd_list(args: argparse.Namespace, ulab: ULabClient) -> int:
    params: dict[str, Any] = {
        "type": args.type,
        "page": args.page,
        "limit": args.limit,
        "cleared_status": args.cleared,
        "difficulty_range": args.difficulty,
        "sort": args.sort,
        "direction": args.direction,
    }
    if args.search:
        params["search"] = args.search
    data = ulab.list_targets(**params)
    rows = []
    for t in data.get("targets") or []:
        rows.append({k: t.get(k) for k in ("id", "name", "type", "difficulty", "status", "is_cleared", "is_free", "free_access_mode", "can_submit_flag", "provider")})
    print(json.dumps({"pagination": data.get("pagination"), "targets": rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_detail(args: argparse.Namespace, ulab: ULabClient) -> int:
    detail = ulab.detail(args.target_id)
    price = ulab.price(args.target_id)
    target = detail.get("target") or detail
    print(json.dumps({"target": {k: target.get(k) for k in ("id", "name", "type", "difficulty", "status", "is_cleared", "is_free", "can_submit_flag", "category", "abandon")}, "description": clean_html(str(target.get("description") or ""), 4000), "price": price.get("data", price)}, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ulab-base-url", default=os.environ.get("ULAB_BASE_URL", ULAB_DEFAULT_BASE))
    p.add_argument("--agent-base-url", default=os.environ.get("AGENT_BASE_URL", AGENT_DEFAULT_BASE))
    p.add_argument("--ulab-key-file", default=os.environ.get("ULAB_API_KEY_FILE", "~/.ulab_key"))
    sub = p.add_subparsers(dest="command", required=True)

    lp = sub.add_parser("list", help="list/search ULab targets")
    lp.add_argument("--type", default="all")
    lp.add_argument("--page", type=int, default=1)
    lp.add_argument("--limit", type=int, default=20)
    lp.add_argument("--search", default="")
    lp.add_argument("--cleared", default="uncleared", choices=["all", "cleared", "uncleared"])
    lp.add_argument("--difficulty", default="all")
    lp.add_argument("--sort", default="difficulty")
    lp.add_argument("--direction", default="asc")

    dp = sub.add_parser("detail", help="show one target detail and price")
    dp.add_argument("target_id", type=int)

    d = sub.add_parser("dispatch", help="create a ULab environment and dispatch it to 0xSY-Agent")
    d.add_argument("--target-id", type=int, required=True)
    d.add_argument("--mode", default="src", choices=["red_team", "src"])
    d.add_argument("--max-points", type=int, default=None)
    d.add_argument("--budget-id", default=None)
    d.add_argument("--total-points", type=int, default=None)
    d.add_argument("--ready-timeout", type=float, default=180)
    d.add_argument("--agent-timeout", type=float, default=1800)
    d.add_argument("--release-timeout", type=float, default=120)
    d.add_argument("--journal-dir", default=os.environ.get("ULAB_JOURNAL_DIR", "~/.0xsy/ulab"))
    d.add_argument("--auto-approve", action=argparse.BooleanOptionalAction, default=True)
    d.add_argument("--force", action="store_true", help="create even if account_environment reports another lease")
    d.add_argument("--target-only", action="store_true", help="do not include title/description hints in the Agent prompt")
    d.add_argument("--project-id", default="", help="reuse an existing platform project instead of creating one")
    d.add_argument("--session-id", default="", help="reuse an existing platform session (requires --project-id)")
    d.add_argument("--resume", action="store_true", help="continue an interrupted existing session via /continue instead of sending a new prompt")
    d.add_argument("--vpn-backend", default="windows", choices=["windows", "wsl"], help="OpenVPN backend (default: preinstalled Windows OpenVPN GUI)")
    d.add_argument("--dry-run", action="store_true")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    key = read_ulab_key(args)
    ulab = ULabClient(args.ulab_base_url, key)
    if args.command == "list":
        return cmd_list(args, ulab)
    if args.command == "detail":
        return cmd_detail(args, ulab)
    platform = PlatformClient(args.agent_base_url)
    return dispatch(args, ulab, platform)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ULabError as exc:
        print(f"[ulab] error {exc.code}: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except PlatformError as exc:
        print(f"[platform] error: {exc}", file=sys.stderr)
        raise SystemExit(1)
