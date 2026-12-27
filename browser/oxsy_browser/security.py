"""URL policy (SSRF / domain allow-block), upload confinement and secret redaction helpers.

Sidecar-side defense line (the Rust backend performs the same checks before
calling the sidecar):

* scheme allow-list: ``http``/``https`` only (``about:blank`` allowed where noted)
* ``block_domains`` globs (blocklist takes precedence)
* non-empty ``allow_domains``: the host must match one of them
* cloud metadata (``metadata.google.internal`` and ``169.254.0.0/16``) is always
  blocked unless ``allow_metadata`` is explicitly enabled; an exact host in
  ``allow_domains`` never opens metadata
* ``block_private``: rejects private/loopback/link-local/unspecified literal IPs,
  ``localhost`` and any hostname that resolves (``socket.getaddrinfo``) to one of
  those ranges (anti DNS-rebinding). Only an **exact** hostname (no ``*`` wildcard)
  in ``allow_domains`` exempts a host from ``block_private``; wildcard rules such
  as ``*`` or ``*.example.com`` never bypass private/metadata SSRF protection.
* DNS resolution failures/timeouts fail closed.
"""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import ipaddress
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class UrlBlockedError(RuntimeError):
    """Raised when a URL violates the configured navigation policy."""


# Private/loopback ranges blocked by block_private. 169.254.0.0/16, 100.64.0.0/10
# (Alibaba metadata) and fd00:ec2::/32 (AWS IPv6 metadata) are handled as metadata so
# only allow_metadata can open them.
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd00:ec2::/32"),
)
_BLOCKED_HOSTNAMES = frozenset({"localhost"})
_METADATA_HOSTNAMES = frozenset({"metadata.google.internal"})
_DNS_TIMEOUT = 5.0
_DNS_CACHE_TTL = 30.0
_DNS_CACHE_MAX = 1024


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _parse_ip(value: str):
    try:
        return ipaddress.ip_address((value or "").strip().split("%")[0])
    except ValueError:
        return None


def _canonical_ips(ip) -> list:
    candidates = [ip]
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    sixtofour = getattr(ip, "sixtofour", None)
    if sixtofour is not None:
        candidates.append(sixtofour)
    return candidates


def is_private_ip(value: str) -> bool:
    """True when ``value`` is an IP in one of the blocked private/loopback ranges."""
    ip = _parse_ip(value)
    if ip is None:
        return False
    for candidate in _canonical_ips(ip):
        for network in _BLOCKED_NETWORKS:
            if candidate.version == network.version and candidate in network:
                return True
    return False


def is_metadata_ip(value: str) -> bool:
    """True when ``value`` is a cloud-metadata / link-local / CGNAT IP address."""
    ip = _parse_ip(value)
    if ip is None:
        return False
    for candidate in _canonical_ips(ip):
        for network in _METADATA_NETWORKS:
            if candidate.version == network.version and candidate in network:
                return True
    return False


def host_matches(pattern: str, host: str, url: str | None = None) -> bool:
    """Case-insensitive glob match of a domain rule against a host (or full URL).

    * patterns containing ``://`` match the full URL (e.g. ``http://127.0.0.1:*``)
    * otherwise the pattern matches the hostname via glob (``*.example.com``);
      a plain hostname such as ``example.com`` also covers its subdomains
    """
    pat = (pattern or "").strip().lower()
    if not pat:
        return False
    if "://" in pat:
        return url is not None and fnmatch.fnmatchcase(url.lower(), pat)
    pat = pat.rstrip(".")
    normalized = _normalize_host(host)
    if not normalized:
        return False
    if fnmatch.fnmatchcase(normalized, pat):
        return True
    if not any(ch in pat for ch in "*?[") and normalized.endswith("." + pat):
        return True
    return False


def _pattern_host(pattern: str) -> str:
    pat = (pattern or "").strip().lower()
    for prefix in ("http://", "https://"):
        if pat.startswith(prefix):
            pat = pat[len(prefix) :]
            break
    pat = pat.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if pat.startswith("[") and "]" in pat:
        return pat[1 : pat.index("]")]
    if pat.count(":") == 1:
        pat = pat.split(":", 1)[0]
    return pat.rstrip(".")


def is_exact_allow_host(host: str, allow_domains: list[str]) -> bool:
    """True when ``host`` exactly equals a non-wildcard ``allow_domains`` entry."""
    normalized = _normalize_host(host)
    if not normalized:
        return False
    for pattern in allow_domains or []:
        pat = (pattern or "").strip()
        if not pat or "*" in pat or "?" in pat or "[" in pat:
            continue
        if _pattern_host(pat) == normalized:
            return True
    return False


def _resolve_host(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    addresses: list[str] = []
    for info in infos:
        try:
            addr = info[4][0]
        except Exception:
            continue
        if isinstance(addr, str) and addr not in addresses:
            addresses.append(addr)
    return addresses


class DomainPolicy:
    """Navigation policy built from ``start`` params."""

    def __init__(
        self,
        allow_domains: Any = None,
        block_domains: Any = None,
        block_private: Any = False,
        allow_metadata: Any = False,
    ):
        self.allow_domains = [str(x).strip() for x in (allow_domains or []) if str(x).strip()]
        self.block_domains = [str(x).strip() for x in (block_domains or []) if str(x).strip()]
        self.block_private = bool(block_private)
        self.allow_metadata = bool(allow_metadata)
        self._dns_cache: dict[str, tuple[float, list[str]]] = {}

    @property
    def active(self) -> bool:
        """True when any rule beyond the scheme allow-list is configured."""
        return bool(self.allow_domains or self.block_domains or self.block_private or self.allow_metadata)

    def _allowed(self, url: str, host: str) -> bool:
        return any(host_matches(pattern, host, url) for pattern in self.allow_domains)

    def _blocked_by(self, url: str, host: str) -> str | None:
        for pattern in self.block_domains:
            if host_matches(pattern, host, url):
                return pattern
        return None

    @staticmethod
    def check_scheme(url: Any, *, allow_about_blank: bool = False) -> tuple[str, str]:
        """Validate scheme/host syntax; returns ``(url, normalized_host)``."""
        if not isinstance(url, str) or not url.strip():
            raise UrlBlockedError("empty URL")
        # WHATWG/Chrome treat `\` as a path separator (`http://127.0.0.1\@evil.com` targets
        # 127.0.0.1), while `urllib.parse` does not. Reject backslashes and control characters
        # anywhere in the raw input (Chrome strips tabs/newlines anywhere in a URL) so both
        # layers agree. Checked before strip() so trailing newlines cannot slip through.
        if "\\" in url:
            raise UrlBlockedError("URL must not contain a backslash")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            raise UrlBlockedError("URL must not contain control characters")
        raw = url.strip()
        if raw.lower() == "about:blank":
            if allow_about_blank:
                return "about:blank", ""
            raise UrlBlockedError("about:blank is not allowed for this action")
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise UrlBlockedError(f"URL scheme '{scheme or '?'}' is not allowed (only http/https)")
        host = _normalize_host(parsed.hostname or "")
        if not host:
            raise UrlBlockedError("URL has no host")
        return raw, host

    @staticmethod
    def _is_metadata_hostname(host: str) -> bool:
        return host in _METADATA_HOSTNAMES or host.endswith(".metadata.google.internal")

    def validate_sync(self, url: Any, *, allow_about_blank: bool = False) -> str:
        """Checks that do not need DNS (scheme, blocklist, allow-list, literal IPs)."""
        raw, host = self.check_scheme(url, allow_about_blank=allow_about_blank)
        if raw == "about:blank":
            return raw
        blocked = self._blocked_by(raw, host)
        if blocked is not None:
            raise UrlBlockedError(f"host '{host}' is blocked by block_domains rule '{blocked}'")
        allowed = self._allowed(raw, host)
        if self.allow_domains and not allowed:
            raise UrlBlockedError(f"host '{host}' is not in allow_domains")
        exact_allowed = is_exact_allow_host(host, self.allow_domains)
        # Cloud metadata is always blocked unless allow_metadata is explicitly enabled;
        # an exact allow_domains entry never opens metadata.
        if not self.allow_metadata:
            if self._is_metadata_hostname(host):
                raise UrlBlockedError(f"cloud metadata hostname '{host}' is blocked")
            if is_metadata_ip(host):
                raise UrlBlockedError(f"cloud metadata address '{host}' is blocked")
        if self.block_private and not exact_allowed:
            if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost"):
                raise UrlBlockedError(f"host '{host}' is a local/private address (block_private)")
            if _parse_ip(host) is not None and is_private_ip(host):
                raise UrlBlockedError(f"IP address '{host}' is in a blocked private range (block_private)")
        return raw

    async def validate_url(self, url: Any, *, allow_about_blank: bool = False) -> str:
        """Full validation, including DNS resolution checks (fail closed)."""
        raw = self.validate_sync(url, allow_about_blank=allow_about_blank)
        if raw == "about:blank":
            return raw
        host = _normalize_host(urlparse(raw).hostname or "")
        exact_allowed = is_exact_allow_host(host, self.allow_domains)
        need_dns = _parse_ip(host) is None and (
            (self.block_private and not exact_allowed) or not self.allow_metadata
        )
        if need_dns:
            cached = self._dns_cache.get(host)
            if cached is not None and cached[0] > time.monotonic():
                addresses = list(cached[1])
            else:
                try:
                    addresses = await asyncio.wait_for(
                        asyncio.get_running_loop().run_in_executor(None, _resolve_host, host),
                        timeout=_DNS_TIMEOUT,
                    )
                except asyncio.TimeoutError as exc:
                    raise UrlBlockedError(f"DNS resolution timed out for host '{host}'") from exc
                except Exception as exc:
                    raise UrlBlockedError(f"DNS resolution failed for host '{host}': {exc}") from exc
                if not addresses:
                    raise UrlBlockedError(f"DNS resolution returned no addresses for host '{host}'")
                if len(self._dns_cache) >= _DNS_CACHE_MAX:
                    self._dns_cache.clear()
                self._dns_cache[host] = (time.monotonic() + _DNS_CACHE_TTL, list(addresses))
            for address in addresses:
                if not self.allow_metadata and is_metadata_ip(address):
                    raise UrlBlockedError(
                        f"host '{host}' resolves to blocked metadata address '{address}'"
                    )
                if self.block_private and not exact_allowed and is_private_ip(address):
                    raise UrlBlockedError(
                        f"host '{host}' resolves to blocked private address '{address}' (block_private)"
                    )
        return raw


# --------------------------------------------------------------------------- upload confinement

_SENSITIVE_UPLOAD_COMPONENTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".git",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "credentials",
        "credentials.json",
        "secrets.json",
        "master.key",
    }
)


def is_sensitive_upload_component(name: str) -> bool:
    lower = (name or "").strip().lower()
    if not lower:
        return False
    if lower.startswith(".env"):
        return True
    return lower in _SENSITIVE_UPLOAD_COMPONENTS


def validate_upload_paths(file_paths: Any, upload_root: str | Path | None) -> list[str]:
    """Resolve and validate ``upload_file`` paths against the allowed root directory.

    Every path must canonicalize (symlinks resolved) to a regular file inside
    ``upload_root`` and must not contain sensitive path components (``.ssh``, ``.env``,
    private keys, ...). Raises ``ValueError`` on rejection.
    """
    if not isinstance(file_paths, (list, tuple)) or not file_paths:
        raise ValueError("upload_file requires a non-empty 'file_paths' list")
    if upload_root is None or not str(upload_root).strip():
        raise ValueError("upload_file is disabled: upload_root is not configured")
    try:
        root = Path(str(upload_root)).expanduser().resolve(strict=True)
    except Exception as exc:
        raise ValueError(f"upload_root is not accessible: {exc}") from exc
    if not root.is_dir():
        raise ValueError("upload_root is not a directory")
    resolved_paths: list[str] = []
    for raw in file_paths:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"invalid file path: {raw!r}")
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except FileNotFoundError:
            raise ValueError(f"file not found: {raw}") from None
        except Exception as exc:
            raise ValueError(f"cannot resolve file path {raw!r}: {exc}") from exc
        if not resolved.is_file():
            raise ValueError(f"not a regular file: {raw}")
        try:
            inside = resolved.is_relative_to(root)
        except AttributeError:  # pragma: no cover - Python < 3.9
            inside = str(resolved).startswith(str(root) + str(Path.sep)) or resolved == root
        if not inside:
            raise ValueError(f"path escapes the allowed upload directory: {raw}")
        for part in resolved.parts:
            if is_sensitive_upload_component(part):
                raise ValueError(f"sensitive path component '{part}' is not allowed: {raw}")
        resolved_paths.append(str(resolved))
    return resolved_paths


# --------------------------------------------------------------------------- secret redaction


def secret_values(secrets: dict[str, str] | None) -> list[str]:
    """Values eligible for redaction (any non-empty explicit secret, longest first).

    Short secrets (1-2 chars) are included too: an explicitly configured secret must never
    appear in captured traffic regardless of length.
    """
    values = {v for v in (secrets or {}).values() if isinstance(v, str) and v != ""}
    return sorted(values, key=len, reverse=True)


def redact_text(text: str, values: list[str]) -> str:
    if not text or not values:
        return text
    for value in values:
        if value and value in text:
            text = text.replace(value, "***")
    return text


def _redact_bytes(data: bytes, values: list[str]) -> bytes:
    if not data or not values:
        return data
    for value in values:
        if not value:
            continue
        needle = value.encode("utf-8", errors="replace")
        if needle and needle in data:
            data = data.replace(needle, b"***")
    return data


def _sanitize_base64_secrets(data: str, values: list[str]) -> tuple[str, int]:
    """Decode base64 payloads (binary/multipart bodies, binary WS frames), replace secret byte
    sequences, and re-encode. Returns ``(sanitized, decoded_length_delta)``."""
    if not data or not values:
        return data, 0
    candidate = data.strip()
    if not candidate:
        return data, 0
    padded = candidate + "=" * ((-len(candidate)) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return data, 0
    cleaned = _redact_bytes(raw, values)
    if cleaned == raw:
        return data, 0
    return base64.b64encode(cleaned).decode("ascii"), len(cleaned) - len(raw)


# Structural fields that must never be altered by secret redaction (short secrets like "a"
# would otherwise corrupt owner/tab attribution, pairing keys or phase names).
_NON_REDACTED_STRING_KEYS = frozenset(
    {
        "key",
        "phase",
        "owner",
        "tab_id",
        "tab_handle",
        "method",
        "direction",
        "opcode",
        "body_encoding",
        "socket_key",
        "mime",
        "resource_type",
        "type",
        "status_text",
    }
)


def redact_obj(obj: Any, values: list[str]) -> Any:
    """Recursively replace secret values inside strings of JSON-like data."""
    if not values:
        return obj
    if isinstance(obj, str):
        return redact_text(obj, values)
    if isinstance(obj, list):
        return [redact_obj(item, values) for item in obj]
    if isinstance(obj, dict):
        return {
            key: (
                value
                if str(key) in _NON_REDACTED_STRING_KEYS and isinstance(value, str)
                else redact_obj(value, values)
            )
            for key, value in obj.items()
        }
    return obj


SENSITIVE_TRAFFIC_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "api-key",
    }
)
REDACTED_VALUE = "***"


def sanitize_traffic_headers(headers: Any) -> Any:
    """Mask credential-bearing HTTP headers (Authorization/Cookie/Set-Cookie/...)."""
    if not isinstance(headers, dict):
        return headers
    out: dict[str, Any] = {}
    for key, value in headers.items():
        name = str(key)
        if name.strip().lower() in SENSITIVE_TRAFFIC_HEADERS:
            out[name] = REDACTED_VALUE
        else:
            out[name] = value
    return out


# Structural traffic fields that must never be altered by secret redaction (short secrets like
# "a" would otherwise corrupt attribution keys / pairing keys / phase names).
def sanitize_traffic_payload(payload: Any, secrets: dict[str, str] | None = None) -> Any:
    """Redact configured secret values and sensitive headers in a traffic notification.

    Handles plain strings, base64-encoded bodies (binary / multipart request+response bodies)
    and binary WebSocket frames (``opcode == 2``, base64 ``data``) by replacing the secret byte
    sequences in the decoded bytes before re-encoding.
    """
    values = secret_values(secrets) if isinstance(secrets, dict) else []

    def walk(obj: Any, key: str | None = None) -> Any:
        if isinstance(obj, dict):
            if key == "headers":
                sanitized = sanitize_traffic_headers(obj)
                return {
                    k: (redact_text(v, values) if isinstance(v, str) else walk(v, str(k)))
                    for k, v in sanitized.items()
                }
            out: dict[str, Any] = {}
            body_delta = 0
            for k, v in obj.items():
                if k == "body" and isinstance(v, str) and obj.get("body_encoding") == "base64":
                    new_body, body_delta = _sanitize_base64_secrets(v, values)
                    out[k] = new_body
                elif k == "data" and isinstance(v, str) and obj.get("opcode") == 2:
                    new_data, _ = _sanitize_base64_secrets(v, values)
                    out[k] = new_data
                elif k == "body_bytes" and isinstance(v, int) and not isinstance(v, bool):
                    out[k] = v
                else:
                    out[k] = walk(v, str(k))
            if body_delta and isinstance(out.get("body_bytes"), int) and not isinstance(out.get("body_bytes"), bool):
                out["body_bytes"] = max(0, int(out["body_bytes"]) + body_delta)
            return out
        if isinstance(obj, list):
            return [walk(item) for item in obj]
        if isinstance(obj, str):
            if key in _NON_REDACTED_STRING_KEYS:
                return obj
            return redact_text(obj, values)
        return obj

    return walk(payload)
