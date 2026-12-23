"""URL policy (SSRF / domain allow-block) and secret redaction helpers.

Sidecar-side defense line (the Rust backend performs the same checks before
calling the sidecar):

* scheme allow-list: ``http``/``https`` only (``about:blank`` allowed where noted)
* ``block_domains`` globs (blocklist takes precedence)
* non-empty ``allow_domains``: the host must match one of them; an explicit
  allow-list match also exempts the host from ``block_private`` so local test
  targets can be allow-listed deliberately
* ``block_private``: rejects private/loopback/link-local/unspecified literal IPs,
  ``localhost`` / ``metadata.google.internal`` and any hostname that resolves
  (``socket.getaddrinfo``) to one of those ranges (anti DNS-rebinding)
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse


class UrlBlockedError(RuntimeError):
    """Raised when a URL violates the configured navigation policy."""


_BLOCKED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal"})
_DNS_TIMEOUT = 5.0


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _parse_ip(value: str):
    try:
        return ipaddress.ip_address((value or "").strip().split("%")[0])
    except ValueError:
        return None


def is_private_ip(value: str) -> bool:
    """True when ``value`` is an IP in one of the blocked private/loopback ranges."""
    ip = _parse_ip(value)
    if ip is None:
        return False
    candidates = [ip]
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    for candidate in candidates:
        for network in _BLOCKED_NETWORKS:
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

    def __init__(self, allow_domains: Any = None, block_domains: Any = None, block_private: Any = False):
        self.allow_domains = [str(x).strip() for x in (allow_domains or []) if str(x).strip()]
        self.block_domains = [str(x).strip() for x in (block_domains or []) if str(x).strip()]
        self.block_private = bool(block_private)

    @property
    def active(self) -> bool:
        """True when any rule beyond the scheme allow-list is configured."""
        return bool(self.allow_domains or self.block_domains or self.block_private)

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
        if self.block_private and not allowed:
            if host in _BLOCKED_HOSTNAMES:
                raise UrlBlockedError(f"host '{host}' is a local/private address (block_private)")
            if _parse_ip(host) is not None and is_private_ip(host):
                raise UrlBlockedError(f"IP address '{host}' is in a blocked private range (block_private)")
        return raw

    async def validate_url(self, url: Any, *, allow_about_blank: bool = False) -> str:
        """Full validation, including DNS resolution when ``block_private`` applies."""
        raw = self.validate_sync(url, allow_about_blank=allow_about_blank)
        if raw == "about:blank":
            return raw
        host = _normalize_host(urlparse(raw).hostname or "")
        allowed = self._allowed(raw, host)
        if self.block_private and not allowed and _parse_ip(host) is None:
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
            for address in addresses:
                if is_private_ip(address):
                    raise UrlBlockedError(
                        f"host '{host}' resolves to blocked private address '{address}' (block_private)"
                    )
        return raw


# --------------------------------------------------------------------------- secret redaction


def secret_values(secrets: dict[str, str] | None) -> list[str]:
    """Values eligible for redaction (length >= 3), longest first."""
    values = {v for v in (secrets or {}).values() if isinstance(v, str) and len(v) >= 3}
    return sorted(values, key=len, reverse=True)


def redact_text(text: str, values: list[str]) -> str:
    if not text or not values:
        return text
    for value in values:
        if value and value in text:
            text = text.replace(value, "***")
    return text


def redact_obj(obj: Any, values: list[str]) -> Any:
    """Recursively replace secret values inside strings of JSON-like data."""
    if not values:
        return obj
    if isinstance(obj, str):
        return redact_text(obj, values)
    if isinstance(obj, list):
        return [redact_obj(item, values) for item in obj]
    if isinstance(obj, dict):
        return {key: redact_obj(value, values) for key, value in obj.items()}
    return obj
