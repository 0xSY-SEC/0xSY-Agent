"""URL policy (SSRF / domain allow-block), upload confinement and secret redaction helpers.

Sidecar-side defense line (the Rust backend performs the same checks before
calling the sidecar):

* scheme allow-list: ``http``/``https`` only (``about:blank`` allowed where noted)
* project/session ``scope`` (domains/exclude_domains/cidrs/ips/ports/allow_ip_direct) mirroring
  Rust ``src/scope.rs::ScopePolicy``; failures use the unified ``out of scope: ...`` wording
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
# NAT64 prefixes whose embedded IPv4 is evaluated like an IPv4 literal (well-known prefix and
# the local-use prefix; parity with Rust `browser/policy.rs::canonical_ip_for_policy`).
_NAT64_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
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
    if getattr(ip, "version", None) == 6:
        for network in _NAT64_NETWORKS:
            if ip in network:
                candidates.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
                break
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


def _url_port(url: str | None) -> int | None:
    """Return the effective port of an http(s) URL (default 80/443), or None."""
    if not url:
        return None
    try:
        parsed = urlparse(url)
        if parsed.port is not None:
            return parsed.port
        scheme = (parsed.scheme or "").lower()
    except ValueError:
        return None
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _normalize_pattern_ip(host: str) -> str:
    host = _normalize_host(host)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def _split_pattern_host_port(pattern: str) -> tuple[str, int | None] | None:
    """Split a domain rule into ``(host_glob, port_or_None)``.

    An explicit ``host:port`` (``127.0.0.1:8080``, ``[::1]:8080``) pins that port; a rule
    without a port matches any port. Bracketed IPv6 literals are canonicalized so ``[0:0::1]``
    matches ``::1``. Malformed ports make the rule match nothing (fail closed for allow rules).
    """
    pat = (pattern or "").strip().lower()
    for prefix in ("http://", "https://"):
        if pat.startswith(prefix):
            pat = pat[len(prefix) :]
            break
    pat = pat.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in pat:
        pat = pat.rsplit("@", 1)[-1]
    pat = pat.strip()
    if not pat:
        return None
    port: int | None = None
    if pat.startswith("["):
        end = pat.find("]")
        if end == -1:
            host, after = pat, ""
        else:
            host = pat[1:end]
            after = pat[end + 1 :]
        if after:
            if not after.startswith(":"):
                return None
            port_text = after[1:].strip()
            if port_text not in ("", "*"):
                if not port_text.isdigit():
                    return None
                port = int(port_text)
                if not (0 <= port <= 65535):
                    return None
    elif pat.count(":") == 1:
        host, port_text = pat.split(":", 1)
        port_text = port_text.strip()
        if port_text not in ("", "*"):
            if not port_text.isdigit():
                return None
            port = int(port_text)
            if not (0 <= port <= 65535):
                return None
    else:
        # No port, or a bare IPv6 literal (multiple colons).
        host = pat
    host = _normalize_pattern_ip(host)
    if not host:
        return None
    return host, port


def host_matches(pattern: str, host: str, url: str | None = None) -> bool:
    """Case-insensitive glob match of a domain rule against a host (or full URL).

    * patterns containing ``://`` match the full URL (e.g. ``http://127.0.0.1:*``)
    * otherwise the pattern matches the hostname via glob (``*.example.com``);
      a plain hostname such as ``example.com`` also covers its subdomains
    * an explicit port in the pattern (``127.0.0.1:8080``, ``[::1]:8080``) requires the
      URL's effective port to equal it; port-less patterns match all ports
    """
    pat = (pattern or "").strip().lower()
    if not pat:
        return False
    if "://" in pat:
        return url is not None and fnmatch.fnmatchcase(url.lower(), pat)
    normalized = _normalize_host(host)
    if not normalized:
        return False
    parsed = _split_pattern_host_port(pat)
    if parsed is None:
        return False
    pat_host, pat_port = parsed
    if pat_port is not None and _url_port(url) != pat_port:
        return False
    if fnmatch.fnmatchcase(normalized, pat_host):
        return True
    if not any(ch in pat_host for ch in "*?[") and normalized.endswith("." + pat_host):
        return True
    return False


def is_exact_allow_host(host: str, allow_domains: list[str], port: int | None = None) -> bool:
    """True when ``host`` (and optional ``port``) exactly equals a non-wildcard entry.

    A port-qualified entry only exempts that port (so it cannot widen the ``block_private``
    exemption to other ports); a port-less entry matches every port.
    """
    normalized = _normalize_host(host)
    if not normalized:
        return False
    for pattern in allow_domains or []:
        pat = (pattern or "").strip()
        if not pat or "*" in pat or "?" in pat:
            continue
        parsed = _split_pattern_host_port(pat)
        if parsed is None:
            continue
        pat_host, pat_port = parsed
        if "[" in pat_host or "]" in pat_host:
            continue
        if pat_port is not None and pat_port != port:
            continue
        if pat_host == normalized:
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


def _canonical_scope_ip(value: str):
    """Parse an IP literal with the same canonicalization as Rust `ScopePolicy`:
    IPv4-mapped IPv6 collapses to IPv4; IPv4 shorthands are tolerated like WHATWG URLs."""
    text = (value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        try:
            return ipaddress.IPv4Address(socket.inet_aton(text))
        except (OSError, ValueError):
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _default_scope_port(scheme: str) -> int | None:
    return 80 if scheme == "http" else (443 if scheme == "https" else None)


def _split_scope_authority(authority: str) -> tuple[str, int | None]:
    authority = (authority or "").strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end != -1:
            host = authority[1:end]
            after = authority[end + 1 :]
            if after.startswith(":"):
                try:
                    port = int(after[1:].strip())
                except ValueError:
                    return host, None
                if 0 <= port <= 65535:
                    return host, port
            return host, None
    try:
        ipaddress.ip_address(authority)
        return authority, None
    except ValueError:
        pass
    if authority.count(":") == 1:
        host, port_text = authority.rsplit(":", 1)
        try:
            port = int(port_text.strip())
        except ValueError:
            return authority, None
        if host and 0 <= port <= 65535:
            return host, port
    return authority, None


def _normalize_scope_rule_host(host: str) -> str:
    text = (host or "").strip()
    ip = _canonical_scope_ip(text)
    if ip is not None:
        return str(ip)
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.rstrip(".").lower()


def _parse_scope_rule(raw: str) -> tuple[str, int | None] | None:
    """Parse one `ScopePolicy.domains` / `exclude_domains` entry (Rust parity)."""
    text = (raw or "").strip()
    if not text or text == "*":
        return None
    if "://" in text:
        scheme, rest = text.split("://", 1)
        scheme = scheme.strip().lower()
        if "*" not in text:
            try:
                parsed = urlparse(text)
                host = parsed.hostname
                port = parsed.port
            except ValueError:
                host, port = None, None
            if host:
                pattern = _normalize_scope_rule_host(host)
                if pattern:
                    return pattern, (port if port is not None else _default_scope_port(scheme))
        authority = rest
        for sep in ("/", "?", "#"):
            authority = authority.split(sep, 1)[0]
        authority = authority.rsplit("@", 1)[-1]
        host, port = _split_scope_authority(authority)
        pattern = _normalize_scope_rule_host(host)
        if not pattern:
            return None
        return pattern, (port if port is not None else _default_scope_port(scheme))
    authority = text
    for sep in ("/", "?", "#"):
        authority = authority.split(sep, 1)[0]
    authority = authority.rsplit("@", 1)[-1]
    host, port = _split_scope_authority(authority)
    pattern = _normalize_scope_rule_host(host)
    if not pattern or pattern == "*":
        return None
    return pattern, port


def _parse_scope_cidr(raw: str):
    text = (raw or "").strip()
    if not text:
        return None
    addr_text, sep, prefix_text = text.partition("/")
    try:
        ip = ipaddress.ip_address(addr_text.strip())
    except ValueError:
        return None
    if sep:
        try:
            prefix = int(prefix_text.strip())
        except ValueError:
            return None
        if prefix < 0 or prefix > ip.max_prefixlen:
            return None
    else:
        prefix = ip.max_prefixlen
    try:
        return ipaddress.ip_network((ip, prefix), strict=False)
    except ValueError:
        return None


def _scope_rule_port_matches(rule_port: int | None, port: int | None) -> bool:
    # Mirrors Rust `rule_port_matches`: `_ => true` when either side is unknown.
    if rule_port is None or port is None:
        return True
    return rule_port == port


def _scope_host_name_matches(pattern: str, host: str) -> bool:
    if not pattern or pattern == "*":
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix:
            return False
        return host == suffix or (
            len(host) > len(suffix)
            and host.endswith(suffix)
            and host[-len(suffix) - 1] == "."
        )
    return host == pattern


def _scope_rule_matches(
    rule: tuple[str, int | None],
    host: str,
    ip_literal,
    port: int | None,
) -> bool:
    pattern, rule_port = rule
    if not _scope_rule_port_matches(rule_port, port):
        return False
    if ip_literal is not None:
        rule_ip = _canonical_scope_ip(pattern)
        if rule_ip is not None:
            return rule_ip == ip_literal
        if "*" in pattern:
            return False
        return pattern == host
    if _canonical_scope_ip(pattern) is not None:
        return False
    return _scope_host_name_matches(pattern, host)


_MAX_SCOPE_ENTRIES = 200


def _parse_strict_ip(value: str):
    """Parse a trimmed IP literal the way Rust's ``str::parse::<IpAddr>`` does.

    Unlike :func:`_canonical_scope_ip` this accepts neither brackets nor legacy IPv4
    shorthands and rejects IPv6 zone identifiers (Rust ``IpAddr`` has no zones).
    """
    text = (value or "").strip()
    if not text or "%" in text:
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _canonical_ip_value(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


class ScopePolicy:
    """Project/session scope hard gate mirroring Rust ``src/scope.rs::ScopePolicy``.

    ``domains``, ``cidrs`` and ``ips`` all empty means the policy is not enforced (no-op).
    When enforced every HTTP(S) URL must pass ``check_url``; failures raise
    :class:`UrlBlockedError` with the unified ``out of scope: host `...` (...)`` wording.
    """

    def __init__(self, data: Any = None):
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("'scope' must be an object")
        self.domains = self._string_list(data.get("domains"), "scope.domains")
        self.exclude_domains = self._string_list(data.get("exclude_domains"), "scope.exclude_domains")
        self.cidrs = self._string_list(data.get("cidrs"), "scope.cidrs")
        self.ips = self._string_list(data.get("ips"), "scope.ips")
        self.ports = self._port_list(data.get("ports"), "scope.ports")
        allow_ip_direct = data.get("allow_ip_direct", False)
        if not isinstance(allow_ip_direct, bool):
            raise ValueError("'scope.allow_ip_direct' must be a boolean")
        self.allow_ip_direct = allow_ip_direct
        self._validate_entries()

    def _validate_entries(self) -> None:
        """Mirror Rust ``ScopePolicy::validate`` (entry caps + CIDR/IP syntax)."""
        if len(self.domains) > _MAX_SCOPE_ENTRIES:
            raise ValueError(
                f"scope.domains must be at most {_MAX_SCOPE_ENTRIES} entries"
            )
        if len(self.exclude_domains) > _MAX_SCOPE_ENTRIES:
            raise ValueError(
                f"scope.exclude_domains must be at most {_MAX_SCOPE_ENTRIES} entries"
            )
        for cidr in self.cidrs:
            if _parse_scope_cidr(cidr) is None:
                raise ValueError(f"invalid CIDR in scope.cidrs: `{cidr}`")
        if len(self.ips) > _MAX_SCOPE_ENTRIES:
            raise ValueError(f"scope.ips must be at most {_MAX_SCOPE_ENTRIES} entries")
        for ip in self.ips:
            if _parse_strict_ip(ip) is None:
                raise ValueError(f"invalid IP in scope.ips: `{ip}`")

    @staticmethod
    def _string_list(value: Any, name: str) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"'{name}' must be a list of strings")
        return list(value)

    @staticmethod
    def _port_list(value: Any, name: str) -> list[int]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError(f"'{name}' must be a list of ints")
        ports: list[int] = []
        for item in value:
            if isinstance(item, bool) or not isinstance(item, int) or not (0 <= item <= 65535):
                raise ValueError(f"'{name}' must be a list of ints between 0 and 65535")
            ports.append(item)
        return ports

    @property
    def enforced(self) -> bool:
        return bool(self.domains) or bool(self.cidrs) or bool(self.ips)

    def check_url(self, url: str) -> None:
        if not self.enforced:
            return
        raw = (url or "").strip()
        if not raw:
            raise UrlBlockedError("out of scope: host `` (empty URL)")
        if "\\" in raw:
            raise UrlBlockedError(f"out of scope: host `{raw}` (backslash in URL is not allowed)")
        try:
            parsed = urlparse(raw)
        except ValueError as exc:
            raise UrlBlockedError(f"out of scope: host `{raw}` (invalid URL: {exc})") from exc
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise UrlBlockedError(f"out of scope: host `{raw}` (scheme `{scheme}` is not allowed)")
        hostname = parsed.hostname or ""
        if not hostname:
            raise UrlBlockedError(f"out of scope: host `{raw}` (missing host)")
        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise UrlBlockedError(f"out of scope: host `{hostname}` (invalid URL: {exc})") from exc
        host_ip = _canonical_scope_ip(hostname)
        host = str(host_ip) if host_ip is not None else _normalize_host(hostname)
        port = explicit_port if explicit_port is not None else _default_scope_port(scheme)

        excludes = [r for r in (_parse_scope_rule(e) for e in self.exclude_domains) if r is not None]
        if any(_scope_rule_matches(rule, host, host_ip, port) for rule in excludes):
            raise UrlBlockedError(f"out of scope: host `{host}` (excluded by scope)")

        if self.ports:
            port_num = port if port is not None else 0
            if port_num not in self.ports:
                raise UrlBlockedError(
                    f"out of scope: host `{host}` (port {port_num} not in allowed ports)"
                )

        domain_rules = [r for r in (_parse_scope_rule(e) for e in self.domains) if r is not None]
        cidrs = [c for c in (_parse_scope_cidr(e) for e in self.cidrs) if c is not None]
        explicit_ips = [
            _canonical_ip_value(ip)
            for ip in (_parse_strict_ip(entry) for entry in self.ips)
            if ip is not None
        ]

        if host_ip is not None:
            in_cidr = any(
                (cidr.version == host_ip.version and host_ip in cidr) for cidr in cidrs
            )
            in_ips = host_ip in explicit_ips
            in_domains = any(_scope_rule_matches(r, host, host_ip, port) for r in domain_rules)
            if in_cidr or in_ips or in_domains:
                return
            in_domains_any_port = any(
                _scope_rule_matches(r, host, host_ip, None) for r in domain_rules
            )
            if in_domains_any_port:
                raise UrlBlockedError(
                    f"out of scope: host `{host}` (port {port if port is not None else 0} not allowed for host)"
                )
            has_hostname_rules = any(_canonical_scope_ip(r[0]) is None for r in domain_rules)
            if self.allow_ip_direct and not has_hostname_rules:
                return
            reason = (
                "bare IP not explicitly in scope"
                if self.allow_ip_direct
                else "bare IP direct disabled"
            )
            raise UrlBlockedError(f"out of scope: host `{host}` ({reason})")

        if any(_scope_rule_matches(r, host, None, port) for r in domain_rules):
            return
        if any(_scope_rule_matches(r, host, None, None) for r in domain_rules):
            raise UrlBlockedError(
                f"out of scope: host `{host}` (port {port if port is not None else 0} not allowed for host)"
            )
        raise UrlBlockedError(f"out of scope: host `{host}` (domain not in scope)")


class DomainPolicy:
    """Navigation policy built from ``start`` params (plus optional project ``scope``)."""

    def __init__(
        self,
        allow_domains: Any = None,
        block_domains: Any = None,
        block_private: Any = False,
        allow_metadata: Any = False,
        scope: Any = None,
    ):
        self.allow_domains = [str(x).strip() for x in (allow_domains or []) if str(x).strip()]
        self.block_domains = [str(x).strip() for x in (block_domains or []) if str(x).strip()]
        self.block_private = bool(block_private)
        self.allow_metadata = bool(allow_metadata)
        self.scope = ScopePolicy(scope)
        self._dns_cache: dict[str, tuple[float, list[str]]] = {}

    @property
    def active(self) -> bool:
        """True when any rule beyond the scheme allow-list is configured."""
        return bool(
            self.allow_domains
            or self.block_domains
            or self.block_private
            or self.allow_metadata
            or self.scope.enforced
        )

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
        try:
            parsed = urlparse(raw)
            scheme = (parsed.scheme or "").lower()
            if scheme not in ("http", "https"):
                raise UrlBlockedError(f"URL scheme '{scheme or '?'}' is not allowed (only http/https)")
            host = _normalize_host(parsed.hostname or "")
        except UrlBlockedError:
            raise
        except ValueError as exc:
            # Malformed bracketed IPv6 / invalid authority: fail closed as a policy error.
            raise UrlBlockedError(f"invalid URL: {exc}") from exc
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
        # Project/session scope hard gate (BUG-26): enforced independently from the legacy
        # allow/block lists and block_private. Raises UrlBlockedError with `out of scope: ...`.
        self.scope.check_url(raw)
        blocked = self._blocked_by(raw, host)
        if blocked is not None:
            raise UrlBlockedError(f"host '{host}' is blocked by block_domains rule '{blocked}'")
        allowed = self._allowed(raw, host)
        if self.allow_domains and not allowed:
            raise UrlBlockedError(f"host '{host}' is not in allow_domains")
        exact_allowed = is_exact_allow_host(host, self.allow_domains, _url_port(raw))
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
        """Full validation, including DNS resolution checks (fail closed).

        Note: DNS is resolved here and Chrome resolves the hostname again when it connects, so
        a rebinding DNS server can still swap the address between check and use. Request-level
        interception (``Fetch``) re-validates every request URL; pinning the resolved address
        for Chrome would require a local proxy / host-resolver rules and is not done today.
        """
        raw = self.validate_sync(url, allow_about_blank=allow_about_blank)
        if raw == "about:blank":
            return raw
        try:
            host = _normalize_host(urlparse(raw).hostname or "")
        except ValueError as exc:
            raise UrlBlockedError(f"invalid URL: {exc}") from exc
        exact_allowed = is_exact_allow_host(host, self.allow_domains, _url_port(raw))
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

    # ------------------------------------------------------------------ raw TCP/WebSocket targets

    @staticmethod
    def _format_probe_url(scheme: str, host: str, port: int, path: str = "/") -> str:
        literal = f"[{host}]" if ":" in host else host
        default = 80 if scheme == "http" else 443
        authority = literal if port == default else f"{literal}:{port}"
        return f"{scheme}://{authority}{path}"

    @staticmethod
    def _ws_probe_for_target(ws_url: str, host: str, port: int) -> str | None:
        """Convert a CDP ``ws://``/``wss://`` URL into an http(s) probe if it targets host:port."""
        raw = (ws_url or "").strip()
        lower = raw.lower()
        if lower.startswith("wss://"):
            probe, default_port = "https://" + raw[6:], 443
        elif lower.startswith("ws://"):
            probe, default_port = "http://" + raw[5:], 80
        elif lower.startswith("https://"):
            probe, default_port = raw, 443
        elif lower.startswith("http://"):
            probe, default_port = raw, 80
        else:
            return None
        try:
            parsed = urlparse(probe)
            ws_host = parsed.hostname or ""
            ws_port = parsed.port if parsed.port is not None else default_port
        except ValueError:
            return None
        if ws_port != port or not ws_host:
            return None
        target_ip = _canonical_scope_ip(host)
        ws_ip = _canonical_scope_ip(ws_host)
        if target_ip is not None or ws_ip is not None:
            if target_ip is None or ws_ip is None or target_ip != ws_ip:
                return None
        elif _normalize_host(ws_host) != _normalize_host(host):
            return None
        return probe

    async def _resolve_connect_addresses(self, host: str) -> list[str]:
        cached = self._dns_cache.get(_normalize_host(host))
        if cached is not None and cached[0] > time.monotonic():
            return list(cached[1])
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
        return list(addresses)

    async def validate_connect_target(
        self, host: str, port: int, *, ws_url: str | None = None
    ) -> list[str]:
        """Validate a raw TCP target (e.g. a SOCKS5 CONNECT from Chrome) under this policy.

        HTTP(S) URLs carry scheme and path; a raw connect only has host/port, so both
        ``http`` and ``https`` probes for that exact authority are tried and either may
        satisfy scheme-shaped rules (``allow_domains`` URL globs, scope entries). When the
        browser already told us the WebSocket handshake URL (``ws_url``) that exact URL is
        validated instead so path-scoped rules behave the same as for HTTP requests. An exact
        HTTP(S) URL recently announced by CDP for that target is accepted the same way (Fetch
        already validated it; using it here preserves path-scoped ``allow_domains`` globs).

        Returns the resolved IP address strings to dial. Dialing those pinned addresses
        (instead of re-resolving the hostname) also closes the DNS-rebinding window for
        WebSocket/WebTransport-style connections.
        """
        if not isinstance(host, str):
            raise UrlBlockedError("connection target has no host")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise UrlBlockedError("invalid connection target port")
        raw_host = host.strip()
        if not raw_host:
            raise UrlBlockedError("connection target has no host")
        if (
            "\\" in raw_host
            or "/" in raw_host
            or "@" in raw_host
            or "%" in raw_host
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw_host)
        ):
            raise UrlBlockedError(f"invalid connection target host: {raw_host!r}")
        if raw_host.startswith("[") and raw_host.endswith("]"):
            raw_host = raw_host[1:-1]
        if not raw_host:
            raise UrlBlockedError("connection target has no host")

        primary = self._ws_probe_for_target(ws_url, raw_host, port) if ws_url else None
        if primary is not None:
            probes = [primary]
        elif port == 443:
            probes = [
                self._format_probe_url("https", raw_host, port),
                self._format_probe_url("http", raw_host, port),
            ]
        else:
            probes = [
                self._format_probe_url("http", raw_host, port),
                self._format_probe_url("https", raw_host, port),
            ]

        errors: list[UrlBlockedError] = []
        for probe in probes:
            try:
                await self.validate_url(probe)
            except UrlBlockedError as exc:
                errors.append(exc)
                continue
            except Exception as exc:
                errors.append(UrlBlockedError(f"invalid connection target: {exc}"))
                continue
            ip_literal = _parse_ip(raw_host)
            if ip_literal is not None:
                return [str(ip_literal)]
            return await self._resolve_connect_addresses(raw_host)
        raise errors[0]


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
