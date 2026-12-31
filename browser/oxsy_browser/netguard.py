"""Network-layer policy enforcement for the browser sidecar.

CDP ``Fetch`` interception covers HTTP(S) requests, but Chromium does not pause WebSocket
handshakes for ``Fetch.requestPaused`` (and ``Network.setRequestInterception`` no longer exists).
A page could therefore open a ``ws://`` / ``wss://`` connection to any host:port and bypass the
project scope / SSRF policy.

For self-launched Chromium the sidecar starts this local SOCKS5 proxy and launches Chrome with
``--proxy-server=socks5://127.0.0.1:<port>`` and ``--proxy-bypass-list=<-loopback>`` (the
``<-loopback>`` token forces even 127.0.0.1/localhost through the proxy). Every TCP connection
Chrome makes — HTTP(S), WebSocket, EventSource, worker/fetch, background requests — is then
validated by :meth:`DomainPolicy.validate_connect_target` *before* the upstream socket is opened.
Rejected connections never leave the browser; the proxy logs the same message as CDP Fetch blocks
and also rejects SOCKS ``BIND``/``UDP ASSOCIATE`` so no UDP tunnel can be opened.

Chrome sends the target hostname (remote DNS) instead of resolving it locally, so the policy's DNS
checks apply to the exact name the request used and the proxy dials the validated, pinned IP
addresses.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import struct
from typing import Any, Awaitable, Callable

from .security import DomainPolicy, UrlBlockedError

logger = logging.getLogger("oxsy_browser.netguard")

_SOCKS_VERSION = 0x05
_SOCKS_CMD_CONNECT = 0x01
_SOCKS_ATYP_IPV4 = 0x01
_SOCKS_ATYP_DOMAIN = 0x03
_SOCKS_ATYP_IPV6 = 0x04

_REPLY_SUCCEEDED = 0x00
_REPLY_GENERAL_FAILURE = 0x01
_REPLY_NOT_ALLOWED = 0x02
_REPLY_HOST_UNREACHABLE = 0x04
_REPLY_CONNECTION_REFUSED = 0x05
_REPLY_COMMAND_NOT_SUPPORTED = 0x07
_REPLY_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

_HANDSHAKE_TIMEOUT = 15.0
_CONNECT_TIMEOUT = 15.0
_MAX_DOMAIN_BYTES = 255
_MAX_POLICY_CALLBACK_WAIT = 2.0


def _reply(code: int) -> bytes:
    # VER=5, REP=code, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
    return bytes((_SOCKS_VERSION, code, 0x00, _SOCKS_ATYP_IPV4, 0, 0, 0, 0, 0, 0))


def _normalize_target_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


class SocksPolicyProxy:
    """Minimal local SOCKS5 CONNECT proxy that enforces a :class:`DomainPolicy`."""

    def __init__(
        self,
        policy: DomainPolicy | None,
        *,
        host: str = "127.0.0.1",
        on_blocked: Callable[[str, int, str], Awaitable[None] | None] | None = None,
    ):
        self._policy = policy
        self._host = host
        self._on_blocked = on_blocked
        self._lookup_target: Callable[[str, int], tuple[str, str] | None] | None = None
        self._server: asyncio.AbstractServer | None = None
        self._port: int | None = None
        self._tasks: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("SOCKS policy proxy is not running")
        return self._port

    @property
    def running(self) -> bool:
        return self._server is not None

    def set_policy(self, policy: DomainPolicy | None) -> None:
        self._policy = policy

    def set_blocked_callback(
        self, on_blocked: Callable[[str, int, str], Awaitable[None] | None] | None
    ) -> None:
        self._on_blocked = on_blocked

    def set_target_lookup(
        self, lookup: Callable[[str, int], tuple[str, str] | None] | None
    ) -> None:
        """Install a callback returning the CDP-announced URL for a host:port being connected."""
        self._lookup_target = lookup

    async def start(self) -> int:
        if self._server is not None:
            return self.port
        self._server = await asyncio.start_server(
            self._handle_client,
            self._host,
            0,
            reuse_address=True,
        )
        sock = self._server.sockets[0]
        self._port = int(sock.getsockname()[1])
        logger.info("SOCKS policy proxy listening on %s:%d", self._host, self._port)
        return self._port

    def close_sync(self) -> None:
        """Best-effort synchronous cleanup for atexit/force-cleanup paths."""
        server, self._server = self._server, None
        self._port = None
        if server is not None:
            try:
                server.close()
            except Exception:
                pass
        for writer in list(self._writers):
            try:
                writer.close()
            except Exception:
                pass
        self._writers.clear()

    async def stop(self) -> None:
        server, self._server = self._server, None
        self._port = None
        if server is not None:
            server.close()
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:
                pass
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        self._tasks.clear()
        for writer in list(self._writers):
            try:
                writer.close()
            except Exception:
                pass
        self._writers.clear()

    # ------------------------------------------------------------------ client handling

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._serve(reader, writer)
        except asyncio.CancelledError:
            raise
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("SOCKS client handler failed: %s", exc)
        finally:
            if task is not None:
                self._tasks.discard(task)
            try:
                writer.close()
            except Exception:
                pass

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout=_HANDSHAKE_TIMEOUT)
        if greeting[0] != _SOCKS_VERSION:
            return
        method_count = greeting[1]
        methods = await asyncio.wait_for(
            reader.readexactly(method_count), timeout=_HANDSHAKE_TIMEOUT
        )
        if 0x00 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        header = await asyncio.wait_for(reader.readexactly(4), timeout=_HANDSHAKE_TIMEOUT)
        version, command, _reserved, address_type = header
        if version != _SOCKS_VERSION:
            return
        if command != _SOCKS_CMD_CONNECT:
            writer.write(_reply(_REPLY_COMMAND_NOT_SUPPORTED))
            await writer.drain()
            return
        host = await self._read_address(reader, address_type)
        if host is None:
            writer.write(_reply(_REPLY_ADDRESS_TYPE_NOT_SUPPORTED))
            await writer.drain()
            return
        port_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=_HANDSHAKE_TIMEOUT)
        port = struct.unpack("!H", port_bytes)[0]

        policy = self._policy
        if policy is None:
            reason = "no active URL policy (fail closed)"
            await self._reject(host, port, reason)
            writer.write(_reply(_REPLY_NOT_ALLOWED))
            await writer.drain()
            return
        announced_url: str | None = None
        if self._lookup_target is not None:
            try:
                found = self._lookup_target(host, port)
                if isinstance(found, tuple) and found and isinstance(found[0], str):
                    announced_url = found[0]
            except Exception:
                announced_url = None
        try:
            addresses = await policy.validate_connect_target(
                host, port, ws_url=announced_url
            )
        except UrlBlockedError as exc:
            reason = str(exc) or "connection blocked by URL policy"
        except Exception as exc:
            reason = str(exc) or type(exc).__name__
        else:
            reason = None

        if reason is not None:
            await self._reject(host, port, reason)
            writer.write(_reply(_REPLY_NOT_ALLOWED))
            await writer.drain()
            return

        # Never let a page tunnel back into the proxy itself (would recurse).
        if self._port is not None and port == self._port:
            for addr in addresses:
                try:
                    ip = ipaddress.ip_address(addr.split("%")[0])
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_unspecified:
                    await self._reject(host, port, "connection to local policy proxy is not allowed")
                    writer.write(_reply(_REPLY_NOT_ALLOWED))
                    await writer.drain()
                    return

        upstream_reader, upstream_writer = await self._connect_upstream(addresses, port)
        if upstream_writer is None:
            writer.write(_reply(_REPLY_CONNECTION_REFUSED))
            await writer.drain()
            return

        writer.write(_reply(_REPLY_SUCCEEDED))
        await writer.drain()
        self._writers.add(writer)
        self._writers.add(upstream_writer)
        try:
            await self._pump(reader, writer, upstream_reader, upstream_writer)
        finally:
            self._writers.discard(writer)
            self._writers.discard(upstream_writer)
            try:
                upstream_writer.close()
            except Exception:
                pass

    async def _read_address(self, reader: asyncio.StreamReader, address_type: int) -> str | None:
        if address_type == _SOCKS_ATYP_IPV4:
            raw = await asyncio.wait_for(reader.readexactly(4), timeout=_HANDSHAKE_TIMEOUT)
            return socket.inet_ntop(socket.AF_INET, raw)
        if address_type == _SOCKS_ATYP_IPV6:
            raw = await asyncio.wait_for(reader.readexactly(16), timeout=_HANDSHAKE_TIMEOUT)
            return socket.inet_ntop(socket.AF_INET6, raw)
        if address_type == _SOCKS_ATYP_DOMAIN:
            length_bytes = await asyncio.wait_for(reader.readexactly(1), timeout=_HANDSHAKE_TIMEOUT)
            length = length_bytes[0]
            if length <= 0 or length > _MAX_DOMAIN_BYTES:
                return None
            raw = await asyncio.wait_for(reader.readexactly(length), timeout=_HANDSHAKE_TIMEOUT)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
        return None

    async def _reject(self, host: str, port: int, reason: str) -> None:
        callback = self._on_blocked
        if callback is None:
            return
        try:
            result = callback(host, port, reason)
            if asyncio.iscoroutine(result) or isinstance(result, asyncio.Future):
                await asyncio.wait_for(result, timeout=_MAX_POLICY_CALLBACK_WAIT)
        except Exception as exc:
            logger.debug("SOCKS blocked callback failed for %s:%s: %s", host, port, exc)

    async def _connect_upstream(
        self, addresses: list[str], port: int
    ) -> tuple[asyncio.StreamReader | None, asyncio.StreamWriter | None]:
        for address in addresses:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port),
                    timeout=_CONNECT_TIMEOUT,
                )
                return reader, writer
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("SOCKS upstream connect to %s:%s failed: %s", address, port, exc)
        return None, None

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    return
                writer.write(chunk)
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError, OSError):
            return

    async def _pump(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        client_to_upstream = asyncio.create_task(self._pipe(client_reader, upstream_writer))
        upstream_to_client = asyncio.create_task(self._pipe(upstream_reader, client_writer))
        try:
            done, pending = await asyncio.wait(
                {client_to_upstream, upstream_to_client},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                # Consume exceptions (the pipe helper already swallows expected ones).
                try:
                    task.result()
                except Exception:
                    pass
        except asyncio.CancelledError:
            client_to_upstream.cancel()
            upstream_to_client.cancel()
            await asyncio.gather(client_to_upstream, upstream_to_client, return_exceptions=True)
            raise
        finally:
            # Close the client side so Chrome sees the connection end promptly.
            try:
                client_writer.close()
            except Exception:
                pass
