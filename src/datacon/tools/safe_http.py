"""Shared safe HTTPS connection layer (security design delta 2.4 / 3.2, D44; v0.3 T17c).

Implements the fixed anti-rebinding pipeline that T15 (intel fetching),
T14 (model endpoints), and T17c (intake advisories & pure-Python Git Smart
HTTP v2) reuse so it exists exactly once: resolve the hostname through the
injected ``resolver`` -> validate every answer against the shared IPv4/IPv6
rejection set -> open a TCP/TLS connection directly to validated IPs (with
sequential fallback strictly within the all-validated list) with TLS SNI and
the HTTP ``Host`` header pinned to the original hostname (no cross-hop
connection reuse) -> recheck ``getpeername()`` before any HTTP byte leaves.
Environment proxies are never consulted: ``connect()`` only ever receives a
validated ``(ip, port)`` tuple, so ``http_proxy`` and friends cannot bypass
the address checks.

v0.3 (T17c) extensions while preserving 100% of T15/T14 baseline invariants:
1. Streaming byte-counted ``Transfer-Encoding: chunked`` decoding (strict
   RFC 9112 chunk-size syntax, aborts immediately when decoded bytes would
   exceed ``max_bytes``, rejects simultaneous ``Content-Length`` +
   ``Transfer-Encoding``).
2. Sequential multi-IP fallback strictly within an all-validated DNS answer
   list (any single poisoned IP still aborts before any socket opens).
3. Forwarding ``connect_timeout`` and ``read_timeout`` to ``socket_factory``
   (and underlying sockets), per-``recv`` deadline clamping, positive-timeout
   validation, and ``cancel_event`` support for lease-loss abort.
4. Tightened ``POST`` redirects: only ``307``/``308`` are allowed (301/302/303
   rejected fail-closed), and credential headers (``Authorization``,
   ``Cookie``, ``Proxy-Authorization``, etc.) are never forwarded across any
   redirect hop (same-host or cross-host).
5. Configurable exact-match Git host allowlist defaulting to
   ``("github.com", "gitlab.com")``, enforcing no wildcard subdomains and the
   same anti-rebinding pipeline for operator-added hosts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import inspect
import ipaddress
import math
import os
import re
import threading
import time
from typing import Callable, Iterator, Mapping, Protocol, Sequence
from urllib.parse import urljoin, urlsplit
import zlib

CONNECT_TIMEOUT_SECONDS = 10.0
READ_TIMEOUT_SECONDS = 30.0
DEFAULT_TOTAL_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_REDIRECT_HOPS = 5
HTTPS_PORT = 443
MAX_RESPONSE_HEAD_BYTES = 64 * 1024
MAX_CHUNK_LINE_BYTES = 8 * 1024
_RECV_CHUNK_BYTES = 65536
_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}[ \t]*$")

DEFAULT_GIT_HOST_ALLOWLIST: tuple[str, ...] = ("github.com", "gitlab.com")
POST_REDIRECT_STATUSES: frozenset[int] = frozenset({307, 308})
GET_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
    }
)
_HOSTNAME_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

_IPv4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_IPv6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(network)
    for network in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


class SafeHttpError(ValueError):
    """A guarded HTTPS step failed closed."""

    def __init__(self, message: str, *, reason: str = "FETCH_FAILED") -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason


class Resolver(Protocol):
    """Resolves one hostname to literal IP answer strings."""

    def __call__(self, host: str) -> list[str]: ...


class GuardedSocket(Protocol):
    """The socket face ``connect_guarded`` drives (frozen by contract tests)."""

    def connect(self, address: tuple[str, int]) -> None: ...

    def wrap_tls(
        self, sni: str | None = None, **options: object
    ) -> GuardedSocket: ...

    def getpeername(self) -> tuple[str, int]: ...

    def sendall(self, data: bytes) -> None: ...

    def recv(self, size: int) -> bytes: ...

    def close(self) -> None: ...


class SocketFactory(Protocol):
    """Creates one fresh, unconnected socket per hop."""

    def __call__(self) -> GuardedSocket: ...


def _require_positive_timeout(value: float, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise SafeHttpError(
            f"{label} must be a positive finite number, got {value!r}"
        )
    return float(value)


def _unwrap_literal(
    address: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return ``address`` as a literal IP, IPv4-mapped IPv6 unwrapped first."""
    parsed = ipaddress.ip_address(address) if isinstance(address, str) else address
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def is_rejected_address(
    address: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Whether ``address`` falls into the shared IPv4/IPv6 rejection set."""
    try:
        parsed = _unwrap_literal(address)
    except ValueError:
        return True
    networks: (
        tuple[ipaddress.IPv4Network, ...] | tuple[ipaddress.IPv6Network, ...]
    )
    if isinstance(parsed, ipaddress.IPv4Address):
        networks = _IPv4_NETWORKS
    else:
        networks = _IPv6_NETWORKS
    if any(parsed in network for network in networks):
        return True
    return bool(
        parsed.is_private
        or parsed.is_reserved
        or parsed.is_multicast
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_unspecified
    )


def normalize_git_host_allowlist(
    hosts: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Validate and normalize a configurable exact-match Git host allowlist."""
    if hosts is None:
        return DEFAULT_GIT_HOST_ALLOWLIST
    if isinstance(hosts, (str, bytes)) or not hosts:
        raise ValueError("git host allowlist must be a non-empty sequence of hostnames")
    normalized: list[str] = []
    for entry in hosts:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("git host allowlist entry must be a non-empty string")
        host = entry.strip().lower()
        if host != entry.lower() or any(
            ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in entry
        ):
            raise ValueError(
                f"git host allowlist entry must not contain whitespace or control chars: {entry!r}"
            )
        if "*" in host:
            raise ValueError(
                f"git host allowlist does not allow wildcards (list subdomains explicitly): {entry!r}"
            )
        if any(token in host for token in ("://", "/", "@", "?", "#", ":")):
            raise ValueError(
                f"git host allowlist entry must be a bare hostname: {entry!r}"
            )
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError(
                f"git host allowlist must list domain names, not IP literals: {entry!r}"
            )
        if not _HOSTNAME_RE.fullmatch(host):
            raise ValueError(
                f"git host allowlist entry is not a valid hostname: {entry!r}"
            )
        if host not in normalized:
            normalized.append(host)
    return tuple(normalized)


def configured_git_host_allowlist(
    environ: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Return the operator-configured Git host allowlist from ``DATACON_GIT_HOST_ALLOWLIST``."""
    env = os.environ if environ is None else environ
    raw = env.get("DATACON_GIT_HOST_ALLOWLIST")
    if raw is None or not raw.strip():
        return frozenset(DEFAULT_GIT_HOST_ALLOWLIST)
    hosts = [part.strip() for part in raw.split(",") if part.strip()]
    return frozenset(normalize_git_host_allowlist(hosts))


def validate_https_host(url: str, *, allowlist: Sequence[str]) -> str:
    """Validate an HTTPS URL against an exact-match domain allowlist."""
    if not isinstance(url, str) or not url.strip():
        raise SafeHttpError(
            "URL must be a non-empty string", reason="INVALID_SOURCE_URL"
        )
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise SafeHttpError(
            "URL contains whitespace or control characters",
            reason="INVALID_SOURCE_URL",
        )
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise SafeHttpError(
            f"guarded connections are https-only, not {parts.scheme or 'scheme-less'!r}: {url!r}",
            reason="HTTPS_REQUIRED",
        )
    if parts.username is not None or parts.password is not None:
        raise SafeHttpError(
            "URL must not contain embedded credentials", reason="INVALID_SOURCE_URL"
        )
    try:
        port = parts.port
    except ValueError as error:
        raise SafeHttpError(
            f"URL has no valid port: {url!r}", reason="INVALID_SOURCE_URL"
        ) from error
    if port is not None and not 1 <= port <= 65535:
        raise SafeHttpError(
            f"URL port out of range: {url!r}", reason="INVALID_SOURCE_URL"
        )
    hostname = (parts.hostname or "").lower()
    if not hostname:
        raise SafeHttpError(
            f"URL has no host to validate: {url!r}", reason="INVALID_SOURCE_URL"
        )
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if is_rejected_address(hostname):
            raise SafeHttpError(
                f"literal host address {hostname!r} falls into the shared rejection set",
                reason="ADDRESS_DENIED",
            )
    registered = {entry.lower() for entry in allowlist}
    if hostname not in registered:
        raise SafeHttpError(
            f"host {hostname!r} is not in the exact-match allowlist (subdomains must be listed explicitly)",
            reason="ALLOWLIST_DENIED",
        )
    return hostname


def resolve_validated(host: str, *, resolver: Resolver) -> list[str]:
    """Resolve ``host`` through ``resolver`` and validate every answer."""
    answers = resolver(host)
    if not answers:
        raise SafeHttpError(
            f"address resolution for {host!r} returned no answers; failing"
            " closed instead of connecting anyway"
        )
    validated: list[str] = []
    for answer in answers:
        try:
            parsed = _unwrap_literal(answer)
        except ValueError:
            raise SafeHttpError(
                f"address answer {answer!r} for {host!r} is not a literal IP"
                " address",
                reason="ADDRESS_DENIED",
            ) from None
        if is_rejected_address(parsed):
            raise SafeHttpError(
                f"address answer {answer!r} for {host!r} falls into the"
                " shared rejection set (private, loopback, link-local,"
                " CGNAT, multicast, reserved, unspecified or cloud metadata)",
                reason="ADDRESS_DENIED",
            )
        canonical = str(parsed)
        if canonical not in validated:
            validated.append(canonical)
    return validated


@dataclass(frozen=True)
class GuardedResponse:
    """One parsed response head plus its chunk-by-chunk body stream."""

    status: int
    reason: str = ""
    content_length: int | None = None
    headers: Mapping[str, str] = field(
        default_factory=dict, compare=False, repr=False
    )
    body_chunks: Iterator[bytes] = field(
        default_factory=lambda: iter(()), compare=False, repr=False
    )
    chunked: bool = field(default=False, compare=False, repr=False)


@dataclass(frozen=True)
class GuardedHttpResponse:
    """One completed guarded HTTP response across zero or more validated hops."""

    status: int
    headers: Mapping[str, str]
    body: bytes
    hops: tuple[str, ...]
    redirect_chain_digest: str
    final_url: str


def _effective_clock(
    deadline: float | None, clock: Callable[[], float] | None
) -> Callable[[], float] | None:
    if deadline is not None and clock is None:
        return time.monotonic
    return clock


def _check_cancel_and_deadline(
    *,
    deadline: float | None,
    clock: Callable[[], float] | None,
    cancel_event: threading.Event | None,
    label: str,
) -> float | None:
    if cancel_event is not None and cancel_event.is_set():
        raise SafeHttpError(
            f"guarded HTTP request cancelled during {label}",
            reason="REQUEST_CANCELLED",
        )
    if deadline is None:
        return None
    eff_clock = _effective_clock(deadline, clock)
    assert eff_clock is not None
    remaining = deadline - eff_clock()
    if remaining <= 0:
        raise SafeHttpError(
            f"guarded HTTP request exceeded its total deadline during {label}",
            reason="FETCH_TIMEOUT",
        )
    return remaining


def _clamp_socket_read_timeout(
    sock: GuardedSocket,
    *,
    read_timeout: float | None,
    remaining: float | None,
) -> None:
    if remaining is None:
        return
    setter = getattr(sock, "settimeout", None)
    if not callable(setter):
        return
    budget = remaining if read_timeout is None else min(read_timeout, remaining)
    setter(max(0.001, budget))


def _iter_body_chunks(
    socket: GuardedSocket,
    buffered: bytes,
    content_length: int | None,
    *,
    max_bytes: int | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
    read_timeout: float | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[bytes]:
    """Yield exactly ``content_length`` body bytes, enforcing caps & deadline."""
    if content_length is None:
        return
    if max_bytes is not None and content_length > max_bytes:
        raise SafeHttpError(
            f"response declares {content_length} bytes, above the {max_bytes} byte cap",
            reason="SIZE_LIMIT_EXCEEDED",
        )
    eff_clock = _effective_clock(deadline, clock)
    remaining = content_length
    delivered = 0
    if buffered and remaining:
        _check_cancel_and_deadline(
            deadline=deadline,
            clock=eff_clock,
            cancel_event=cancel_event,
            label="body read",
        )
        piece = buffered[:remaining]
        delivered += len(piece)
        if max_bytes is not None and delivered > max_bytes:
            raise SafeHttpError(
                f"response body reached {delivered} bytes, above the {max_bytes} byte cap",
                reason="SIZE_LIMIT_EXCEEDED",
            )
        remaining -= len(piece)
        yield piece
    while remaining:
        rem_time = _check_cancel_and_deadline(
            deadline=deadline,
            clock=eff_clock,
            cancel_event=cancel_event,
            label="body read",
        )
        _clamp_socket_read_timeout(
            socket, read_timeout=read_timeout, remaining=rem_time
        )
        try:
            chunk = socket.recv(_RECV_CHUNK_BYTES)
        except TimeoutError as error:
            raise SafeHttpError(
                f"socket read timed out with {remaining} bytes remaining: {error}",
                reason="FETCH_TIMEOUT",
            ) from error
        except OSError as error:
            raise SafeHttpError(
                f"socket read failed with {remaining} bytes remaining: {error}"
            ) from error
        if not chunk:
            raise SafeHttpError(
                f"connection closed with {remaining} of {content_length}"
                " declared body bytes undelivered",
                reason="CONTENT_TRUNCATED",
            )
        piece = chunk[:remaining]
        delivered += len(piece)
        if max_bytes is not None and delivered > max_bytes:
            raise SafeHttpError(
                f"response body reached {delivered} bytes, above the {max_bytes} byte cap",
                reason="SIZE_LIMIT_EXCEEDED",
            )
        remaining -= len(piece)
        yield piece


def _iter_chunked_body_chunks(
    socket: GuardedSocket,
    buffered: bytes,
    *,
    max_bytes: int | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
    read_timeout: float | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[bytes]:
    """Stream-decode RFC 9112 ``Transfer-Encoding: chunked`` with strict byte counting."""
    eff_clock = _effective_clock(deadline, clock)
    buf = bytearray(buffered)
    decoded_total = 0

    def _read_more() -> None:
        rem_time = _check_cancel_and_deadline(
            deadline=deadline,
            clock=eff_clock,
            cancel_event=cancel_event,
            label="chunked body read",
        )
        _clamp_socket_read_timeout(
            socket, read_timeout=read_timeout, remaining=rem_time
        )
        try:
            chunk = socket.recv(_RECV_CHUNK_BYTES)
        except TimeoutError as error:
            raise SafeHttpError(
                f"chunked response read timed out: {error}",
                reason="FETCH_TIMEOUT",
            ) from error
        except OSError as error:
            raise SafeHttpError(
                f"chunked response read failed: {error}"
            ) from error
        if not chunk:
            raise SafeHttpError(
                "connection closed before chunked response terminator arrived",
                reason="CONTENT_TRUNCATED",
            )
        buf.extend(chunk)

    while True:
        while b"\r\n" not in buf:
            if len(buf) > MAX_CHUNK_LINE_BYTES:
                raise SafeHttpError(
                    "chunk-size line exceeded maximum length",
                    reason="RESPONSE_UNFRAMED",
                )
            _read_more()
        crlf_idx = buf.index(b"\r\n")
        if crlf_idx > MAX_CHUNK_LINE_BYTES:
            raise SafeHttpError(
                "chunk-size line exceeded maximum length",
                reason="RESPONSE_UNFRAMED",
            )
        raw_line = bytes(buf[:crlf_idx])
        del buf[: crlf_idx + 2]
        # Strict RFC 9112: hex digits + optional BWS before optional ';' chunk-ext
        size_token = raw_line.split(b";", 1)[0]
        if not _CHUNK_SIZE_RE.fullmatch(size_token):
            raise SafeHttpError(
                f"malformed chunk-size line: {raw_line!r}",
                reason="RESPONSE_UNFRAMED",
            )
        chunk_size = int(size_token.rstrip(b" \t"), 16)
        if chunk_size == 0:
            trailer_bytes = 0
            while True:
                while b"\r\n" not in buf:
                    if trailer_bytes + len(buf) > MAX_RESPONSE_HEAD_BYTES:
                        raise SafeHttpError(
                            "chunked response trailers exceeded head cap",
                            reason="RESPONSE_HEAD_TOO_LARGE",
                        )
                    _read_more()
                tidx = buf.index(b"\r\n")
                trailer_bytes += tidx + 2
                if trailer_bytes > MAX_RESPONSE_HEAD_BYTES:
                    raise SafeHttpError(
                        "chunked response trailers exceeded head cap",
                        reason="RESPONSE_HEAD_TOO_LARGE",
                    )
                del buf[: tidx + 2]
                if tidx == 0:
                    return
        if max_bytes is not None and decoded_total + chunk_size > max_bytes:
            raise SafeHttpError(
                f"chunked response body would reach {decoded_total + chunk_size} bytes,"
                f" above the {max_bytes} byte cap",
                reason="SIZE_LIMIT_EXCEEDED",
            )
        remaining = chunk_size
        while remaining > 0:
            if not buf:
                _read_more()
            take = min(remaining, len(buf))
            piece = bytes(buf[:take])
            del buf[:take]
            remaining -= take
            decoded_total += take
            if max_bytes is not None and decoded_total > max_bytes:
                raise SafeHttpError(
                    f"chunked response body reached {decoded_total} bytes,"
                    f" above the {max_bytes} byte cap",
                    reason="SIZE_LIMIT_EXCEEDED",
                )
            yield piece
        while len(buf) < 2:
            _read_more()
        if buf[:2] != b"\r\n":
            raise SafeHttpError(
                "chunk data was not followed by CRLF",
                reason="RESPONSE_UNFRAMED",
            )
        del buf[:2]


class GuardedConnection:
    """One validated, hostname-pinned TLS connection for a single hop."""

    def __init__(
        self,
        socket: GuardedSocket,
        hostname: str,
        validated_addresses: frozenset[str],
        port: int,
        connect_timeout: float,
        read_timeout: float,
    ) -> None:
        self._socket = socket
        self._hostname = hostname
        self._validated_addresses = validated_addresses
        self._port = port
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    @property
    def hostname(self) -> str:
        """The pinned hostname: TLS SNI and HTTP Host never leave it."""
        return self._hostname

    @property
    def validated_addresses(self) -> frozenset[str]:
        """The address set a rechecked peer must belong to."""
        return self._validated_addresses

    def _recheck_peer(self) -> None:
        """TOCTOU recheck: abort before any HTTP byte if the peer drifted."""
        try:
            peer = self._socket.getpeername()
        except OSError as error:
            raise SafeHttpError(
                f"getpeername() recheck on {self._hostname!r} failed: {error}"
            ) from error
        peer_address = peer[0]
        if peer_address not in self._validated_addresses:
            raise SafeHttpError(
                f"getpeername() recheck: peer {peer_address!r} is none of the"
                f" validated addresses {sorted(self._validated_addresses)}"
                f" for {self._hostname!r}; no HTTP bytes were sent",
                reason="ADDRESS_DENIED",
            )

    @staticmethod
    def _reject_line_injection(text: str) -> None:
        if "\r" in text or "\n" in text:
            raise SafeHttpError(
                f"refusing to send CR/LF inside request metadata: {text!r}"
            )

    def send_request(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes | None = None,
    ) -> None:
        """Send one origin-form request, bodyless or with exact bytes."""
        self._recheck_peer()
        self._reject_line_injection(method)
        self._reject_line_injection(path)
        host_value = (
            self._hostname
            if self._port == HTTPS_PORT
            else f"{self._hostname}:{self._port}"
        )
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host_value}"]
        for name, value in headers.items():
            if name.lower() == "host":
                continue
            if body is not None and name.lower() == "content-length":
                continue
            self._reject_line_injection(name)
            self._reject_line_injection(value)
            lines.append(f"{name}: {value}")
        if body is not None:
            lines.append(f"Content-Length: {len(body)}")
        try:
            self._socket.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
            if body is not None:
                self._socket.sendall(body)
        except TimeoutError as error:
            raise SafeHttpError(
                f"sending HTTP request to {self._hostname!r} timed out: {error}",
                reason="FETCH_TIMEOUT",
            ) from error
        except OSError as error:
            raise SafeHttpError(
                f"sending HTTP request to {self._hostname!r} failed: {error}"
            ) from error

    @staticmethod
    def _parse_header_lines(raw_lines: list[bytes]) -> dict[str, str]:
        """Parse header lines into a lowercased-name dict; malformed fail."""
        headers: dict[str, str] = {}
        for raw_line in raw_lines:
            if not raw_line:
                continue
            try:
                line = raw_line.decode("ascii")
            except UnicodeDecodeError as error:
                raise SafeHttpError(
                    "header line from the connection is not ASCII:"
                    f" {raw_line!r}"
                ) from error
            name, separator, value = line.partition(":")
            if not separator or not name.strip():
                raise SafeHttpError(f"unparseable header line: {line!r}")
            headers[name.strip().lower()] = value.strip()
        return headers

    @staticmethod
    def _parse_content_length(
        hostname: str, raw_lines: list[bytes]
    ) -> int | None:
        """Resolve the response's ``Content-Length`` to one integer or None."""
        tokens: list[str] = []
        for raw_line in raw_lines:
            if not raw_line:
                continue
            line = raw_line.decode("ascii")
            name, separator, value = line.partition(":")
            if not separator or name.strip().lower() != "content-length":
                continue
            tokens.extend(token.strip() for token in value.split(","))
        if not tokens:
            return None
        declared: set[int] = set()
        for token in tokens:
            if not token or not token.isascii() or not token.isdigit():
                raise SafeHttpError(
                    f"content-length {token!r} from {hostname!r} is not a"
                    " decimal integer",
                    reason="RESPONSE_UNFRAMED",
                )
            declared.add(int(token))
        if len(declared) > 1:
            raise SafeHttpError(
                f"conflicting content-length fields {sorted(declared)!r}"
                f" from {hostname!r}: there is no single declared length",
                reason="RESPONSE_UNFRAMED",
            )
        return declared.pop()

    @staticmethod
    def _parse_transfer_encoding(
        hostname: str, raw_lines: list[bytes]
    ) -> bool:
        """Return True iff Transfer-Encoding is strictly single 'chunked'; False if absent."""
        found_header = False
        tokens: list[str] = []
        for raw_line in raw_lines:
            if not raw_line:
                continue
            line = raw_line.decode("ascii")
            name, separator, value = line.partition(":")
            if not separator or name.strip().lower() != "transfer-encoding":
                continue
            found_header = True
            for token in value.split(","):
                stripped = token.strip().lower()
                if stripped:
                    tokens.append(stripped)
        if not found_header:
            return False
        if tokens != ["chunked"]:
            raise SafeHttpError(
                f"transfer-encoding {tokens!r} from {hostname!r} is not supported:"
                " only single 'chunked' or Content-Length framing is accepted",
                reason="RESPONSE_UNFRAMED",
            )
        return True

    def read_response(
        self,
        *,
        max_bytes: int | None = None,
        deadline: float | None = None,
        clock: Callable[[], float] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> GuardedResponse:
        """Read and parse one complete response head; the body streams after."""
        eff_clock = _effective_clock(deadline, clock)
        buffer = bytearray()
        while b"\r\n\r\n" not in buffer:
            rem_time = _check_cancel_and_deadline(
                deadline=deadline,
                clock=eff_clock,
                cancel_event=cancel_event,
                label="response head read",
            )
            if len(buffer) > MAX_RESPONSE_HEAD_BYTES:
                raise SafeHttpError(
                    f"response head from {self._hostname!r} accumulated"
                    f" {len(buffer)} bytes without reaching its blank line,"
                    f" above the {MAX_RESPONSE_HEAD_BYTES} byte cap",
                    reason="RESPONSE_HEAD_TOO_LARGE",
                )
            _clamp_socket_read_timeout(
                self._socket, read_timeout=self._read_timeout, remaining=rem_time
            )
            try:
                chunk = self._socket.recv(_RECV_CHUNK_BYTES)
            except TimeoutError as error:
                raise SafeHttpError(
                    f"reading response head from {self._hostname!r} timed out: {error}",
                    reason="FETCH_TIMEOUT",
                ) from error
            except OSError as error:
                raise SafeHttpError(
                    f"reading response head from {self._hostname!r} failed: {error}"
                ) from error
            if not chunk:
                break
            buffer += chunk
        head, separator, rest = bytes(buffer).partition(b"\r\n\r\n")
        if not separator:
            raise SafeHttpError(
                f"connection to {self._hostname!r} closed before the"
                " response head (status line, headers and blank line)"
                " arrived"
            )
        if len(head) + 4 > MAX_RESPONSE_HEAD_BYTES:
            raise SafeHttpError(
                f"response head from {self._hostname!r} is"
                f" {len(head) + 4} bytes (status line through blank line),"
                f" above the {MAX_RESPONSE_HEAD_BYTES} byte cap",
                reason="RESPONSE_HEAD_TOO_LARGE",
            )
        lines = head.split(b"\r\n")
        status_line = lines[0]
        if not status_line:
            raise SafeHttpError(
                f"connection to {self._hostname!r} closed before a status"
                " line arrived"
            )
        try:
            text = status_line.decode("ascii")
        except UnicodeDecodeError as error:
            raise SafeHttpError(
                f"status line from {self._hostname!r} is not ASCII:"
                f" {status_line!r}"
            ) from error
        parts = text.split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise SafeHttpError(
                f"unparseable status line from {self._hostname!r}: {text!r}"
            )
        try:
            status = int(parts[1])
        except ValueError as error:
            raise SafeHttpError(
                f"status code in {text!r} from {self._hostname!r} is not an"
                " integer"
            ) from error
        headers = self._parse_header_lines(lines[1:])
        is_chunked = self._parse_transfer_encoding(self._hostname, lines[1:])
        content_length = self._parse_content_length(self._hostname, lines[1:])
        if is_chunked and content_length is not None:
            raise SafeHttpError(
                f"response from {self._hostname!r} carried both Transfer-Encoding"
                " and Content-Length",
                reason="RESPONSE_UNFRAMED",
            )
        if is_chunked:
            return GuardedResponse(
                status=status,
                reason=parts[2] if len(parts) > 2 else "",
                content_length=None,
                headers=headers,
                body_chunks=_iter_chunked_body_chunks(
                    self._socket,
                    rest,
                    max_bytes=max_bytes,
                    deadline=deadline,
                    clock=eff_clock,
                    read_timeout=self._read_timeout,
                    cancel_event=cancel_event,
                ),
                chunked=True,
            )
        return GuardedResponse(
            status=status,
            reason=parts[2] if len(parts) > 2 else "",
            content_length=content_length,
            headers=headers,
            body_chunks=_iter_body_chunks(
                self._socket,
                rest,
                content_length,
                max_bytes=max_bytes,
                deadline=deadline,
                clock=eff_clock,
                read_timeout=self._read_timeout,
                cancel_event=cancel_event,
            ),
            chunked=False,
        )

    def close(self) -> None:
        """Close the underlying socket; the connection is never reused."""
        self._socket.close()


def _create_socket(
    socket_factory: SocketFactory,
    *,
    connect_timeout: float,
    read_timeout: float,
) -> tuple[GuardedSocket, bool]:
    """Invoke ``socket_factory``, forwarding timeouts when supported."""
    try:
        sig = inspect.signature(socket_factory)
        params = sig.parameters
        has_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
        accepts_timeouts = has_var_kw or (
            "connect_timeout" in params and "read_timeout" in params
        )
    except (TypeError, ValueError):
        accepts_timeouts = False
    if accepts_timeouts:
        return (
            socket_factory(  # type: ignore[call-arg]
                connect_timeout=connect_timeout, read_timeout=read_timeout
            ),
            True,
        )
    return socket_factory(), False


def connect_guarded(
    url: str,
    *,
    resolver: Resolver,
    socket_factory: SocketFactory,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
    read_timeout: float = READ_TIMEOUT_SECONDS,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
    cancel_event: threading.Event | None = None,
) -> GuardedConnection:
    """Open one guarded HTTPS connection to ``url``'s validated IP(s)."""
    connect_timeout = _require_positive_timeout(connect_timeout, "connect_timeout")
    read_timeout = _require_positive_timeout(read_timeout, "read_timeout")
    eff_clock = _effective_clock(deadline, clock)

    parts = urlsplit(url)
    if parts.scheme != "https":
        raise SafeHttpError(
            f"guarded connections are https-only, not"
            f" {parts.scheme or 'scheme-less'!r}: {url!r}"
        )
    hostname = parts.hostname
    if not hostname:
        raise SafeHttpError(f"URL has no host to validate: {url!r}")
    try:
        port = parts.port
    except ValueError as error:
        raise SafeHttpError(f"URL has no valid port: {url!r}") from error
    if port is None:
        port = HTTPS_PORT

    _check_cancel_and_deadline(
        deadline=deadline,
        clock=eff_clock,
        cancel_event=cancel_event,
        label="DNS resolution",
    )
    validated = resolve_validated(hostname, resolver=resolver)

    last_error: BaseException | None = None
    last_address = validated[0]
    last_timed_out = False
    for address in validated:
        last_address = address
        remaining = _check_cancel_and_deadline(
            deadline=deadline,
            clock=eff_clock,
            cancel_event=cancel_event,
            label="connect",
        )
        eff_connect = (
            min(connect_timeout, remaining) if remaining is not None else connect_timeout
        )
        eff_read = (
            min(read_timeout, remaining) if remaining is not None else read_timeout
        )
        raw_socket, forwarded = _create_socket(
            socket_factory,
            connect_timeout=eff_connect,
            read_timeout=eff_read,
        )
        active_socket: GuardedSocket = raw_socket
        try:
            if not forwarded:
                setter = getattr(raw_socket, "settimeout", None)
                if callable(setter):
                    setter(eff_connect)
            raw_socket.connect((address, port))
            tls_socket = raw_socket.wrap_tls(sni=hostname)
            active_socket = tls_socket
            if not forwarded:
                tls_setter = getattr(tls_socket, "settimeout", None)
                if callable(tls_setter):
                    tls_setter(eff_read)
        except TimeoutError as error:
            try:
                active_socket.close()
            except OSError:
                pass
            last_error = error
            last_timed_out = True
            continue
        except OSError as error:
            try:
                active_socket.close()
            except OSError:
                pass
            last_error = error
            last_timed_out = False
            continue
        except BaseException:
            try:
                active_socket.close()
            except OSError:
                pass
            raise
        return GuardedConnection(
            socket=tls_socket,
            hostname=hostname,
            validated_addresses=frozenset(validated),
            port=port,
            connect_timeout=eff_connect,
            read_timeout=eff_read,
        )

    if last_timed_out:
        raise SafeHttpError(
            f"guarded connection to {hostname!r} via {last_address} timed out:"
            f" {last_error}",
            reason="FETCH_TIMEOUT",
        ) from last_error
    raise SafeHttpError(
        f"guarded connection to {hostname!r} via {last_address} failed:"
        f" {last_error}"
    ) from last_error


def _strip_credential_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Drop every credential/auth header before following any redirect hop."""
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in CREDENTIAL_HEADERS
    }


def _read_guarded_body(
    response: GuardedResponse,
    *,
    max_bytes: int,
    deadline: float | None,
    clock: Callable[[], float],
    cancel_event: threading.Event | None = None,
) -> bytes:
    encoding = (response.headers.get("content-encoding") or "").strip().lower()
    if encoding not in ("", "identity", "gzip"):
        raise SafeHttpError(
            f"unsupported content-encoding {encoding!r}",
            reason="CONTENT_ENCODING_REJECTED",
        )
    if encoding in ("", "identity"):
        parts: list[bytes] = []
        total = 0
        for chunk in response.body_chunks:
            _check_cancel_and_deadline(
                deadline=deadline,
                clock=clock,
                cancel_event=cancel_event,
                label="body streaming",
            )
            total += len(chunk)
            if total > max_bytes:
                raise SafeHttpError(
                    f"response body reached {total} bytes, above the {max_bytes} byte cap",
                    reason="SIZE_LIMIT_EXCEEDED",
                )
            parts.append(chunk)
        return b"".join(parts)

    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    parts = []
    decompressed = 0
    wire_bytes = 0
    member_finished = False
    for chunk in response.body_chunks:
        _check_cancel_and_deadline(
            deadline=deadline,
            clock=clock,
            cancel_event=cancel_event,
            label="gzip body streaming",
        )
        wire_bytes += len(chunk)
        if wire_bytes > max_bytes:
            raise SafeHttpError(
                f"wire body reached {wire_bytes} bytes, above the {max_bytes} byte cap",
                reason="SIZE_LIMIT_EXCEEDED",
            )
        if member_finished:
            raise SafeHttpError(
                "trailing wire bytes behind gzip member",
                reason="RESPONSE_UNFRAMED",
            )
        pending = chunk
        while pending:
            step_cap = min(65536, max_bytes - decompressed + 1)
            try:
                piece = decompressor.decompress(pending, step_cap)
            except zlib.error as error:
                raise SafeHttpError(
                    f"gzip decompression failed: {error}",
                    reason="RESPONSE_UNFRAMED",
                ) from error
            if piece:
                decompressed += len(piece)
                if decompressed > max_bytes:
                    raise SafeHttpError(
                        f"decompressed body reached {decompressed} bytes,"
                        f" above the {max_bytes} byte cap",
                        reason="SIZE_LIMIT_EXCEEDED",
                    )
                parts.append(piece)
            if decompressor.eof:
                if decompressor.unused_data:
                    raise SafeHttpError(
                        "trailing bytes behind gzip member",
                        reason="RESPONSE_UNFRAMED",
                    )
                member_finished = True
                break
            pending = decompressor.unconsumed_tail
    if not decompressor.eof:
        raise SafeHttpError(
            "gzip stream ended before member completed",
            reason="CONTENT_TRUNCATED",
        )
    return b"".join(parts)


def guarded_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    allowlist: Sequence[str],
    resolver: Resolver,
    socket_factory: SocketFactory,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
    read_timeout: float = READ_TIMEOUT_SECONDS,
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT_SECONDS,
    max_redirects: int = DEFAULT_MAX_REDIRECT_HOPS,
    clock: Callable[[], float] = time.monotonic,
    cancel_event: threading.Event | None = None,
) -> GuardedHttpResponse:
    """Execute a complete guarded HTTPS request (GET/POST/HEAD) with full T17c safety."""
    upper_method = method.upper()
    if upper_method not in ("GET", "POST", "HEAD"):
        raise SafeHttpError(
            f"unsupported HTTP method {method!r}", reason="INVALID_METHOD"
        )
    if max_bytes < 0:
        raise SafeHttpError("max_bytes must be non-negative")
    connect_timeout = _require_positive_timeout(connect_timeout, "connect_timeout")
    read_timeout = _require_positive_timeout(read_timeout, "read_timeout")
    if (
        isinstance(total_timeout, bool)
        or not isinstance(total_timeout, (int, float))
        or not math.isfinite(total_timeout)
        or total_timeout <= 0
    ):
        raise SafeHttpError("total_timeout must be positive", reason="FETCH_TIMEOUT")
    if max_redirects < 0:
        raise SafeHttpError("max_redirects must be non-negative")

    started = clock()
    deadline = started + float(total_timeout)
    validate_https_host(url, allowlist=allowlist)

    visited: list[str] = []
    current_url = url
    current_headers: dict[str, str] = dict(headers) if headers else {}
    redirects_followed = 0

    while True:
        _check_cancel_and_deadline(
            deadline=deadline,
            clock=clock,
            cancel_event=cancel_event,
            label="request hop",
        )
        visited.append(current_url)
        conn = connect_guarded(
            current_url,
            resolver=resolver,
            socket_factory=socket_factory,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            deadline=deadline,
            clock=clock,
            cancel_event=cancel_event,
        )
        try:
            parts = urlsplit(current_url)
            target = parts.path or "/"
            if parts.query:
                target = f"{target}?{parts.query}"
            conn.send_request(upper_method, target, current_headers, body=body)
            response = conn.read_response(
                max_bytes=max_bytes,
                deadline=deadline,
                clock=clock,
                cancel_event=cancel_event,
            )
            if 300 <= response.status < 400:
                if upper_method == "POST":
                    if response.status not in POST_REDIRECT_STATUSES:
                        raise SafeHttpError(
                            f"POST redirect {response.status} from {current_url!r}"
                            " rejected: only 307 and 308 redirects are permitted"
                            " for POST requests",
                            reason="POST_REDIRECT_REJECTED",
                        )
                elif response.status not in GET_REDIRECT_STATUSES:
                    raise SafeHttpError(
                        f"redirect status {response.status} from {current_url!r}"
                        " is not supported",
                        reason="HTTP_STATUS_REJECTED",
                    )
                location = response.headers.get("location")
                if not location:
                    raise SafeHttpError(
                        f"hop {current_url!r} answered {response.status} without"
                        " a Location header",
                        reason="REDIRECT_WITHOUT_LOCATION",
                    )
                redirects_followed += 1
                if redirects_followed > max_redirects:
                    raise SafeHttpError(
                        f"refusing to follow redirect {redirects_followed} to"
                        f" {location!r} (limit {max_redirects})",
                        reason="REDIRECT_LIMIT_EXCEEDED",
                    )
                next_url = urljoin(current_url, location)
                validate_https_host(next_url, allowlist=allowlist)
                current_headers = _strip_credential_headers(current_headers)
                current_url = next_url
                continue

            if not 200 <= response.status < 300:
                raise SafeHttpError(
                    f"hop {current_url!r} answered HTTP {response.status}",
                    reason="HTTP_STATUS_REJECTED",
                )
            if upper_method == "HEAD":
                payload = b""
            else:
                if not response.chunked and response.content_length is None:
                    raise SafeHttpError(
                        f"response from {current_url!r} has neither Content-Length"
                        " nor Transfer-Encoding: chunked",
                        reason="RESPONSE_UNFRAMED",
                    )
                payload = _read_guarded_body(
                    response,
                    max_bytes=max_bytes,
                    deadline=deadline,
                    clock=clock,
                    cancel_event=cancel_event,
                )
            _check_cancel_and_deadline(
                deadline=deadline,
                clock=clock,
                cancel_event=cancel_event,
                label="response completion",
            )
            chain_digest = "sha256:" + hashlib.sha256(
                "\n".join(visited).encode("utf-8")
            ).hexdigest()
            return GuardedHttpResponse(
                status=response.status,
                headers=dict(response.headers),
                body=payload,
                hops=tuple(visited),
                redirect_chain_digest=chain_digest,
                final_url=current_url,
            )
        finally:
            conn.close()
