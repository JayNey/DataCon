"""Pure Python Git Smart HTTP v2 client and offline locked git packager (v0.3 T17c).

Implements security-design-delta §2.2 and interface-contract-delta §2:
- 100% of network transport goes through ``datacon.tools.safe_http.guarded_request``
  (exact-match configurable Git host allowlist, anti-DNS-rebinding, streaming
  chunked/Content-Length byte caps, POST redirects restricted to 307/308 with
  credential stripping, cancel_event support for lease-loss abort). External
  ``git`` subprocesses NEVER access the network.
- Bounded-depth Git Smart HTTP v2 fetch (``deepen`` + ``shallow-info`` parsing
  when the server advertises ``shallow``, progressively deepening until both
  commits, their common ancestor, and self-contained bundle ancestry are met,
  strictly bounded by ``MAX_REPO_BYTES`` and ``MAX_GIT_FETCH_SECONDS``).
- Host-side bounded packfile inspection validates PACK header, SHA-1 trailer,
  object count (``MAX_PACK_OBJECTS``), 64 KiB streaming zlib inflation steps,
  and delta reconstructed sizes against ``MAX_REPO_BYTES`` (256 MiB) before
  offline ``git index-pack --strict`` ever touches the packfile.
- Local offline ``git`` subprocesses use bounded chunked pipe reading with
  process-group ``SIGKILL`` on limit/timeout/cancel (no unbounded
  ``subprocess.run(capture_output=True)``), strip ALL ``GIT_*`` and
  ``*PROXY*`` environment variables, and lock down all config flags.
- Writes the read-only (``0o444``) ``source-repo.bundle`` via verified
  ``O_NOFOLLOW | O_DIRECTORY`` directory descriptors (``dir_fd``) to block
  ancestor symlink traversal, then destroys the temporary directory immediately.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit
import zlib

from datacon import fileio, jsonutil
from datacon.tools import safe_http

MAX_REPO_BYTES = 256 * 1024 * 1024
MAX_EXPORT_FILES = 65536
MAX_PACK_OBJECTS = 256_000
MAX_GIT_FETCH_SECONDS = 120.0
MAX_LICENSE_FILE_BYTES = 256 * 1024
MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_TREE_STDOUT_BYTES = 32 * 1024 * 1024
MAX_GIT_CONTROL_STDOUT_BYTES = 4 * 1024 * 1024
MAX_GIT_STDERR_BYTES = 64 * 1024
MAX_PKT_LINE_LEN = 65520
_ZLIB_STEP_BYTES = 65536
_PIPE_READ_CHUNK_BYTES = 65536
_DEEPEN_SEQUENCE_SINGLE = (16, None)
_DEEPEN_SEQUENCE_PAIR = (32, None)

_OID_RE = re.compile(r"^[0-9a-f]{40}$")
_LICENSE_CANDIDATE_NAMES = (
    "license",
    "license.txt",
    "license.md",
    "copying",
    "copying.txt",
    "copying.md",
)

OFFLINE_GIT_LOCKDOWN_CONFIG: tuple[tuple[str, str], ...] = (
    ("protocol.allow", "never"),
    ("core.hooksPath", "/dev/null"),
    ("core.attributesFile", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("core.symlinks", "false"),
    ("submodule.recurse", "false"),
    ("transfer.fsckObjects", "true"),
    ("fetch.fsckObjects", "true"),
    ("receive.fsckObjects", "true"),
    ("diff.external", ""),
    ("core.autocrlf", "false"),
    ("core.quotepath", "false"),
    ("color.ui", "false"),
    ("filter.lfs.process", ""),
    ("filter.lfs.smudge", ""),
    ("filter.lfs.clean", ""),
    ("filter.lfs.required", "false"),
    ("credential.helper", ""),
)

# Special pkt-line sentinels
PKT_FLUSH = b"__FLUSH__"
PKT_DELIM = b"__DELIM__"
PKT_RESPONSE_END = b"__RESPONSE_END__"


class GitMaterializeError(ValueError):
    """Git Smart HTTP v2 fetch or offline bundle materialization failed closed."""

    def __init__(
        self,
        reason_code: str,
        sub_reason: str,
        message: str,
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.sub_reason = sub_reason
        self.message = message


@dataclass(frozen=True)
class FetchPackResult:
    """Decoded Protocol v2 ``command=fetch`` packfile and shallow boundaries."""

    pack_bytes: bytes
    shallow_oids: tuple[str, ...] = ()


@dataclass(frozen=True)
class MaterializedRepo:
    """Verified read-only repository bundle and commit metadata."""

    repo_url: str
    vulnerable_commit: str
    fixed_commit: str
    common_ancestor: str
    bundle_path: Path
    bundle_digest: str
    bundle_bytes: int
    patch_digest: str
    default_branch: str | None
    license_file_name: str | None
    license_file_bytes: bytes | None
    file_count: int


def encode_pkt_line(payload: bytes) -> bytes:
    """Encode one Git pkt-line payload (4-hex-digit length prefix inclusive)."""
    total = len(payload) + 4
    if total > MAX_PKT_LINE_LEN:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"pkt-line length {total} exceeds Git maximum {MAX_PKT_LINE_LEN}",
        )
    return f"{total:04x}".encode("ascii") + payload


def decode_pkt_lines(data: bytes) -> list[bytes]:
    """Decode a Git pkt-line byte stream into payload packets and sentinels."""
    packets: list[bytes] = []
    pos = 0
    total_len = len(data)
    while pos < total_len:
        if pos + 4 > total_len:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "truncated pkt-line length header in Git Smart HTTP response",
            )
        raw_len = data[pos : pos + 4]
        try:
            length = int(raw_len.decode("ascii"), 16)
        except (UnicodeDecodeError, ValueError) as error:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"invalid pkt-line length header: {raw_len!r}",
            ) from error
        pos += 4
        if length == 0:
            packets.append(PKT_FLUSH)
            continue
        if length == 1:
            packets.append(PKT_DELIM)
            continue
        if length == 2:
            packets.append(PKT_RESPONSE_END)
            continue
        if length < 4 or length > MAX_PKT_LINE_LEN:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"illegal pkt-line length {length}",
            )
        payload_len = length - 4
        if pos + payload_len > total_len:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "truncated pkt-line payload in Git Smart HTTP response",
            )
        packets.append(data[pos : pos + payload_len])
        pos += payload_len
    return packets


def extract_fetch_response(
    packets: Sequence[bytes], *, max_bytes: int = MAX_REPO_BYTES
) -> FetchPackResult:
    """Extract raw PACK bytes and ``shallow-info`` OIDs from a Protocol v2 fetch response."""
    section: str | None = None
    pack_chunks: list[bytes] = []
    shallow_oids: list[str] = []
    total_bytes = 0

    for pkt in packets:
        if pkt is PKT_FLUSH or pkt is PKT_RESPONSE_END:
            if section == "packfile":
                break
            section = None
            continue
        if pkt is PKT_DELIM:
            section = None
            continue
        if section is None:
            stripped = pkt.rstrip(b"\r\n")
            if stripped.startswith(b"ERR "):
                err_text = stripped[4:].decode("utf-8", "replace").strip()[:300]
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"remote git-upload-pack error: {err_text}",
                )
            if stripped == b"packfile":
                section = "packfile"
            elif stripped == b"shallow-info":
                section = "shallow-info"
            elif stripped in (b"acknowledgments", b"wanted-refs", b"packfile-uris"):
                section = stripped.decode("ascii")
            continue

        if section == "shallow-info":
            line = pkt.decode("utf-8", "replace").strip()
            if line.startswith("shallow "):
                oid = line.split(" ", 1)[1].strip().lower()
                if _OID_RE.fullmatch(oid) and oid not in shallow_oids:
                    shallow_oids.append(oid)
            continue

        if section != "packfile":
            continue
        if not pkt:
            continue
        band = pkt[0]
        body = pkt[1:]
        if band == 1:
            total_bytes += len(body)
            if total_bytes > max_bytes:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "REPO_SIZE_EXCEEDED",
                    f"downloaded packfile exceeded {max_bytes} byte cap",
                )
            pack_chunks.append(body)
        elif band == 2:
            continue
        elif band == 3:
            err_text = body.decode("utf-8", "replace").strip()[:300]
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"remote git-upload-pack reported error: {err_text}",
            )
        else:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"unexpected sideband channel byte {band:#x} in packfile stream",
            )

    pack = b"".join(pack_chunks)
    if not pack:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            "git-upload-pack response contained no packfile data",
        )
    return FetchPackResult(pack_bytes=pack, shallow_oids=tuple(shallow_oids))


def extract_sideband_packfile(
    packets: Sequence[bytes], *, max_bytes: int = MAX_REPO_BYTES
) -> bytes:
    """Extract raw PACK bytes from a Git Protocol v2 ``fetch`` response."""
    return extract_fetch_response(packets, max_bytes=max_bytes).pack_bytes


def _read_delta_varint(data: bytes, pos: int) -> tuple[int, int]:
    """Read one little-endian 7-bit Git delta size varint."""
    value = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
        if shift > 63:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "malformed varint in git delta object",
            )
    raise GitMaterializeError(
        "INTAKE_FAILED",
        "GIT_FETCH_FAILED",
        "truncated varint in git delta object",
    )


def inspect_packfile_bounded(
    pack_data: bytes,
    *,
    max_unpacked_bytes: int = MAX_REPO_BYTES,
    max_objects: int = MAX_PACK_OBJECTS,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    cancel_event: threading.Event | None = None,
) -> dict[str, int]:
    """Verify packfile integrity and enforce hard object/byte/time ceilings on host.

    Uses bounded 64 KiB streaming zlib inflation steps so a crafted zlib bomb
    never causes a single large memory allocation before hitting the cap.
    """
    if len(pack_data) < 32:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            "packfile is too short to contain header and trailer",
        )
    if pack_data[:4] != b"PACK":
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            "packfile does not start with PACK magic",
        )
    version = int.from_bytes(pack_data[4:8], "big")
    if version not in (2, 3):
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"unsupported packfile version {version}",
        )
    num_objects = int.from_bytes(pack_data[8:12], "big")
    if num_objects > max_objects:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "REPO_SIZE_EXCEEDED",
            f"packfile declares {num_objects} objects, above the {max_objects} object cap",
        )
    trailer = pack_data[-20:]
    expected_trailer = hashlib.sha1(pack_data[:-20]).digest()
    if trailer != expected_trailer:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            "packfile SHA-1 checksum verification failed",
        )

    body_end = len(pack_data) - 20
    pos = 12
    total_unpacked = 0
    total_reconstructed = 0

    for obj_idx in range(num_objects):
        if (obj_idx & 0xFF) == 0:
            if cancel_event is not None and cancel_event.is_set():
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "packfile inspection cancelled",
                )
            if deadline is not None and clock() > deadline:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_TIMEOUT",
                    "packfile inspection exceeded total Git fetch timeout",
                )
        if pos >= body_end:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "truncated packfile object stream",
            )
        byte = pack_data[pos]
        pos += 1
        obj_type = (byte >> 4) & 0x07
        if obj_type not in (1, 2, 3, 4, 6, 7):
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"invalid packfile object type {obj_type}",
            )
        declared_size = byte & 0x0F
        shift = 4
        while byte & 0x80:
            if pos >= body_end:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "truncated packfile object size varint",
                )
            byte = pack_data[pos]
            pos += 1
            declared_size |= (byte & 0x7F) << shift
            shift += 7
            if shift > 63:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "packfile object size varint overflow",
                )

        if declared_size > max_unpacked_bytes - total_unpacked:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "REPO_SIZE_EXCEEDED",
                f"packfile object declared size exceeds {max_unpacked_bytes} byte unpacked cap",
            )

        if obj_type == 6:  # OBJ_OFS_DELTA
            if pos >= body_end:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "truncated OFS_DELTA offset in packfile",
                )
            ofs_byte = pack_data[pos]
            pos += 1
            steps = 0
            while ofs_byte & 0x80:
                if pos >= body_end or steps > 16:
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "GIT_FETCH_FAILED",
                        "malformed OFS_DELTA offset in packfile",
                    )
                ofs_byte = pack_data[pos]
                pos += 1
                steps += 1
        elif obj_type == 7:  # OBJ_REF_DELTA
            if pos + 20 > body_end:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "truncated REF_DELTA base OID in packfile",
                )
            pos += 20

        # Bounded 64 KiB streaming zlib inflation
        decompressor = zlib.decompressobj()
        obj_inflated = 0
        delta_header = bytearray()
        view = memoryview(pack_data)[pos:body_end]
        consumed = 0
        while not decompressor.eof:
            if cancel_event is not None and cancel_event.is_set():
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "packfile inspection cancelled",
                )
            if deadline is not None and clock() > deadline:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_TIMEOUT",
                    "packfile inspection exceeded total Git fetch timeout",
                )
            if decompressor.unconsumed_tail:
                in_piece: bytes | memoryview = decompressor.unconsumed_tail
            else:
                if consumed >= len(view):
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "GIT_FETCH_FAILED",
                        "truncated zlib stream inside packfile",
                    )
                in_piece = view[consumed : consumed + _ZLIB_STEP_BYTES]
                consumed += len(in_piece)

            remaining_budget = max_unpacked_bytes - total_unpacked
            remaining_obj = declared_size - obj_inflated
            step_cap = min(
                _ZLIB_STEP_BYTES,
                remaining_budget + 1,
                max(1, remaining_obj + 1),
            )
            try:
                out = decompressor.decompress(in_piece, step_cap)
            except zlib.error as error:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"corrupt zlib stream inside packfile: {error}",
                ) from error
            if out:
                obj_inflated += len(out)
                total_unpacked += len(out)
                if total_unpacked > max_unpacked_bytes:
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "REPO_SIZE_EXCEEDED",
                        f"packfile unpacked bytes exceeded {max_unpacked_bytes} byte cap",
                    )
                if obj_inflated > declared_size:
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "GIT_FETCH_FAILED",
                        f"packfile object inflated past declared size {declared_size}",
                    )
                if obj_type in (6, 7) and len(delta_header) < 32:
                    delta_header.extend(out[: 32 - len(delta_header)])

        if obj_inflated != declared_size:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"packfile object inflated to {obj_inflated} bytes, expected {declared_size}",
            )
        if obj_type in (6, 7):
            _base_size, next_pos = _read_delta_varint(bytes(delta_header), 0)
            result_size, _ = _read_delta_varint(bytes(delta_header), next_pos)
            total_reconstructed += result_size
            if total_reconstructed > max_unpacked_bytes:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "REPO_SIZE_EXCEEDED",
                    f"packfile delta reconstructed bytes exceeded {max_unpacked_bytes} byte cap",
                )
        else:
            total_reconstructed += obj_inflated
            if total_reconstructed > max_unpacked_bytes:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "REPO_SIZE_EXCEEDED",
                    f"packfile reconstructed bytes exceeded {max_unpacked_bytes} byte cap",
                )

        unused = len(decompressor.unused_data)
        pos += consumed - unused

    if pos != body_end:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            "packfile contains trailing bytes after declared object count",
        )
    return {
        "objects": num_objects,
        "unpacked_bytes": total_unpacked,
        "reconstructed_bytes": total_reconstructed,
    }


def build_offline_git_env(
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a locked-down environment for offline local ``git`` subprocesses."""
    source = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper.startswith("GIT_") or "PROXY" in upper:
            continue
        clean[key] = value
    clean.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return clean


def build_offline_git_command(
    git_args: Sequence[str], *, repo_dir: Path | None = None
) -> list[str]:
    """Build one offline locked-down ``git`` argv list."""
    cmd = ["git"]
    for key, value in OFFLINE_GIT_LOCKDOWN_CONFIG:
        cmd.extend(["-c", f"{key}={value}"])
    if repo_dir is not None:
        cmd.extend(["-C", str(repo_dir)])
    cmd.extend(git_args)
    return cmd


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix" and process.pid is not None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OverflowError, OSError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def _run_offline_git(
    git_args: Sequence[str],
    *,
    repo_dir: Path | None = None,
    timeout: float = 30.0,
    max_stdout_bytes: int = MAX_GIT_CONTROL_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_GIT_STDERR_BYTES,
    cancel_event: threading.Event | None = None,
) -> bytes:
    """Run one offline locked ``git`` command with bounded pipe reading and pgroup kill."""
    if cancel_event is not None and cancel_event.is_set():
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} cancelled",
        )
    if timeout <= 0:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_TIMEOUT",
            f"offline git {git_args[0]} timed out before start",
        )
    cmd = build_offline_git_command(git_args, repo_dir=repo_dir)
    env = build_offline_git_env()
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError as error:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} could not start: {type(error).__name__}",
        ) from error

    stdout_pipe = process.stdout
    stderr_pipe = process.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _kill_process_group(process)
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} pipes unavailable",
        )

    stdout = bytearray()
    stderr = bytearray()
    stdout_overflow = threading.Event()
    timed_out = threading.Event()
    cancelled = threading.Event()

    def _read_stdout() -> None:
        try:
            while True:
                chunk = stdout_pipe.read(_PIPE_READ_CHUNK_BYTES)
                if not chunk:
                    return
                remaining = max_stdout_bytes - len(stdout)
                if remaining < len(chunk):
                    if remaining > 0:
                        stdout.extend(chunk[:remaining])
                    stdout_overflow.set()
                    _kill_process_group(process)
                    return
                stdout.extend(chunk)
        finally:
            try:
                stdout_pipe.close()
            except OSError:
                pass

    def _read_stderr() -> None:
        try:
            while True:
                chunk = stderr_pipe.read(_PIPE_READ_CHUNK_BYTES)
                if not chunk:
                    return
                remaining = max_stderr_bytes - len(stderr)
                if remaining > 0:
                    stderr.extend(chunk[:remaining])
        finally:
            try:
                stderr_pipe.close()
            except OSError:
                pass

    readers = [
        threading.Thread(target=_read_stdout, daemon=True),
        threading.Thread(target=_read_stderr, daemon=True),
    ]
    for reader in readers:
        reader.start()

    wait_deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                cancelled.set()
                _kill_process_group(process)
                process.wait(timeout=5)
                break
            rem = wait_deadline - time.monotonic()
            if rem <= 0:
                timed_out.set()
                _kill_process_group(process)
                process.wait(timeout=5)
                break
            step = min(rem, 0.2) if cancel_event is not None else rem
            try:
                process.wait(timeout=step)
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        for reader in readers:
            reader.join(timeout=5)
        reader_stalled = any(reader.is_alive() for reader in readers)

    if cancelled.is_set():
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} cancelled",
        )
    if timed_out.is_set():
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_TIMEOUT",
            f"offline git {git_args[0]} timed out",
        )
    if stdout_overflow.is_set():
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "REPO_SIZE_EXCEEDED",
            f"offline git {git_args[0]} output exceeded {max_stdout_bytes} byte cap",
        )
    if reader_stalled:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} output reader did not stop",
        )
    if process.returncode != 0:
        err = bytes(stderr).decode("utf-8", "replace").strip()[:400]
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"offline git {git_args[0]} failed: {err}",
        )
    return bytes(stdout)


def _open_dir_nofollow(path: Path | str, *, dir_fd: int | None = None) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    return os.open(path, flags, dir_fd=dir_fd)


def _write_bundle_symlink_safe(
    destination_bundle: Path,
    bundle_bytes: bytes,
    *,
    bundle_root: Path | None = None,
) -> None:
    """Write ``source-repo.bundle`` atomically (0o444) without following any symlink."""
    filename = destination_bundle.name
    if filename in ("", ".", ".."):
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"invalid bundle filename: {filename!r}",
        )
    if bundle_root is not None:
        root_abs = Path(os.path.abspath(bundle_root))
        dest_abs = Path(os.path.abspath(destination_bundle))
        try:
            rel_path = dest_abs.relative_to(root_abs)
        except ValueError as error:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "destination_bundle escapes bundle_root",
            ) from error
        rel_posix = PurePosixPath(rel_path.as_posix())
        if rel_posix.is_absolute() or any(
            part in ("", ".", "..") for part in rel_posix.parts
        ):
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"unsafe relative bundle path: {rel_posix}",
            )
        bundle_root.mkdir(mode=0o755, parents=True, exist_ok=True)
        try:
            current_fd = _open_dir_nofollow(bundle_root)
        except OSError as error:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"bundle_root is not a safe real directory: {error}",
            ) from error
        current_path = bundle_root
        try:
            for part in rel_posix.parts[:-1]:
                try:
                    os.mkdir(part, 0o755, dir_fd=current_fd)
                except FileExistsError:
                    pass
                except OSError as error:
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "GIT_FETCH_FAILED",
                        f"cannot create bundle directory segment {part!r}: {error}",
                    ) from error
                try:
                    next_fd = _open_dir_nofollow(part, dir_fd=current_fd)
                except OSError as error:
                    if error.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise GitMaterializeError(
                            "INTAKE_FAILED",
                            "GIT_FETCH_FAILED",
                            f"refusing to traverse symlink directory segment {part!r}",
                        ) from error
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "GIT_FETCH_FAILED",
                        f"cannot open bundle directory segment {part!r}: {error}",
                    ) from error
                os.close(current_fd)
                current_fd = next_fd
                current_path = current_path / part
            fileio.write_regular_file_atomic(
                filename,
                bundle_bytes,
                mode=0o444,
                dir_fd=current_fd,
                parent_path=current_path,
            )
        except fileio.UnsafeFileError as error:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"unsafe bundle destination rejected: {error}",
            ) from error
        finally:
            os.close(current_fd)
        return

    # Without an explicit bundle_root, still guard the parent directory with O_NOFOLLOW
    parent = destination_bundle.parent
    parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    try:
        parent_fd = _open_dir_nofollow(parent)
    except OSError as error:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"bundle parent directory is not a safe real directory: {error}",
        ) from error
    try:
        fileio.write_regular_file_atomic(
            filename,
            bundle_bytes,
            mode=0o444,
            dir_fd=parent_fd,
            parent_path=parent,
        )
    except fileio.UnsafeFileError as error:
        raise GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_FAILED",
            f"unsafe bundle destination rejected: {error}",
        ) from error
    finally:
        os.close(parent_fd)


def _normalize_repo_base_url(repo_url: str) -> str:
    return repo_url.rstrip("/")


def _base_url_from_info_refs(final_url: str, fallback: str) -> str:
    parts = urlsplit(final_url)
    path = parts.path
    if path.endswith("/info/refs"):
        base_path = path[: -len("/info/refs")].rstrip("/")
        return urlunsplit((parts.scheme, parts.netloc, base_path, "", ""))
    return _normalize_repo_base_url(fallback)


def _map_http_error(error: safe_http.SafeHttpError, context: str) -> GitMaterializeError:
    if error.reason == "FETCH_TIMEOUT":
        return GitMaterializeError(
            "INTAKE_FAILED",
            "GIT_FETCH_TIMEOUT",
            f"{context} timed out: {error.message}",
        )
    if error.reason == "SIZE_LIMIT_EXCEEDED":
        return GitMaterializeError(
            "INTAKE_FAILED",
            "REPO_SIZE_EXCEEDED",
            f"{context} exceeded size limit: {error.message}",
        )
    return GitMaterializeError(
        "INTAKE_FAILED",
        "GIT_FETCH_FAILED",
        f"{context} failed ({error.reason}): {error.message}",
    )


class GitSmartHttpClient:
    """Pure Python Git Smart HTTP v2 client layered strictly over ``safe_http``."""

    def __init__(
        self,
        *,
        resolver: safe_http.Resolver,
        socket_factory: safe_http.SocketFactory,
        git_host_allowlist: Sequence[str] | None = None,
        max_repo_bytes: int = MAX_REPO_BYTES,
        max_export_files: int = MAX_EXPORT_FILES,
        total_timeout: float = MAX_GIT_FETCH_SECONDS,
        connect_timeout: float = safe_http.CONNECT_TIMEOUT_SECONDS,
        read_timeout: float = safe_http.READ_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self._resolver = resolver
        self._socket_factory = socket_factory
        self._git_host_allowlist = (
            tuple(sorted(safe_http.configured_git_host_allowlist()))
            if git_host_allowlist is None
            else safe_http.normalize_git_host_allowlist(git_host_allowlist)
        )
        self._max_repo_bytes = max_repo_bytes
        self._max_export_files = max_export_files
        self._total_timeout = total_timeout
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._clock = clock
        self._cancel_event = cancel_event

    def _remaining(self, deadline: float) -> float:
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "Git materialization cancelled (prepare lease lost)",
            )
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_TIMEOUT",
                f"Git materialization exceeded {self._total_timeout:.0f}s total timeout",
            )
        return remaining

    def discover_v2(
        self, repo_url: str, *, deadline: float
    ) -> tuple[dict[str, str], str]:
        """Run ``GET /info/refs?service=git-upload-pack`` with ``Git-Protocol: version=2``.

        Returns ``(capabilities, effective_repo_base_url)`` where
        ``effective_repo_base_url`` reflects any validated redirect (e.g.
        ``/repo`` -> ``/repo.git``) so follow-up POSTs do not hit 301s.
        """
        base = _normalize_repo_base_url(repo_url)
        url = f"{base}/info/refs?service=git-upload-pack"
        remaining = self._remaining(deadline)
        try:
            resp = safe_http.guarded_request(
                url,
                method="GET",
                headers={
                    "Git-Protocol": "version=2",
                    "Accept": "application/x-git-upload-pack-advertisement",
                    "User-Agent": "datacon.intake/0.3",
                },
                allowlist=self._git_host_allowlist,
                resolver=self._resolver,
                socket_factory=self._socket_factory,
                max_bytes=1024 * 1024,
                connect_timeout=min(self._connect_timeout, remaining),
                read_timeout=min(self._read_timeout, remaining),
                total_timeout=remaining,
                clock=self._clock,
                cancel_event=self._cancel_event,
            )
        except safe_http.SafeHttpError as error:
            raise _map_http_error(error, "git info/refs discovery") from error

        packets = decode_pkt_lines(resp.body)
        saw_v2 = False
        capabilities: dict[str, str] = {}
        for pkt in packets:
            if pkt in (PKT_FLUSH, PKT_DELIM, PKT_RESPONSE_END):
                continue
            line = pkt.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("ERR "):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"remote git info/refs error: {line[4:].strip()[:300]}",
                )
            if line.startswith("# service="):
                continue
            if line == "version 2":
                saw_v2 = True
                continue
            if saw_v2:
                key, sep, val = line.partition("=")
                capabilities[key] = val if sep else ""
        if not saw_v2:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "remote Git endpoint did not advertise Smart HTTP protocol version 2",
            )
        effective_base = _base_url_from_info_refs(resp.final_url, base)
        return capabilities, effective_base

    def ls_refs(
        self,
        repo_url: str,
        *,
        ref_prefixes: Sequence[str] = ("HEAD", "refs/heads/"),
        deadline: float,
    ) -> dict[str, Any]:
        """Run Protocol v2 ``ls-refs`` to inspect HEAD symref and branch refs."""
        base = _normalize_repo_base_url(repo_url)
        url = f"{base}/git-upload-pack"
        req_parts = [
            encode_pkt_line(b"command=ls-refs\n"),
            encode_pkt_line(b"agent=datacon/0.3\n"),
            b"0001",
            encode_pkt_line(b"symrefs\n"),
        ]
        for prefix in ref_prefixes:
            req_parts.append(encode_pkt_line(f"ref-prefix {prefix}\n".encode("utf-8")))
        req_parts.append(b"0000")
        remaining = self._remaining(deadline)
        try:
            resp = safe_http.guarded_request(
                url,
                method="POST",
                headers={
                    "Git-Protocol": "version=2",
                    "Content-Type": "application/x-git-upload-pack-request",
                    "Accept": "application/x-git-upload-pack-result",
                    "User-Agent": "datacon.intake/0.3",
                },
                body=b"".join(req_parts),
                allowlist=self._git_host_allowlist,
                resolver=self._resolver,
                socket_factory=self._socket_factory,
                max_bytes=2 * 1024 * 1024,
                connect_timeout=min(self._connect_timeout, remaining),
                read_timeout=min(self._read_timeout, remaining),
                total_timeout=remaining,
                clock=self._clock,
                cancel_event=self._cancel_event,
            )
        except safe_http.SafeHttpError as error:
            raise _map_http_error(error, "git ls-refs") from error

        head_symref: str | None = None
        refs: dict[str, str] = {}
        for pkt in decode_pkt_lines(resp.body):
            if pkt in (PKT_FLUSH, PKT_DELIM, PKT_RESPONSE_END):
                continue
            line = pkt.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("ERR "):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"remote git ls-refs error: {line[4:].strip()[:300]}",
                )
            tokens = line.split(" ")
            if len(tokens) < 2:
                continue
            oid, ref_name = tokens[0], tokens[1]
            refs[ref_name] = oid
            if ref_name == "HEAD":
                for attr in tokens[2:]:
                    if attr.startswith("symref-target:"):
                        target = attr.removeprefix("symref-target:")
                        if target.startswith("refs/heads/"):
                            head_symref = target.removeprefix("refs/heads/")
                        else:
                            head_symref = target
        return {"head_symref": head_symref, "refs": refs}

    def fetch_pack(
        self,
        repo_url: str,
        *,
        wants: Sequence[str],
        depth: int | None = None,
        deadline: float,
    ) -> FetchPackResult:
        """Run Protocol v2 ``command=fetch`` over ``safe_http`` and return pack + shallow info."""
        unique_wants = list(dict.fromkeys(wants))
        if not unique_wants:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "FIX_COMMIT_NOT_FOUND",
                "no commit OIDs supplied to fetch_pack",
            )
        for oid in unique_wants:
            if not _OID_RE.fullmatch(oid):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"invalid Git commit OID requested: {oid!r}",
                )
        base = _normalize_repo_base_url(repo_url)
        url = f"{base}/git-upload-pack"
        req_parts = [
            encode_pkt_line(b"command=fetch\n"),
            encode_pkt_line(b"agent=datacon/0.3\n"),
            b"0001",
            encode_pkt_line(b"ofs-delta\n"),
        ]
        if depth is not None and depth > 0:
            req_parts.append(encode_pkt_line(f"deepen {depth}\n".encode("ascii")))
        for oid in unique_wants:
            req_parts.append(encode_pkt_line(f"want {oid}\n".encode("ascii")))
        req_parts.append(encode_pkt_line(b"done\n"))
        req_parts.append(b"0000")

        remaining = self._remaining(deadline)
        try:
            resp = safe_http.guarded_request(
                url,
                method="POST",
                headers={
                    "Git-Protocol": "version=2",
                    "Content-Type": "application/x-git-upload-pack-request",
                    "Accept": "application/x-git-upload-pack-result",
                    "User-Agent": "datacon.intake/0.3",
                },
                body=b"".join(req_parts),
                allowlist=self._git_host_allowlist,
                resolver=self._resolver,
                socket_factory=self._socket_factory,
                max_bytes=self._max_repo_bytes,
                connect_timeout=min(self._connect_timeout, remaining),
                read_timeout=min(self._read_timeout, remaining),
                total_timeout=remaining,
                clock=self._clock,
                cancel_event=self._cancel_event,
            )
        except safe_http.SafeHttpError as error:
            raise _map_http_error(error, "git-upload-pack fetch") from error

        packets = decode_pkt_lines(resp.body)
        return extract_fetch_response(packets, max_bytes=self._max_repo_bytes)

    def fetch_packfile(
        self,
        repo_url: str,
        *,
        wants: Sequence[str],
        depth: int | None = None,
        deadline: float,
    ) -> bytes:
        """Backwards-compatible wrapper returning raw PACK bytes."""
        return self.fetch_pack(
            repo_url, wants=wants, depth=depth, deadline=deadline
        ).pack_bytes

    def _validate_commit_tree(
        self, bare_dir: Path, commit: str, *, deadline: float
    ) -> tuple[int, str | None, bytes | None]:
        """Validate tree entries (no symlinks/submodules/devices, bounded files & bytes)."""
        raw = _run_offline_git(
            ["ls-tree", "-r", "-z", "-l", commit, "--"],
            repo_dir=bare_dir,
            timeout=self._remaining(deadline),
            max_stdout_bytes=MAX_TREE_STDOUT_BYTES,
            cancel_event=self._cancel_event,
        )
        try:
            listing = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                "repository tree contains non-UTF-8 paths",
            ) from error

        file_count = 0
        total_bytes = 0
        license_candidate: tuple[int, str, str] | None = None
        for entry in listing.split("\x00"):
            if not entry:
                continue
            metadata, sep, raw_path = entry.partition("\t")
            fields = metadata.split()
            if not sep or len(fields) != 4:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "malformed ls-tree entry in repository",
                )
            mode, obj_type, oid, raw_size = fields
            try:
                safe_path = jsonutil.safe_relative_path(raw_path, "repository path")
            except ValueError as error:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"unsafe repository path rejected: {error}",
                ) from error
            if obj_type == "commit" or mode == "160000":
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"repository contains forbidden submodule entry: {safe_path}",
                )
            if mode == "120000":
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"repository contains forbidden symlink entry: {safe_path}",
                )
            if obj_type != "blob" or mode not in ("100644", "100755"):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"repository contains unsupported special entry {safe_path} (mode {mode})",
                )
            try:
                entry_size = int(raw_size)
            except ValueError as error:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "malformed blob size in repository tree",
                ) from error
            file_count += 1
            total_bytes += entry_size
            if file_count > self._max_export_files:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "REPO_SIZE_EXCEEDED",
                    f"repository exceeds {self._max_export_files} exported file limit",
                )
            if total_bytes > self._max_repo_bytes:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "REPO_SIZE_EXCEEDED",
                    f"repository tree exceeds {self._max_repo_bytes} byte cap",
                )
            if "/" not in safe_path:
                lower_name = safe_path.lower()
                if lower_name in _LICENSE_CANDIDATE_NAMES:
                    priority = _LICENSE_CANDIDATE_NAMES.index(lower_name)
                    if license_candidate is None or priority < license_candidate[0]:
                        license_candidate = (priority, safe_path, oid)

        license_name: str | None = None
        license_bytes: bytes | None = None
        if license_candidate is not None:
            _, license_name, lic_oid = license_candidate
            size_raw = _run_offline_git(
                ["cat-file", "-s", lic_oid],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=1024,
                cancel_event=self._cancel_event,
            )
            lic_size = int(size_raw.decode("ascii").strip())
            if lic_size <= MAX_LICENSE_FILE_BYTES:
                license_bytes = _run_offline_git(
                    ["cat-file", "blob", lic_oid],
                    repo_dir=bare_dir,
                    timeout=self._remaining(deadline),
                    max_stdout_bytes=MAX_LICENSE_FILE_BYTES,
                    cancel_event=self._cancel_event,
                )
        return file_count, license_name, license_bytes

    def _has_truncated_shallow_parent(
        self, bare_dir: Path, shallow_oids: Sequence[str], *, deadline: float
    ) -> bool:
        """Return True if any shallow boundary commit has a real parent missing from the repo."""
        for oid in shallow_oids:
            raw = _run_offline_git(
                ["cat-file", "commit", oid],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=1024 * 1024,
                cancel_event=self._cancel_event,
            )
            header = raw.split(b"\n\n", 1)[0].decode("utf-8", "replace")
            for line in header.splitlines():
                if line.startswith("parent "):
                    parent_oid = line.split(" ", 1)[1].strip()
                    try:
                        _run_offline_git(
                            ["cat-file", "-e", f"{parent_oid}^{{commit}}"],
                            repo_dir=bare_dir,
                            timeout=self._remaining(deadline),
                            max_stdout_bytes=1024,
                            cancel_event=self._cancel_event,
                        )
                    except GitMaterializeError:
                        return True
        return False

    def _populate_bare_repo(
        self,
        bare_dir: Path,
        pack_result: FetchPackResult,
        *,
        pack_index: int,
        deadline: float,
    ) -> None:
        inspect_packfile_bounded(
            pack_result.pack_bytes,
            max_unpacked_bytes=self._max_repo_bytes,
            deadline=deadline,
            clock=self._clock,
            cancel_event=self._cancel_event,
        )
        pack_dir = bare_dir / "objects" / "pack"
        pack_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Remove any superseded standalone packfile before writing the next
        # deepening pack so disk usage stays strictly <= MAX_REPO_BYTES and
        # git fsck verifies only the active pack.
        for stale in pack_dir.glob("pack-intake-*"):
            try:
                stale.unlink()
            except OSError:
                pass
        pack_file = pack_dir / f"pack-intake-{pack_index}.pack"
        fileio.write_regular_file(pack_file, pack_result.pack_bytes, mode=0o600)
        _run_offline_git(
            ["index-pack", "--strict", str(pack_file)],
            repo_dir=bare_dir,
            timeout=self._remaining(deadline),
            max_stdout_bytes=MAX_GIT_CONTROL_STDOUT_BYTES,
            cancel_event=self._cancel_event,
        )
        shallow_file = bare_dir / "shallow"
        if pack_result.shallow_oids:
            fileio.write_regular_file(
                shallow_file,
                ("\n".join(sorted(pack_result.shallow_oids)) + "\n").encode("ascii"),
                mode=0o600,
            )
        elif shallow_file.exists():
            shallow_file.unlink()
        _run_offline_git(
            ["fsck", "--strict", "--full"],
            repo_dir=bare_dir,
            timeout=self._remaining(deadline),
            max_stdout_bytes=MAX_GIT_CONTROL_STDOUT_BYTES,
            cancel_event=self._cancel_event,
        )

    def materialize_commit_pair(
        self,
        repo_url: str,
        *,
        fixed_commit: str,
        vulnerable_commit: str | None = None,
        destination_bundle: Path,
        bundle_root: Path | None = None,
    ) -> MaterializedRepo:
        """Fetch commit pair over Smart HTTP v2, verify offline, and write read-only bundle."""
        started = self._clock()
        deadline = started + self._total_timeout
        try:
            safe_http.validate_https_host(repo_url, allowlist=self._git_host_allowlist)
        except safe_http.SafeHttpError as error:
            raise _map_http_error(error, "git repo URL validation") from error

        if not _OID_RE.fullmatch(fixed_commit):
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "FIX_COMMIT_NOT_FOUND",
                f"fixed_commit must be a 40-hex Git OID: {fixed_commit!r}",
            )
        if vulnerable_commit is not None and not _OID_RE.fullmatch(vulnerable_commit):
            raise GitMaterializeError(
                "INTAKE_FAILED",
                "GIT_FETCH_FAILED",
                f"vulnerable_commit must be a 40-hex Git OID: {vulnerable_commit!r}",
            )

        capabilities, effective_repo_url = self.discover_v2(
            repo_url, deadline=deadline
        )
        default_branch: str | None = None
        if "ls-refs" in capabilities:
            ls_info = self.ls_refs(
                effective_repo_url, ref_prefixes=("HEAD",), deadline=deadline
            )
            default_branch = ls_info.get("head_symref")

        wants = [fixed_commit]
        if vulnerable_commit is not None and vulnerable_commit != fixed_commit:
            wants.append(vulnerable_commit)

        fetch_caps = set(capabilities.get("fetch", "").split())
        supports_shallow = "shallow" in fetch_caps
        depth_schedule: tuple[int | None, ...]
        if supports_shallow:
            depth_schedule = (
                _DEEPEN_SEQUENCE_SINGLE
                if vulnerable_commit is None
                else _DEEPEN_SEQUENCE_PAIR
            )
        else:
            depth_schedule = (None,)

        with tempfile.TemporaryDirectory(prefix="datacon-git-intake-") as tmp_root:
            bare_dir = Path(tmp_root) / "bare.git"
            bare_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            _run_offline_git(
                ["init", "--quiet", "--bare", "-b", "main"],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=1024 * 1024,
                cancel_event=self._cancel_event,
            )

            resolved_fixed = ""
            resolved_vuln = ""
            common_ancestor = ""

            for attempt_idx, depth in enumerate(depth_schedule):
                pack_result = self.fetch_pack(
                    effective_repo_url, wants=wants, depth=depth, deadline=deadline
                )
                self._populate_bare_repo(
                    bare_dir, pack_result, pack_index=attempt_idx, deadline=deadline
                )
                # Ensure bundle will be self-contained (no truncated shallow parent)
                if (
                    depth is not None
                    and pack_result.shallow_oids
                    and self._has_truncated_shallow_parent(
                        bare_dir, pack_result.shallow_oids, deadline=deadline
                    )
                ):
                    continue

                try:
                    resolved_fixed = (
                        _run_offline_git(
                            ["rev-parse", "--verify", f"{fixed_commit}^{{commit}}"],
                            repo_dir=bare_dir,
                            timeout=self._remaining(deadline),
                            max_stdout_bytes=1024,
                            cancel_event=self._cancel_event,
                        )
                        .decode("ascii")
                        .strip()
                    )
                    if vulnerable_commit is not None:
                        resolved_vuln = (
                            _run_offline_git(
                                [
                                    "rev-parse",
                                    "--verify",
                                    f"{vulnerable_commit}^{{commit}}",
                                ],
                                repo_dir=bare_dir,
                                timeout=self._remaining(deadline),
                                max_stdout_bytes=1024,
                                cancel_event=self._cancel_event,
                            )
                            .decode("ascii")
                            .strip()
                        )
                    else:
                        # Merge commits take the first parent (fixed_commit^1) per §2
                        resolved_vuln = (
                            _run_offline_git(
                                [
                                    "rev-parse",
                                    "--verify",
                                    f"{resolved_fixed}^1^{{commit}}",
                                ],
                                repo_dir=bare_dir,
                                timeout=self._remaining(deadline),
                                max_stdout_bytes=1024,
                                cancel_event=self._cancel_event,
                            )
                            .decode("ascii")
                            .strip()
                        )
                    common_ancestor = (
                        _run_offline_git(
                            ["merge-base", resolved_vuln, resolved_fixed],
                            repo_dir=bare_dir,
                            timeout=self._remaining(deadline),
                            max_stdout_bytes=1024,
                            cancel_event=self._cancel_event,
                        )
                        .decode("ascii")
                        .strip()
                    )
                except GitMaterializeError:
                    if depth is not None:
                        continue
                    raise
                if _OID_RE.fullmatch(common_ancestor):
                    break

            if not _OID_RE.fullmatch(resolved_fixed) or not _OID_RE.fullmatch(resolved_vuln):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "unable to resolve vulnerable and fixed commits in fetched packfile",
                )
            if resolved_vuln == resolved_fixed:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "vulnerable_commit and fixed_commit resolved to the same commit",
                )
            if not _OID_RE.fullmatch(common_ancestor):
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "vulnerable_commit and fixed_commit have no common ancestor",
                )

            vuln_files, _, _ = self._validate_commit_tree(
                bare_dir, resolved_vuln, deadline=deadline
            )
            fixed_files, lic_name, lic_bytes = self._validate_commit_tree(
                bare_dir, resolved_fixed, deadline=deadline
            )
            patch_bytes = _run_offline_git(
                [
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--no-renames",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    resolved_vuln,
                    resolved_fixed,
                    "--",
                ],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=MAX_DIFF_BYTES,
                cancel_event=self._cancel_event,
            )
            if not patch_bytes:
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "commit pair produces an empty patch diff",
                )
            patch_digest = jsonutil.digest_bytes(patch_bytes)

            _run_offline_git(
                ["update-ref", "refs/heads/vulnerable", resolved_vuln],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=1024,
                cancel_event=self._cancel_event,
            )
            _run_offline_git(
                ["update-ref", "refs/heads/fixed", resolved_fixed],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=1024,
                cancel_event=self._cancel_event,
            )

            tmp_bundle = Path(tmp_root) / "source-repo.bundle"
            _run_offline_git(
                [
                    "bundle",
                    "create",
                    str(tmp_bundle),
                    "refs/heads/vulnerable",
                    "refs/heads/fixed",
                ],
                repo_dir=bare_dir,
                timeout=self._remaining(deadline),
                max_stdout_bytes=MAX_GIT_CONTROL_STDOUT_BYTES,
                cancel_event=self._cancel_event,
            )
            try:
                bundle_bytes = fileio.read_regular_file_bounded(
                    tmp_bundle, max_bytes=self._max_repo_bytes
                )
            except fileio.UnsafeFileError as error:
                if error.kind == "TOO_LARGE":
                    raise GitMaterializeError(
                        "INTAKE_FAILED",
                        "REPO_SIZE_EXCEEDED",
                        f"source-repo.bundle exceeds {self._max_repo_bytes} byte cap",
                    ) from error
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    f"failed to read generated bundle safely: {error}",
                ) from error

            if self._cancel_event is not None and self._cancel_event.is_set():
                raise GitMaterializeError(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "Git materialization cancelled before writing bundle",
                )
            _write_bundle_symlink_safe(
                destination_bundle, bundle_bytes, bundle_root=bundle_root
            )
            bundle_digest = jsonutil.digest_bytes(bundle_bytes)

        return MaterializedRepo(
            repo_url=repo_url,
            vulnerable_commit=resolved_vuln,
            fixed_commit=resolved_fixed,
            common_ancestor=common_ancestor,
            bundle_path=destination_bundle,
            bundle_digest=bundle_digest,
            bundle_bytes=len(bundle_bytes),
            patch_digest=patch_digest,
            default_branch=default_branch,
            license_file_name=lic_name,
            license_file_bytes=lic_bytes,
            file_count=max(vuln_files, fixed_files),
        )
