"""Registered cases for offline planning.

A deployment points ``DATACON_CASE_ROOT`` at a directory containing
``registry.json`` and the materials it references. The default synthetic case
is shipped as package data, so an installed wheel works without a source
checkout. ``tests/fixtures/cases`` mirrors that directory for the test baseline.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import math
import os
from pathlib import Path, PurePosixPath
import stat
from typing import Any

from datacon import jsonutil

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASE_ROOT = Path(__file__).resolve().parent / "data" / "cases"

_CASE_FIELDS = frozenset(
    {"cve_id", "benchmark_id", "repository", "advisory"}
)
_REPOSITORY_FIELDS = frozenset(
    {"origin", "bundle", "bundle_digest", "source_path", "refs", "commits", "patch"}
)
_SIGNATURE_FIELDS = frozenset({"error", "function", "source"})
_ASAN_OPERATIONS = frozenset({"READ", "WRITE"})
MAX_ACCESS_SIZE = 2**31 - 1
MAX_SIGNATURE_TEXT = 512
MAX_CASE_JSON_BYTES = 1024 * 1024
MAX_MATERIAL_BYTES = 64 * 1024 * 1024
# Containers deeper than this are treated as a broken case configuration. The
# validator walks iteratively, so the cap is about rejecting absurd manifests
# before they reach json.dumps/digest_json (which can recurse), not about the
# validator's own stack.
MAX_MANIFEST_NESTING = 128

#: The registry field each v2 mode's first plan takes its BuildSpec from
#: verbatim (delta §5 改9 增补): the guided campaign builds parser + fuzzer,
#: the fixed round 1 the replay parser only.
V2_BUILD_SPEC_FIELDS = {"guided": "build_spec", "fixed": "fixed_build_spec"}

class CaseConfigurationError(ValueError):
    """The local case registry or one of its materials is unusable."""

    def __init__(
        self, reason_code: str, message: str, *, sub_reason: str | None = None
    ):
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message
        # §10 fine-grained cause for the audit detail; never a new top-level
        # reason code.
        self.sub_reason = sub_reason


class TransientCaseError(CaseConfigurationError):
    """A recoverable I/O error while reading pinned case material.

    Missing files and digest mismatches stay ``CaseConfigurationError``; only
    failures that may succeed on a second attempt use this subclass.
    """


@dataclass(frozen=True)
class CaseDefinition:
    case_id: str
    cve_id: str
    benchmark_id: str
    entry: dict[str, Any]
    manifest: dict[str, Any]
    manifest_case: dict[str, Any]
    material_root: Path
    repository: dict[str, Any]
    advisory: dict[str, Any]

    def material(self, relative: str) -> Path:
        return self._resolve(relative)

    def _resolve(self, relative: str) -> Path:
        try:
            return jsonutil.resolve_inside(self.material_root, relative)
        except ValueError as error:
            raise CaseConfigurationError("MATERIAL_MISSING", str(error)) from error

    def read_material(self, relative: str, expected_digest: str | None) -> tuple[bytes, str]:
        """Read a material after checking containment, presence and digest."""
        path = self._resolve(relative)
        if not path.is_file():
            raise CaseConfigurationError(
                "MATERIAL_MISSING", f"material {relative} is missing"
            )
        try:
            size = path.stat().st_size
        except OSError as error:
            raise CaseConfigurationError(
                "MATERIAL_MISSING", f"material {relative} is not readable"
            ) from error
        if size > MAX_MATERIAL_BYTES:
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"material {relative} exceeds the {MAX_MATERIAL_BYTES} byte cap",
            )
        try:
            data = path.read_bytes()
        except (FileNotFoundError, PermissionError) as error:
            raise CaseConfigurationError(
                "MATERIAL_MISSING", f"material {relative} is not readable"
            ) from error
        except OSError as error:
            raise TransientCaseError(
                "MATERIAL_IO_ERROR", f"material {relative} cannot be read: {error}"
            ) from error
        digest = jsonutil.digest_bytes(data)
        if expected_digest is not None and digest != expected_digest:
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"material {relative} digest does not match the case registry",
            )
        return data, digest

    def read_snapshot(self, relative: str, expected_digest: str | None) -> bytes:
        """Read the fixed advisory snapshot with the §10 fixed-snapshot classes.

        Unlike ``read_material`` (shared by every other material), each
        deterministic fault carries its §10 ``sub_reason``; see
        ``_read_snapshot_bytes``.
        """
        return _read_snapshot_bytes(
            self.material_root,
            self.case_id,
            relative,
            expected_digest=expected_digest,
        )


def _validate_json_string(value: str, label: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(
            f"{label} contains a string that is not valid UTF-8: {error.reason}"
        ) from error


def _validate_json_value(value: Any, label: str) -> None:
    """Validate a manifest value as strict canonical-JSON material.

    ``json.loads`` accepts numbers such as ``1e999`` (which overflow to
    infinity) and escaped lone surrogates. ``json.dumps(..., allow_nan=False,
    ensure_ascii=False)`` later rejects both while digesting the case config,
    which used to surface as a terminal analysis failure. Reject them here,
    iteratively, together with pathological nesting, so they are classified as
    a repairable case configuration error before any digest is computed.
    """
    stack: list[tuple[Any, str, int]] = [(value, label, 1)]
    while stack:
        current, current_label, depth = stack.pop()
        if isinstance(current, dict):
            if depth > MAX_MANIFEST_NESTING:
                raise ValueError(
                    f"{current_label} exceeds the maximum nesting depth of "
                    f"{MAX_MANIFEST_NESTING}"
                )
            for key, item in current.items():
                if not isinstance(key, str):
                    raise ValueError(f"{current_label} has a non-string key")
                _validate_json_string(key, f"{current_label} key")
                stack.append((item, f"{current_label}.{key}", depth + 1))
            continue
        if isinstance(current, list):
            if depth > MAX_MANIFEST_NESTING:
                raise ValueError(
                    f"{current_label} exceeds the maximum nesting depth of "
                    f"{MAX_MANIFEST_NESTING}"
                )
            for index, item in enumerate(current):
                stack.append((item, f"{current_label}[{index}]", depth + 1))
            continue
        if isinstance(current, str):
            _validate_json_string(current, current_label)
            continue
        if isinstance(current, float):
            if not math.isfinite(current):
                raise ValueError(f"{current_label} must be a finite number")
            continue
        if current is None or isinstance(current, (bool, int)):
            continue
        raise ValueError(f"{current_label} is not a JSON value")


def _validate_manifest_for_case(
    manifest: dict[str, Any],
    manifest_case: dict[str, Any],
    benchmark_id: str,
) -> None:
    """Validate the manifest fields a plan is built from.

    A broken manifest is a repairable case configuration problem, not an
    analysis crash. Every structural error is classified as
    ``MATERIAL_MISSING`` with the offending field in the message before any
    field is indexed directly by the analyzer.
    """
    label = f"case manifest cases.{benchmark_id}"
    try:
        # The whole manifest is validated, not just the fields indexed below:
        # toolchain, manifest_case (including unknown extra fields), the ASan
        # signature and every other value are hashed into the case config.
        _validate_json_value(
            manifest, f"case manifest for benchmark {benchmark_id}"
        )
        versions = jsonutil.require_object(
            manifest.get("versions"),
            required={"vulnerable", "fixed"},
            label="case manifest versions",
        )
        for role in ("vulnerable", "fixed"):
            jsonutil.safe_relative_path(
                versions[role], f"case manifest versions.{role}"
            )
        for field in ("harness", "build_recipe", "dependencies"):
            jsonutil.safe_relative_path(
                manifest.get(field), f"case manifest {field}"
            )
        signature = jsonutil.require_object(
            manifest.get("asan_signature"),
            required=set(_SIGNATURE_FIELDS),
            optional={"operation", "access_size"},
            label="case manifest asan_signature",
        )
        for field in sorted(_SIGNATURE_FIELDS):
            text = jsonutil.require_text(
                signature[field], f"case manifest asan_signature.{field}"
            )
            if len(text) > MAX_SIGNATURE_TEXT:
                raise ValueError(
                    f"case manifest asan_signature.{field} must be at most "
                    f"{MAX_SIGNATURE_TEXT} characters"
                )
        if "operation" in signature:
            operation = signature["operation"]
            if type(operation) is not str or operation not in _ASAN_OPERATIONS:
                raise ValueError(
                    "case manifest asan_signature.operation must be READ or WRITE"
                )
        if "access_size" in signature:
            jsonutil.require_int(
                signature["access_size"],
                "case manifest asan_signature.access_size",
                minimum=1,
                maximum=MAX_ACCESS_SIZE,
            )
        image = jsonutil.require_text(
            manifest.get("image"), "case manifest image"
        )
        tag, separator, image_digest = image.partition("@")
        if not separator or not tag or not image_digest.startswith("sha256:"):
            raise ValueError(
                "case manifest image must be pinned by an @sha256 digest"
            )
        jsonutil.require_digest(image_digest, "case manifest image digest")
        jsonutil.require_text(
            manifest.get("platform"), "case manifest platform"
        )
        jsonutil.require_text(
            manifest.get("asan_options"), "case manifest asan_options"
        )
        toolchain = manifest.get("toolchain")
        if not isinstance(toolchain, dict) or not toolchain:
            raise ValueError(
                "case manifest toolchain must be a non-empty object"
            )
        materials = manifest.get("materials")
        if not isinstance(materials, dict) or not materials:
            raise ValueError(
                "case manifest materials must be a non-empty object"
            )
        for relative, digest in materials.items():
            jsonutil.safe_relative_path(
                relative, f"case manifest materials path {relative}"
            )
            jsonutil.require_digest(
                digest, f"case manifest materials[{relative}]"
            )
        inputs = jsonutil.require_object(
            manifest_case.get("inputs"),
            required={"candidate", "normal"},
            label=f"{label}.inputs",
        )
        for role in ("candidate", "normal"):
            jsonutil.safe_relative_path(
                inputs[role], f"{label}.inputs.{role}"
            )
        expected_exit = jsonutil.require_object(
            manifest_case.get("expected_exit"),
            required={"normal", "candidate_clean"},
            optional={"candidate_asan"},
            label=f"{label}.expected_exit",
        )
        for key, value in expected_exit.items():
            if type(value) is not int or not 0 <= value <= 255:
                raise ValueError(
                    f"{label}.expected_exit.{key} must be an exit code"
                )
    except ValueError as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            f"case manifest for benchmark {benchmark_id} is invalid: {error}",
        ) from error


@dataclass(frozen=True)
class CaseRegistry:
    root: Path
    document: dict[str, Any]
    manifest: dict[str, Any]
    material_root: Path

    def case(self, case_id: str) -> CaseDefinition:
        entry = self.document["cases"].get(case_id)
        if entry is None:
            raise CaseConfigurationError(
                "INVALID_REQUEST", "case_id is not registered"
            )
        benchmark_id = entry["benchmark_id"]
        manifest_cases = self.manifest.get("cases")
        if not isinstance(manifest_cases, dict):
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                "case manifest cases must be an object",
            )
        manifest_case = manifest_cases.get(benchmark_id)
        if manifest_case is None:
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"benchmark {benchmark_id} is missing from the case manifest",
            )
        if not isinstance(manifest_case, dict):
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"manifest case {benchmark_id} must be an object",
            )
        if manifest_case.get("case_id") != case_id:
            raise CaseConfigurationError(
                "SOURCE_CONFLICT",
                f"manifest case {benchmark_id} is registered for a different case",
            )
        _validate_manifest_for_case(self.manifest, manifest_case, benchmark_id)
        # P2 #73 R5-B1: only the structure of an optional build_spec is checked
        # here; its freeze rules are v2-only (``case_for_v2``), so v1 never
        # sees them.
        for field in V2_BUILD_SPEC_FIELDS.values():
            if field in entry and not isinstance(entry[field], dict):
                raise CaseConfigurationError(
                    "MATERIAL_MISSING", f"case {case_id} {field} must be an object"
                )
        return CaseDefinition(
            case_id=case_id,
            cve_id=entry["cve_id"],
            benchmark_id=benchmark_id,
            entry=entry,
            manifest=self.manifest,
            manifest_case=manifest_case,
            material_root=self.material_root,
            repository=entry["repository"],
            advisory=entry["advisory"],
        )

    def case_for_v2(
        self, case_id: str, *, build_spec_field: str = "build_spec"
    ) -> CaseDefinition:
        """``case`` plus the checks only a v2 first plan needs (T12 改9 增补).

        ``build_spec_field`` names the BuildSpec the caller will freeze:
        ``build_spec`` for the guided campaign (parser + fuzzer) and
        ``fixed_build_spec`` for the fixed round 1 (parser only, delta §5 改9
        增补; its ``outputs`` must not name a ``fuzzer``). Only that one is
        checked, so a registration error in the other mode's BuildSpec never
        blocks this one.

        Run by the v2 paths alone (``workflow._campaign_draft``,
        ``workflow._fixed_round_draft`` and the ``freeze_plan`` re-check), so one case's registration error never
        affects other cases or v1 (delta §5, P2 #73 R5-B1). A registered
        BuildSpec must pass the freeze rules; a failure keeps the rules' own
        reason code (``BUILD_PROVENANCE_MISSING``), never ``MATERIAL_MISSING``.
        """
        if build_spec_field not in V2_BUILD_SPEC_FIELDS.values():
            raise ValueError(f"unknown BuildSpec field {build_spec_field!r}")
        definition = self.case(case_id)
        if build_spec_field in definition.entry:
            from datacon import build_provenance

            decision = build_provenance.validate_build_spec_for_freeze(
                definition.entry[build_spec_field]
            )
            if not decision.ok:
                raise CaseConfigurationError(
                    decision.reason_code or build_provenance.BUILD_PROVENANCE_MISSING,
                    f"case {case_id} {build_spec_field} is invalid: "
                    f"{decision.error_detail}",
                )
            if build_spec_field == "fixed_build_spec":
                # Delta §5 (改9 增补): the fixed BuildSpec lists the replay
                # product alone; the guided build_spec is not checked here.
                outputs_error = build_provenance.replay_only_outputs_error(
                    definition.entry[build_spec_field]
                )
                if outputs_error is not None:
                    raise CaseConfigurationError(
                        build_provenance.BUILD_PROVENANCE_MISSING,
                        f"case {case_id} {build_spec_field} is invalid: "
                        f"{outputs_error}",
                    )
        # P2 #73 R5-B2: v2 only, digest first (DIGEST_MISMATCH), then object
        # (SNAPSHOT_UNREADABLE), then source (SOURCE_CONFLICT).
        _require_snapshot_source(
            self.material_root,
            case_id,
            definition.advisory["path"],
            definition.advisory["source_url"],
            expected_digest=definition.advisory["digest"],
        )
        return definition

    def exploration_ceilings(self, case_id: str) -> dict[str, Any]:
        """Return the registered exploration ceiling block for ``case_id``.

        A registry may declare a top-level ``exploration_ceilings`` object. The
        only irreducible ceiling is the case's approved ASan signature: a
        proposed envelope can never admit a signature the case did not
        approve. Other fields (mutation families, ``mutation_limits``, round
        and budget ceilings) tighten the request only when the registry
        declares them.
        """
        definition = self.case(case_id)
        declared = self.document.get("exploration_ceilings")
        block: Any = None
        if declared is not None and not isinstance(declared, dict):
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                "case registry exploration_ceilings must be an object",
            )
        if isinstance(declared, dict):
            block = declared.get(case_id)
        if block is None:
            return {
                "accepted_signature_set": [
                    dict(definition.manifest["asan_signature"])
                ]
            }
        if not isinstance(block, dict):
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"case registry exploration_ceilings[{case_id}] must be an object",
            )
        ceilings = dict(block)
        ceilings.setdefault(
            "accepted_signature_set",
            [dict(definition.manifest["asan_signature"])],
        )
        families = ceilings.get("allowed_mutation_families")
        if families is not None and (
            not isinstance(families, list)
            or any(not isinstance(item, str) for item in families)
        ):
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                "case registry allowed_mutation_families must be a string array",
            )
        limits = ceilings.get("mutation_limits")
        if limits is not None:
            ops = limits.get("allowed_ops") if isinstance(limits, dict) else None
            if (
                not isinstance(limits, dict)
                or not isinstance(ops, list)
                or any(not isinstance(item, str) for item in ops)
                or type(limits.get("max_input_bytes")) is not int
                or limits["max_input_bytes"] < 0
            ):
                raise CaseConfigurationError(
                    "MATERIAL_MISSING",
                    "case registry mutation_limits is invalid",
                )
        for field in ("max_rounds", "max_total_seconds", "max_fuzz_seconds"):
            amount = ceilings.get(field)
            if amount is not None and (type(amount) is not int or amount < 0):
                raise CaseConfigurationError(
                    "MATERIAL_MISSING",
                    f"case registry {field} must be a non-negative integer",
                )
        if ceilings.get("max_rounds") == 0:
            raise CaseConfigurationError(
                "MATERIAL_MISSING", "case registry max_rounds must be positive"
            )
        return ceilings

    def cves(self) -> dict[str, str]:
        return {
            case_id: entry["cve_id"]
            for case_id, entry in self.document["cases"].items()
        }


def case_root(path: str | os.PathLike[str] | None = None) -> Path:
    configured = path or os.getenv("DATACON_CASE_ROOT") or DEFAULT_CASE_ROOT
    try:
        root = Path(configured).expanduser()
        if not root.is_absolute():
            root = Path.cwd() / root
        return root.resolve()
    except (RuntimeError, OSError) as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            f"case root cannot be resolved: {error}",
        ) from error


def _load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} is not a readable file"
        )
    try:
        size = path.stat().st_size
    except OSError as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} is not readable"
        ) from error
    if size > MAX_CASE_JSON_BYTES:
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            f"{label} exceeds the {MAX_CASE_JSON_BYTES} byte cap",
        )
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeError as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} is not valid UTF-8: {error}"
        ) from error
    except (FileNotFoundError, PermissionError) as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} is not readable: {error}"
        ) from error
    except OSError as error:
        raise TransientCaseError(
            "MATERIAL_IO_ERROR", f"{label} cannot be read: {error}"
        ) from error
    try:
        document = jsonutil.loads_strict(text)
    except jsonutil.StrictJsonError as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} is not valid JSON: {error}"
        ) from error
    if not isinstance(document, dict):
        raise CaseConfigurationError(
            "MATERIAL_MISSING", f"{label} must be a JSON object"
        )
    return document


# Opening something that is not a regular file fails with one of these on
# Linux (ENXIO for a socket) or macOS (EOPNOTSUPP for a socket); ELOOP is
# O_NOFOLLOW meeting a symlink.
_NOT_A_REGULAR_FILE_ERRNOS = frozenset(
    code
    for code in (
        errno.ELOOP,
        errno.ENXIO,
        errno.ENODEV,
        errno.ENOTDIR,
        errno.EOPNOTSUPP,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
    )
)


def _has_symlink_component(root: Path, relative: str) -> bool:
    """Whether ``root/relative`` or one of its parents below ``root`` is a symlink."""
    try:
        text = jsonutil.safe_relative_path(relative, "material path")
    except ValueError:
        return False
    current = root
    for part in PurePosixPath(text).parts:
        if part == ".":
            continue
        current = current / part
        try:
            if current.is_symlink():
                return True
        except OSError:
            return False
    return False


def _open_snapshot(path: Path) -> int:
    """Open the fixed snapshot read-only without following or blocking."""
    return os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    )


def _read_snapshot_bytes(
    material_root: Path,
    case_id: str,
    relative: str,
    *,
    expected_digest: str | None = None,
) -> bytes:
    """Read the fixed advisory snapshot; faults follow delta §10 (P2 #73 R3-S2).

    Deterministic faults are ``MATERIAL_MISSING`` with ``sub_reason``:
    missing ``SNAPSHOT_MISSING``; no read permission (or not a file)
    ``SNAPSHOT_UNREADABLE``; empty ``EMPTY_CONTENT``; above the online wire
    cap (``intel_fetch.MAX_WIRE_BYTES``) ``SIZE_LIMIT_EXCEEDED``; digest not
    the registered one ``DIGEST_MISMATCH``. Only another, genuinely
    transient ``OSError`` (``EIO``, ``EAGAIN``) is a ``TransientCaseError``
    without a sub-reason. The snapshot is opened once (``O_NONBLOCK``,
    ``O_NOFOLLOW``), must be a regular file by ``fstat`` (else
    ``SNAPSHOT_UNREADABLE``), and is read through that descriptor with a
    bound, so a snapshot that grows after ``fstat`` is never read whole.
    """
    from datacon.tools import intel_fetch

    cap = intel_fetch.MAX_WIRE_BYTES

    def _missing(message: str, sub_reason: str) -> CaseConfigurationError:
        return CaseConfigurationError(
            "MATERIAL_MISSING",
            f"case {case_id} advisory snapshot {message}",
            sub_reason=sub_reason,
        )

    try:
        path = jsonutil.resolve_inside(material_root, relative)
    except ValueError as error:
        # P2 #73 R5-S1: a symlinked snapshot (or parent) is "not a regular
        # file" (§10 SNAPSHOT_UNREADABLE) wherever it points; resolve_inside
        # refuses it before O_NOFOLLOW could. Other path errors keep their
        # class without a sub-reason.
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            str(error),
            sub_reason=(
                "SNAPSHOT_UNREADABLE"
                if _has_symlink_component(material_root, relative)
                else None
            ),
        ) from error
    data: bytes | None = None
    try:
        descriptor = _open_snapshot(path)
        try:
            # P2 #73 R4-S1: the type is checked on the opened descriptor (no
            # stat/open race), and O_NONBLOCK means a FIFO cannot block the
            # reader, which may hold freeze_plan's family and child row locks.
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise _missing("is not a regular file", "SNAPSHOT_UNREADABLE")
            if info.st_size <= cap:
                chunks: list[bytes] = []
                remaining = cap + 1
                while remaining > 0:
                    chunk = os.read(descriptor, remaining)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                data = b"".join(chunks)
        finally:
            os.close(descriptor)
    except FileNotFoundError as error:
        raise _missing("is missing", "SNAPSHOT_MISSING") from error
    except (PermissionError, IsADirectoryError) as error:
        raise _missing("is not readable", "SNAPSHOT_UNREADABLE") from error
    except OSError as error:
        if error.errno in _NOT_A_REGULAR_FILE_ERRNOS:
            # A symlink (O_NOFOLLOW), socket, device or non-directory parent:
            # deterministic, so never a retryable I/O error.
            raise _missing("is not a regular file", "SNAPSHOT_UNREADABLE") from error
        raise TransientCaseError(
            "MATERIAL_IO_ERROR",
            f"case {case_id} advisory snapshot cannot be read: {error}",
        ) from error
    if data is None or len(data) > cap:
        raise _missing(f"exceeds the {cap} byte cap", "SIZE_LIMIT_EXCEEDED")
    if not data:
        raise _missing("is empty", "EMPTY_CONTENT")
    if expected_digest is not None and jsonutil.digest_bytes(data) != expected_digest:
        raise _missing("digest does not match the case registry", "DIGEST_MISMATCH")
    return data


def _require_snapshot_source(
    material_root: Path,
    case_id: str,
    relative: str,
    source_url: Any,
    *,
    expected_digest: str,
) -> None:
    """The registered ``source_url`` must be one of the snapshot's own sources.

    Delta §8 binds ``plan.intel.sources`` (read from the pinned advisory) to
    the archived snapshot's registered ``source_url``; a registry naming a
    source the snapshot does not list could never archive an analysed v2
    bundle, so a v2 use of the case refuses it as ``SOURCE_CONFLICT`` (T12
    改9 增补). The order is fixed (P2 #73 R5-B2): the bytes must first be the
    registered digest (else ``MATERIAL_MISSING``/``DIGEST_MISMATCH``, §10),
    then parse as a JSON object (else ``SNAPSHOT_UNREADABLE``); only then is
    the source compared. A null ``source_url`` is left to the T15 gate.
    """
    if source_url is None:
        return
    data = _read_snapshot_bytes(
        material_root, case_id, relative, expected_digest=expected_digest
    )
    try:
        document = jsonutil.loads_strict(data)
    except ValueError as error:
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            f"case {case_id} advisory snapshot is not valid JSON: {error}",
            sub_reason="SNAPSHOT_UNREADABLE",
        ) from error
    from datacon.tools.intel_fetch import strip_url_credentials

    def _normalized(url: Any) -> Any:
        try:
            return strip_url_credentials(url) if isinstance(url, str) else url
        except ValueError:
            return url

    if not isinstance(document, dict):
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            f"case {case_id} advisory snapshot must be a JSON object",
            sub_reason="SNAPSHOT_UNREADABLE",
        )
    sources = document.get("sources")
    urls = {
        _normalized(item.get("url"))
        for item in (sources if isinstance(sources, list) else [])
        if isinstance(item, dict)
    }
    if _normalized(source_url) not in urls:
        raise CaseConfigurationError(
            "SOURCE_CONFLICT",
            f"case {case_id} advisory source_url is not one of the advisory "
            "snapshot's sources",
        )


def load_registry(
    path: str | os.PathLike[str] | None = None,
    *,
    root: str | os.PathLike[str] | None = None,
) -> CaseRegistry:
    """Load and validate the local case registry.

    ``root`` overrides the directory that contains ``registry.json``; it is the
    only knob tests need to exercise broken or substituted material.
    """
    base = case_root(path if path is not None else root)
    # registry.json is the operator-provided anchor and may itself be a
    # symlink; only paths named by the registry are contained below ``base``.
    document = _load_json(base / "registry.json", "case registry")
    version = document.get("schema_version")
    if type(version) is not int or version != 1:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", "case registry schema_version must be 1"
        )
    try:
        material_root = jsonutil.resolve_inside(
            base,
            jsonutil.safe_relative_path(
                document.get("material_root", "."), "material_root", allow_dot=True
            ),
            allow_dot=True,
        )
        manifest_path = jsonutil.safe_relative_path(
            document.get("manifest", "manifest.json"), "manifest"
        )
        manifest_file = jsonutil.resolve_inside(base, manifest_path)
    except ValueError as error:
        raise CaseConfigurationError("MATERIAL_MISSING", str(error)) from error
    manifest = _load_json(manifest_file, "case manifest")
    manifest_version = manifest.get("schema_version")
    if type(manifest_version) is not int or manifest_version != 1:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", "case manifest schema_version must be 1"
        )
    manifest_cases = manifest.get("cases")
    if not isinstance(manifest_cases, dict) or not manifest_cases:
        raise CaseConfigurationError(
            "MATERIAL_MISSING",
            "case manifest cases must be a non-empty object",
        )
    cases = document.get("cases")
    if not isinstance(cases, dict) or not cases:
        raise CaseConfigurationError(
            "MATERIAL_MISSING", "case registry must declare at least one case"
        )

    for case_id, entry in cases.items():
        if not isinstance(case_id, str) or not case_id.strip():
            raise CaseConfigurationError("INVALID_REQUEST", "invalid case_id")
        try:
            jsonutil.require_object(
                entry,
                required=set(_CASE_FIELDS),
                optional=set(V2_BUILD_SPEC_FIELDS.values()),
                label=f"case {case_id}",
            )
            jsonutil.require_text(entry["cve_id"], f"{case_id}.cve_id")
            jsonutil.require_text(entry["benchmark_id"], f"{case_id}.benchmark_id")
            repository = jsonutil.require_object(
                entry["repository"],
                required=set(_REPOSITORY_FIELDS),
                label=f"{case_id}.repository",
            )
            jsonutil.require_text(repository["origin"], f"{case_id}.origin")
            jsonutil.safe_relative_path(
                repository["bundle"], f"{case_id}.bundle"
            )
            jsonutil.require_digest(
                repository["bundle_digest"], f"{case_id}.bundle_digest"
            )
            jsonutil.safe_relative_path(
                repository["source_path"], f"{case_id}.source_path"
            )
            refs = jsonutil.require_object(
                repository["refs"],
                required={"vulnerable", "fixed"},
                label=f"{case_id}.refs",
            )
            commits = jsonutil.require_object(
                repository["commits"],
                required={"vulnerable", "fixed"},
                label=f"{case_id}.commits",
            )
            for role in ("vulnerable", "fixed"):
                jsonutil.require_text(refs[role], f"{case_id}.refs.{role}")
                jsonutil.require_text(commits[role], f"{case_id}.commits.{role}")
            jsonutil.safe_relative_path(
                repository["patch"], f"{case_id}.patch"
            )
            # T15: the advisory entry must name the intel source it pins.
            # Presence only: value eligibility is judged at the gate by
            # intel_fetch.public_source_url / intel_fetch.license_rejection
            # (https URL, permitted uses), so an ineligible source is
            # rejected with a reason instead of failing registry load.
            # ``license`` may be null when the source declares no license.
            advisory = jsonutil.require_object(
                entry["advisory"],
                required={"path", "digest", "source_url", "license", "permitted_uses"},
                label=f"{case_id}.advisory",
            )
            jsonutil.safe_relative_path(advisory["path"], f"{case_id}.advisory.path")
            jsonutil.require_digest(
                advisory["digest"], f"{case_id}.advisory.digest"
            )
        except ValueError as error:
            raise CaseConfigurationError(
                "MATERIAL_MISSING", f"case {case_id} is invalid: {error}"
            ) from error

        if entry["benchmark_id"] not in manifest_cases:
            raise CaseConfigurationError(
                "MATERIAL_MISSING",
                f"case {case_id} references unknown benchmark {entry['benchmark_id']}",
            )

    return CaseRegistry(
        root=base,
        document=document,
        manifest=manifest,
        material_root=material_root,
    )


def registered_cves() -> dict[str, str]:
    return load_registry().cves()
