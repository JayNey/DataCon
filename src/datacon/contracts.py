"""Version 1 request, analysis and plan contracts for DataCon."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit
import uuid
from collections.abc import Mapping
from typing import Any

from datacon import cases as case_registry
from datacon import jsonutil
from datacon.tools.safe_http import (
    configured_git_host_allowlist,
    is_rejected_address,
)

SCHEMA_VERSION = 1
SCHEMA_VERSION_V2 = 2
SCHEMA_VERSION_V3 = 3
MAX_REQUEST_BYTES = 64 * 1024

DEFAULT_LIMITS: dict[str, int] = {
    "prepare_seconds": 600,
    "execute_seconds": 1200,
    "replay_seconds": 10,
    "cpu": 2,
    "memory_mib": 2048,
    "pids": 128,
    "scratch_mib": 512,
}

# v3 splits limits into min / default / max tables (§1.2) and enforces the
# zero-swap joint memory headroom constraint memory_mib - scratch_mib >= 512.
V3_LIMITS_MIN: dict[str, int] = {
    "prepare_seconds": 1,
    "execute_seconds": 1,
    "replay_seconds": 1,
    "cpu": 1,
    "memory_mib": 512,
    "pids": 1,
    "scratch_mib": 32,
    "max_build_diagnose_rounds": 0,
}
V3_LIMITS_DEFAULT: dict[str, int] = {
    "prepare_seconds": 600,
    "execute_seconds": 1200,
    "replay_seconds": 10,
    "cpu": 2,
    "memory_mib": 2048,
    "pids": 128,
    "scratch_mib": 1024,
    "max_build_diagnose_rounds": 2,
}
V3_LIMITS_MAX: dict[str, int] = {
    "prepare_seconds": 600,
    "execute_seconds": 1200,
    "replay_seconds": 10,
    "cpu": 2,
    "memory_mib": 4096,
    "pids": 128,
    "scratch_mib": 2048,
    "max_build_diagnose_rounds": 3,
}
V3_MIN_MEMORY_HEADROOM_MIB = 512

DEFAULT_GIT_HOST_ALLOWLIST = frozenset({"github.com", "gitlab.com"})
ECOSYSTEMS = frozenset({"c_cpp", "python"})
ADVISORY_SOURCES = frozenset({"nvd", "osv", "ghsa"})
DEFAULT_ADVISORY_SOURCES = ("nvd", "osv", "ghsa")
V1_V2_EVIDENCE_REF_PREFIXES = (
    "git:",
    "patch:",
    "source/",
    "source:",
    "material/",
    "intel/",
    "log/build:",
    "log/fuzz:",
)
_ORACLE_TRACE_REF = re.compile(
    r"^verify/oracle_trace#(vulnerable|fixed):(normal|candidate_1|candidate_2)$"
)
_INTAKE_MANIFEST_REF = re.compile(r"^intake/manifest#[a-z0-9_.-]+$")
_CWE_ID = re.compile(r"^CWE-[0-9]+$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HOSTNAME = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_TARGET_V3_MODES = frozenset({"cve_auto", "registered_case"})
_TARGET_V3_KEYS = frozenset(
    {
        "mode",
        "kind",
        "case_id",
        "ecosystem_hint",
        "repo_override",
        "advisory_sources",
        "commit_override",
        "goal",
    }
)
_ENVELOPE_V3_FIELDS = frozenset(
    {
        "schema_version",
        "mode",
        "ecosystem",
        "toolchain_profile",
        "allowed_mutation_families",
        "mutation_limits",
        "seed_corpus_digest",
        "fuzz_image_digest",
        "driver_digest",
        "oracle_spec_digest",
        "max_rounds",
        "max_total_seconds",
        "max_fuzz_seconds",
        "max_build_diagnose_rounds",
        "admission_predicate_version",
    }
)
_ENVELOPE_V3_MODES = frozenset({"fixed", "guided", "targeted_repro"})
_PLAN_V3_FIELDS = frozenset(
    {
        # Version & identity (7)
        "schema_version",
        "cve_id",
        "case_id",
        "case_config_digest",
        "family_id",
        "parent_job_id",
        "round_no",
        # Approval & envelope (3)
        "parent_approval_digest",
        "envelope_digest",
        "policy_version",
        # Ecosystem, intake & repo (7)
        "ecosystem",
        "toolchain_profile",
        "intake_digest",
        "repository",
        "revisions",
        "dependencies_digest",
        "dependency_lock_digest",
        # Toolchain, build & driver (11)
        "image_digest",
        "platform",
        "toolchain",
        "asan_options",
        "build_spec",
        "build_recipe_digest",
        "compile_flags",
        "build_ref",
        "driver_spec",
        "driver_digest",
        "build_provenance_rules_version",
        # Oracle, inputs & limits (10)
        "oracle_spec",
        "oracle_spec_digest",
        "inputs",
        "expected_exit",
        "limits",
        "isolation",
        "intel",
        "analysis",
        "analysis_digest",
        "experiment_digest",
    }
)
_DRIVER_KINDS = frozenset(
    {"c_libfuzzer", "c_standalone", "python_pytest", "python_script"}
)
_DRIVER_EXECUTION_MODES = frozenset({"fuzz_campaign", "targeted_repro"})
_DRIVER_ORIGINS = frozenset(
    {
        "registered",
        "fix_commit_test_diff",
        "in_repo_test",
        "oss_fuzz_target",
        "llm_drafted",
    }
)
_DRIVER_SEED_ROLES = frozenset({"normal", "candidate", "corpus"})
_ORACLE_KINDS = frozenset(
    {"sanitizer_crash", "exception_differential", "security_canary"}
)
_RESERVED_ORACLE_KINDS = frozenset(
    {"http_differential", "oob_canary", "resource_exhaustion"}
)
_RESERVED_CANARY_KINDS = frozenset(
    {"file_write_sentinel", "command_exec_sentinel"}
)
_FORBIDDEN_ROOT_EXCEPTIONS = frozenset(
    {"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"}
)
_ANCHOR_KINDS = frozenset({"patch_modified", "static_call_neighbor"})
_PROVENANCE_KINDS = {"c_cpp": "compile_flags_face", "python": "wheelhouse_hash_lock"}

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
_GIT_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_BUILD_REF = re.compile(
    r"log/build:(vulnerable|fixed)#L([1-9][0-9]*)(?:-([1-9][0-9]*))?"
)
_FUZZ_REF = re.compile(r"log/fuzz:(0|[1-9][0-9]*)#L([1-9][0-9]*)")
_TARGET_KEYS = frozenset({"kind", "case_id", "goal"})
_PLAN_FIELDS = frozenset(
    {
        "case_id",
        "cve_id",
        "case_config_digest",
        "repository",
        "revisions",
        "dependencies_digest",
        "image_digest",
        "platform",
        "toolchain",
        "asan_options",
        "build_recipe_digest",
        "harness_digest",
        "inputs",
        "expected_exit",
        "asan_signature",
        "limits",
        "isolation",
        "intel",
        "analysis",
        "analysis_digest",
        "policy_version",
    }
)
# The eleven fields Plan v2 adds on top of the frozen v1 twenty-one. The v1
# set above stays untouched so v1 canonical bytes and digests do not move.
_PLAN_V2_EXTRA = frozenset(
    {
        "schema_version",
        "family_id",
        "parent_job_id",
        "round_no",
        "parent_approval_digest",
        "envelope_digest",
        "build_ref",
        "build_spec",
        "compile_flags",
        "experiment_digest",
        "build_provenance_rules_version",
    }
)
_EXPLORATION_FIELDS = frozenset(
    {
        "mode",
        "allowed_mutation_families",
        "max_rounds",
        "max_total_seconds",
        "max_fuzz_seconds",
    }
)
# Case-specific exploration ceilings arrive with the admission predicate work;
# this is only the conservative policy ceiling enforced at request parsing.
MAX_EXPLORATION_ROUNDS = 1000
_ANALYSIS_FIELDS = frozenset(
    {"diff_digest", "changed_paths", "symbols", "findings"}
)
_SYMBOL_FIELDS = frozenset(
    {"name", "path", "role", "revision", "start_line", "end_line"}
)
_FINDING_FIELDS = frozenset(
    {"kind", "statement", "confidence", "evidence_refs"}
)
_ROLES = frozenset({"definition", "call_site"})
_REVISIONS = frozenset({"vulnerable", "fixed", "harness"})
_FINDING_KINDS = frozenset({"fact", "hypothesis"})
_CONFIDENCE = frozenset({"low", "medium", "high"})
_SECCOMP_PROFILES = frozenset({"runtime/default", "docker/default"})
_ASAN_OPERATIONS = frozenset({"READ", "WRITE"})
MAX_ACCESS_SIZE = 2**31 - 1
_USER_ID = re.compile(r"(?:0|[1-9][0-9]{0,9})")
_MAX_USER_ID = 2**32 - 1

# Interface-contract-delta §2: the envelope body is closed. ``envelope_digest``
# is deliberately not part of the body; it is the canonical digest of these
# eleven fields and is computed with the digest itself excluded.
_ENVELOPE_FIELDS = frozenset(
    {
        "mode",
        "allowed_mutation_families",
        "mutation_limits",
        "seed_corpus_digest",
        "fuzz_image_digest",
        "harness_digest",
        "max_rounds",
        "max_total_seconds",
        "max_fuzz_seconds",
        "accepted_signature_set",
        "admission_predicate_version",
    }
)
_ENVELOPE_MUTATION_LIMIT_FIELDS = frozenset({"allowed_ops", "max_input_bytes"})
_ENVELOPE_SIGNATURE_FIELDS = frozenset({"error", "function", "source"})
_ENVELOPE_SIGNATURE_OPTIONAL = frozenset({"operation", "access_size"})
_ENVELOPE_MODES = frozenset({"fixed", "guided"})
_PG_INT32_MAX = 2**31 - 1
_ENVELOPE_MAX_ACCESS_SIZE = _PG_INT32_MAX


class InvalidRequest(ValueError):
    """The request does not conform to the version 1 input contract."""


class EnvelopeViolation(ValueError):
    """An ExperimentSpec leaves the approved exploration envelope.

    T12 keeps this separate from ``InvalidRequest`` so a deterministic
    planning violation is reported as ``ENVELOPE_VIOLATION`` before any build
    attempt, instead of being mistaken for a malformed request.
    """

    reason_code = "ENVELOPE_VIOLATION"


def _object(
    value: Any,
    *,
    required: set[str],
    optional: set[str] | frozenset[str] = frozenset(),
) -> Mapping:
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    actual = set(value)
    missing = required - actual
    unknown = actual - required - optional
    if missing:
        raise ValueError(f"missing required field(s): {', '.join(sorted(missing))}")
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    return value


def _text(value: Any, *, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value.strip():
        raise ValueError(f"{label} must not be empty")
    if "\x00" in value:
        raise ValueError(f"{label} must not contain NUL bytes")
    value.encode("utf-8")
    return value


def _limits(value: Any, *, require_all: bool) -> dict[str, int]:
    _object(
        value,
        required=set(DEFAULT_LIMITS) if require_all else set(),
        optional=set(DEFAULT_LIMITS),
    )
    limits = dict(DEFAULT_LIMITS)
    limits.update(value)
    for key, amount in limits.items():
        if type(amount) is not int or not 1 <= amount <= DEFAULT_LIMITS[key]:
            raise ValueError(
                f"{key} must be an integer between 1 and {DEFAULT_LIMITS[key]}"
            )
    if limits["replay_seconds"] > limits["execute_seconds"]:
        raise ValueError("replay_seconds must not exceed execute_seconds")
    return limits


def _limits_v3(value: Any, *, require_all: bool) -> dict[str, int]:
    _object(
        value,
        required=set(V3_LIMITS_DEFAULT) if require_all else set(),
        optional=set(V3_LIMITS_DEFAULT),
    )
    limits = dict(V3_LIMITS_DEFAULT)
    limits.update(value)
    for key, amount in limits.items():
        minimum = V3_LIMITS_MIN[key]
        maximum = V3_LIMITS_MAX[key]
        if type(amount) is not int or not minimum <= amount <= maximum:
            raise ValueError(
                f"{key} must be an integer between {minimum} and {maximum}"
            )
    if limits["replay_seconds"] > limits["execute_seconds"]:
        raise ValueError("replay_seconds must not exceed execute_seconds")
    if limits["memory_mib"] - limits["scratch_mib"] < V3_MIN_MEMORY_HEADROOM_MIB:
        raise ValueError(
            "memory_mib - scratch_mib must be at least "
            f"{V3_MIN_MEMORY_HEADROOM_MIB} MiB"
        )
    return limits


def _validate_https_git_url(
    value: Any,
    *,
    label: str,
    git_host_allowlist: frozenset[str] = DEFAULT_GIT_HOST_ALLOWLIST,
) -> str:
    text = _text(value, label=label)
    if _CONTROL_CHARS.search(text) or any(ch.isspace() for ch in text):
        raise ValueError(f"{label} must not contain whitespace or control characters")
    parsed = urlsplit(text)
    if parsed.scheme != "https":
        raise ValueError(f"{label} must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not contain credentials")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"{label} has an invalid port") from error
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{label} port is out of range")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"{label} must specify a hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_rejected_address(host) or host not in git_host_allowlist:
            raise ValueError(f"{label} host {host!r} is rejected")
    if not _HOSTNAME.fullmatch(host):
        raise ValueError(f"{label} hostname {host!r} is invalid")
    if host not in git_host_allowlist:
        raise ValueError(f"{label} host {host!r} is not in the Git host allowlist")
    return text


def validate_intake_manifest(
    value: Any,
    *,
    git_host_allowlist: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Validate an IntakeManifest (interface-contract-delta §2)."""
    effective_allowlist = (
        configured_git_host_allowlist()
        if git_host_allowlist is None
        else git_host_allowlist
    )
    doc = _object(
        value,
        required={
            "schema_version",
            "cve_id",
            "ecosystem",
            "cwe_ids",
            "artifact_source",
            "advisory_sources",
            "license_record",
            "materialized_at",
            "intake_rules_version",
        },
    )
    if type(doc["schema_version"]) is not int or doc["schema_version"] != SCHEMA_VERSION_V3:
        raise ValueError("intake_manifest.schema_version must be integer 3")
    cve_id = _text(doc["cve_id"], label="intake_manifest.cve_id")
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("intake_manifest.cve_id must match CVE-YYYY-NNNN")
    ecosystem = doc["ecosystem"]
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise ValueError(
            f"intake_manifest.ecosystem must be one of {sorted(ECOSYSTEMS)}"
        )
    cwe_ids = doc["cwe_ids"]
    if not isinstance(cwe_ids, list):
        raise ValueError("intake_manifest.cwe_ids must be a list")
    normalized_cwes: list[str] = []
    for index, item in enumerate(cwe_ids):
        cwe = _text(item, label=f"intake_manifest.cwe_ids[{index}]")
        if not _CWE_ID.fullmatch(cwe):
            raise ValueError(f"intake_manifest.cwe_ids[{index}] must match CWE-<digits>")
        normalized_cwes.append(cwe)

    raw_source = doc["artifact_source"]
    if not isinstance(raw_source, dict):
        raise ValueError("intake_manifest.artifact_source must be a JSON object")
    source_kind = raw_source.get("kind")
    if source_kind != "git_commit_pair":
        raise ValueError(
            f"unsupported or reserved artifact_source.kind: {source_kind!r}"
        )
    source = _object(
        raw_source,
        required={
            "kind",
            "repo_url",
            "bundle_digest",
            "vulnerable_commit",
            "fixed_commit",
            "patch_digest",
        },
    )
    repo_url = _validate_https_git_url(
        source["repo_url"],
        label="artifact_source.repo_url",
        git_host_allowlist=effective_allowlist,
    )
    vuln_commit = _git_oid(
        source["vulnerable_commit"], label="artifact_source.vulnerable_commit"
    )
    fixed_commit = _git_oid(
        source["fixed_commit"], label="artifact_source.fixed_commit"
    )
    if len(vuln_commit) != len(fixed_commit) or vuln_commit == fixed_commit:
        raise ValueError(
            "artifact_source commits must be distinct Git OIDs of matching length"
        )
    normalized_source = {
        "kind": "git_commit_pair",
        "repo_url": repo_url,
        "bundle_digest": _digest(
            source["bundle_digest"], label="artifact_source.bundle_digest"
        ),
        "vulnerable_commit": vuln_commit,
        "fixed_commit": fixed_commit,
        "patch_digest": _digest(
            source["patch_digest"], label="artifact_source.patch_digest"
        ),
    }

    advisory_sources = doc["advisory_sources"]
    if not isinstance(advisory_sources, list) or not advisory_sources:
        raise ValueError("intake_manifest.advisory_sources must be a non-empty list")
    normalized_advisories: list[dict[str, Any]] = []
    for index, item in enumerate(advisory_sources):
        adv = _object(
            item,
            required={
                "provider",
                "url",
                "fetched_at",
                "snapshot_digest",
                "redirect_chain_digest",
            },
        )
        provider = _text(adv["provider"], label=f"advisory_sources[{index}].provider")
        if provider not in ADVISORY_SOURCES:
            raise ValueError(
                f"advisory_sources[{index}].provider must be one of {sorted(ADVISORY_SOURCES)}"
            )
        url = _text(adv["url"], label=f"advisory_sources[{index}].url")
        if not url.startswith("https://") or any(ch.isspace() for ch in url):
            raise ValueError(f"advisory_sources[{index}].url must be an https URL")
        normalized_advisories.append(
            {
                "provider": provider,
                "url": url,
                "fetched_at": jsonutil.require_rfc3339(
                    adv["fetched_at"], f"advisory_sources[{index}].fetched_at"
                ),
                "snapshot_digest": _digest(
                    adv["snapshot_digest"],
                    label=f"advisory_sources[{index}].snapshot_digest",
                ),
                "redirect_chain_digest": _digest(
                    adv["redirect_chain_digest"],
                    label=f"advisory_sources[{index}].redirect_chain_digest",
                ),
            }
        )

    lic = _object(
        doc["license_record"],
        required={"spdx_id", "permitted_uses", "source_url", "detection_source"},
    )
    spdx_id = _text(lic["spdx_id"], label="license_record.spdx_id")
    permitted_uses = lic["permitted_uses"]
    if not isinstance(permitted_uses, list) or not permitted_uses:
        raise ValueError("license_record.permitted_uses must be a non-empty list")
    norm_uses = [
        _text(use, label=f"license_record.permitted_uses[{idx}]")
        for idx, use in enumerate(permitted_uses)
    ]
    lic_url = _text(lic["source_url"], label="license_record.source_url")
    if not lic_url.startswith("https://") or any(ch.isspace() for ch in lic_url):
        raise ValueError("license_record.source_url must be an https URL")
    detection_source = lic["detection_source"]
    if detection_source not in ("host_api", "repo_license_file"):
        raise ValueError(
            "license_record.detection_source must be host_api or repo_license_file"
        )
    materialized_at = _text(
        doc["materialized_at"], label="intake_manifest.materialized_at"
    )
    jsonutil.require_rfc3339(materialized_at, "intake_manifest.materialized_at")
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
        materialized_at,
    ):
        raise ValueError(
            "intake_manifest.materialized_at must be UTC RFC 3339 with 6 fractional digits"
        )
    intake_rules_version = _text(
        doc["intake_rules_version"], label="intake_manifest.intake_rules_version"
    )
    return {
        "schema_version": SCHEMA_VERSION_V3,
        "cve_id": cve_id,
        "ecosystem": ecosystem,
        "cwe_ids": normalized_cwes,
        "artifact_source": normalized_source,
        "advisory_sources": normalized_advisories,
        "license_record": {
            "spdx_id": spdx_id,
            "permitted_uses": norm_uses,
            "source_url": lic_url,
            "detection_source": detection_source,
        },
        "materialized_at": materialized_at,
        "intake_rules_version": intake_rules_version,
    }


def validate_toolchain_profile(value: Any) -> dict[str, Any]:
    """Validate a ToolchainProfile registration (interface-contract-delta §4.1)."""
    doc = _object(
        value,
        required={
            "profile_id",
            "ecosystem",
            "image_ref",
            "image_digest",
            "platform",
            "sandbox_backend",
            "tools_inventory",
            "pytest_wheels_digest",
            "provenance_kind",
        },
    )
    profile_id = _envelope_text(doc["profile_id"], label="toolchain_profile.profile_id")
    ecosystem = doc["ecosystem"]
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise ValueError(
            f"toolchain_profile.ecosystem must be one of {sorted(ECOSYSTEMS)}"
        )
    image_digest = _digest(doc["image_digest"], label="toolchain_profile.image_digest")
    image_ref = _envelope_text(doc["image_ref"], label="toolchain_profile.image_ref")
    if "@" not in image_ref or not image_ref.endswith("@" + image_digest):
        raise ValueError(
            "toolchain_profile.image_ref must be pinned to @<image_digest>"
        )
    platform = doc["platform"]
    if platform != "linux/amd64":
        raise ValueError("toolchain_profile.platform must be linux/amd64")
    sandbox_backend = doc["sandbox_backend"]
    if sandbox_backend != "docker_ephemeral":
        raise ValueError(
            f"unsupported or reserved sandbox_backend: {sandbox_backend!r}"
        )
    tools = _envelope_string_list(
        doc["tools_inventory"], label="toolchain_profile.tools_inventory"
    )
    if ecosystem == "python":
        required_pep517 = {
            "setuptools",
            "wheel",
            "flit_core",
            "hatchling",
            "poetry-core",
        }
        missing_backends = sorted(required_pep517 - set(tools))
        if missing_backends:
            raise ValueError(
                "python toolchain_profile.tools_inventory is missing required "
                f"PEP 517 build backends: {', '.join(missing_backends)}"
            )
    pytest_wheels_digest = _optional_digest(
        doc["pytest_wheels_digest"], label="toolchain_profile.pytest_wheels_digest"
    )
    if ecosystem == "c_cpp" and pytest_wheels_digest is not None:
        raise ValueError(
            "c_cpp toolchain_profile requires pytest_wheels_digest=null"
        )
    if ecosystem == "python" and pytest_wheels_digest is None:
        raise ValueError(
            "python toolchain_profile requires non-null pytest_wheels_digest"
        )
    provenance_kind = doc["provenance_kind"]
    if provenance_kind != _PROVENANCE_KINDS[ecosystem]:
        raise ValueError(
            f"{ecosystem} toolchain_profile requires provenance_kind="
            f"{_PROVENANCE_KINDS[ecosystem]!r}"
        )
    return {
        "profile_id": profile_id,
        "ecosystem": ecosystem,
        "image_ref": image_ref,
        "image_digest": image_digest,
        "platform": platform,
        "sandbox_backend": sandbox_backend,
        "tools_inventory": tools,
        "pytest_wheels_digest": pytest_wheels_digest,
        "provenance_kind": provenance_kind,
    }


def validate_driver_spec(value: Any) -> dict[str, Any]:
    """Validate the closed seven-field DriverSpec (interface-contract-delta §5)."""
    doc = _object(
        value,
        required={
            "driver_kind",
            "execution_mode",
            "topology",
            "origin",
            "entrypoint",
            "files",
            "seed_inputs",
        },
    )
    driver_kind = doc["driver_kind"]
    if not isinstance(driver_kind, str) or driver_kind not in _DRIVER_KINDS:
        raise ValueError(
            f"driver_spec.driver_kind must be one of {sorted(_DRIVER_KINDS)}"
        )
    execution_mode = doc["execution_mode"]
    if (
        not isinstance(execution_mode, str)
        or execution_mode not in _DRIVER_EXECUTION_MODES
    ):
        raise ValueError(
            "driver_spec.execution_mode must be fuzz_campaign or targeted_repro"
        )
    topology = doc["topology"]
    if topology != "single_container":
        raise ValueError(f"unsupported or reserved driver_spec.topology: {topology!r}")
    origin = doc["origin"]
    if not isinstance(origin, str) or origin not in _DRIVER_ORIGINS:
        raise ValueError(
            f"driver_spec.origin must be one of {sorted(_DRIVER_ORIGINS)}"
        )
    entrypoint = _text(doc["entrypoint"], label="driver_spec.entrypoint")
    if _CONTROL_CHARS.search(entrypoint):
        raise ValueError("driver_spec.entrypoint must not contain control characters")

    raw_files = doc["files"]
    if not isinstance(raw_files, list):
        raise ValueError("driver_spec.files must be a list")
    norm_files: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_files):
        item = _object(entry, required={"path", "sha256", "bytes"})
        size = item["bytes"]
        if type(size) is not int or size < 0:
            raise ValueError(f"driver_spec.files[{idx}].bytes must be non-negative int")
        norm_files.append(
            {
                "path": jsonutil.safe_relative_path(
                    item["path"], f"driver_spec.files[{idx}].path"
                ),
                "sha256": _digest(
                    item["sha256"], label=f"driver_spec.files[{idx}].sha256"
                ),
                "bytes": size,
            }
        )

    raw_seeds = doc["seed_inputs"]
    if not isinstance(raw_seeds, list) or not raw_seeds:
        raise ValueError("driver_spec.seed_inputs must be a non-empty list")
    norm_seeds: list[dict[str, Any]] = []
    roles_present: set[str] = set()
    for idx, entry in enumerate(raw_seeds):
        item = _object(entry, required={"name", "role", "path", "sha256", "bytes"})
        role = item["role"]
        if not isinstance(role, str) or role not in _DRIVER_SEED_ROLES:
            raise ValueError(
                f"driver_spec.seed_inputs[{idx}].role must be normal, candidate or corpus"
            )
        size = item["bytes"]
        if type(size) is not int or size < 0:
            raise ValueError(
                f"driver_spec.seed_inputs[{idx}].bytes must be non-negative int"
            )
        roles_present.add(role)
        norm_seeds.append(
            {
                "name": _text(item["name"], label=f"driver_spec.seed_inputs[{idx}].name"),
                "role": role,
                "path": jsonutil.safe_relative_path(
                    item["path"], f"driver_spec.seed_inputs[{idx}].path"
                ),
                "sha256": _digest(
                    item["sha256"], label=f"driver_spec.seed_inputs[{idx}].sha256"
                ),
                "bytes": size,
            }
        )
    if execution_mode == "fuzz_campaign":
        if not {"normal", "corpus"} <= roles_present:
            raise ValueError(
                "fuzz_campaign driver_spec.seed_inputs requires normal and corpus roles"
            )
    else:
        if not {"normal", "candidate"} <= roles_present:
            raise ValueError(
                "targeted_repro driver_spec.seed_inputs requires normal and candidate roles"
            )
    return {
        "driver_kind": driver_kind,
        "execution_mode": execution_mode,
        "topology": topology,
        "origin": origin,
        "entrypoint": entrypoint,
        "files": norm_files,
        "seed_inputs": norm_seeds,
    }


def _validate_exception_name_list(value: Any, *, label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{label} must be a non-empty list")
    result: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(value):
        name = _envelope_text(item, label=f"{label}[{idx}]")
        if name in _FORBIDDEN_ROOT_EXCEPTIONS:
            raise ValueError(
                f"{label}[{idx}] forbids broad root exception {name!r}"
            )
        if name in seen:
            raise ValueError(f"{label} must not contain duplicate {name!r}")
        seen.add(name)
        result.append(name)
    return result


def validate_oracle_spec(value: Any) -> dict[str, Any]:
    """Validate the closed five-field OracleSpec (interface-contract-delta §3)."""
    doc = _object(
        value,
        required={
            "kind",
            "match_mode",
            "target_anchors",
            "params",
            "oracle_rules_version",
        },
    )
    kind = doc["kind"]
    if not isinstance(kind, str) or kind not in _ORACLE_KINDS:
        if isinstance(kind, str) and kind in _RESERVED_ORACLE_KINDS:
            raise ValueError(
                f"UNSUPPORTED_ORACLE: reserved oracle kind {kind!r} is not implemented"
            )
        raise ValueError(
            f"UNSUPPORTED_ORACLE: unsupported oracle kind {kind!r}"
        )
    match_mode = doc["match_mode"]
    oracle_rules_version = _envelope_text(
        doc["oracle_rules_version"], label="oracle_spec.oracle_rules_version"
    )

    raw_anchors = doc["target_anchors"]
    if not isinstance(raw_anchors, list):
        raise ValueError("oracle_spec.target_anchors must be a list")
    norm_anchors: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_anchors):
        anchor = _object(
            entry, required={"source", "function", "line_range", "anchor_kind"}
        )
        line_range = anchor["line_range"]
        if (
            not isinstance(line_range, list)
            or len(line_range) != 2
            or type(line_range[0]) is not int
            or type(line_range[1]) is not int
            or line_range[0] < 1
            or line_range[1] < line_range[0]
        ):
            raise ValueError(
                f"oracle_spec.target_anchors[{idx}].line_range must be [start, end]"
            )
        anchor_kind = anchor["anchor_kind"]
        if not isinstance(anchor_kind, str) or anchor_kind not in _ANCHOR_KINDS:
            raise ValueError(
                f"oracle_spec.target_anchors[{idx}].anchor_kind is invalid"
            )
        norm_anchors.append(
            {
                "source": jsonutil.safe_relative_path(
                    anchor["source"], f"oracle_spec.target_anchors[{idx}].source"
                ),
                "function": _text(
                    anchor["function"],
                    label=f"oracle_spec.target_anchors[{idx}].function",
                ),
                "line_range": [line_range[0], line_range[1]],
                "anchor_kind": anchor_kind,
            }
        )

    raw_params = doc["params"]
    if not isinstance(raw_params, dict):
        raise ValueError("oracle_spec.params must be a JSON object")

    if kind == "sanitizer_crash":
        if match_mode not in ("exact", "patch_anchored"):
            raise ValueError(
                "sanitizer_crash match_mode must be exact or patch_anchored"
            )
        params = _object(
            raw_params,
            required={
                "sanitizers",
                "error_classes",
                "max_stack_depth",
                "accepted_signature_set",
            },
        )
        sanitizers = params["sanitizers"]
        if sanitizers not in (["asan"], ["asan", "ubsan"]):
            raise ValueError(
                "sanitizer_crash.params.sanitizers must be ['asan'] or ['asan', 'ubsan']"
            )
        error_classes = _envelope_string_list(
            params["error_classes"], label="sanitizer_crash.params.error_classes"
        )
        if not error_classes:
            raise ValueError("sanitizer_crash.params.error_classes must not be empty")
        max_stack_depth = params["max_stack_depth"]
        if type(max_stack_depth) is not int or not 1 <= max_stack_depth <= 32:
            raise ValueError(
                "sanitizer_crash.params.max_stack_depth must be an integer between 1 and 32"
            )
        accepted = params["accepted_signature_set"]
        if match_mode == "exact":
            norm_accepted: list[dict[str, Any]] | None = _envelope_signature_set(
                accepted
            )
        else:
            if accepted is not None:
                raise ValueError(
                    "patch_anchored sanitizer_crash requires accepted_signature_set=null"
                )
            if not norm_anchors:
                raise ValueError(
                    "patch_anchored sanitizer_crash requires non-empty target_anchors"
                )
            norm_accepted = None
        norm_params: dict[str, Any] = {
            "sanitizers": list(sanitizers),
            "error_classes": error_classes,
            "max_stack_depth": max_stack_depth,
            "accepted_signature_set": norm_accepted,
        }
    elif kind == "exception_differential":
        if match_mode != "strict":
            raise ValueError("exception_differential match_mode must be strict")
        params = _object(
            raw_params,
            required={
                "vulnerable_exceptions",
                "fixed_expected_outcome",
                "fixed_allowed_exceptions",
                "message_pattern",
                "require_anchor_in_traceback",
            },
        )
        vuln_excs = _validate_exception_name_list(
            params["vulnerable_exceptions"],
            label="exception_differential.params.vulnerable_exceptions",
        )
        fixed_outcome = params["fixed_expected_outcome"]
        if fixed_outcome not in ("clean_exit", "guarded_exception"):
            raise ValueError(
                "exception_differential.params.fixed_expected_outcome must be "
                "clean_exit or guarded_exception"
            )
        fixed_allowed = params["fixed_allowed_exceptions"]
        if fixed_outcome == "guarded_exception":
            validated_fixed_allowed = _validate_exception_name_list(
                fixed_allowed,
                label="exception_differential.params.fixed_allowed_exceptions",
            )
            if set(vuln_excs) & set(validated_fixed_allowed):
                raise ValueError(
                    "fixed_allowed_exceptions must be disjoint from vulnerable_exceptions"
                )
            norm_fixed_allowed: list[str] | None = validated_fixed_allowed
        else:
            if fixed_allowed is not None:
                raise ValueError(
                    "clean_exit requires fixed_allowed_exceptions=null"
                )
            norm_fixed_allowed = None
        message_pattern = params["message_pattern"]
        if message_pattern is not None:
            message_pattern = _text(
                message_pattern, label="exception_differential.params.message_pattern"
            )
            try:
                re.compile(message_pattern)
            except re.error as error:
                raise ValueError(
                    f"exception_differential.params.message_pattern is invalid regex: {error}"
                ) from error
        require_anchor = params["require_anchor_in_traceback"]
        if type(require_anchor) is not bool:
            raise ValueError(
                "exception_differential.params.require_anchor_in_traceback must be boolean"
            )
        if require_anchor and not norm_anchors:
            raise ValueError(
                "exception_differential with require_anchor_in_traceback=true "
                "requires non-empty target_anchors"
            )
        norm_params = {
            "vulnerable_exceptions": vuln_excs,
            "fixed_expected_outcome": fixed_outcome,
            "fixed_allowed_exceptions": norm_fixed_allowed,
            "message_pattern": message_pattern,
            "require_anchor_in_traceback": require_anchor,
        }
    else:
        if match_mode != "strict":
            raise ValueError("security_canary match_mode must be strict")
        params = _object(
            raw_params,
            required={
                "canary_kind",
                "canary_mount_path",
                "expect_vuln_triggered",
                "expect_fixed_triggered",
            },
        )
        canary_kind = params["canary_kind"]
        if isinstance(canary_kind, str) and canary_kind in _RESERVED_CANARY_KINDS:
            raise ValueError(
                f"UNSUPPORTED_ORACLE (RESERVED_CANARY_KIND): reserved canary_kind {canary_kind!r}"
            )
        if canary_kind != "file_read_token":
            raise ValueError(
                f"UNSUPPORTED_ORACLE: unsupported canary_kind {canary_kind!r}"
            )
        mount_path = jsonutil.safe_relative_path(
            params["canary_mount_path"], "security_canary.params.canary_mount_path"
        )
        if _CONTROL_CHARS.search(mount_path):
            raise ValueError(
                "security_canary.params.canary_mount_path must not contain control characters"
            )
        if params["expect_vuln_triggered"] is not True:
            raise ValueError("security_canary.params.expect_vuln_triggered must be true")
        if params["expect_fixed_triggered"] is not False:
            raise ValueError("security_canary.params.expect_fixed_triggered must be false")
        norm_params = {
            "canary_kind": "file_read_token",
            "canary_mount_path": mount_path,
            "expect_vuln_triggered": True,
            "expect_fixed_triggered": False,
        }

    return {
        "kind": kind,
        "match_mode": match_mode,
        "target_anchors": norm_anchors,
        "params": norm_params,
        "oracle_rules_version": oracle_rules_version,
    }


def _git_oid(value: Any, *, label: str) -> str:
    oid = _text(value, label=label)
    if not _GIT_OID.fullmatch(oid):
        raise ValueError(f"{label} must be a full lowercase Git object ID")
    return oid


def _digest(value: Any, *, label: str) -> str:
    digest = _text(value, label=label)
    if not _SHA256.fullmatch(digest):
        raise ValueError(f"{label} must be a sha256 digest")
    return digest


def _envelope_text(value: Any, *, label: str) -> str:
    """Require a non-empty, whitespace-free envelope identifier."""
    text = jsonutil.require_text(value, label)
    if any(character.isspace() for character in text):
        raise ValueError(f"{label} must not contain whitespace")
    return text


def _envelope_string_list(value: Any, *, label: str) -> list[str]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a JSON array")
    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        text = _envelope_text(item, label=f"{label}[{index}]")
        if text in seen:
            raise ValueError(f"{label} must not contain duplicates")
        seen.add(text)
        result.append(text)
    return result


def _envelope_digest_or_null(value: Any, *, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label=label)


def _envelope_signature_set(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError("envelope.accepted_signature_set must be a JSON array")
    if not value:
        raise ValueError("envelope.accepted_signature_set must not be empty")
    normalized: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for index, item in enumerate(value):
        label = f"accepted_signature_set[{index}]"
        raw_item = dict(item) if isinstance(item, Mapping) else item
        signature = _object(
            raw_item,
            required=set(_ENVELOPE_SIGNATURE_FIELDS),
            optional=set(_ENVELOPE_SIGNATURE_OPTIONAL),
        )
        entry: dict[str, Any] = {
            field: jsonutil.require_text(signature[field], f"{label}.{field}")
            for field in ("error", "function", "source")
        }
        if "operation" in signature:
            operation = jsonutil.require_text(
                signature["operation"], f"{label}.operation"
            )
            if operation not in _ASAN_OPERATIONS:
                raise ValueError(f"{label}.operation must be READ or WRITE")
            entry["operation"] = operation
        if "access_size" in signature:
            access_size = signature["access_size"]
            if (
                type(access_size) is not int
                or not 1 <= access_size <= _ENVELOPE_MAX_ACCESS_SIZE
            ):
                raise ValueError(
                    f"{label}.access_size must be an integer between 1 and "
                    f"{_ENVELOPE_MAX_ACCESS_SIZE}"
                )
            entry["access_size"] = access_size
        canonical_entry = jsonutil.canonical_bytes(entry)
        if canonical_entry in seen:
            raise ValueError(
                "envelope.accepted_signature_set must not contain duplicates"
            )
        seen.add(canonical_entry)
        normalized.append(entry)
    return normalized


def normalize_asan_signature(value: Any) -> dict[str, Any]:
    """Validate and normalize one ASan signature object.

    The plan and the envelope's ``accepted_signature_set`` use the same
    structure; both sides must run this function before comparing so optional
    ``operation``/``access_size`` presence is compared, not merely the
    sanitizer text.
    """
    signature = _object(
        value,
        required={"error", "function", "source"},
        optional={"operation", "access_size"},
    )
    normalized: dict[str, Any] = {
        "error": _text(signature["error"], label="asan_signature.error"),
        "function": _text(
            signature["function"], label="asan_signature.function"
        ),
        "source": _text(signature["source"], label="asan_signature.source"),
    }
    if "operation" in signature:
        operation = _text(
            signature["operation"], label="asan_signature.operation"
        )
        if operation not in _ASAN_OPERATIONS:
            raise ValueError("asan_signature.operation must be READ or WRITE")
        normalized["operation"] = operation
    if "access_size" in signature:
        access_size = signature["access_size"]
        if (
            type(access_size) is not int
            or not 1 <= access_size <= MAX_ACCESS_SIZE
        ):
            raise ValueError(
                "asan_signature.access_size must be an integer between 1 "
                f"and {MAX_ACCESS_SIZE}"
            )
        normalized["access_size"] = access_size
    return normalized


def _normalize_envelope_v3(
    value: dict[str, Any], *, toolchain_image_digest: str | None = None
) -> dict[str, Any]:
    """Validate and normalize the closed fifteen-field Envelope v3 (§7.1)."""
    _object(value, required=set(_ENVELOPE_V3_FIELDS))
    schema_version = value["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION_V3:
        raise ValueError("envelope.schema_version must be integer 3")
    mode = value["mode"]
    if not isinstance(mode, str) or mode not in _ENVELOPE_V3_MODES:
        raise ValueError("envelope.mode must be fixed, guided or targeted_repro")
    ecosystem = value["ecosystem"]
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise ValueError(
            f"envelope.ecosystem must be one of {sorted(ECOSYSTEMS)}"
        )
    toolchain_profile = _envelope_text(
        value["toolchain_profile"], label="envelope.toolchain_profile"
    )
    families = _envelope_string_list(
        value["allowed_mutation_families"],
        label="envelope.allowed_mutation_families",
    )
    raw_limits = value["mutation_limits"]
    if isinstance(raw_limits, Mapping):
        raw_limits = dict(raw_limits)
    limits = _object(
        raw_limits,
        required=set(_ENVELOPE_MUTATION_LIMIT_FIELDS),
    )
    allowed_ops = _envelope_string_list(
        limits["allowed_ops"],
        label="envelope.mutation_limits.allowed_ops",
    )
    max_input_bytes = limits["max_input_bytes"]
    if type(max_input_bytes) is not int or max_input_bytes < 0:
        raise ValueError(
            "envelope.mutation_limits.max_input_bytes must be a non-negative integer"
        )
    seed_corpus_digest = _envelope_digest_or_null(
        value["seed_corpus_digest"], label="envelope.seed_corpus_digest"
    )
    fuzz_image_digest = _envelope_digest_or_null(
        value["fuzz_image_digest"], label="envelope.fuzz_image_digest"
    )
    driver_digest = _digest(value["driver_digest"], label="envelope.driver_digest")
    oracle_spec_digest = _digest(
        value["oracle_spec_digest"], label="envelope.oracle_spec_digest"
    )
    max_rounds = value["max_rounds"]
    if type(max_rounds) is not int or not 1 <= max_rounds <= _PG_INT32_MAX:
        raise ValueError("envelope.max_rounds must be a positive 32-bit integer")
    max_total_seconds = value["max_total_seconds"]
    if (
        type(max_total_seconds) is not int
        or not 1 <= max_total_seconds <= _PG_INT32_MAX
    ):
        raise ValueError(
            "envelope.max_total_seconds must be a positive 32-bit integer"
        )
    max_fuzz_seconds = value["max_fuzz_seconds"]
    if (
        type(max_fuzz_seconds) is not int
        or not 0 <= max_fuzz_seconds <= min(max_total_seconds, _PG_INT32_MAX)
    ):
        raise ValueError(
            "envelope.max_fuzz_seconds must be an integer between 0 and max_total_seconds"
        )
    max_build_diagnose_rounds = value["max_build_diagnose_rounds"]
    if (
        type(max_build_diagnose_rounds) is not int
        or not 0 <= max_build_diagnose_rounds <= V3_LIMITS_MAX["max_build_diagnose_rounds"]
    ):
        raise ValueError(
            "envelope.max_build_diagnose_rounds must be an integer between 0 and 3"
        )
    admission_predicate_version = _envelope_text(
        value["admission_predicate_version"],
        label="envelope.admission_predicate_version",
    )

    if toolchain_image_digest is not None:
        toolchain_image_digest = _digest(
            toolchain_image_digest, label="toolchain_image_digest"
        )

    if mode == "fixed":
        if families:
            raise ValueError("fixed envelope requires allowed_mutation_families=[]")
        if allowed_ops:
            raise ValueError("fixed envelope requires mutation_limits.allowed_ops=[]")
        if max_input_bytes != 0:
            raise ValueError(
                "fixed envelope requires mutation_limits.max_input_bytes=0"
            )
        if seed_corpus_digest is not None:
            raise ValueError("fixed envelope requires seed_corpus_digest=null")
        if fuzz_image_digest is not None:
            raise ValueError("fixed envelope requires fuzz_image_digest=null")
        if max_rounds != 1:
            raise ValueError("fixed envelope requires max_rounds=1")
        if max_fuzz_seconds != 0:
            raise ValueError("fixed envelope requires max_fuzz_seconds=0")
    elif mode == "targeted_repro":
        if fuzz_image_digest is not None:
            raise ValueError("targeted_repro envelope requires fuzz_image_digest=null")
        if max_fuzz_seconds != 0:
            raise ValueError("targeted_repro envelope requires max_fuzz_seconds=0")
        if max_rounds > 1 and not families:
            raise ValueError(
                "targeted_repro envelope with max_rounds > 1 requires non-empty "
                "allowed_mutation_families"
            )
    else:
        if ecosystem == "python":
            raise ValueError(
                "guided envelope is unsupported for ecosystem='python' "
                "(GUIDED_UNSUPPORTED_FOR_ECOSYSTEM)"
            )
        if not families:
            raise ValueError(
                "guided envelope requires a non-empty allowed_mutation_families"
            )
        if seed_corpus_digest is None:
            raise ValueError("guided envelope requires seed_corpus_digest")
        if fuzz_image_digest is None:
            if toolchain_image_digest is None:
                raise ValueError(
                    "guided envelope requires fuzz_image_digest or a "
                    "toolchain image digest"
                )
            fuzz_image_digest = toolchain_image_digest

    return {
        "schema_version": SCHEMA_VERSION_V3,
        "mode": mode,
        "ecosystem": ecosystem,
        "toolchain_profile": toolchain_profile,
        "allowed_mutation_families": families,
        "mutation_limits": {
            "allowed_ops": allowed_ops,
            "max_input_bytes": max_input_bytes,
        },
        "seed_corpus_digest": seed_corpus_digest,
        "fuzz_image_digest": fuzz_image_digest,
        "driver_digest": driver_digest,
        "oracle_spec_digest": oracle_spec_digest,
        "max_rounds": max_rounds,
        "max_total_seconds": max_total_seconds,
        "max_fuzz_seconds": max_fuzz_seconds,
        "max_build_diagnose_rounds": max_build_diagnose_rounds,
        "admission_predicate_version": admission_predicate_version,
    }


def normalize_envelope(
    value: Any, *, toolchain_image_digest: str | None = None
) -> dict[str, Any]:
    """Validate and normalize the closed exploration envelope (v2 11-key or v3 15-key).

    ``envelope_digest`` is not part of the body. ``mutation_limits``,
    ``allowed_mutation_families`` and both budget ceilings are retained in the
    normalized object so every one of them participates in the canonical
    digest. A guided envelope without an explicitly approved independent fuzz
    image binds ``fuzz_image_digest`` to the fixed toolchain image digest; a
    fixed envelope always uses its degenerate, empty mutation surface.
    """
    if isinstance(value, Mapping):
        value = dict(value)
    if isinstance(value, dict) and "schema_version" in value:
        return _normalize_envelope_v3(
            value, toolchain_image_digest=toolchain_image_digest
        )
    _object(value, required=set(_ENVELOPE_FIELDS))

    mode = value["mode"]
    if not isinstance(mode, str) or mode not in _ENVELOPE_MODES:
        raise ValueError("envelope.mode must be fixed or guided")

    families = _envelope_string_list(
        value["allowed_mutation_families"],
        label="envelope.allowed_mutation_families",
    )
    raw_limits = value["mutation_limits"]
    if isinstance(raw_limits, Mapping):
        raw_limits = dict(raw_limits)
    limits = _object(
        raw_limits,
        required=set(_ENVELOPE_MUTATION_LIMIT_FIELDS),
    )
    allowed_ops = _envelope_string_list(
        limits["allowed_ops"],
        label="envelope.mutation_limits.allowed_ops",
    )
    max_input_bytes = limits["max_input_bytes"]
    if type(max_input_bytes) is not int or max_input_bytes < 0:
        raise ValueError(
            "envelope.mutation_limits.max_input_bytes must be a non-negative "
            "integer"
        )

    seed_corpus_digest = _envelope_digest_or_null(
        value["seed_corpus_digest"], label="envelope.seed_corpus_digest"
    )
    fuzz_image_digest = _envelope_digest_or_null(
        value["fuzz_image_digest"], label="envelope.fuzz_image_digest"
    )
    harness_digest = _digest(
        value["harness_digest"], label="envelope.harness_digest"
    )

    max_rounds = value["max_rounds"]
    if type(max_rounds) is not int or not 1 <= max_rounds <= _PG_INT32_MAX:
        raise ValueError(
            "envelope.max_rounds must be a positive 32-bit integer"
        )
    max_total_seconds = value["max_total_seconds"]
    if (
        type(max_total_seconds) is not int
        or not 1 <= max_total_seconds <= _PG_INT32_MAX
    ):
        raise ValueError(
            "envelope.max_total_seconds must be a positive 32-bit integer"
        )
    max_fuzz_seconds = value["max_fuzz_seconds"]
    if (
        type(max_fuzz_seconds) is not int
        or not 0 <= max_fuzz_seconds <= min(max_total_seconds, _PG_INT32_MAX)
    ):
        raise ValueError(
            "envelope.max_fuzz_seconds must be an integer between 0 and "
            "max_total_seconds"
        )

    accepted_signature_set = _envelope_signature_set(
        value["accepted_signature_set"]
    )
    admission_predicate_version = _envelope_text(
        value["admission_predicate_version"],
        label="envelope.admission_predicate_version",
    )

    if toolchain_image_digest is not None:
        toolchain_image_digest = _digest(
            toolchain_image_digest, label="toolchain_image_digest"
        )

    if mode == "fixed":
        if families:
            raise ValueError(
                "fixed envelope requires allowed_mutation_families=[]"
            )
        if allowed_ops:
            raise ValueError(
                "fixed envelope requires mutation_limits.allowed_ops=[]"
            )
        if max_input_bytes != 0:
            raise ValueError(
                "fixed envelope requires mutation_limits.max_input_bytes=0"
            )
        if seed_corpus_digest is not None:
            raise ValueError("fixed envelope requires seed_corpus_digest=null")
        if fuzz_image_digest is not None:
            raise ValueError("fixed envelope requires fuzz_image_digest=null")
        if max_rounds != 1:
            raise ValueError("fixed envelope requires max_rounds=1")
        if max_fuzz_seconds != 0:
            raise ValueError("fixed envelope requires max_fuzz_seconds=0")
    else:
        if not families:
            raise ValueError(
                "guided envelope requires a non-empty "
                "allowed_mutation_families"
            )
        if seed_corpus_digest is None:
            raise ValueError("guided envelope requires seed_corpus_digest")
        if fuzz_image_digest is None:
            if toolchain_image_digest is None:
                raise ValueError(
                    "guided envelope requires fuzz_image_digest or a "
                    "toolchain image digest"
                )
            fuzz_image_digest = toolchain_image_digest

    return {
        "mode": mode,
        "allowed_mutation_families": families,
        "mutation_limits": {
            "allowed_ops": allowed_ops,
            "max_input_bytes": max_input_bytes,
        },
        "seed_corpus_digest": seed_corpus_digest,
        "fuzz_image_digest": fuzz_image_digest,
        "harness_digest": harness_digest,
        "max_rounds": max_rounds,
        "max_total_seconds": max_total_seconds,
        "max_fuzz_seconds": max_fuzz_seconds,
        "accepted_signature_set": accepted_signature_set,
        "admission_predicate_version": admission_predicate_version,
    }


def fixed_envelope(
    *,
    harness_digest: str,
    accepted_signature_set: list[dict[str, Any]],
    max_total_seconds: int,
    admission_predicate_version: str = "admission-v1",
) -> dict[str, Any]:
    """Build the fixed-mode degenerate envelope (§2).

    The null fuzz fields and empty mutation surface are part of the canonical
    body, so they are hashed by ``envelope_digest`` even though no fuzz round
    can run under this authorization.
    """
    return normalize_envelope(
        {
            "mode": "fixed",
            "allowed_mutation_families": [],
            "mutation_limits": {"allowed_ops": [], "max_input_bytes": 0},
            "seed_corpus_digest": None,
            "fuzz_image_digest": None,
            "harness_digest": harness_digest,
            "max_rounds": 1,
            "max_total_seconds": max_total_seconds,
            "max_fuzz_seconds": 0,
            "accepted_signature_set": accepted_signature_set,
            "admission_predicate_version": admission_predicate_version,
        }
    )


def guided_envelope(
    *,
    allowed_mutation_families: list[str],
    mutation_limits: Mapping[str, Any],
    seed_corpus_digest: str,
    toolchain_image_digest: str,
    harness_digest: str,
    max_rounds: int,
    max_total_seconds: int,
    max_fuzz_seconds: int,
    accepted_signature_set: list[dict[str, Any]],
    fuzz_image_digest: str | None = None,
    admission_predicate_version: str = "admission-v1",
) -> dict[str, Any]:
    """Build a guided envelope, defaulting the fuzz image to the toolchain.

    An independent fuzz image is an explicit approval decision: callers must
    pass ``fuzz_image_digest`` to widen it away from the fixed toolchain image.
    """
    return normalize_envelope(
        {
            "mode": "guided",
            "allowed_mutation_families": allowed_mutation_families,
            "mutation_limits": mutation_limits,
            "seed_corpus_digest": seed_corpus_digest,
            "fuzz_image_digest": fuzz_image_digest,
            "harness_digest": harness_digest,
            "max_rounds": max_rounds,
            "max_total_seconds": max_total_seconds,
            "max_fuzz_seconds": max_fuzz_seconds,
            "accepted_signature_set": accepted_signature_set,
            "admission_predicate_version": admission_predicate_version,
        },
        toolchain_image_digest=toolchain_image_digest,
    )


def envelope_digest(
    envelope: Mapping[str, Any], *, toolchain_image_digest: str | None = None
) -> str:
    """Return the canonical SHA-256 of the envelope body, excluding itself."""
    if not isinstance(envelope, Mapping):
        raise ValueError("envelope must be a JSON object")
    body = dict(envelope)
    body.pop("envelope_digest", None)
    normalized = normalize_envelope(
        body, toolchain_image_digest=toolchain_image_digest
    )
    return jsonutil.digest_json(normalized)


def check_mutation_constraints(
    constraints: Any, envelope: Mapping[str, Any]
) -> None:
    """Require ``ExperimentSpec.mutation_constraints`` to be a subset (§4)."""
    normalized = normalize_envelope(envelope)
    if isinstance(constraints, Mapping):
        constraints = dict(constraints)
    try:
        constraints = _object(
            constraints,
            required={"allowed_ops", "max_input_bytes"},
        )
    except ValueError as error:
        raise EnvelopeViolation(str(error)) from error
    allowed_ops = normalized["mutation_limits"]["allowed_ops"]
    operations = constraints["allowed_ops"]
    if not isinstance(operations, list):
        raise EnvelopeViolation(
            "mutation_constraints.allowed_ops must be a JSON array"
        )
    seen_ops: set[str] = set()
    for index, operation in enumerate(operations):
        if not isinstance(operation, str):
            raise EnvelopeViolation(
                f"mutation_constraints.allowed_ops[{index}] must be a string"
            )
        if operation in seen_ops:
            raise EnvelopeViolation(
                "mutation_constraints.allowed_ops must not contain duplicates"
            )
        seen_ops.add(operation)
        if operation not in allowed_ops:
            raise EnvelopeViolation(
                "mutation_constraints.allowed_ops contains an operation "
                f"outside the envelope: {operation}"
            )
    max_input_bytes = constraints["max_input_bytes"]
    if type(max_input_bytes) is not int or max_input_bytes < 0:
        raise EnvelopeViolation(
            "mutation_constraints.max_input_bytes must be a non-negative "
            "integer"
        )
    if max_input_bytes > normalized["mutation_limits"]["max_input_bytes"]:
        raise EnvelopeViolation(
            "mutation_constraints.max_input_bytes is greater than the "
            "envelope mutation_limits.max_input_bytes"
        )


def check_experiment_against_envelope(
    experiment: Mapping[str, Any], envelope: Mapping[str, Any]
) -> None:
    """Reject an ExperimentSpec before any build is attempted.

    Only the envelope-bound fields are checked here. The nine-field
    ExperimentSpec closure and signature matching belong to T14; this function
    enforces the §4 rule that a spec may tighten, never widen, the approved
    mutation surface, input family or accepted signatures. All three
    envelope-bound fields are required and fail closed when absent.
    """
    if not isinstance(experiment, Mapping):
        raise EnvelopeViolation("ExperimentSpec must be a JSON object")
    normalized = normalize_envelope(envelope)
    if normalized["mode"] == "fixed":
        raise EnvelopeViolation(
            "fixed envelope does not permit guided ExperimentSpec"
        )

    if normalized.get("schema_version") == SCHEMA_VERSION_V3:
        missing_v3 = [
            field
            for field in (
                "input_family",
                "mutation_constraints",
                "oracle_spec_digest",
            )
            if field not in experiment
        ]
        if missing_v3:
            raise EnvelopeViolation(
                "ExperimentSpec is missing required field(s): "
                + ", ".join(missing_v3)
            )
        input_family = experiment["input_family"]
        if (
            not isinstance(input_family, str)
            or input_family not in normalized["allowed_mutation_families"]
        ):
            raise EnvelopeViolation(
                "ExperimentSpec.input_family is outside the envelope "
                "allowed_mutation_families"
            )
        check_mutation_constraints(
            experiment["mutation_constraints"], normalized
        )
        try:
            spec_oracle_digest = _digest(
                experiment["oracle_spec_digest"],
                label="ExperimentSpec.oracle_spec_digest",
            )
        except ValueError as error:
            raise EnvelopeViolation(str(error)) from error
        if spec_oracle_digest != normalized["oracle_spec_digest"]:
            raise EnvelopeViolation(
                "ExperimentSpec.oracle_spec_digest does not match envelope "
                "oracle_spec_digest"
            )
        return

    missing = [
        field
        for field in (
            "input_family",
            "mutation_constraints",
            "expected_signature",
        )
        if field not in experiment
    ]
    if missing:
        raise EnvelopeViolation(
            "ExperimentSpec is missing required field(s): "
            + ", ".join(missing)
        )

    input_family = experiment["input_family"]
    if (
        not isinstance(input_family, str)
        or input_family not in normalized["allowed_mutation_families"]
    ):
        raise EnvelopeViolation(
            "ExperimentSpec.input_family is outside the envelope "
            "allowed_mutation_families"
        )

    check_mutation_constraints(
        experiment["mutation_constraints"], normalized
    )

    try:
        expected = _envelope_signature_set(
            [experiment["expected_signature"]]
        )[0]
    except ValueError as error:
        raise EnvelopeViolation(str(error)) from error
    if expected not in normalized["accepted_signature_set"]:
        raise EnvelopeViolation(
            "ExperimentSpec.expected_signature is outside the envelope "
            "accepted_signature_set"
        )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    return jsonutil._unique_object(pairs)


def _reject_constant(value: str) -> None:
    jsonutil._reject_constant(value)


def _registered_cases() -> Mapping[str, str]:
    try:
        return case_registry.registered_cves()
    except case_registry.CaseConfigurationError as error:
        raise ValueError(f"case registry is unavailable: {error.message}") from error


def _positive_int(value: Any, *, label: str, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} must be an integer between 1 and {maximum}")
    return value


def _exploration(value: Any, limits: Mapping[str, int]) -> dict[str, Any]:
    """Validate the optional Request v2 exploration intent.

    The request only declares intent; the case registry and human-approved
    envelope tighten it later. T10 therefore validates shape, defaults and
    budget ceilings, not case-specific mutation-family membership.
    """
    _object(value, required=set(), optional=set(_EXPLORATION_FIELDS))
    mode = value.get("mode", "fixed")
    if mode not in ("fixed", "guided"):
        raise ValueError("exploration.mode must be fixed or guided")

    if mode == "fixed":
        families = value.get("allowed_mutation_families", [])
        if not isinstance(families, list) or families:
            raise ValueError(
                "fixed exploration requires allowed_mutation_families to be empty"
            )
        max_rounds = value.get("max_rounds", 1)
        if type(max_rounds) is not int or max_rounds != 1:
            raise ValueError("fixed exploration requires max_rounds=1")
        max_fuzz_seconds = value.get("max_fuzz_seconds", 0)
        if type(max_fuzz_seconds) is not int or max_fuzz_seconds != 0:
            raise ValueError("fixed exploration requires max_fuzz_seconds=0")
        max_total_seconds = value.get(
            "max_total_seconds", limits["execute_seconds"]
        )
        _positive_int(
            max_total_seconds,
            label="exploration.max_total_seconds",
            maximum=limits["execute_seconds"],
        )
        return {
            "mode": "fixed",
            "allowed_mutation_families": [],
            "max_rounds": 1,
            "max_total_seconds": max_total_seconds,
            "max_fuzz_seconds": 0,
        }

    families = value.get("allowed_mutation_families")
    if not isinstance(families, list) or not families:
        raise ValueError(
            "guided exploration requires a non-empty allowed_mutation_families"
        )
    normalized_families = []
    for family in families:
        if not isinstance(family, str) or not family.strip():
            raise ValueError("allowed_mutation_families must contain strings")
        if "\x00" in family or any(character.isspace() for character in family):
            raise ValueError(
                "allowed_mutation_families must not contain whitespace or NUL"
            )
        family.encode("utf-8")
        normalized_families.append(family)
    normalized_families = sorted(set(normalized_families))

    max_rounds = value.get("max_rounds")
    _positive_int(
        max_rounds,
        label="exploration.max_rounds",
        maximum=MAX_EXPLORATION_ROUNDS,
    )
    max_total_seconds = value.get("max_total_seconds")
    _positive_int(
        max_total_seconds,
        label="exploration.max_total_seconds",
        maximum=limits["execute_seconds"],
    )
    max_fuzz_seconds = value.get("max_fuzz_seconds")
    if (
        type(max_fuzz_seconds) is not int
        or not 0 <= max_fuzz_seconds <= max_total_seconds
    ):
        raise ValueError(
            "exploration.max_fuzz_seconds must be an integer between 0 and "
            "max_total_seconds"
        )
    return {
        "mode": "guided",
        "allowed_mutation_families": normalized_families,
        "max_rounds": max_rounds,
        "max_total_seconds": max_total_seconds,
        "max_fuzz_seconds": max_fuzz_seconds,
    }


def _exploration_v3(value: Any, limits: Mapping[str, int]) -> dict[str, Any]:
    """Validate the optional Request v3 exploration intent (§1.2)."""
    _object(value, required=set(), optional=set(_EXPLORATION_FIELDS))
    mode = value.get("mode", "fixed")
    if mode not in ("fixed", "guided", "targeted_repro"):
        raise ValueError("exploration.mode must be fixed, guided or targeted_repro")
    if mode in ("fixed", "guided"):
        return _exploration(value, limits)

    max_rounds = value.get("max_rounds", 1)
    _positive_int(
        max_rounds,
        label="exploration.max_rounds",
        maximum=MAX_EXPLORATION_ROUNDS,
    )
    max_fuzz_seconds = value.get("max_fuzz_seconds", 0)
    if type(max_fuzz_seconds) is not int or max_fuzz_seconds != 0:
        raise ValueError("targeted_repro exploration requires max_fuzz_seconds=0")
    max_total_seconds = value.get(
        "max_total_seconds", min(limits["execute_seconds"], 900)
    )
    _positive_int(
        max_total_seconds,
        label="exploration.max_total_seconds",
        maximum=limits["execute_seconds"],
    )
    if "allowed_mutation_families" not in value:
        normalized_families = [] if max_rounds == 1 else ["boundary_value"]
    else:
        families = value["allowed_mutation_families"]
        if not isinstance(families, list):
            raise ValueError("allowed_mutation_families must be a list")
        if max_rounds > 1 and not families:
            raise ValueError(
                "targeted_repro exploration with max_rounds > 1 requires a "
                "non-empty allowed_mutation_families"
            )
        normalized_families = []
        for family in families:
            if not isinstance(family, str) or not family.strip():
                raise ValueError("allowed_mutation_families must contain strings")
            if "\x00" in family or any(ch.isspace() for ch in family):
                raise ValueError(
                    "allowed_mutation_families must not contain whitespace or NUL"
                )
            family.encode("utf-8")
            normalized_families.append(family)
        normalized_families = sorted(set(normalized_families))
    return {
        "mode": "targeted_repro",
        "allowed_mutation_families": normalized_families,
        "max_rounds": max_rounds,
        "max_total_seconds": max_total_seconds,
        "max_fuzz_seconds": 0,
    }


def _validate_target_v3(
    raw_target: Any,
    cve_id: str,
    *,
    git_host_allowlist: frozenset[str] = DEFAULT_GIT_HOST_ALLOWLIST,
) -> dict[str, Any]:
    target = _object(
        raw_target,
        required={"mode", "kind", "goal"},
        optional=_TARGET_V3_KEYS - {"mode", "kind", "goal"},
    )
    mode = target["mode"]
    if not isinstance(mode, str) or mode not in _TARGET_V3_MODES:
        raise ValueError("target.mode must be cve_auto or registered_case")
    kind = target["kind"]
    if not isinstance(kind, str) or kind not in ("source", "binary"):
        raise ValueError("target.kind must be source or binary")
    goal = _text(target["goal"], label="target.goal")

    case_id = target.get("case_id")
    ecosystem_hint = target.get("ecosystem_hint")
    repo_override = target.get("repo_override")
    advisory_sources = target.get("advisory_sources")
    commit_override = target.get("commit_override")

    if mode == "cve_auto":
        if case_id is not None:
            raise ValueError("target.case_id is forbidden when target.mode=cve_auto")
        if ecosystem_hint is not None and (
            not isinstance(ecosystem_hint, str) or ecosystem_hint not in ECOSYSTEMS
        ):
            raise ValueError(
                f"target.ecosystem_hint must be one of {sorted(ECOSYSTEMS)} or null"
            )
        norm_repo = (
            None
            if repo_override is None
            else _validate_https_git_url(
                repo_override,
                label="target.repo_override",
                git_host_allowlist=git_host_allowlist,
            )
        )
        if advisory_sources is None:
            norm_sources = list(DEFAULT_ADVISORY_SOURCES)
        else:
            if not isinstance(advisory_sources, list) or not advisory_sources:
                raise ValueError("target.advisory_sources must be a non-empty list")
            norm_sources = []
            for idx, item in enumerate(advisory_sources):
                src = _text(item, label=f"target.advisory_sources[{idx}]")
                if src not in ADVISORY_SOURCES:
                    raise ValueError(
                        f"target.advisory_sources[{idx}] must be one of "
                        f"{sorted(ADVISORY_SOURCES)}"
                    )
                if src not in norm_sources:
                    norm_sources.append(src)
        if commit_override is None:
            norm_commit_override = None
        else:
            commits = _object(
                commit_override, required={"vulnerable_commit", "fixed_commit"}
            )
            vuln = _git_oid(
                commits["vulnerable_commit"],
                label="target.commit_override.vulnerable_commit",
            )
            fixed = _git_oid(
                commits["fixed_commit"],
                label="target.commit_override.fixed_commit",
            )
            if len(vuln) != len(fixed) or vuln == fixed:
                raise ValueError(
                    "target.commit_override commits must be distinct Git OIDs "
                    "of the same length"
                )
            norm_commit_override = {
                "vulnerable_commit": vuln,
                "fixed_commit": fixed,
            }
        return {
            "mode": "cve_auto",
            "kind": kind,
            "case_id": None,
            "ecosystem_hint": ecosystem_hint,
            "repo_override": norm_repo,
            "advisory_sources": norm_sources,
            "commit_override": norm_commit_override,
            "goal": goal,
        }

    # registered_case mode
    for forbidden_name, forbidden_val in (
        ("ecosystem_hint", ecosystem_hint),
        ("repo_override", repo_override),
        ("advisory_sources", advisory_sources),
        ("commit_override", commit_override),
    ):
        if forbidden_val is not None:
            raise ValueError(
                f"target.{forbidden_name} is forbidden when target.mode=registered_case"
            )
    if case_id is None:
        raise ValueError("target.case_id is required when target.mode=registered_case")
    norm_case_id = _text(case_id, label="target.case_id")
    registered = _registered_cases().get(norm_case_id)
    if registered is None:
        raise ValueError("target.case_id is not registered")
    if registered != cve_id:
        raise ValueError("target.case_id is not registered for cve_id")
    return {
        "mode": "registered_case",
        "kind": kind,
        "case_id": norm_case_id,
        "ecosystem_hint": None,
        "repo_override": None,
        "advisory_sources": None,
        "commit_override": None,
        "goal": goal,
    }


def _validate_request(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise ValueError("expected a JSON object")
    if "schema_version" not in request:
        _object(
            request,
            required={"schema_version", "cve_id", "target"},
            optional={"limits"},
        )
    version = request["schema_version"]
    if type(version) is not int or version not in (
        SCHEMA_VERSION,
        SCHEMA_VERSION_V2,
        SCHEMA_VERSION_V3,
    ):
        raise ValueError(
            f"schema_version must be {SCHEMA_VERSION}, {SCHEMA_VERSION_V2} "
            f"or {SCHEMA_VERSION_V3}"
        )
    if version == SCHEMA_VERSION:
        _object(
            request,
            required={"schema_version", "cve_id", "target"},
            optional={"limits"},
        )
    else:
        # A v2/v3 request is an explicit opt-in. ``exploration`` is optional: an
        # omitted block is the fixed mode, which produces no fuzz rounds.
        _object(
            request,
            required={"schema_version", "cve_id", "target"},
            optional={"limits", "exploration"},
        )

    cve_id = _text(request["cve_id"], label="cve_id")
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("cve_id must match CVE-YYYY-NNNN")

    if version == SCHEMA_VERSION_V3:
        target_v3 = _validate_target_v3(
            request["target"],
            cve_id,
            git_host_allowlist=configured_git_host_allowlist(),
        )
        limits_value = request["limits"] if "limits" in request else {}
        limits = _limits_v3(limits_value, require_all=False)
        return {
            "schema_version": SCHEMA_VERSION_V3,
            "cve_id": cve_id,
            "target": target_v3,
            "limits": limits,
            "exploration": _exploration_v3(request.get("exploration", {}), limits),
        }

    target = _object(
        request["target"],
        required=set(_TARGET_KEYS),
    )
    kind = target["kind"]
    if kind not in ("source", "binary"):
        raise ValueError("target.kind must be source or binary")
    case_id = _text(target["case_id"], label="target.case_id")
    goal = _text(target["goal"], label="target.goal")
    registered = _registered_cases().get(case_id)
    if registered is None:
        raise ValueError("target.case_id is not registered")
    if registered != cve_id:
        raise ValueError("target.case_id is not registered for cve_id")

    limits_value = request["limits"] if "limits" in request else {}
    limits = _limits(limits_value, require_all=False)
    normalized = {
        "schema_version": version,
        "cve_id": cve_id,
        "target": {"kind": kind, "case_id": case_id, "goal": goal},
        "limits": limits,
    }
    if version == SCHEMA_VERSION_V2:
        normalized["exploration"] = _exploration(
            request.get("exploration", {}), limits
        )
    return normalized


def parse_request(payload: str | bytes) -> dict[str, Any]:
    """Parse and validate a request, filling omitted budget fields.

    JSON is decoded as strict UTF-8. Duplicate object keys and non-finite
    numbers are rejected before any database connection is opened.
    """
    try:
        if isinstance(payload, bytes):
            if len(payload) > MAX_REQUEST_BYTES:
                raise ValueError(
                    f"request payload exceeds {MAX_REQUEST_BYTES} bytes"
                )
            payload = payload.decode("utf-8")
        if not isinstance(payload, str):
            raise ValueError("request payload must be text or UTF-8 bytes")
        if len(payload.encode("utf-8")) > MAX_REQUEST_BYTES:
            raise ValueError(f"request payload exceeds {MAX_REQUEST_BYTES} bytes")
        document = json.loads(
            payload,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        return _validate_request(document)
    except (ValueError, RecursionError) as error:
        raise InvalidRequest(str(error)) from error


def validate_evidence_ref(value: Any, *, schema_version: int = 2) -> str:
    """Validate an evidence reference against the closed prefix allowlist (§11).

    v1/v2 accepts only the eight frozen prefixes (``git:``, ``patch:``,
    ``source/``, ``source:``, ``material/``, ``intel/``, ``log/build:``,
    ``log/fuzz:``). v3 additionally accepts ``verify/oracle_trace#...`` and
    ``intake/manifest#...``. Unknown prefixes and unknown schema versions
    always fail closed.
    """
    if type(schema_version) is not int or schema_version not in (
        SCHEMA_VERSION,
        SCHEMA_VERSION_V2,
        SCHEMA_VERSION_V3,
    ):
        raise ValueError(f"unsupported evidence_ref schema_version: {schema_version!r}")
    text = _text(value, label="evidence_ref")
    if len(text) > 512:
        raise ValueError("evidence_ref is too long")
    if any(character.isspace() for character in text):
        raise ValueError("evidence_ref must not contain whitespace")
    if _CONTROL_CHARS.search(text):
        raise ValueError("evidence_ref must not contain control characters")
    if text.startswith("log/build:"):
        match = _BUILD_REF.fullmatch(text)
        if match is None:
            raise ValueError(
                "log/build evidence_ref must be "
                "log/build:vulnerable|fixed#L<line>[-<end>]"
            )
        start = int(match.group(2))
        end = int(match.group(3)) if match.group(3) is not None else start
        if start > end:
            raise ValueError("log/build evidence_ref line range must be ascending")
        return text
    if text.startswith("log/fuzz:"):
        if _FUZZ_REF.fullmatch(text) is None:
            raise ValueError(
                "log/fuzz evidence_ref must be log/fuzz:<round>#L<line>"
            )
        return text
    if text.startswith(
        ("git:", "patch:", "source/", "source:", "material/", "intel/")
    ):
        return text
    if schema_version == SCHEMA_VERSION_V3:
        if text.startswith("verify/oracle_trace#"):
            if _ORACLE_TRACE_REF.fullmatch(text) is None:
                raise ValueError(
                    "verify/oracle_trace evidence_ref must be "
                    "verify/oracle_trace#(vulnerable|fixed):(normal|candidate_1|candidate_2)"
                )
            return text
        if text.startswith("intake/manifest#"):
            if _INTAKE_MANIFEST_REF.fullmatch(text) is None:
                raise ValueError(
                    "intake/manifest evidence_ref must match intake/manifest#[a-z0-9_.-]+"
                )
            return text
    raise ValueError(
        f"evidence_ref {text!r} uses an unsupported or unknown prefix "
        f"for schema_version={schema_version}"
    )


def _evidence_ref(value: Any, *, schema_version: int = 2) -> str:
    return validate_evidence_ref(value, schema_version=schema_version)


def parse_v3_evidence_ref(value: Any) -> tuple[str, str, str | None] | None:
    """Parse a v3 structured reference (oracle_trace or intake_manifest).

    Returns ``("oracle_trace", version, phase)`` or
    ``("intake_manifest", field_path, None)``, or ``None`` for non-v3-only refs.
    """
    text = validate_evidence_ref(value, schema_version=SCHEMA_VERSION_V3)
    match = _ORACLE_TRACE_REF.fullmatch(text)
    if match is not None:
        return ("oracle_trace", match.group(1), match.group(2))
    if _INTAKE_MANIFEST_REF.fullmatch(text) is not None:
        return ("intake_manifest", text.split("#", 1)[1], None)
    return None


@dataclass(frozen=True)
class LogEvidenceRef:
    """A parsed v2 ``log/build`` or ``log/fuzz`` evidence reference.

    ``kind`` is ``build`` or ``fuzz``; ``selector`` is the build version
    (``vulnerable``/``fixed``) or the fuzz round. ``start``/``end`` are the
    inclusive 1-based line bounds. ``text`` is the canonical reference.
    """

    kind: str
    selector: str
    start: int
    end: int
    text: str


def parse_log_evidence_ref(value: Any) -> LogEvidenceRef | None:
    """Parse a v2 log reference using the frozen §11 grammar.

    Returns ``None`` for a valid v0.1 reference that is not a log reference
    (for example ``git:diff/...``). Malformed ``log/build``/``log/fuzz`` text
    raises ``ValueError`` exactly like ``analysis_digest`` does.
    """
    text = _evidence_ref(value)
    match = _BUILD_REF.fullmatch(text)
    if match is not None:
        start = int(match.group(2))
        end = int(match.group(3)) if match.group(3) is not None else start
        return LogEvidenceRef("build", match.group(1), start, end, text)
    match = _FUZZ_REF.fullmatch(text)
    if match is not None:
        line = int(match.group(2))
        return LogEvidenceRef("fuzz", match.group(1), line, line, text)
    return None


def _normalize_symbol(value: Any) -> dict[str, Any]:
    _object(value, required=set(_SYMBOL_FIELDS))
    name = _text(value["name"], label="symbol.name")
    path = jsonutil.safe_relative_path(value["path"], "symbol.path")
    role = value["role"]
    if role not in _ROLES:
        raise ValueError("symbol.role must be definition or call_site")
    revision = value["revision"]
    if revision not in _REVISIONS:
        raise ValueError("symbol.revision is invalid")
    start = value["start_line"]
    end = value["end_line"]
    if type(start) is not int or type(end) is not int:
        raise ValueError("symbol lines must be integers")
    if not 1 <= start <= end <= 10_000_000:
        raise ValueError("symbol line range is invalid")
    return {
        "name": name,
        "path": path,
        "role": role,
        "revision": revision,
        "start_line": start,
        "end_line": end,
    }


def _normalize_finding(
    value: Any, *, schema_version: int = 2
) -> dict[str, Any]:
    _object(value, required=set(_FINDING_FIELDS))
    kind = value["kind"]
    if kind not in _FINDING_KINDS:
        raise ValueError("finding.kind must be fact or hypothesis")
    statement = _text(value["statement"], label="finding.statement")
    if len(statement) > 2000:
        raise ValueError("finding.statement is too long")
    confidence = value["confidence"]
    if confidence not in _CONFIDENCE:
        raise ValueError("finding.confidence is invalid")
    refs = value["evidence_refs"]
    if not isinstance(refs, list):
        raise ValueError("finding.evidence_refs must be a list")
    evidence_refs = sorted(
        {_evidence_ref(ref, schema_version=schema_version) for ref in refs}
    )
    if not evidence_refs:
        raise ValueError("a finding requires at least one evidence reference")
    return {
        "kind": kind,
        "statement": statement,
        "confidence": confidence,
        "evidence_refs": evidence_refs,
    }


def _normalize_analysis(
    analysis: Any, *, schema_version: int = 2
) -> dict[str, Any]:
    _object(analysis, required=set(_ANALYSIS_FIELDS))
    diff_digest = _digest(analysis["diff_digest"], label="analysis.diff_digest")

    changed = analysis["changed_paths"]
    if not isinstance(changed, list) or not changed:
        raise ValueError("analysis.changed_paths must be a non-empty list")
    changed_paths = sorted(
        {
            jsonutil.safe_relative_path(path, "analysis.changed_paths")
            for path in changed
        }
    )

    symbols = analysis["symbols"]
    if not isinstance(symbols, list):
        raise ValueError("analysis.symbols must be a list")
    normalized_symbols = sorted(
        (_normalize_symbol(symbol) for symbol in symbols),
        key=lambda symbol: (
            symbol["path"],
            symbol["start_line"],
            symbol["role"],
            symbol["name"],
            symbol["revision"],
        ),
    )

    findings = analysis["findings"]
    if not isinstance(findings, list):
        raise ValueError("analysis.findings must be a list")
    normalized_findings = sorted(
        (
            _normalize_finding(finding, schema_version=schema_version)
            for finding in findings
        ),
        key=lambda finding: (
            finding["kind"],
            finding["statement"],
            finding["confidence"],
            tuple(finding["evidence_refs"]),
        ),
    )

    return {
        "diff_digest": diff_digest,
        "changed_paths": changed_paths,
        "symbols": normalized_symbols,
        "findings": normalized_findings,
    }


def canonical_analysis_bytes(
    analysis: Mapping[str, Any], *, schema_version: int = 2
) -> bytes:
    """Return the canonical analysis encoding bound by the plan digest."""
    return jsonutil.canonical_bytes(
        _normalize_analysis(analysis, schema_version=schema_version)
    )


def analysis_digest(
    analysis: Mapping[str, Any], *, schema_version: int = 2
) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            canonical_analysis_bytes(analysis, schema_version=schema_version)
        ).hexdigest()
    )


def _isolation_user(value: Any) -> str:
    """Accept only a non-root numeric uid or uid:gid pair.

    ``root`` is rejected case-insensitively even though it is not numeric, so
    the error names the actual policy violation. Leading zeroes and signs are
    rejected rather than interpreted, which keeps the accepted form explicit.
    """
    text = _text(value, label="isolation.user")
    if text.casefold() == "root":
        raise ValueError("isolation.user must not be root")
    parts = text.split(":")
    if len(parts) not in (1, 2) or not all(
        _USER_ID.fullmatch(part) for part in parts
    ):
        raise ValueError(
            "isolation.user must be a numeric uid or uid:gid"
        )
    identifiers = [int(part) for part in parts]
    if identifiers[0] == 0:
        raise ValueError("isolation.user must not use uid 0")
    if len(identifiers) == 2 and identifiers[1] == 0:
        raise ValueError("isolation.user must not use gid 0")
    if any(identifier > _MAX_USER_ID for identifier in identifiers):
        raise ValueError("isolation.user uid/gid is out of range")
    return text


def _isolation(value: Any) -> dict[str, Any]:
    _object(
        value,
        required={
            "network",
            "user",
            "read_only_root",
            "cap_drop",
            "no_new_privileges",
            "seccomp",
        },
        optional={"seccomp_profile_digest"},
    )
    network = _text(value["network"], label="isolation.network")
    if network != "none":
        raise ValueError("isolation.network must be none")
    user = _isolation_user(value["user"])
    if value["read_only_root"] is not True:
        raise ValueError("isolation.read_only_root must be true")
    caps = value["cap_drop"]
    if (
        not isinstance(caps, list)
        or not caps
        or any(not isinstance(cap, str) or not cap.strip() for cap in caps)
        or "ALL" not in caps
    ):
        raise ValueError("isolation.cap_drop must include ALL")
    if value["no_new_privileges"] is not True:
        raise ValueError("isolation.no_new_privileges must be true")
    seccomp = _text(value["seccomp"], label="isolation.seccomp")
    if seccomp not in _SECCOMP_PROFILES:
        raise ValueError(
            "isolation.seccomp must be runtime/default or docker/default"
        )
    normalized = {
        "network": network,
        "user": user,
        "read_only_root": True,
        "cap_drop": sorted(set(caps)),
        "no_new_privileges": True,
        "seccomp": seccomp,
    }
    if "seccomp_profile_digest" in value:
        normalized["seccomp_profile_digest"] = _digest(
            value["seccomp_profile_digest"], label="isolation.seccomp_profile_digest"
        )
    return normalized


def _intel(value: Any) -> dict[str, Any]:
    _object(
        value,
        required={"snapshot", "collected_at", "content_digest", "sources"},
    )
    snapshot = jsonutil.safe_relative_path(value["snapshot"], "intel.snapshot")
    collected_at = jsonutil.require_rfc3339(
        value["collected_at"], "intel.collected_at"
    )
    content_digest = _digest(value["content_digest"], label="intel.content_digest")
    sources = value["sources"]
    if not isinstance(sources, list) or not sources:
        raise ValueError("intel.sources must be a non-empty list")
    normalized_sources = []
    for source in sources:
        text = _text(source, label="intel.sources")
        if not text.startswith("https://") or any(c.isspace() for c in text):
            raise ValueError("intel.sources must contain https URLs")
        normalized_sources.append(text)
    return {
        "snapshot": snapshot,
        "collected_at": collected_at,
        "content_digest": content_digest,
        "sources": sorted(set(normalized_sources)),
    }


def _expected_exit(value: Any) -> dict[str, int]:
    _object(
        value,
        required={"normal", "candidate_clean"},
        optional={"candidate_asan"},
    )
    result = {}
    for key, amount in value.items():
        if type(amount) is not int or not 0 <= amount <= 255:
            raise ValueError(f"expected_exit.{key} must be an exit code")
        result[key] = amount
    return result


def _toolchain_value(value: Any, label: str) -> Any:
    """Validate the case toolchain as a small, JSON-safe object graph."""
    if value is None or type(value) in (str, bool, int):
        return value
    if isinstance(value, float):
        raise ValueError(f"{label} must not contain a floating-point value")
    if isinstance(value, list):
        return [
            _toolchain_value(item, f"{label}[{index}]")
            for index, item in enumerate(value)
        ]
    if isinstance(value, dict):
        if not value:
            raise ValueError(f"{label} must not be empty")
        result = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(f"{label} keys must be non-empty strings")
            result[key] = _toolchain_value(item, f"{label}.{key}")
        return result
    raise ValueError(f"{label} contains an unsupported value")


def _optional_digest(value: Any, *, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label=label)


def _build_spec(value: Any) -> dict[str, Any]:
    """Accept the structured build input; T13 owns the build semantics.

    TODO(T13): implement the §5 normalization of the seven closed flags
    (``-I -L -l -D -U -isystem -include``), preserve order, compare the
    ``compile_flags`` multiset with ``build_spec.declared_compile_flags`` and
    add positive/negative tests. T10 must not pretend raw list equality is the
    §5 rule.
    """
    if not isinstance(value, dict):
        raise ValueError("build_spec must be a JSON object")
    try:
        jsonutil.canonical_bytes(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"build_spec must be canonical JSON: {error}") from error
    return value


def _compile_flags(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("compile_flags must be a list")
    flags = []
    for flag in value:
        if not isinstance(flag, str):
            raise ValueError("compile_flags must contain only strings")
        flag.encode("utf-8")
        flags.append(flag)
    return flags


def _build_ref(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    _object(
        value,
        required={
            "source_job_id",
            "generation",
            "build_inputs_digest",
            "artifacts",
        },
    )
    generation = value["generation"]
    if type(generation) is not int or generation < 0:
        raise ValueError("build_ref.generation must be a non-negative integer")
    artifacts = _object(
        value["artifacts"],
        required={"vulnerable", "fixed"},
    )
    normalized_artifacts = {}
    for version in ("vulnerable", "fixed"):
        # ``fuzzer_digest`` (改9, T12 C): a guided validation reuses both
        # campaign products; ``artifact_digest`` stays the replay parser.
        artifact = _object(
            artifacts[version],
            required={"artifact_digest", "build_log_digest"},
            optional={"fuzzer_digest"},
        )
        normalized_artifacts[version] = {
            "artifact_digest": _digest(
                artifact["artifact_digest"],
                label=f"build_ref.artifacts.{version}.artifact_digest",
            ),
            "build_log_digest": _digest(
                artifact["build_log_digest"],
                label=f"build_ref.artifacts.{version}.build_log_digest",
            ),
        }
        if "fuzzer_digest" in artifact:
            normalized_artifacts[version]["fuzzer_digest"] = _digest(
                artifact["fuzzer_digest"],
                label=f"build_ref.artifacts.{version}.fuzzer_digest",
            )
    if len({"fuzzer_digest" in item for item in normalized_artifacts.values()}) != 1:
        raise ValueError(
            "build_ref.artifacts must bind fuzzer_digest for both versions or neither"
        )
    return {
        "source_job_id": _text(
            value["source_job_id"], label="build_ref.source_job_id"
        ),
        "generation": generation,
        "build_inputs_digest": _digest(
            value["build_inputs_digest"], label="build_ref.build_inputs_digest"
        ),
        "artifacts": normalized_artifacts,
    }


def _plan_v2_extras(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize the eleven Plan v2 additions, preserving explicit nulls.

    TODO(T13): ``compile_flags`` is currently validated as a list[str] only.
    The §5 normalization must eventually require consistency with
    ``build_spec.declared_compile_flags`` (order-preserving multiset), and the
    normalized comparison needs positive/negative tests before this note can
    be removed.
    """
    schema_version = plan["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION_V2:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION_V2} for a v2 plan")
    round_no = plan["round_no"]
    if round_no is not None and (type(round_no) is not int or round_no < 1):
        raise ValueError("round_no must be null or a positive integer")
    family_id = _text(plan["family_id"], label="family_id")
    parent_job_id = _text(plan["parent_job_id"], label="parent_job_id")
    for label, value in (("family_id", family_id), ("parent_job_id", parent_job_id)):
        try:
            uuid.UUID(value)
        except (TypeError, ValueError) as error:
            raise ValueError(f"{label} must be a UUID") from error
    if family_id != parent_job_id:
        raise ValueError("family_id must equal parent_job_id")
    return {
        "schema_version": schema_version,
        "family_id": family_id,
        "parent_job_id": parent_job_id,
        "round_no": round_no,
        "parent_approval_digest": _optional_digest(
            plan["parent_approval_digest"], label="parent_approval_digest"
        ),
        "envelope_digest": _digest(
            plan["envelope_digest"], label="envelope_digest"
        ),
        "build_ref": _build_ref(plan["build_ref"]),
        "build_spec": _build_spec(plan["build_spec"]),
        "compile_flags": _compile_flags(plan["compile_flags"]),
        "experiment_digest": _optional_digest(
            plan["experiment_digest"], label="experiment_digest"
        ),
        "build_provenance_rules_version": _text(
            plan["build_provenance_rules_version"],
            label="build_provenance_rules_version",
        ),
    }


def _validate_plan_v2_cross_fields(
    extras: Mapping[str, Any], inputs: dict[str, Any] | None
) -> None:
    """Enforce the Plan v2 identity/round/build cross-field invariants.

    The eleven v2 fields are individually optional-shaped (``null`` is a
    meaningful value), so the contract is only complete once the combinations
    are checked. The plan body does not carry the exploration mode, so this
    pure validator cannot tell a guided round 1 (a later plan) from a fixed
    round 1 (the first plan); ``state.freeze_plan`` applies that mode-sensitive
    rule. Here a round plan with no parent approval is the fixed-first shape,
    while every plan with a parent approval may or may not reuse a build:

    * a campaign has no replay inputs, build or ExperimentSpec;
    * a round plan always has replay inputs;
    * no-parent-approval is only valid for fixed ``round_no=1`` with no build
      and no ExperimentSpec;
    * a parent approval permits a null or non-null ``build_ref``;
    * a non-null ``build_ref`` always carries its ExperimentSpec, while a
      non-reuse validation may carry an ExperimentSpec without a build.
    """
    round_no = extras["round_no"]
    parent_approval_digest = extras["parent_approval_digest"]
    build_ref = extras["build_ref"]
    experiment_digest = extras["experiment_digest"]

    if round_no is None:
        if inputs is not None:
            raise ValueError("campaign plans must have inputs=null")
        if build_ref is not None:
            raise ValueError("campaign plans must have build_ref=null")
        if experiment_digest is not None:
            raise ValueError("campaign plans must have experiment_digest=null")
        if parent_approval_digest is not None:
            raise ValueError(
                "campaign plans must have parent_approval_digest=null"
            )
    else:
        if inputs is None:
            raise ValueError("round plans require inputs")
        if parent_approval_digest is None:
            if round_no != 1:
                raise ValueError(
                    "rounds after the first require parent_approval_digest"
                )
            if build_ref is not None:
                raise ValueError("the first round plan must have build_ref=null")
            if experiment_digest is not None:
                raise ValueError(
                    "the first round plan must have experiment_digest=null"
                )

    if build_ref is not None and experiment_digest is None:
        raise ValueError("build_ref requires experiment_digest")


def _build_ref_v3(value: Any, *, ecosystem: str) -> dict[str, Any] | None:
    if value is None:
        return None
    _object(
        value,
        required={
            "source_job_id",
            "generation",
            "build_inputs_digest",
            "artifacts",
        },
    )
    generation = value["generation"]
    if type(generation) is not int or generation < 0:
        raise ValueError("build_ref.generation must be a non-negative integer")
    artifacts = _object(value["artifacts"], required={"vulnerable", "fixed"})
    normalized_artifacts: dict[str, dict[str, str]] = {}
    for version in ("vulnerable", "fixed"):
        required_keys = {"artifact_digest", "build_log_digest"}
        optional_keys = {"fuzzer_digest", "dependency_provenance_digest"}
        if ecosystem == "python":
            required_keys = required_keys | {"dependency_provenance_digest"}
            optional_keys = set()
        artifact = _object(
            artifacts[version],
            required=required_keys,
            optional=optional_keys,
        )
        entry: dict[str, str] = {
            "artifact_digest": _digest(
                artifact["artifact_digest"],
                label=f"build_ref.artifacts.{version}.artifact_digest",
            ),
            "build_log_digest": _digest(
                artifact["build_log_digest"],
                label=f"build_ref.artifacts.{version}.build_log_digest",
            ),
        }
        if "fuzzer_digest" in artifact:
            entry["fuzzer_digest"] = _digest(
                artifact["fuzzer_digest"],
                label=f"build_ref.artifacts.{version}.fuzzer_digest",
            )
        if "dependency_provenance_digest" in artifact:
            entry["dependency_provenance_digest"] = _digest(
                artifact["dependency_provenance_digest"],
                label=f"build_ref.artifacts.{version}.dependency_provenance_digest",
            )
        normalized_artifacts[version] = entry
    if len({"fuzzer_digest" in item for item in normalized_artifacts.values()}) != 1:
        raise ValueError(
            "build_ref.artifacts must bind fuzzer_digest for both versions or neither"
        )
    if (
        len(
            {
                "dependency_provenance_digest" in item
                for item in normalized_artifacts.values()
            }
        )
        != 1
    ):
        raise ValueError(
            "build_ref.artifacts must bind dependency_provenance_digest for both "
            "versions or neither"
        )
    return {
        "source_job_id": _text(
            value["source_job_id"], label="build_ref.source_job_id"
        ),
        "generation": generation,
        "build_inputs_digest": _digest(
            value["build_inputs_digest"], label="build_ref.build_inputs_digest"
        ),
        "artifacts": normalized_artifacts,
    }


def _normalize_plan_v3(
    plan: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and normalize Plan v3 (38 input keys / 37 hashed keys, §7.2)."""
    _object(plan, required=set(_PLAN_V3_FIELDS))
    schema_version = plan["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION_V3:
        raise ValueError("schema_version must be integer 3 for a v3 plan")

    cve_id = _text(plan["cve_id"], label="cve_id")
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("cve_id must match CVE-YYYY-NNNN")

    family_id = _text(plan["family_id"], label="family_id")
    parent_job_id = _text(plan["parent_job_id"], label="parent_job_id")
    for label, val in (("family_id", family_id), ("parent_job_id", parent_job_id)):
        try:
            uuid.UUID(val)
        except (TypeError, ValueError) as error:
            raise ValueError(f"{label} must be a UUID") from error
    if family_id != parent_job_id:
        raise ValueError("family_id must equal parent_job_id")

    round_no = plan["round_no"]
    if round_no is not None and (type(round_no) is not int or round_no < 1):
        raise ValueError("round_no must be null or a positive integer")

    parent_approval_digest = _optional_digest(
        plan["parent_approval_digest"], label="parent_approval_digest"
    )
    envelope_digest_val = _digest(plan["envelope_digest"], label="envelope_digest")
    policy_version = _text(plan["policy_version"], label="policy_version")

    ecosystem = plan["ecosystem"]
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        raise ValueError(f"ecosystem must be one of {sorted(ECOSYSTEMS)}")
    toolchain_profile = _envelope_text(
        plan["toolchain_profile"], label="toolchain_profile"
    )
    intake_digest = _optional_digest(plan["intake_digest"], label="intake_digest")
    case_id = (
        None if plan["case_id"] is None else _text(plan["case_id"], label="case_id")
    )
    case_config_digest = _optional_digest(
        plan["case_config_digest"], label="case_config_digest"
    )
    dependencies_digest = _optional_digest(
        plan["dependencies_digest"], label="dependencies_digest"
    )
    dependency_lock_digest = _optional_digest(
        plan["dependency_lock_digest"], label="dependency_lock_digest"
    )

    if intake_digest is not None:
        # cve_auto mode
        if case_id is not None or case_config_digest is not None:
            raise ValueError(
                "cve_auto plan requires case_id=null and case_config_digest=null"
            )
    else:
        # registered_case mode
        if case_id is None or case_config_digest is None or dependencies_digest is None:
            raise ValueError(
                "registered_case plan requires case_id, case_config_digest and "
                "dependencies_digest"
            )

    repository = _object(
        plan["repository"],
        required={"origin", "bundle_digest", "patch_digest"},
    )
    origin = _text(repository["origin"], label="repository.origin")
    if not origin.startswith(("https://", "fixture://")) or any(
        ch.isspace() for ch in origin
    ):
        raise ValueError("repository.origin must be https:// or fixture:// without spaces")
    revisions = _object(plan["revisions"], required={"vulnerable", "fixed"})
    vulnerable = _git_oid(revisions["vulnerable"], label="revisions.vulnerable")
    fixed = _git_oid(revisions["fixed"], label="revisions.fixed")
    if len(vulnerable) != len(fixed):
        raise ValueError("revisions must use the same Git object format")

    image_digest = _digest(plan["image_digest"], label="image_digest")
    platform = _text(plan["platform"], label="platform")
    toolchain = _toolchain_value(plan["toolchain"], "toolchain")

    raw_asan_options = plan["asan_options"]
    compile_flags = _compile_flags(plan["compile_flags"])
    if ecosystem == "python":
        if raw_asan_options is not None:
            raise ValueError("python plan requires asan_options=null")
        if compile_flags:
            raise ValueError("python plan requires compile_flags=[]")
        if dependency_lock_digest is None:
            raise ValueError("python plan requires non-null dependency_lock_digest")
        asan_options: str | None = None
    else:
        asan_options = _text(raw_asan_options, label="asan_options")

    build_spec = _build_spec(plan["build_spec"])
    declared_build_recipe_digest = _digest(
        plan["build_recipe_digest"], label="build_recipe_digest"
    )
    computed_build_recipe_digest = jsonutil.digest_json(build_spec)
    if declared_build_recipe_digest != computed_build_recipe_digest:
        raise ValueError("build_recipe_digest does not match build_spec")

    driver_spec = validate_driver_spec(plan["driver_spec"])
    declared_driver_digest = _digest(plan["driver_digest"], label="driver_digest")
    computed_driver_digest = jsonutil.digest_json(driver_spec)
    if declared_driver_digest != computed_driver_digest:
        raise ValueError("driver_digest does not match driver_spec")

    oracle_spec = validate_oracle_spec(plan["oracle_spec"])
    declared_oracle_digest = _digest(
        plan["oracle_spec_digest"], label="oracle_spec_digest"
    )
    computed_oracle_digest = jsonutil.digest_json(oracle_spec)
    if declared_oracle_digest != computed_oracle_digest:
        raise ValueError("oracle_spec_digest does not match oracle_spec")

    build_ref = _build_ref_v3(plan["build_ref"], ecosystem=ecosystem)
    experiment_digest = _optional_digest(
        plan["experiment_digest"], label="experiment_digest"
    )
    build_provenance_rules_version = _text(
        plan["build_provenance_rules_version"],
        label="build_provenance_rules_version",
    )

    if plan["inputs"] is None:
        normalized_inputs = None
    else:
        inputs = _object(plan["inputs"], required={"candidate", "normal"})
        normalized_inputs = {
            "candidate": _digest(inputs["candidate"], label="inputs.candidate"),
            "normal": _digest(inputs["normal"], label="inputs.normal"),
        }

    _validate_plan_v2_cross_fields(
        {
            "round_no": round_no,
            "parent_approval_digest": parent_approval_digest,
            "build_ref": build_ref,
            "experiment_digest": experiment_digest,
        },
        normalized_inputs,
    )

    analysis = _normalize_analysis(plan["analysis"], schema_version=SCHEMA_VERSION_V3)
    computed_analysis_digest = jsonutil.digest_json(analysis)
    declared_analysis_digest = _digest(plan["analysis_digest"], label="analysis_digest")
    if declared_analysis_digest != computed_analysis_digest:
        raise ValueError("analysis_digest does not match the supplied analysis")

    normalized = {
        "schema_version": SCHEMA_VERSION_V3,
        "cve_id": cve_id,
        "case_id": case_id,
        "case_config_digest": case_config_digest,
        "family_id": family_id,
        "parent_job_id": parent_job_id,
        "round_no": round_no,
        "parent_approval_digest": parent_approval_digest,
        "envelope_digest": envelope_digest_val,
        "policy_version": policy_version,
        "ecosystem": ecosystem,
        "toolchain_profile": toolchain_profile,
        "intake_digest": intake_digest,
        "repository": {
            "origin": origin,
            "bundle_digest": _digest(
                repository["bundle_digest"], label="repository.bundle_digest"
            ),
            "patch_digest": _digest(
                repository["patch_digest"], label="repository.patch_digest"
            ),
        },
        "revisions": {"vulnerable": vulnerable, "fixed": fixed},
        "dependencies_digest": dependencies_digest,
        "dependency_lock_digest": dependency_lock_digest,
        "image_digest": image_digest,
        "platform": platform,
        "toolchain": toolchain,
        "asan_options": asan_options,
        "build_spec": build_spec,
        "build_recipe_digest": computed_build_recipe_digest,
        "compile_flags": compile_flags,
        "build_ref": build_ref,
        "driver_spec": driver_spec,
        "driver_digest": computed_driver_digest,
        "build_provenance_rules_version": build_provenance_rules_version,
        "oracle_spec": oracle_spec,
        "oracle_spec_digest": computed_oracle_digest,
        "inputs": normalized_inputs,
        "expected_exit": _expected_exit(plan["expected_exit"]),
        "limits": _limits_v3(plan["limits"], require_all=True),
        "isolation": _isolation(plan["isolation"]),
        "intel": _intel(plan["intel"]),
        "analysis_digest": computed_analysis_digest,
        "experiment_digest": experiment_digest,
    }
    return normalized, analysis


def _normalize_plan(plan: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(plan, dict):
        raise ValueError("expected a JSON object")
    if (
        "schema_version" in plan
        and type(plan["schema_version"]) is int
        and plan["schema_version"] == SCHEMA_VERSION_V3
    ):
        return _normalize_plan_v3(plan)
    is_v2 = "schema_version" in plan
    extras = None
    if is_v2:
        _object(plan, required=set(_PLAN_FIELDS) | _PLAN_V2_EXTRA)
        extras = _plan_v2_extras(plan)
    else:
        _object(plan, required=set(_PLAN_FIELDS))
    case_id = _text(plan["case_id"], label="case_id")
    cve_id = _text(plan["cve_id"], label="cve_id")
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("cve_id must match CVE-YYYY-NNNN")

    repository = _object(
        plan["repository"],
        required={"origin", "bundle_digest", "patch_digest"},
    )
    origin = _text(repository["origin"], label="repository.origin")
    if not origin.startswith(("https://", "fixture://")):
        raise ValueError("repository.origin must be https:// or fixture://")
    if any(character.isspace() for character in origin):
        raise ValueError("repository.origin must not contain whitespace")

    revisions = _object(
        plan["revisions"],
        required={"vulnerable", "fixed"},
    )
    vulnerable = _git_oid(revisions["vulnerable"], label="revisions.vulnerable")
    fixed = _git_oid(revisions["fixed"], label="revisions.fixed")
    if len(vulnerable) != len(fixed):
        raise ValueError("revisions must use the same Git object format")

    if is_v2 and plan["inputs"] is None:
        normalized_inputs = None
    else:
        inputs = _object(plan["inputs"], required={"candidate", "normal"})
        normalized_inputs = {
            "candidate": _digest(inputs["candidate"], label="inputs.candidate"),
            "normal": _digest(inputs["normal"], label="inputs.normal"),
        }
    if extras is not None:
        _validate_plan_v2_cross_fields(extras, normalized_inputs)

    asan_signature = normalize_asan_signature(plan["asan_signature"])

    platform = _text(plan["platform"], label="platform")
    toolchain = _toolchain_value(plan["toolchain"], "toolchain")
    asan_options = _text(plan["asan_options"], label="asan_options")

    analysis = _normalize_analysis(plan["analysis"])
    computed_analysis_digest = (
        "sha256:" + hashlib.sha256(jsonutil.canonical_bytes(analysis)).hexdigest()
    )
    declared_analysis_digest = _digest(
        plan["analysis_digest"], label="analysis_digest"
    )
    if declared_analysis_digest != computed_analysis_digest:
        raise ValueError("analysis_digest does not match the supplied analysis")

    declared_build_recipe_digest = _digest(
        plan["build_recipe_digest"], label="build_recipe_digest"
    )
    if extras is not None:
        computed_build_recipe_digest = (
            "sha256:"
            + hashlib.sha256(
                jsonutil.canonical_bytes(extras["build_spec"])
            ).hexdigest()
        )
        if declared_build_recipe_digest != computed_build_recipe_digest:
            raise ValueError("build_recipe_digest does not match build_spec")
        build_recipe_digest = computed_build_recipe_digest
    else:
        build_recipe_digest = declared_build_recipe_digest

    normalized = {
        "case_id": case_id,
        "cve_id": cve_id,
        "case_config_digest": _digest(
            plan["case_config_digest"], label="case_config_digest"
        ),
        "repository": {
            "origin": origin,
            "bundle_digest": _digest(
                repository["bundle_digest"], label="repository.bundle_digest"
            ),
            "patch_digest": _digest(
                repository["patch_digest"], label="repository.patch_digest"
            ),
        },
        "revisions": {"vulnerable": vulnerable, "fixed": fixed},
        "dependencies_digest": _digest(
            plan["dependencies_digest"], label="dependencies_digest"
        ),
        "image_digest": _digest(plan["image_digest"], label="image_digest"),
        "platform": platform,
        "toolchain": toolchain,
        "asan_options": asan_options,
        "build_recipe_digest": build_recipe_digest,
        "harness_digest": _digest(plan["harness_digest"], label="harness_digest"),
        "inputs": normalized_inputs,
        "expected_exit": _expected_exit(plan["expected_exit"]),
        "asan_signature": asan_signature,
        "limits": _limits(plan["limits"], require_all=True),
        "isolation": _isolation(plan["isolation"]),
        "intel": _intel(plan["intel"]),
        "analysis_digest": computed_analysis_digest,
        "policy_version": _text(plan["policy_version"], label="policy_version"),
    }
    if extras is not None:
        normalized.update(extras)
    return normalized, analysis


def canonical_plan_bytes(plan: Mapping[str, Any]) -> bytes:
    """Validate plan fields and return sorted, compact, UTF-8 JSON bytes.

    The digest rule is intentionally explicit: only the normalized fields are
    included, keys are sorted, there is no insignificant whitespace, and
    non-ASCII text is encoded as UTF-8. The full analysis document is bound by
    ``analysis_digest`` rather than inlined into this encoding.
    """
    normalized, _ = _normalize_plan(plan)
    return jsonutil.canonical_bytes(normalized)


def plan_digest(plan: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_plan_bytes(plan)).hexdigest()


def plan_summary(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Return the concise, review-facing summary stored with a frozen plan."""
    normalized, analysis = _normalize_plan(plan)
    facts = sum(1 for finding in analysis["findings"] if finding["kind"] == "fact")
    hypotheses = len(analysis["findings"]) - facts
    if normalized.get("schema_version") == SCHEMA_VERSION_V3:
        return {
            "schema_version": SCHEMA_VERSION_V3,
            "case_id": normalized["case_id"],
            "cve_id": normalized["cve_id"],
            "ecosystem": normalized["ecosystem"],
            "toolchain_profile": normalized["toolchain_profile"],
            "intake_digest": normalized["intake_digest"],
            "dependencies_digest": normalized["dependencies_digest"],
            "driver_digest": normalized["driver_digest"],
            "oracle_spec_digest": normalized["oracle_spec_digest"],
            "revisions": normalized["revisions"],
            "changed_paths": analysis["changed_paths"],
            "findings": {"facts": facts, "hypotheses": hypotheses},
            "inputs": normalized["inputs"],
            "expected_exit": normalized["expected_exit"],
            "platform": normalized["platform"],
            "toolchain": normalized["toolchain"],
            "asan_options": normalized["asan_options"],
            "limits": normalized["limits"],
            "isolation": normalized["isolation"],
            "intel": {
                "snapshot": normalized["intel"]["snapshot"],
                "collected_at": normalized["intel"]["collected_at"],
                "content_digest": normalized["intel"]["content_digest"],
            },
            "analysis_digest": normalized["analysis_digest"],
            "policy_version": normalized["policy_version"],
        }
    return {
        "case_id": normalized["case_id"],
        "cve_id": normalized["cve_id"],
        "revisions": normalized["revisions"],
        "changed_paths": analysis["changed_paths"],
        "findings": {"facts": facts, "hypotheses": hypotheses},
        "inputs": normalized["inputs"],
        "expected_exit": normalized["expected_exit"],
        "platform": normalized["platform"],
        "toolchain": normalized["toolchain"],
        "asan_options": normalized["asan_options"],
        "asan_signature": normalized["asan_signature"],
        "limits": normalized["limits"],
        "isolation": normalized["isolation"],
        "intel": {
            "snapshot": normalized["intel"]["snapshot"],
            "collected_at": normalized["intel"]["collected_at"],
            "content_digest": normalized["intel"]["content_digest"],
        },
        "analysis_digest": normalized["analysis_digest"],
        "policy_version": normalized["policy_version"],
    }
