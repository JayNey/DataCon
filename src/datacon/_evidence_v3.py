"""Evidence v3 offline verification engine (T17b, interface-contract-delta §8/§8.1).

Kept as an internal sibling module so ``datacon.evidence`` exposes the single
public API while v3 verification logic stays strictly typed and cleanly
isolated from frozen v1/v2 code paths.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import PurePosixPath
import re
from typing import Any, Callable, Mapping
import uuid

from datacon import build_patch, build_provenance, contracts, jsonutil
from datacon.asan import has_asan_diagnostic, parse_asan, signature_matches
from datacon.tools import safe_http
from datacon.tools.intel_evidence import IntelEvidenceError, verify_intel_documents
from datacon.tools.model_outlet import (
    MODEL_AUDIT_FIELDS,
    MODEL_AUDIT_OUTCOMES,
    OutletError,
    validate_model_audit_document,
)
from datacon.verdict import reason_allowed_v3

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_REASON_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_STACK_FRAME_RE = re.compile(r"^\s*#([0-9]+)\b(.*)$")
_REPLAY_VERSIONS = ("vulnerable", "fixed")
_REPLAY_PHASES = ("normal", "candidate_1", "candidate_2")
_CANDIDATE_PHASES = ("candidate_1", "candidate_2")
_V3_BUNDLE_KINDS = frozenset({"execution", "blocked", "campaign"})
_VERDICTS = frozenset(
    {"REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE", "BLOCKED", "FAILED"}
)
_V3_PARTIAL_INCONCLUSIVE_REASONS = frozenset(
    {
        "BUDGET_EXHAUSTED",
        "EVIDENCE_INCOMPLETE",
        "NOT_COMPARABLE",
        "RESOURCE_LIMITED",
        "RUN_INCOMPLETE",
        "TIMEOUT",
    }
)
_V3_MANIFEST_FIELDS = frozenset(
    {
        "schema_version",
        "bundle_kind",
        "job_id",
        "family_id",
        "parent_job_id",
        "round_no",
        "plan_digest",
        "envelope_digest",
        "experiment_digest",
        "build_provenance_rules_version",
        "verdict",
        "reason_code",
        "created_at",
        "build_ref",
        "reuse_origin",
        "ecosystem",
        "toolchain_profile",
        "oracle_spec_digest",
        "driver_digest",
        "intake_digest",
        "files",
    }
)
_V3_FIXED_PATH_ROLES = {
    "report.json": "report_json",
    "report.md": "report_markdown",
    "plan.json": "plan",
    "envelope.json": "envelope",
    "budget/snapshot.json": "budget_snapshot",
    "budget/ledger.json": "budget_ledger",
    "budget/charges.json": "budget_charge",
    "metadata/execution.json": "execution_metadata",
    "metadata/probe.json": "probe",
    "metadata/case.json": "case_config",
    "review.json": "review",
    "admission.json": "admission",
    "model/audit.json": "model_audit",
    "intel/snapshot.json": "intel_snapshot",
    "intel/license.json": "license_record",
    "intake/manifest.json": "intake_manifest",
    "verify/oracle_trace.json": "oracle_trace",
    "driver/draft_audit.json": "driver_draft_audit",
    "build/diagnose_patches.json": "build_diagnose_patches",
}
_V3_FIXED_ROLE_PATHS = {role: path for path, role in _V3_FIXED_PATH_ROLES.items()}
_V3_BUILD_ROLES = frozenset(
    {
        "build_metadata",
        "build_log",
        "build_artifact",
        "build_provenance",
        "dependency_provenance",
        "build_diagnose_patches",
    }
)
_V3_REPLAY_ROLES = frozenset(
    {
        "normal_output",
        "normal_error",
        "asan_log",
        "replay_stdout",
        "replay_stderr",
        "replay_metadata",
    }
)
_V3_BUILD_PROVENANCE_FACES = frozenset(build_provenance.FACE_FILENAMES.values())
_MODEL_OUTPUT_KINDS = frozenset(
    {"hypothesis", "driver_draft", "build_patch_suggestion"}
)
_V3_MODEL_CALL_FIELDS = frozenset(
    {
        "call_id",
        "output_kind",
        "job_id",
        "stage",
        "provider",
        "model_version",
        "prompt_version",
        "allowed_fields_digest",
        "redaction_version",
        "request_digest",
        "response_digest",
        "duration_seconds",
        "outcome",
        "record_digest",
    }
)
_V3_MODEL_SUMMARY_CALL_KEYS = (
    "call_id",
    "output_kind",
    "provider",
    "model_version",
    "prompt_version",
    "allowed_fields_digest",
    "redaction_version",
    "outcome",
    "record_digest",
)
_DRIVER_DRAFT_AUDIT_FIELDS = frozenset(
    {
        "schema_version",
        "model_audit_digest",
        "prompt_version",
        "static_policy_version",
        "static_analyzer",
        "static_check_passed",
        "static_findings",
        "driver_digest",
        "approved_by_review_digest",
    }
)
_STATIC_ANALYZERS = frozenset({"python_ast_whitelist", "tree_sitter_c_cpp"})
_DEP_PROV_FIELDS = frozenset(
    {
        "schema_version",
        "ecosystem",
        "interpreter_version",
        "python_flags",
        "cutoff_timestamp",
        "packages",
        "lock_digest",
    }
)
_DEP_PROV_PKG_FIELDS = frozenset(
    {"name", "version", "filename", "sha256", "source_url"}
)
_ORACLE_TRACE_FIELDS = frozenset(
    {
        "schema_version",
        "oracle_spec_digest",
        "oracle_rules_version",
        "replays",
        "verdict",
        "reason_code",
    }
)
_ORACLE_TRACE_REPLAY_FIELDS = frozenset(
    {
        "version",
        "phase",
        "attempt_no",
        "observed_signal",
        "matched_anchors",
        "canary_token",
        "canary_token_digest",
        "canary_triggered",
        "pass",
    }
)
_REPORT_INTAKE_FIELDS = frozenset(
    {"cve_id", "ecosystem", "intake_digest", "artifact_source_kind"}
)
_REPORT_ORACLE_FIELDS = frozenset(
    {"kind", "match_mode", "oracle_rules_version", "oracle_spec_digest"}
)
_REPORT_BUILD_DIAGNOSE_FIELDS = frozenset(
    {
        "rounds_used",
        "applied_patches_count",
        "rule_patches_count",
        "model_patches_count",
        "effective_build_spec_digest",
    }
)
_REPORT_DEP_PROV_FIELDS = frozenset(
    {
        "interpreter_version",
        "python_flags",
        "lock_digest",
        "packages_count",
        "comparable",
    }
)
_REPORT_INTEL_V3_FIELDS = frozenset(
    {"mode", "content_digest", "sources_count", "spdx_id", "redirect_chain_digests"}
)
_INTEL_SNAPSHOT_V3_FIELDS = frozenset(
    {"schema_version", "case_id", "cve_id", "collected_at", "sources", "content_digest"}
)
_INTEL_SNAPSHOT_V3_SOURCE_FIELDS = frozenset(
    {
        "provider",
        "source_url",
        "fetched_at",
        "http_status",
        "snapshot_digest",
        "redirect_chain_digest",
        "body_base64",
    }
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(data: bytes) -> str:
    return "sha256:" + _sha256(data)


def _uuid(value: Any, label: str, err_cls: type[Exception], *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as error:
        raise err_cls("INVALID_MANIFEST", f"manifest {label} must be a UUID") from error


def _req_digest(value: Any, label: str, err_cls: type[Exception], *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise err_cls("INVALID_MANIFEST", f"{label} must be a sha256 digest")
    return value


def _req_text(value: Any, label: str, err_cls: type[Exception]) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or build_provenance.has_control_chars(value)
    ):
        raise err_cls(
            "INVALID_MANIFEST",
            f"{label} must be a trimmed non-empty string without control characters",
        )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise err_cls("INVALID_MANIFEST", f"{label} is not valid UTF-8") from error
    return value


def _digest_json(value: Any, label: str, err_cls: type[Exception]) -> str:
    try:
        return jsonutil.digest_json(value)
    except (TypeError, ValueError) as error:
        raise err_cls(
            "INVALID_MANIFEST",
            f"{label} cannot be canonically encoded as UTF-8 JSON: {error}",
        ) from error


def _parse_json(data: Mapping[str, bytes], relative: str, err_cls: type[Exception]) -> dict[str, Any]:
    raw = data.get(relative)
    if raw is None:
        raise err_cls("INVALID_MANIFEST", f"required evidence file is missing: {relative}")
    try:
        parsed = jsonutil.loads_strict(raw)
    except jsonutil.StrictJsonError as error:
        raise err_cls("INVALID_MANIFEST", f"{relative} is not valid JSON: {error}") from error
    if not isinstance(parsed, dict):
        raise err_cls("INVALID_MANIFEST", f"{relative} must be a JSON object")
    try:
        jsonutil.canonical_bytes(parsed)
    except (TypeError, ValueError) as error:
        raise err_cls(
            "INVALID_MANIFEST",
            f"{relative} contains invalid UTF-8 JSON: {error}",
        ) from error
    return parsed


def _v3_artifacts(
    value: Any,
    label: str,
    err_cls: type[Exception],
    *,
    ecosystem: str | None,
    allow_fuzzer: bool,
) -> dict[str, dict[str, str]]:
    if not isinstance(value, dict) or set(value) != set(_REPLAY_VERSIONS):
        raise err_cls(
            "INVALID_MANIFEST", f"{label} must contain exactly vulnerable and fixed"
        )
    result: dict[str, dict[str, str]] = {}
    for version in _REPLAY_VERSIONS:
        art = value.get(version)
        if not isinstance(art, dict):
            raise err_cls("INVALID_MANIFEST", f"{label}.{version} must be a JSON object")
        req_keys = {"artifact_digest", "build_log_digest"}
        opt_keys: set[str] = set()
        if ecosystem == "python":
            req_keys |= {"dependency_provenance_digest"}
        else:
            opt_keys |= {"dependency_provenance_digest"}
        if allow_fuzzer:
            opt_keys |= {"fuzzer_digest"}
        actual = set(art)
        if not req_keys <= actual or not actual <= (req_keys | opt_keys):
            raise err_cls(
                "INVALID_MANIFEST",
                f"{label}.{version} has missing or unknown fields",
            )
        entry: dict[str, str] = {}
        for field in sorted(actual):
            digest = _req_digest(art.get(field), f"{label}.{version}.{field}", err_cls)
            assert digest is not None
            entry[field] = digest
        result[version] = entry
    if len({"fuzzer_digest" in item for item in result.values()}) != 1:
        raise err_cls(
            "INVALID_MANIFEST",
            f"{label} must bind fuzzer_digest for both versions or neither",
        )
    if len({"dependency_provenance_digest" in item for item in result.values()}) != 1:
        raise err_cls(
            "INVALID_MANIFEST",
            f"{label} must bind dependency_provenance_digest for both versions or neither",
        )
    return result


def _v3_build_ref(
    value: Any, label: str, err_cls: type[Exception], *, ecosystem: str | None
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "source_job_id",
        "generation",
        "build_inputs_digest",
        "artifacts",
    }:
        raise err_cls("INVALID_MANIFEST", f"{label} has missing or unknown fields")
    generation = value.get("generation")
    if type(generation) is not int or generation < 0:
        raise err_cls(
            "INVALID_MANIFEST", f"{label}.generation must be a non-negative integer"
        )
    return {
        "source_job_id": _uuid(value.get("source_job_id"), f"{label}.source_job_id", err_cls),
        "generation": generation,
        "build_inputs_digest": _req_digest(
            value.get("build_inputs_digest"), f"{label}.build_inputs_digest", err_cls
        ),
        "artifacts": _v3_artifacts(
            value.get("artifacts"),
            f"{label}.artifacts",
            err_cls,
            ecosystem=ecosystem,
            allow_fuzzer=(ecosystem != "python"),
        ),
    }


def _v3_reuse_origin(
    value: Any,
    label: str,
    build_ref: Mapping[str, Any],
    err_cls: type[Exception],
    *,
    ecosystem: str | None,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "source_job_id",
        "source_kind",
        "generation",
        "source_bundle_digest",
        "source_plan_digest",
        "artifacts",
    }:
        raise err_cls("INVALID_MANIFEST", f"{label} has missing or unknown fields")
    source_kind = value.get("source_kind")
    if source_kind not in ("campaign", "round"):
        raise err_cls(
            "INVALID_MANIFEST", f"{label}.source_kind must be campaign or round"
        )
    generation = value.get("generation")
    if type(generation) is not int or generation < 0:
        raise err_cls(
            "INVALID_MANIFEST", f"{label}.generation must be a non-negative integer"
        )
    origin = {
        "source_job_id": _uuid(value.get("source_job_id"), f"{label}.source_job_id", err_cls),
        "source_kind": source_kind,
        "generation": generation,
        "source_bundle_digest": _req_digest(
            value.get("source_bundle_digest"), f"{label}.source_bundle_digest", err_cls
        ),
        "source_plan_digest": _req_digest(
            value.get("source_plan_digest"), f"{label}.source_plan_digest", err_cls
        ),
        "artifacts": _v3_artifacts(
            value.get("artifacts"),
            f"{label}.artifacts",
            err_cls,
            ecosystem=ecosystem,
            allow_fuzzer=(source_kind == "campaign" and ecosystem != "python"),
        ),
    }
    if origin["generation"] != build_ref["generation"]:
        raise err_cls("REUSE_MISMATCH", "reuse_origin.generation must equal build_ref.generation")
    if origin["source_job_id"] != build_ref["source_job_id"]:
        raise err_cls("REUSE_MISMATCH", "reuse_origin.source_job_id must equal build_ref.source_job_id")
    if origin["artifacts"] != build_ref["artifacts"]:
        raise err_cls("REUSE_MISMATCH", "reuse_origin.artifacts must equal build_ref.artifacts")
    return origin


def validate_v3_manifest_header(
    manifest: Mapping[str, Any],
    *,
    err_cls: type[Exception],
    max_files: int,
) -> tuple[str, str, str | None, list[dict[str, Any]], str | None, str | None]:
    if (
        type(manifest.get("schema_version")) is not int
        or manifest.get("schema_version") != contracts.SCHEMA_VERSION_V3
    ):
        raise err_cls("INVALID_MANIFEST", "manifest schema_version must be 3")
    actual = set(manifest)
    missing = sorted(_V3_MANIFEST_FIELDS - actual)
    unknown = sorted(actual - _V3_MANIFEST_FIELDS)
    if missing or unknown:
        parts = []
        if missing:
            parts.append("missing: " + ", ".join(missing))
        if unknown:
            parts.append("unknown: " + ", ".join(unknown))
        raise err_cls("INVALID_MANIFEST", "manifest v3 fields invalid (" + "; ".join(parts) + ")")

    bundle_kind = manifest.get("bundle_kind")
    if not isinstance(bundle_kind, str) or bundle_kind not in _V3_BUNDLE_KINDS:
        raise err_cls("INVALID_MANIFEST", "manifest bundle_kind is invalid")
    job_id = _uuid(manifest.get("job_id"), "job_id", err_cls)
    assert job_id is not None
    identity_kind = bundle_kind in ("execution", "campaign")
    family_id = _uuid(manifest.get("family_id"), "family_id", err_cls, allow_none=not identity_kind)
    parent_job_id = _uuid(
        manifest.get("parent_job_id"), "parent_job_id", err_cls, allow_none=not identity_kind
    )
    if identity_kind and family_id != parent_job_id:
        raise err_cls("INVALID_MANIFEST", "manifest family_id must equal parent_job_id")

    round_no = manifest.get("round_no")
    if bundle_kind == "campaign":
        if round_no is not None:
            raise err_cls("INVALID_MANIFEST", "campaign manifest round_no must be null")
    elif bundle_kind == "execution":
        if type(round_no) is not int or round_no < 1:
            raise err_cls("INVALID_MANIFEST", "execution manifest round_no must be positive")
    elif round_no is not None and (type(round_no) is not int or round_no < 1):
        raise err_cls("INVALID_MANIFEST", "manifest round_no is invalid")

    plan_digest = _req_digest(
        manifest.get("plan_digest"), "manifest plan_digest", err_cls, allow_none=not identity_kind
    )
    _req_digest(
        manifest.get("envelope_digest"),
        "manifest envelope_digest",
        err_cls,
        allow_none=not identity_kind,
    )
    experiment_digest = _req_digest(
        manifest.get("experiment_digest"),
        "manifest experiment_digest",
        err_cls,
        allow_none=True,
    )
    if bundle_kind == "campaign" and experiment_digest is not None:
        raise err_cls("INVALID_MANIFEST", "campaign manifest experiment_digest must be null")

    rules_version = manifest.get("build_provenance_rules_version")
    if identity_kind or rules_version is not None:
        _req_text(rules_version, "manifest build_provenance_rules_version", err_cls)

    ecosystem = manifest.get("ecosystem")
    toolchain_profile = manifest.get("toolchain_profile")
    oracle_spec_digest = manifest.get("oracle_spec_digest")
    driver_digest = manifest.get("driver_digest")
    intake_digest = manifest.get("intake_digest")
    if identity_kind:
        if not isinstance(ecosystem, str) or ecosystem not in contracts.ECOSYSTEMS:
            raise err_cls("INVALID_MANIFEST", "manifest ecosystem must be c_cpp or python")
        if bundle_kind == "campaign" and ecosystem == "python":
            raise err_cls(
                "INVALID_MANIFEST",
                "campaign bundle is forbidden for ecosystem='python' (v0.3 guided only supports c_cpp)",
            )
        _req_text(toolchain_profile, "manifest toolchain_profile", err_cls)
        _req_digest(oracle_spec_digest, "manifest oracle_spec_digest", err_cls)
        _req_digest(driver_digest, "manifest driver_digest", err_cls)
        _req_digest(intake_digest, "manifest intake_digest", err_cls, allow_none=True)
    else:
        if ecosystem is not None and (
            not isinstance(ecosystem, str) or ecosystem not in contracts.ECOSYSTEMS
        ):
            raise err_cls("INVALID_MANIFEST", "manifest ecosystem must be c_cpp, python or null")
        if toolchain_profile is not None:
            _req_text(toolchain_profile, "manifest toolchain_profile", err_cls)
        _req_digest(oracle_spec_digest, "manifest oracle_spec_digest", err_cls, allow_none=True)
        _req_digest(driver_digest, "manifest driver_digest", err_cls, allow_none=True)
        _req_digest(intake_digest, "manifest intake_digest", err_cls, allow_none=True)

    try:
        jsonutil.require_rfc3339(manifest.get("created_at"), "manifest.created_at")
    except ValueError as error:
        raise err_cls("INVALID_MANIFEST", str(error)) from error

    build_ref_val = manifest.get("build_ref")
    reuse_origin_val = manifest.get("reuse_origin")
    if bundle_kind == "campaign":
        if build_ref_val is not None or reuse_origin_val is not None:
            raise err_cls("INVALID_MANIFEST", "campaign manifest build_ref/reuse_origin must be null")
    elif bundle_kind == "execution":
        if reuse_origin_val is None:
            if build_ref_val is not None:
                raise err_cls("INVALID_MANIFEST", "non-reuse execution must not carry build_ref")
        else:
            if build_ref_val is None:
                raise err_cls("INVALID_MANIFEST", "reuse execution requires build_ref")
            if experiment_digest is None:
                raise err_cls("INVALID_MANIFEST", "reuse execution requires experiment_digest")
            b_ref = _v3_build_ref(build_ref_val, "build_ref", err_cls, ecosystem=ecosystem)
            _v3_reuse_origin(reuse_origin_val, "reuse_origin", b_ref, err_cls, ecosystem=ecosystem)
    else:
        if reuse_origin_val is not None:
            if build_ref_val is None:
                raise err_cls("INVALID_MANIFEST", "blocked bundle with reuse_origin requires build_ref")
            b_ref = _v3_build_ref(build_ref_val, "build_ref", err_cls, ecosystem=ecosystem)
            _v3_reuse_origin(reuse_origin_val, "reuse_origin", b_ref, err_cls, ecosystem=ecosystem)
        elif build_ref_val is not None:
            _v3_build_ref(build_ref_val, "build_ref", err_cls, ecosystem=ecosystem)

    verdict = manifest.get("verdict")
    reason_code = manifest.get("reason_code")
    if bundle_kind == "campaign":
        if verdict is not None or reason_code is not None:
            raise err_cls("INVALID_MANIFEST", "campaign bundle must not carry verdict or reason_code")
    elif bundle_kind == "blocked":
        if verdict != "BLOCKED":
            raise err_cls("INVALID_MANIFEST", "blocked bundle verdict must be BLOCKED")
        if not isinstance(reason_code, str) or not _REASON_CODE.fullmatch(reason_code):
            raise err_cls("INVALID_MANIFEST", "manifest reason_code is invalid")
        if not reason_allowed_v3("BLOCKED", reason_code):
            raise err_cls("INVALID_MANIFEST", f"manifest reason_code {reason_code!r} is not allowed for BLOCKED")
    else:
        if not isinstance(verdict, str) or verdict not in (
            "REPRODUCED",
            "NOT_REPRODUCED",
            "INCONCLUSIVE",
            "FAILED",
        ):
            raise err_cls("INVALID_MANIFEST", "execution manifest verdict is invalid")
        if not isinstance(reason_code, str) or not _REASON_CODE.fullmatch(reason_code):
            raise err_cls("INVALID_MANIFEST", "execution manifest reason_code is required and must be valid")
        if not reason_allowed_v3(verdict, reason_code):
            raise err_cls(
                "INVALID_MANIFEST",
                f"manifest reason_code {reason_code!r} is not allowed for {verdict}",
            )

    files = manifest.get("files")
    if not isinstance(files, list):
        raise err_cls("INVALID_MANIFEST", "manifest files must be a list")
    if len(files) > max_files:
        raise err_cls("INVALID_MANIFEST", "manifest lists too many files")
    return job_id, bundle_kind, plan_digest, files, verdict, reason_code


def _is_v3_partial_execution(
    bundle_kind: str,
    verdict: str | None,
    reason_code: str | None,
    report: Mapping[str, Any],
    listed: Mapping[str, Mapping[str, Any]],
) -> bool:
    if bundle_kind != "execution":
        return False
    if verdict not in ("FAILED", "INCONCLUSIVE"):
        return False
    if "verdict" in report and report["verdict"] != verdict:
        return False
    if "state" in report and report["state"] != verdict:
        return False
    if report.get("evidence_complete") is True:
        return False
    if "rule" not in report or report["rule"] is not None:
        return False
    if not isinstance(reason_code, str) or not reason_code:
        return False
    if verdict == "FAILED":
        if not reason_allowed_v3("FAILED", reason_code):
            return False
    else:
        if reason_code not in _V3_PARTIAL_INCONCLUSIVE_REASONS:
            return False
    if "reason_code" in report and report["reason_code"] != reason_code:
        return False
    probe_entry = listed.get("metadata/probe.json")
    has_runtime = (
        probe_entry is not None and probe_entry.get("role") == "probe"
    ) or any(
        (
            path.startswith(("build/vulnerable/", "build/fixed/"))
            and entry.get("role") in _V3_BUILD_ROLES
        )
        or (path.startswith("replay/") and entry.get("role") in _V3_REPLAY_ROLES)
        for path, entry in listed.items()
    )
    missing_list = report.get("missing")
    has_missing = isinstance(missing_list, list) and any(
        isinstance(item, str) and bool(item.strip()) for item in missing_list
    )
    report_error = report.get("error")
    has_error = isinstance(report_error, str) and bool(report_error.strip())
    return has_runtime or has_missing or has_error


def verify_v3_model_audit(
    audit_doc: Mapping[str, Any],
    *,
    job_id: str,
    report_model_audit: Any,
    err_cls: type[Exception],
) -> dict[str, set[str]]:
    """Validate v3 multi-call ``model/audit.json`` and bind to ``report.model_audit``."""
    if set(audit_doc) != {"schema_version", "job_id", "calls"}:
        raise err_cls("INVALID_MANIFEST", "model/audit.json v3 has invalid fields")
    if type(audit_doc["schema_version"]) is not int or audit_doc["schema_version"] != 3:
        raise err_cls("INVALID_MANIFEST", "model/audit.json schema_version must be 3")
    if audit_doc["job_id"] != job_id:
        raise err_cls("INVALID_MANIFEST", "model/audit.json job_id does not match manifest")
    calls = audit_doc["calls"]
    if not isinstance(calls, list) or not calls:
        raise err_cls("INVALID_MANIFEST", "model/audit.json calls must be a non-empty list")

    by_kind: dict[str, set[str]] = {}
    expected_summaries: list[dict[str, Any]] = []
    seen_call_ids: set[str] = set()
    for idx, raw_call in enumerate(calls):
        if not isinstance(raw_call, dict) or set(raw_call) != _V3_MODEL_CALL_FIELDS:
            raise err_cls("INVALID_MANIFEST", f"model/audit.json calls[{idx}] has invalid fields")
        call_id = _req_text(raw_call["call_id"], f"model/audit.json calls[{idx}].call_id", err_cls)
        if call_id in seen_call_ids:
            raise err_cls("INVALID_MANIFEST", f"duplicate model call_id {call_id!r}")
        seen_call_ids.add(call_id)
        output_kind = raw_call["output_kind"]
        if not isinstance(output_kind, str) or output_kind not in _MODEL_OUTPUT_KINDS:
            raise err_cls("INVALID_MANIFEST", f"invalid model call output_kind {output_kind!r}")
        if raw_call["job_id"] != job_id:
            raise err_cls("INVALID_MANIFEST", f"model/audit.json calls[{idx}].job_id does not match manifest")
        outcome = raw_call["outcome"]
        if not isinstance(outcome, str) or outcome not in MODEL_AUDIT_OUTCOMES:
            raise err_cls("INVALID_MANIFEST", f"invalid model call outcome {outcome!r}")
        inner_v2_record = {field: raw_call[field] for field in MODEL_AUDIT_FIELDS}
        try:
            validate_model_audit_document(inner_v2_record)
        except OutletError as error:
            raise err_cls(
                "INVALID_MANIFEST",
                f"model/audit.json calls[{idx}] inner audit record is invalid "
                f"[{error.sub_reason}]: {error}",
            ) from error
        rec_digest = _req_digest(
            raw_call["record_digest"], f"model/audit.json calls[{idx}].record_digest", err_cls
        )
        assert rec_digest is not None
        body = {k: v for k, v in raw_call.items() if k != "record_digest"}
        if _digest_json(body, f"model/audit.json calls[{idx}]", err_cls) != rec_digest:
            raise err_cls(
                "DIGEST_MISMATCH",
                f"model/audit.json calls[{idx}].record_digest does not match canonical call body",
            )
        by_kind.setdefault(output_kind, set()).add(rec_digest)
        expected_summaries.append({k: raw_call[k] for k in _V3_MODEL_SUMMARY_CALL_KEYS})

    if not isinstance(report_model_audit, dict) or set(report_model_audit) != {
        "schema_version",
        "calls_count",
        "calls",
    }:
        raise err_cls("INVALID_MANIFEST", "report.model_audit must be a closed v3 summary object")
    if (
        type(report_model_audit["schema_version"]) is not int
        or report_model_audit["schema_version"] != 3
    ):
        raise err_cls("INVALID_MANIFEST", "report.model_audit.schema_version must be 3")
    if (
        type(report_model_audit["calls_count"]) is not int
        or report_model_audit["calls_count"] != len(calls)
    ):
        raise err_cls("INVALID_MANIFEST", "report.model_audit.calls_count does not match model/audit.json")
    if report_model_audit["calls"] != expected_summaries:
        raise err_cls("INVALID_MANIFEST", "report.model_audit.calls does not match model/audit.json")
    return by_kind


def _verify_v3_driver_draft_audit(
    draft_doc: Mapping[str, Any],
    *,
    model_audit_by_kind: Mapping[str, set[str]],
    expected_driver_digest: str | None,
    expect_approved: bool,
    review_digest: str | None,
    err_cls: type[Exception],
) -> None:
    if set(draft_doc) != _DRIVER_DRAFT_AUDIT_FIELDS:
        raise err_cls("INVALID_MANIFEST", "driver/draft_audit.json has missing or unknown fields")
    if type(draft_doc["schema_version"]) is not int or draft_doc["schema_version"] != 3:
        raise err_cls("INVALID_MANIFEST", "driver/draft_audit.json schema_version must be 3")
    model_digest = _req_digest(
        draft_doc["model_audit_digest"], "driver/draft_audit.json model_audit_digest", err_cls
    )
    assert model_digest is not None
    if model_digest not in model_audit_by_kind.get("driver_draft", set()):
        raise err_cls(
            "INVALID_MANIFEST",
            "driver/draft_audit.json model_audit_digest does not match any driver_draft call in model/audit.json",
        )
    _req_text(draft_doc["prompt_version"], "driver/draft_audit.json prompt_version", err_cls)
    _req_text(
        draft_doc["static_policy_version"],
        "driver/draft_audit.json static_policy_version",
        err_cls,
    )
    static_analyzer = draft_doc["static_analyzer"]
    if not isinstance(static_analyzer, str) or static_analyzer not in _STATIC_ANALYZERS:
        raise err_cls("INVALID_MANIFEST", "driver/draft_audit.json static_analyzer is invalid")
    if type(draft_doc["static_check_passed"]) is not bool:
        raise err_cls("INVALID_MANIFEST", "driver/draft_audit.json static_check_passed must be boolean")
    if not isinstance(draft_doc["static_findings"], list):
        raise err_cls("INVALID_MANIFEST", "driver/draft_audit.json static_findings must be a list")
    drv_digest = _req_digest(
        draft_doc["driver_digest"],
        "driver/draft_audit.json driver_digest",
        err_cls,
        allow_none=(not expect_approved and expected_driver_digest is None),
    )
    if expected_driver_digest is not None and drv_digest != expected_driver_digest:
        raise err_cls(
            "INVALID_MANIFEST",
            "driver/draft_audit.json driver_digest does not match plan/manifest driver_digest",
        )
    approved = _req_digest(
        draft_doc["approved_by_review_digest"],
        "driver/draft_audit.json approved_by_review_digest",
        err_cls,
        allow_none=not expect_approved,
    )
    if expect_approved:
        if approved is None:
            raise err_cls(
                "INVALID_MANIFEST",
                "driver/draft_audit.json approved_by_review_digest is required on executed bundle",
            )
        if review_digest is not None and approved != review_digest:
            raise err_cls(
                "INVALID_MANIFEST",
                "driver/draft_audit.json approved_by_review_digest does not match review.json",
            )
    else:
        if approved is not None:
            raise err_cls(
                "INVALID_MANIFEST",
                "driver/draft_audit.json approved_by_review_digest must be null on blocked bundle",
            )


def _verify_v3_intake_and_intel(
    *,
    manifest: Mapping[str, Any],
    plan: Mapping[str, Any],
    report: Mapping[str, Any],
    listed: Mapping[str, Mapping[str, Any]],
    data: Mapping[str, bytes],
    err_cls: type[Exception],
) -> None:
    is_cve_auto = plan.get("intake_digest") is not None
    if is_cve_auto:
        if "intake/manifest.json" not in listed:
            raise err_cls("INVALID_MANIFEST", "cve_auto bundle requires intake/manifest.json")
        if "metadata/case.json" in listed or "intel/license.json" in listed:
            raise err_cls(
                "INVALID_MANIFEST",
                "cve_auto bundle must not carry legacy metadata/case.json or intel/license.json",
            )
        intake_doc = _parse_json(data, "intake/manifest.json", err_cls)
        try:
            norm_intake = contracts.validate_intake_manifest(
                intake_doc,
                git_host_allowlist=safe_http.configured_git_host_allowlist(),
            )
        except ValueError as error:
            raise err_cls("INVALID_MANIFEST", f"intake/manifest.json is invalid: {error}") from error
        computed_intake_digest = _digest_json(intake_doc, "intake/manifest.json", err_cls)
        if computed_intake_digest != manifest.get("intake_digest") or computed_intake_digest != plan.get("intake_digest"):
            raise err_cls("DIGEST_MISMATCH", "intake/manifest.json digest does not match manifest/plan intake_digest")
        if norm_intake["ecosystem"] != manifest.get("ecosystem"):
            raise err_cls("INVALID_MANIFEST", "intake/manifest.json ecosystem does not match manifest")
        if norm_intake["cve_id"] != plan.get("cve_id"):
            raise err_cls("INVALID_MANIFEST", "intake/manifest.json cve_id does not match plan")

        rep_intake = report.get("intake")
        if not isinstance(rep_intake, dict) or set(rep_intake) != _REPORT_INTAKE_FIELDS:
            raise err_cls("INVALID_MANIFEST", "report.intake must be a closed 4-field object for cve_auto")
        if (
            rep_intake["cve_id"] != norm_intake["cve_id"]
            or rep_intake["ecosystem"] != norm_intake["ecosystem"]
            or rep_intake["intake_digest"] != computed_intake_digest
            or rep_intake["artifact_source_kind"] != norm_intake["artifact_source"]["kind"]
        ):
            raise err_cls("INVALID_MANIFEST", "report.intake does not match intake/manifest.json")

        # Multi-source intel/snapshot.json
        snap = _parse_json(data, "intel/snapshot.json", err_cls)
        if set(snap) != _INTEL_SNAPSHOT_V3_FIELDS:
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json has invalid fields")
        if type(snap["schema_version"]) is not int or snap["schema_version"] != 3:
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json schema_version must be 3")
        if snap["case_id"] is not None:
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json case_id must be null")
        if snap["cve_id"] != plan.get("cve_id"):
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json cve_id does not match plan")
        if snap["collected_at"] != norm_intake["materialized_at"]:
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json collected_at must match intake materialized_at")
        sources = snap["sources"]
        if not isinstance(sources, list) or not sources:
            raise err_cls("INVALID_MANIFEST", "cve_auto intel/snapshot.json sources must be non-empty")
        for idx, item in enumerate(sources):
            if not isinstance(item, dict) or set(item) != _INTEL_SNAPSHOT_V3_SOURCE_FIELDS:
                raise err_cls("INVALID_MANIFEST", f"intel/snapshot.json sources[{idx}] has invalid fields")
            provider = item["provider"]
            if not isinstance(provider, str) or provider not in contracts.ADVISORY_SOURCES:
                raise err_cls("INVALID_MANIFEST", f"intel sources[{idx}].provider is invalid")
            src_url = item["source_url"]
            if not isinstance(src_url, str) or not src_url.startswith("https://") or any(ch.isspace() for ch in src_url):
                raise err_cls("INVALID_MANIFEST", f"intel sources[{idx}].source_url must be an https URL")
            try:
                jsonutil.require_rfc3339(item["fetched_at"], f"intel sources[{idx}].fetched_at")
            except ValueError as error:
                raise err_cls("INVALID_MANIFEST", str(error)) from error
            status_code = item["http_status"]
            if type(status_code) is not int or not 100 <= status_code <= 599:
                raise err_cls("INVALID_MANIFEST", f"intel sources[{idx}].http_status is invalid")
            _req_digest(item["snapshot_digest"], f"intel sources[{idx}].snapshot_digest", err_cls)
            _req_digest(item["redirect_chain_digest"], f"intel sources[{idx}].redirect_chain_digest", err_cls)
            try:
                base64.b64decode(item["body_base64"], validate=True)
            except Exception as error:
                raise err_cls("INVALID_MANIFEST", f"intel sources[{idx}].body_base64 invalid") from error
        expected_content_digest = _digest_json(sources, "intel/snapshot.json sources", err_cls)
        if snap["content_digest"] != expected_content_digest:
            raise err_cls("DIGEST_MISMATCH", "intel/snapshot.json content_digest does not match sources")

        rep_intel = report.get("intel")
        if not isinstance(rep_intel, dict) or set(rep_intel) != _REPORT_INTEL_V3_FIELDS:
            raise err_cls("INVALID_MANIFEST", "report.intel must be a closed v3 cve_auto object")
        expected_redirects = [s["redirect_chain_digest"] for s in sources]
        if (
            rep_intel["mode"] != "cve_auto"
            or rep_intel["content_digest"] != expected_content_digest
            or type(rep_intel["sources_count"]) is not int
            or rep_intel["sources_count"] != len(sources)
            or rep_intel["spdx_id"] != norm_intake["license_record"]["spdx_id"]
            or rep_intel["redirect_chain_digests"] != expected_redirects
        ):
            raise err_cls("INVALID_MANIFEST", "report.intel does not bind to intel/snapshot.json and intake/manifest.json")

        plan_intel = plan.get("intel")
        expected_plan_urls = sorted({a["url"] for a in norm_intake["advisory_sources"]})
        if (
            not isinstance(plan_intel, Mapping)
            or plan_intel.get("content_digest") != expected_content_digest
            or plan_intel.get("collected_at") != norm_intake["materialized_at"]
            or sorted(set(plan_intel.get("sources") or [])) != expected_plan_urls
        ):
            raise err_cls("INVALID_MANIFEST", "plan.intel does not bind to intel/snapshot.json and intake/manifest.json")

        # Bind intake advisory_sources digests and URLs to intel/snapshot.json sources
        intake_pairs = {
            (a["provider"], a["url"], a["snapshot_digest"], a["redirect_chain_digest"])
            for a in norm_intake["advisory_sources"]
        }
        snap_pairs = {
            (s["provider"], s["source_url"], s["snapshot_digest"], s["redirect_chain_digest"])
            for s in sources
        }
        if intake_pairs != snap_pairs:
            raise err_cls(
                "INVALID_MANIFEST",
                "intake/manifest.json advisory_sources do not match intel/snapshot.json sources",
            )
    else:
        if "intake/manifest.json" in listed:
            raise err_cls("INVALID_MANIFEST", "registered_case bundle must not carry intake/manifest.json")
        if manifest.get("intake_digest") is not None or report.get("intake") is not None:
            raise err_cls("INVALID_MANIFEST", "registered_case bundle requires intake_digest=null and report.intake=null")
        if "metadata/case.json" not in listed or "intel/license.json" not in listed:
            raise err_cls("INVALID_MANIFEST", "registered_case bundle requires metadata/case.json and intel/license.json")
        case_doc = _parse_json(data, "metadata/case.json", err_cls)
        if _digest_json(case_doc, "metadata/case.json", err_cls) != plan.get("case_config_digest"):
            raise err_cls(
                "DIGEST_MISMATCH",
                "metadata/case.json canonical digest does not match plan.case_config_digest",
            )
        snapshot = _parse_json(data, "intel/snapshot.json", err_cls)
        lic = _parse_json(data, "intel/license.json", err_cls)
        case_id_val = plan.get("case_id")
        rep_intel_val = report.get("intel")
        plan_intel_val = plan.get("intel")
        if (
            not isinstance(case_id_val, str)
            or not isinstance(rep_intel_val, Mapping)
            or not isinstance(plan_intel_val, Mapping)
        ):
            raise err_cls(
                "INVALID_MANIFEST",
                "registered_case bundle requires string case_id and mapping report.intel/plan.intel",
            )
        try:
            verify_intel_documents(
                snapshot,
                lic,
                case_id=case_id_val,
                report_intel=rep_intel_val,
                plan_intel=plan_intel_val,
            )
        except IntelEvidenceError as error:
            raise err_cls(
                "INVALID_MANIFEST",
                f"intel documents do not bind [{error.reason_code}/{error.sub_reason}]: {error}",
            ) from error


def _validate_dependency_provenance_doc(
    doc: Mapping[str, Any], *, label: str, err_cls: type[Exception]
) -> dict[str, Any]:
    if set(doc) != _DEP_PROV_FIELDS:
        raise err_cls("INVALID_MANIFEST", f"{label} has missing or unknown fields")
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 3:
        raise err_cls("INVALID_MANIFEST", f"{label}.schema_version must be 3")
    if doc["ecosystem"] != "python":
        raise err_cls("INVALID_MANIFEST", f"{label}.ecosystem must be 'python'")
    _req_text(doc["interpreter_version"], f"{label}.interpreter_version", err_cls)
    flags = doc["python_flags"]
    if not isinstance(flags, list) or not all(isinstance(f, str) and bool(f) for f in flags):
        raise err_cls("INVALID_MANIFEST", f"{label}.python_flags must be a list of non-empty strings")
    try:
        jsonutil.require_rfc3339(doc["cutoff_timestamp"], f"{label}.cutoff_timestamp")
    except ValueError as error:
        raise err_cls("INVALID_MANIFEST", str(error)) from error
    _req_digest(doc["lock_digest"], f"{label}.lock_digest", err_cls)
    pkgs = doc["packages"]
    if not isinstance(pkgs, list):
        raise err_cls("INVALID_MANIFEST", f"{label}.packages must be a list")
    for idx, pkg in enumerate(pkgs):
        if not isinstance(pkg, dict) or set(pkg) != _DEP_PROV_PKG_FIELDS:
            raise err_cls("INVALID_MANIFEST", f"{label}.packages[{idx}] has invalid fields")
        for field_name in ("name", "version", "filename", "source_url"):
            _req_text(pkg[field_name], f"{label}.packages[{idx}].{field_name}", err_cls)
        _req_digest(pkg["sha256"], f"{label}.packages[{idx}].sha256", err_cls)
    return dict(doc)


def _comparable_dep_packages(doc: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    return sorted(
        (str(pkg["name"]), str(pkg["version"]), str(pkg["sha256"]))
        for pkg in doc["packages"]
    )


def _verify_v3_oracle_trace(
    *,
    manifest: Mapping[str, Any],
    plan: Mapping[str, Any],
    report: Mapping[str, Any],
    listed: Mapping[str, Mapping[str, Any]],
    data: Mapping[str, bytes],
    err_cls: type[Exception],
) -> None:
    oracle_spec = plan["oracle_spec"]
    oracle_kind = oracle_spec["kind"]
    trace = _parse_json(data, "verify/oracle_trace.json", err_cls)
    if set(trace) != _ORACLE_TRACE_FIELDS:
        raise err_cls("INVALID_MANIFEST", "verify/oracle_trace.json has missing or unknown fields")
    if type(trace["schema_version"]) is not int or trace["schema_version"] != 3:
        raise err_cls("INVALID_MANIFEST", "verify/oracle_trace.json schema_version must be 3")
    if trace["oracle_spec_digest"] != plan["oracle_spec_digest"]:
        raise err_cls("DIGEST_MISMATCH", "oracle_trace.oracle_spec_digest does not match plan")
    if trace["oracle_rules_version"] != oracle_spec["oracle_rules_version"]:
        raise err_cls("INVALID_MANIFEST", "oracle_trace.oracle_rules_version does not match plan")
    if trace["verdict"] != manifest["verdict"] or trace["reason_code"] != manifest["reason_code"]:
        raise err_cls("INVALID_MANIFEST", "oracle_trace verdict/reason_code does not match manifest")

    replays = trace["replays"]
    if not isinstance(replays, list) or len(replays) != 6:
        raise err_cls("INVALID_MANIFEST", "oracle_trace.replays must contain exactly 6 replay entries")

    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for idx, entry in enumerate(replays):
        if not isinstance(entry, dict) or set(entry) != _ORACLE_TRACE_REPLAY_FIELDS:
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}] has invalid fields")
        ver = entry["version"]
        phase = entry["phase"]
        if ver not in _REPLAY_VERSIONS or phase not in _REPLAY_PHASES:
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}] invalid version/phase")
        key = (ver, phase)
        if key in by_key:
            raise err_cls("INVALID_MANIFEST", f"duplicate oracle_trace replay for {ver}/{phase}")
        if type(entry["attempt_no"]) is not int or entry["attempt_no"] < 1:
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}].attempt_no invalid")
        if not isinstance(entry["observed_signal"], str) or not entry["observed_signal"].strip():
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}].observed_signal must be non-empty string")
        if type(entry["canary_triggered"]) is not bool or type(entry["pass"]) is not bool:
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}] boolean fields invalid")
        matched_anchors = entry["matched_anchors"]
        if not isinstance(matched_anchors, list) or not all(
            isinstance(item, str) and bool(item.strip()) for item in matched_anchors
        ):
            raise err_cls("INVALID_MANIFEST", f"oracle_trace.replays[{idx}].matched_anchors must be list of strings")
        by_key[key] = entry

    def _patch_anchored_match(stderr_text: str, anchors: list[dict[str, Any]], max_depth: int) -> bool:
        if not anchors:
            return True
        frames: list[tuple[int, str]] = []
        for line in stderr_text.splitlines():
            match = _STACK_FRAME_RE.match(line)
            if match is not None:
                frames.append((int(match.group(1)), match.group(2)))
        if frames:
            bounded_lines = [text for depth, text in frames if depth < max_depth]
            return any(
                (a["function"] in frame_text or a["source"] in frame_text)
                for frame_text in bounded_lines
                for a in anchors
            )
        # Fallback for single-line UBSan diagnostics without numbered #N frames
        ubsan_lines = [
            line for line in stderr_text.splitlines() if "runtime error:" in line
        ]
        return any(
            (a["function"] in line or a["source"] in line)
            for line in ubsan_lines
            for a in anchors
        )

    # Independent offline consistency recomputation from the 6 replay logs
    classifications: dict[str, list[str]] = {"vulnerable": [], "fixed": []}
    any_incomplete = False
    normal_ok = True
    all_trace_pass = True
    expected_normal_exit = plan["expected_exit"]["normal"]
    expected_clean_exit = plan["expected_exit"]["candidate_clean"]
    expected_asan_exit = plan["expected_exit"].get("candidate_asan", 86)

    for ver in _REPLAY_VERSIONS:
        for phase in _REPLAY_PHASES:
            t_entry = by_key[(ver, phase)]
            if t_entry["pass"] is not True:
                all_trace_pass = False
            if phase == "normal":
                stdout_bytes = data[f"replay/{ver}/normal/stdout.log"]
                stderr_bytes = data[f"replay/{ver}/normal/stderr.log"]
                meta = _parse_json(data, f"replay/{ver}/normal/metadata.json", err_cls)
            else:
                stdout_bytes = data[f"replay/{ver}/{phase}/stdout.log"]
                if oracle_kind == "sanitizer_crash":
                    stderr_bytes = data[f"replay/{ver}/{phase}/asan.log"]
                else:
                    stderr_bytes = data[f"replay/{ver}/{phase}/stderr.log"]
                meta = _parse_json(data, f"replay/{ver}/{phase}/metadata.json", err_cls)

            stdout_text = stdout_bytes.decode("utf-8", errors="replace")
            stderr_text = stderr_bytes.decode("utf-8", errors="replace")
            exit_code = meta.get("exit_code")
            replay_status = meta.get("status")
            log_truncated = meta.get("log_truncated")
            capture_error = meta.get("capture_error")
            if (
                replay_status != "completed"
                or type(exit_code) is not int
                or log_truncated is not False
                or capture_error is not None
            ):
                any_incomplete = True

            if oracle_kind == "security_canary":
                token = t_entry["canary_token"]
                tok_digest = t_entry["canary_token_digest"]
                if not isinstance(token, str) or not token:
                    raise err_cls("INVALID_MANIFEST", f"security_canary replay {ver}/{phase} missing canary_token")
                try:
                    token_bytes = token.encode("utf-8")
                except UnicodeEncodeError as error:
                    raise err_cls(
                        "INVALID_MANIFEST",
                        f"security_canary replay {ver}/{phase} canary_token is not valid UTF-8",
                    ) from error
                if _digest(token_bytes) != tok_digest:
                    raise err_cls("DIGEST_MISMATCH", f"canary_token_digest mismatch for {ver}/{phase}")
                token_hit = (token in stdout_text) or (token in stderr_text)
                if t_entry["canary_triggered"] != token_hit:
                    raise err_cls(
                        "INVALID_MANIFEST",
                        f"oracle_trace canary_triggered disagrees with archived logs for {ver}/{phase}",
                    )
                if phase == "normal":
                    if (
                        type(exit_code) is not int
                        or exit_code != expected_normal_exit
                        or token_hit
                        or has_asan_diagnostic(stderr_text)
                    ):
                        normal_ok = False
                else:
                    # 3-step candidate priority rule (§3)
                    if type(exit_code) is not int:
                        classifications[ver].append("other")
                    elif exit_code < 0 or exit_code >= 128 or has_asan_diagnostic(stderr_text):
                        classifications[ver].append("other")
                    elif token_hit:
                        classifications[ver].append("triggered")
                    elif 0 <= exit_code <= 127:
                        classifications[ver].append("clean")
                    else:
                        classifications[ver].append("other")
            elif oracle_kind == "sanitizer_crash":
                if (
                    t_entry["canary_token"] is not None
                    or t_entry["canary_token_digest"] is not None
                    or t_entry["canary_triggered"] is not False
                ):
                    raise err_cls(
                        "INVALID_MANIFEST",
                        "non-canary oracle_trace must have canary_token=null, "
                        "canary_token_digest=null and canary_triggered=false",
                    )
                params = oracle_spec["params"]
                has_sanitizer_diag = has_asan_diagnostic(stderr_text) or (
                    "ubsan" in params["sanitizers"] and "runtime error:" in stderr_text
                )
                if phase == "normal":
                    if (
                        type(exit_code) is not int
                        or exit_code != expected_normal_exit
                        or has_sanitizer_diag
                    ):
                        normal_ok = False
                else:
                    if oracle_spec["match_mode"] == "exact":
                        sig = parse_asan(stderr_text)
                        accepted = params["accepted_signature_set"] or []
                        matched = sig is not None and any(
                            signature_matches(sig, item) for item in accepted
                        )
                        if (
                            matched
                            and type(exit_code) is int
                            and exit_code == expected_asan_exit
                        ):
                            classifications[ver].append("triggered")
                        elif (
                            type(exit_code) is int
                            and exit_code == expected_clean_exit
                            and not has_sanitizer_diag
                        ):
                            classifications[ver].append("clean")
                        else:
                            classifications[ver].append("other")
                    else:
                        error_hit = any(
                            (ec in stderr_text or ec.replace("-", " ") in stderr_text)
                            for ec in params["error_classes"]
                        )
                        anchor_hit = _patch_anchored_match(
                            stderr_text,
                            oracle_spec["target_anchors"],
                            params["max_stack_depth"],
                        )
                        if (
                            has_sanitizer_diag
                            and type(exit_code) is int
                            and exit_code == expected_asan_exit
                            and error_hit
                            and anchor_hit
                        ):
                            classifications[ver].append("triggered")
                        elif (
                            type(exit_code) is int
                            and exit_code == expected_clean_exit
                            and not has_sanitizer_diag
                        ):
                            classifications[ver].append("clean")
                        else:
                            classifications[ver].append("other")
            else:
                # exception_differential
                if (
                    t_entry["canary_token"] is not None
                    or t_entry["canary_token_digest"] is not None
                    or t_entry["canary_triggered"] is not False
                ):
                    raise err_cls(
                        "INVALID_MANIFEST",
                        "non-canary oracle_trace must have canary_token=null, "
                        "canary_token_digest=null and canary_triggered=false",
                    )
                params = oracle_spec["params"]
                vuln_hit = any(exc in stderr_text for exc in params["vulnerable_exceptions"])
                if phase == "normal":
                    if (
                        type(exit_code) is not int
                        or exit_code != expected_normal_exit
                        or vuln_hit
                        or has_asan_diagnostic(stderr_text)
                    ):
                        normal_ok = False
                else:
                    msg_pat = params["message_pattern"]
                    if msg_pat is None:
                        msg_ok = True
                    else:
                        try:
                            msg_ok = re.search(msg_pat, stderr_text) is not None
                        except re.error as error:
                            raise err_cls(
                                "INVALID_MANIFEST",
                                f"oracle_spec message_pattern is invalid regex: {error}",
                            ) from error
                    anchors = oracle_spec["target_anchors"]
                    anchor_ok = (not params["require_anchor_in_traceback"]) or (not anchors) or any(
                        (a["function"] in stderr_text or a["source"] in stderr_text)
                        for a in anchors
                    )
                    controlled_nonzero = (
                        type(exit_code) is int
                        and 1 <= exit_code <= 127
                        and not has_asan_diagnostic(stderr_text)
                    )
                    if controlled_nonzero and vuln_hit and msg_ok and anchor_ok:
                        classifications[ver].append("triggered")
                    elif (
                        ver == "fixed"
                        and params["fixed_expected_outcome"] == "guarded_exception"
                        and controlled_nonzero
                        and any(exc in stderr_text for exc in (params["fixed_allowed_exceptions"] or []))
                        and not vuln_hit
                    ):
                        classifications[ver].append("guarded")
                    elif (
                        type(exit_code) is int
                        and exit_code == 0
                        and not vuln_hit
                        and not has_asan_diagnostic(stderr_text)
                    ):
                        classifications[ver].append("clean")
                    else:
                        classifications[ver].append("other")

    expected_fixed_repro = (
        ["guarded", "guarded"]
        if (
            oracle_kind == "exception_differential"
            and params["fixed_expected_outcome"] == "guarded_exception"
        )
        else ["clean", "clean"]
    )
    is_reproduced = (
        not any_incomplete
        and normal_ok
        and classifications["vulnerable"] == ["triggered", "triggered"]
        and classifications["fixed"] == expected_fixed_repro
    )
    is_not_reproduced = (
        not any_incomplete
        and normal_ok
        and classifications["vulnerable"] == ["clean", "clean"]
        and classifications["fixed"] == ["clean", "clean"]
    )

    if manifest["verdict"] == "REPRODUCED":
        if not is_reproduced or not all_trace_pass:
            raise err_cls(
                "INVALID_MANIFEST",
                "offline oracle recomputation disagrees with REPRODUCED verdict",
            )
        expected_reason = (
            "ASAN_SIGNATURE_MATCHED"
            if (oracle_kind == "sanitizer_crash" and oracle_spec["match_mode"] == "exact")
            else "SANITIZER_PATCH_ANCHORED_MATCHED"
            if oracle_kind == "sanitizer_crash"
            else "EXCEPTION_DIFFERENTIAL_MATCHED"
            if oracle_kind == "exception_differential"
            else "SECURITY_CANARY_TRIGGERED"
        )
        if manifest["reason_code"] != expected_reason:
            raise err_cls(
                "INVALID_MANIFEST",
                f"REPRODUCED reason_code {manifest['reason_code']!r} does not match expected {expected_reason!r}",
            )
    elif manifest["verdict"] == "NOT_REPRODUCED":
        if not is_not_reproduced or not all_trace_pass:
            raise err_cls(
                "INVALID_MANIFEST",
                "offline oracle recomputation disagrees with NOT_REPRODUCED verdict",
            )
        if manifest["reason_code"] != "CANDIDATE_CLEAN":
            raise err_cls(
                "INVALID_MANIFEST",
                "NOT_REPRODUCED requires reason_code='CANDIDATE_CLEAN'",
            )
    elif manifest["verdict"] == "INCONCLUSIVE":
        if is_reproduced or is_not_reproduced:
            raise err_cls(
                "INVALID_MANIFEST",
                "offline oracle recomputation proves a conclusive verdict, contradicting INCONCLUSIVE",
            )
    else:
        raise err_cls(
            "INVALID_MANIFEST",
            f"complete execution bundle cannot carry verdict {manifest['verdict']!r}",
        )


def _verify_v3_layout(
    listed: Mapping[str, Mapping[str, Any]],
    *,
    bundle_kind: str,
    ecosystem: str | None,
    oracle_kind: str | None,
    partial_execution: bool,
    err_cls: type[Exception],
) -> None:
    for path, role in _V3_FIXED_PATH_ROLES.items():
        entry = listed.get(path)
        if entry is not None and entry["role"] != role:
            raise err_cls(
                "INVALID_MANIFEST",
                f"evidence {path} must carry role {role}, not {entry['role']!r}",
            )
    for path, entry in listed.items():
        role = entry["role"]
        fixed_path = _V3_FIXED_ROLE_PATHS.get(role)
        if fixed_path is not None and fixed_path != path:
            raise err_cls(
                "INVALID_MANIFEST",
                f"evidence role {role} must live at {fixed_path}, not {path}",
            )
        if role == "experiment_spec" and not (
            path.startswith("experiments/") and path.endswith(".json")
        ):
            raise err_cls(
                "INVALID_MANIFEST",
                "experiment_spec evidence must live under experiments/*.json",
            )

    # Check build/ paths & roles
    for path, entry in listed.items():
        role = entry["role"]
        if path == "build/diagnose_patches.json":
            continue
        is_build_path = path.startswith("build/")
        is_build_role = role in _V3_BUILD_ROLES
        if not is_build_path and not is_build_role:
            continue
        if is_build_path and not is_build_role:
            raise err_cls(
                "INVALID_MANIFEST",
                f"evidence {path} under build/ must carry a build role, not {role!r}",
            )
        parts = PurePosixPath(path).parts
        if len(parts) < 3 or parts[0] != "build" or parts[1] not in _REPLAY_VERSIONS:
            raise err_cls("INVALID_MANIFEST", f"build evidence {path} is not at a fixed build path")
        relative = "/".join(parts[2:])
        if role == "build_metadata" and relative != "metadata.json":
            raise err_cls("INVALID_MANIFEST", f"build_metadata {path} must be build/<ver>/metadata.json")
        if role == "build_log" and relative != "build.log":
            raise err_cls("INVALID_MANIFEST", f"build_log {path} must be build/<ver>/build.log")
        if role == "dependency_provenance" and relative != "dependency_provenance.json":
            raise err_cls("INVALID_MANIFEST", f"dependency_provenance {path} must be build/<ver>/dependency_provenance.json")
        if role == "build_provenance":
            if not relative.startswith("build_provenance/"):
                raise err_cls("INVALID_MANIFEST", f"build_provenance {path} must be under build/<ver>/build_provenance/")
            face = relative[len("build_provenance/") :]
            if face not in _V3_BUILD_PROVENANCE_FACES:
                raise err_cls("INVALID_MANIFEST", f"build_provenance face {face!r} is unknown")

    if bundle_kind in ("execution", "campaign"):
        if not partial_execution:
            if "metadata/probe.json" not in listed:
                raise err_cls("INVALID_MANIFEST", "manifest is missing metadata/probe.json")
            for ver in _REPLAY_VERSIONS:
                prefix = f"build/{ver}/"
                if prefix + "metadata.json" not in listed or prefix + "build.log" not in listed:
                    raise err_cls("INVALID_MANIFEST", f"manifest is missing build/{ver}/ metadata or log")
                if ecosystem == "python":
                    if prefix + "python-env.tar" not in listed:
                        raise err_cls("INVALID_MANIFEST", f"python bundle requires {prefix}python-env.tar")
                    if prefix + "dependency_provenance.json" not in listed:
                        raise err_cls("INVALID_MANIFEST", f"python bundle requires {prefix}dependency_provenance.json")
                else:
                    artifacts = [
                        p
                        for p, e in listed.items()
                        if p.startswith(prefix) and e["role"] == "build_artifact"
                    ]
                    if not artifacts:
                        raise err_cls("INVALID_MANIFEST", f"c_cpp bundle requires build_artifact for {ver}")
                    provs = [
                        p
                        for p, e in listed.items()
                        if p.startswith(prefix + "build_provenance/") and e["role"] == "build_provenance"
                    ]
                    if len(provs) != 1:
                        raise err_cls("INVALID_MANIFEST", f"c_cpp bundle requires exactly one build_provenance face for {ver}")

        if bundle_kind == "execution" and not partial_execution:
            if "verify/oracle_trace.json" not in listed:
                raise err_cls("INVALID_MANIFEST", "complete execution bundle requires verify/oracle_trace.json")
            for ver in _REPLAY_VERSIONS:
                for req_path, req_role in (
                    (f"replay/{ver}/normal/stdout.log", "normal_output"),
                    (f"replay/{ver}/normal/stderr.log", "normal_error"),
                    (f"replay/{ver}/normal/metadata.json", "replay_metadata"),
                ):
                    if req_path not in listed or listed[req_path]["role"] != req_role:
                        raise err_cls("INVALID_MANIFEST", f"missing replay file {req_path} ({req_role})")
                for phase in _CANDIDATE_PHASES:
                    for req_path, req_role in (
                        (f"replay/{ver}/{phase}/stdout.log", "replay_stdout"),
                        (f"replay/{ver}/{phase}/metadata.json", "replay_metadata"),
                    ):
                        if req_path not in listed or listed[req_path]["role"] != req_role:
                            raise err_cls("INVALID_MANIFEST", f"missing replay file {req_path} ({req_role})")
                    if oracle_kind == "sanitizer_crash":
                        asan_path = f"replay/{ver}/{phase}/asan.log"
                        if asan_path not in listed or listed[asan_path]["role"] != "asan_log":
                            raise err_cls("INVALID_MANIFEST", f"sanitizer_crash requires {asan_path}")
                    else:
                        err_path = f"replay/{ver}/{phase}/stderr.log"
                        if err_path not in listed or listed[err_path]["role"] != "replay_stderr":
                            raise err_cls("INVALID_MANIFEST", f"{oracle_kind} requires {err_path}")

    if bundle_kind == "campaign":
        for path, entry in listed.items():
            if path.startswith("replay/") or entry["role"] in (
                "normal_output",
                "normal_error",
                "replay_stdout",
                "replay_stderr",
                "replay_metadata",
                "asan_log",
                "oracle_trace",
            ):
                raise err_cls(
                    "INVALID_MANIFEST",
                    f"campaign bundle must not carry replay or oracle evidence: {path}",
                )

    has_review = "review.json" in listed
    has_admission = "admission.json" in listed
    if bundle_kind == "execution":
        if has_review == has_admission:
            raise err_cls(
                "INVALID_MANIFEST",
                "execution bundle must carry exactly one of review.json or admission.json",
            )
    elif bundle_kind == "campaign":
        if has_admission or not has_review:
            raise err_cls("INVALID_MANIFEST", "campaign bundle requires review.json and forbids admission.json")
    elif has_admission:
        raise err_cls("INVALID_MANIFEST", "blocked bundle must not carry admission.json")


def _verify_v3_blocked_semantics(
    *,
    manifest: Mapping[str, Any],
    job_id: str,
    plan_digest: str | None,
    manifest_reason: str | None,
    listed: Mapping[str, Mapping[str, Any]],
    data: Mapping[str, bytes],
    verify_report_markdown: Callable[[bytes, str, str | None], None],
    err_cls: type[Exception],
) -> None:
    report = _parse_json(data, "report.json", err_cls)
    if type(report.get("schema_version")) is not int or report.get("schema_version") != 3:
        raise err_cls("INVALID_MANIFEST", "blocked report schema_version must be 3")
    if report.get("bundle_kind") != "blocked":
        raise err_cls("INVALID_MANIFEST", "blocked report bundle_kind must be blocked")
    try:
        jsonutil.require_rfc3339(report.get("created_at"), "report.created_at")
    except ValueError as error:
        raise err_cls("INVALID_MANIFEST", str(error)) from error
    if report.get("job_id") != job_id:
        raise err_cls("INVALID_MANIFEST", "report job_id does not match manifest")
    if report.get("plan_digest") != plan_digest:
        raise err_cls("INVALID_MANIFEST", "report plan_digest does not match manifest")
    if report.get("verdict") != "BLOCKED" or report.get("state") != "BLOCKED":
        raise err_cls("INVALID_MANIFEST", "blocked report verdict and state must be BLOCKED")
    if report.get("reason_code") != manifest_reason:
        raise err_cls("INVALID_MANIFEST", "blocked report reason_code does not match manifest")
    if report.get("dependency_provenance") is not None:
        raise err_cls("INVALID_MANIFEST", "blocked report dependency_provenance must be null")
    if report.get("build_provenance") is not None:
        raise err_cls("INVALID_MANIFEST", "blocked report build_provenance must be null")

    markdown = data.get("report.md")
    if markdown is None:
        raise err_cls("INVALID_MANIFEST", "report.md is missing")
    expected_md = report.get("report_markdown_sha256")
    if not isinstance(expected_md, str) or not _SHA256_HEX.fullmatch(expected_md):
        raise err_cls("INVALID_MANIFEST", "report report_markdown_sha256 is invalid")
    if _sha256(markdown) != expected_md:
        raise err_cls("DIGEST_MISMATCH", "report.md sha256 does not match report.json")
    verify_report_markdown(markdown, "BLOCKED", manifest_reason)

    # UNSUPPORTED_ECOSYSTEM rules (§2 / §8)
    if manifest_reason == "UNSUPPORTED_ECOSYSTEM":
        if "intake/manifest.json" in listed:
            raise err_cls("INVALID_MANIFEST", "UNSUPPORTED_ECOSYSTEM must not carry intake/manifest.json")
        if manifest.get("ecosystem") is not None or manifest.get("intake_digest") is not None:
            raise err_cls("INVALID_MANIFEST", "UNSUPPORTED_ECOSYSTEM requires manifest.ecosystem=null and intake_digest=null")
        if report.get("intake") is not None:
            raise err_cls("INVALID_MANIFEST", "UNSUPPORTED_ECOSYSTEM requires report.intake=null")
        detected = report.get("detected_ecosystem")
        if not isinstance(detected, str) or not detected.strip():
            raise err_cls("INVALID_MANIFEST", "UNSUPPORTED_ECOSYSTEM requires non-empty report.detected_ecosystem")
    else:
        if report.get("detected_ecosystem") is not None:
            raise err_cls("INVALID_MANIFEST", "report.detected_ecosystem must be null unless reason is UNSUPPORTED_ECOSYSTEM")

    # Intake consistency when optionally archived on blocked bundle
    has_intake = "intake/manifest.json" in listed
    if has_intake:
        intake_doc = _parse_json(data, "intake/manifest.json", err_cls)
        try:
            norm_intake = contracts.validate_intake_manifest(
                intake_doc,
                git_host_allowlist=safe_http.configured_git_host_allowlist(),
            )
        except ValueError as error:
            raise err_cls("INVALID_MANIFEST", f"intake/manifest.json is invalid: {error}") from error
        intake_digest = _digest_json(intake_doc, "intake/manifest.json", err_cls)
        if manifest.get("intake_digest") != intake_digest:
            raise err_cls("DIGEST_MISMATCH", "blocked manifest.intake_digest does not match intake/manifest.json")
        rep_intake = report.get("intake")
        if (
            not isinstance(rep_intake, dict)
            or set(rep_intake) != _REPORT_INTAKE_FIELDS
            or rep_intake["cve_id"] != norm_intake["cve_id"]
            or rep_intake["ecosystem"] != norm_intake["ecosystem"]
            or rep_intake["intake_digest"] != intake_digest
            or rep_intake["artifact_source_kind"] != norm_intake["artifact_source"]["kind"]
        ):
            raise err_cls("INVALID_MANIFEST", "blocked report.intake does not match intake/manifest.json")
        if manifest.get("ecosystem") != norm_intake["ecosystem"]:
            raise err_cls("INVALID_MANIFEST", "blocked manifest.ecosystem does not match intake/manifest.json")
    else:
        if manifest.get("intake_digest") is not None or report.get("intake") is not None:
            raise err_cls("INVALID_MANIFEST", "intake_digest and report.intake must be null without intake/manifest.json")

    has_model_audit = "model/audit.json" in listed
    has_draft_audit = "driver/draft_audit.json" in listed
    model_audit_by_kind: dict[str, set[str]] | None = None
    if has_model_audit:
        model_audit_by_kind = verify_v3_model_audit(
            _parse_json(data, "model/audit.json", err_cls),
            job_id=job_id,
            report_model_audit=report.get("model_audit"),
            err_cls=err_cls,
        )
    else:
        if report.get("model_audit") is not None:
            raise err_cls("INVALID_MANIFEST", "report.model_audit must be null when model/audit.json is absent")

    if plan_digest is not None:
        # Child blocked bundle with frozen plan.json (e.g. REVIEW_REJECTED / REVIEW_EXPIRED)
        if "plan.json" not in listed:
            raise err_cls("INVALID_MANIFEST", "blocked bundle with plan_digest requires plan.json")
        if "review.json" in listed:
            rev_doc = _parse_json(data, "review.json", err_cls)
            if (
                rev_doc.get("decision") not in ("approve", "reject")
                or rev_doc.get("plan_digest") != plan_digest
            ):
                raise err_cls(
                    "INVALID_MANIFEST",
                    "blocked bundle review.json must carry valid decision and matching plan_digest",
                )
        plan = _parse_json(data, "plan.json", err_cls)
        if plan.get("schema_version") != contracts.SCHEMA_VERSION_V3:
            raise err_cls("INVALID_MANIFEST", "blocked bundle plan.json schema_version must be 3")
        try:
            actual_plan_digest = contracts.plan_digest(plan)
        except (KeyError, TypeError, ValueError) as error:
            raise err_cls("INVALID_MANIFEST", f"plan.json is not a valid Plan v3: {error}") from error
        if actual_plan_digest != plan_digest:
            raise err_cls("DIGEST_MISMATCH", "blocked manifest plan_digest does not match plan.json")
        for key in (
            "family_id",
            "parent_job_id",
            "round_no",
            "envelope_digest",
            "ecosystem",
            "toolchain_profile",
            "oracle_spec_digest",
            "driver_digest",
        ):
            if manifest.get(key) != plan.get(key):
                raise err_cls(
                    "INVALID_MANIFEST",
                    f"blocked manifest {key} does not match plan.json",
                )
        if manifest.get("intake_digest") is not None and manifest.get("intake_digest") != plan.get("intake_digest"):
            raise err_cls(
                "INVALID_MANIFEST",
                "blocked manifest intake_digest does not match plan.json",
            )
        if plan["driver_spec"]["origin"] == "llm_drafted" and plan["parent_approval_digest"] is None:
            if not has_draft_audit or not has_model_audit:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "child blocked bundle with llm_drafted first plan requires driver/draft_audit.json and model/audit.json",
                )
            assert model_audit_by_kind is not None
            _verify_v3_driver_draft_audit(
                _parse_json(data, "driver/draft_audit.json", err_cls),
                model_audit_by_kind=model_audit_by_kind,
                expected_driver_digest=plan["driver_digest"],
                expect_approved=False,
                review_digest=None,
                err_cls=err_cls,
            )
        elif has_draft_audit:
            if plan["parent_approval_digest"] is not None:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "derived round blocked bundle must not carry driver/draft_audit.json",
                )
            if not has_model_audit or model_audit_by_kind is None:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "driver/draft_audit.json on blocked bundle requires model/audit.json",
                )
            _verify_v3_driver_draft_audit(
                _parse_json(data, "driver/draft_audit.json", err_cls),
                model_audit_by_kind=model_audit_by_kind,
                expected_driver_digest=plan["driver_digest"],
                expect_approved=False,
                review_digest=None,
                err_cls=err_cls,
            )
    else:
        # Family blocked bundle OR pre-plan driver_prepare blocked bundle
        if "plan.json" in listed:
            raise err_cls("INVALID_MANIFEST", "blocked bundle with plan_digest=null must not carry plan.json")
        if "review.json" in listed:
            raise err_cls("INVALID_MANIFEST", "blocked bundle with plan_digest=null must not carry review.json")
        if has_draft_audit:
            if manifest.get("parent_job_id") is None:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "family blocked bundle (parent_job_id=null) must not carry driver/draft_audit.json",
                )
            if not has_model_audit or model_audit_by_kind is None:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "driver/draft_audit.json on blocked bundle requires model/audit.json",
                )
            _verify_v3_driver_draft_audit(
                _parse_json(data, "driver/draft_audit.json", err_cls),
                model_audit_by_kind=model_audit_by_kind,
                expected_driver_digest=manifest.get("driver_digest"),
                expect_approved=False,
                review_digest=None,
                err_cls=err_cls,
            )
        elif has_model_audit:
            raise err_cls(
                "INVALID_MANIFEST",
                "family blocked bundle without plan.json or driver/draft_audit.json must not carry model/audit.json",
            )


def verify_bundle_v3(
    *,
    root_path: Any,
    manifest: dict[str, Any],
    manifest_bytes: bytes,
    role_names: frozenset[str],
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
    validate_entry: Callable[..., dict[str, Any]],
    read_listed_files: Callable[..., dict[str, bytes]],
    verify_report_markdown: Callable[[bytes, str, str | None], None],
    canonical_manifest_digest: Callable[[Mapping[str, Any]], str],
    verification_cls: type[Any],
    err_cls: type[Exception],
) -> Any:
    """Full offline verification for Evidence v3 bundles (§8 / §8.1)."""
    try:
        manifest_digest = canonical_manifest_digest(manifest)
    except (TypeError, ValueError) as error:
        raise err_cls(
            "INVALID_MANIFEST",
            f"manifest cannot be canonically encoded as UTF-8 JSON: {error}",
        ) from error

    (
        job_id,
        bundle_kind,
        plan_digest,
        files,
        verdict,
        manifest_reason,
    ) = validate_v3_manifest_header(manifest, err_cls=err_cls, max_files=max_files)

    entries = []
    seen: set[str] = set()
    for entry in files:
        entries.append(
            validate_entry(entry, seen, role_names, max_file_bytes=max_file_bytes)
        )
    listed = {entry["path"]: entry for entry in entries}
    data = read_listed_files(
        root_path,
        listed,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )

    if bundle_kind == "blocked":
        if "report.json" not in listed or "report.md" not in listed:
            raise err_cls("INVALID_MANIFEST", "blocked bundle requires report.json and report.md")
        _verify_v3_layout(
            listed,
            bundle_kind="blocked",
            ecosystem=manifest.get("ecosystem"),
            oracle_kind=None,
            partial_execution=False,
            err_cls=err_cls,
        )
        _verify_v3_blocked_semantics(
            manifest=manifest,
            job_id=job_id,
            plan_digest=plan_digest,
            manifest_reason=manifest_reason,
            listed=listed,
            data=data,
            verify_report_markdown=verify_report_markdown,
            err_cls=err_cls,
        )
        return verification_cls(
            root=root_path,
            manifest=manifest,
            manifest_digest=manifest_digest,
            manifest_bytes=manifest_bytes,
            file_data=data,
        )

    # execution or campaign
    for req_path in (
        "report.json",
        "report.md",
        "plan.json",
        "envelope.json",
        "budget/snapshot.json",
        "metadata/execution.json",
        "model/audit.json",
        "intel/snapshot.json",
    ):
        if req_path not in listed:
            raise err_cls("INVALID_MANIFEST", f"manifest is missing required file {req_path}")

    report = _parse_json(data, "report.json", err_cls)
    if type(report.get("schema_version")) is not int or report.get("schema_version") != 3:
        raise err_cls("INVALID_MANIFEST", "report schema_version must be 3")
    if report.get("bundle_kind") != bundle_kind:
        raise err_cls("INVALID_MANIFEST", "report bundle_kind does not match manifest")
    if report.get("job_id") != job_id or report.get("plan_digest") != plan_digest:
        raise err_cls("INVALID_MANIFEST", "report job_id/plan_digest does not match manifest")
    if report.get("verdict") != verdict or report.get("state") != verdict:
        raise err_cls("INVALID_MANIFEST", "report verdict/state does not match manifest")
    if report.get("reason_code") != manifest_reason:
        raise err_cls("INVALID_MANIFEST", "report reason_code does not match manifest")
    if report.get("detected_ecosystem") is not None:
        raise err_cls("INVALID_MANIFEST", "non-blocked bundle requires report.detected_ecosystem=null")
    try:
        jsonutil.require_rfc3339(report.get("created_at"), "report.created_at")
    except ValueError as error:
        raise err_cls("INVALID_MANIFEST", str(error)) from error

    md = data["report.md"]
    if report.get("report_markdown_sha256") != _sha256(md):
        raise err_cls("DIGEST_MISMATCH", "report.md sha256 does not match report.json")
    if bundle_kind == "execution" and verdict is not None:
        verify_report_markdown(md, verdict, manifest_reason)

    partial_execution = _is_v3_partial_execution(
        bundle_kind, verdict, manifest_reason, report, listed
    )

    plan = _parse_json(data, "plan.json", err_cls)
    if plan.get("schema_version") != contracts.SCHEMA_VERSION_V3:
        raise err_cls("INVALID_MANIFEST", "plan.json schema_version must be 3")
    try:
        actual_plan_digest = contracts.plan_digest(plan)
    except (KeyError, TypeError, ValueError) as error:
        raise err_cls("INVALID_MANIFEST", f"plan.json is not a valid Plan v3: {error}") from error
    if actual_plan_digest != plan_digest:
        raise err_cls("DIGEST_MISMATCH", "manifest plan_digest does not match plan.json")

    envelope = _parse_json(data, "envelope.json", err_cls)
    if envelope.get("schema_version") != contracts.SCHEMA_VERSION_V3:
        raise err_cls("INVALID_MANIFEST", "envelope.json schema_version must be 3")
    try:
        actual_envelope_digest = contracts.envelope_digest(envelope)
    except ValueError as error:
        raise err_cls("INVALID_MANIFEST", f"envelope.json is invalid: {error}") from error
    if actual_envelope_digest != manifest["envelope_digest"] or actual_envelope_digest != plan["envelope_digest"]:
        raise err_cls("DIGEST_MISMATCH", "envelope_digest mismatch across manifest, plan and envelope.json")

    # Cross-bind identity, ecosystem, profile, oracle_spec_digest and driver_digest
    for id_key in (
        "family_id",
        "parent_job_id",
        "round_no",
        "experiment_digest",
        "build_provenance_rules_version",
    ):
        if manifest.get(id_key) != plan.get(id_key):
            raise err_cls(
                "INVALID_MANIFEST",
                f"manifest {id_key} does not match plan.json",
            )
    if report.get("build_provenance_rules_version") != manifest["build_provenance_rules_version"]:
        raise err_cls(
            "INVALID_MANIFEST",
            "report.build_provenance_rules_version does not match manifest",
        )
    if (
        plan["oracle_spec_digest"] != envelope["oracle_spec_digest"]
        or plan["oracle_spec_digest"] != manifest["oracle_spec_digest"]
    ):
        raise err_cls("DIGEST_MISMATCH", "oracle_spec_digest mismatch across plan, envelope and manifest")
    if (
        plan["driver_digest"] != envelope["driver_digest"]
        or plan["driver_digest"] != manifest["driver_digest"]
    ):
        raise err_cls("DIGEST_MISMATCH", "driver_digest mismatch across plan, envelope and manifest")
    if (
        plan["ecosystem"] != manifest["ecosystem"]
        or plan["ecosystem"] != envelope["ecosystem"]
        or plan["toolchain_profile"] != manifest["toolchain_profile"]
        or plan["toolchain_profile"] != envelope["toolchain_profile"]
    ):
        raise err_cls("INVALID_MANIFEST", "ecosystem/toolchain_profile mismatch across plan, envelope and manifest")

    rep_oracle = report.get("oracle")
    if not isinstance(rep_oracle, dict) or set(rep_oracle) != _REPORT_ORACLE_FIELDS:
        raise err_cls("INVALID_MANIFEST", "report.oracle must be a closed 4-field object")
    if (
        rep_oracle["kind"] != plan["oracle_spec"]["kind"]
        or rep_oracle["match_mode"] != plan["oracle_spec"]["match_mode"]
        or rep_oracle["oracle_rules_version"] != plan["oracle_spec"]["oracle_rules_version"]
        or rep_oracle["oracle_spec_digest"] != plan["oracle_spec_digest"]
    ):
        raise err_cls("INVALID_MANIFEST", "report.oracle does not match plan.oracle_spec")

    ecosystem = manifest["ecosystem"]
    oracle_kind = plan["oracle_spec"]["kind"]
    _verify_v3_layout(
        listed,
        bundle_kind=bundle_kind,
        ecosystem=ecosystem,
        oracle_kind=oracle_kind,
        partial_execution=partial_execution,
        err_cls=err_cls,
    )

    if bundle_kind == "campaign":
        roles = {entry["role"] for entry in entries}
        if not {"fuzz_log", "fuzz_provenance"} <= roles:
            raise err_cls("INVALID_MANIFEST", "campaign bundle requires fuzz_log and fuzz_provenance")

    # Bind parent_approval_digest <-> review.json / admission.json content (§7.2.1 / §8.1)
    if plan["parent_approval_digest"] is None:
        if "review.json" not in listed or "admission.json" in listed:
            raise err_cls(
                "INVALID_MANIFEST",
                "first child (parent_approval_digest=null) requires review.json and forbids admission.json",
            )
        review_doc = _parse_json(data, "review.json", err_cls)
        if review_doc.get("decision") != "approve" or review_doc.get("plan_digest") != plan_digest:
            raise err_cls(
                "INVALID_MANIFEST",
                "review.json must record decision='approve' matching plan_digest",
            )
    else:
        if "admission.json" not in listed or "review.json" in listed:
            raise err_cls(
                "INVALID_MANIFEST",
                "derived round (parent_approval_digest!=null) requires admission.json and forbids review.json",
            )
        admission_doc = _parse_json(data, "admission.json", err_cls)
        if (
            admission_doc.get("envelope_digest") != manifest["envelope_digest"]
            or admission_doc.get("parent_approval_digest") != plan["parent_approval_digest"]
        ):
            raise err_cls(
                "INVALID_MANIFEST",
                "admission.json envelope_digest/parent_approval_digest does not match plan/manifest",
            )

    # Model audit & intake/intel binding
    model_audit_by_kind = verify_v3_model_audit(
        _parse_json(data, "model/audit.json", err_cls),
        job_id=job_id,
        report_model_audit=report.get("model_audit"),
        err_cls=err_cls,
    )
    _verify_v3_intake_and_intel(
        manifest=manifest,
        plan=plan,
        report=report,
        listed=listed,
        data=data,
        err_cls=err_cls,
    )

    # driver/draft_audit.json authoritative condition (§5 / §8.1)
    requires_draft_audit = (
        plan["driver_spec"]["origin"] == "llm_drafted"
        and plan["parent_approval_digest"] is None
    )
    has_draft_audit = "driver/draft_audit.json" in listed
    if requires_draft_audit:
        if not has_draft_audit:
            raise err_cls(
                "INVALID_MANIFEST",
                "first child with llm_drafted driver requires driver/draft_audit.json",
            )
        review_digest = (
            _digest_json(_parse_json(data, "review.json", err_cls), "review.json", err_cls)
            if "review.json" in listed
            else None
        )
        _verify_v3_driver_draft_audit(
            _parse_json(data, "driver/draft_audit.json", err_cls),
            model_audit_by_kind=model_audit_by_kind,
            expected_driver_digest=plan["driver_digest"],
            expect_approved=True,
            review_digest=review_digest,
            err_cls=err_cls,
        )
    elif plan["parent_approval_digest"] is not None and has_draft_audit:
        raise err_cls(
            "INVALID_MANIFEST",
            "derived round (parent_approval_digest != null) must not carry driver/draft_audit.json",
        )
    elif has_draft_audit:
        review_digest = (
            _digest_json(_parse_json(data, "review.json", err_cls), "review.json", err_cls)
            if "review.json" in listed
            else None
        )
        _verify_v3_driver_draft_audit(
            _parse_json(data, "driver/draft_audit.json", err_cls),
            model_audit_by_kind=model_audit_by_kind,
            expected_driver_digest=plan["driver_digest"],
            expect_approved=True,
            review_digest=review_digest,
            err_cls=err_cls,
        )

    # build/diagnose_patches.json replay & report.build_diagnose binding (§6 / §8.1)
    is_reuse = manifest.get("reuse_origin") is not None
    source_plan_digest = (
        manifest["reuse_origin"]["source_plan_digest"] if is_reuse else None
    )
    if is_reuse and source_plan_digest == plan_digest:
        raise err_cls(
            "REUSE_MISMATCH",
            "reuse_origin.source_plan_digest must not equal the reuse round's own plan_digest",
        )
    if "build/diagnose_patches.json" in listed:
        diag_doc = _parse_json(data, "build/diagnose_patches.json", err_cls)
        max_diag_rounds = min(
            plan["limits"]["max_build_diagnose_rounds"],
            envelope["max_build_diagnose_rounds"],
        )
        try:
            replayed = build_patch.validate_diagnose_patches_document(
                diag_doc,
                initial_build_spec=plan["build_spec"],
                ecosystem=ecosystem,
                expected_plan_digest=plan_digest,
                expected_source_plan_digest=source_plan_digest,
                is_reuse=is_reuse,
                model_audit_record_digests=model_audit_by_kind.get(
                    "build_patch_suggestion", set()
                ),
                max_rounds=max_diag_rounds,
                extra_declared_compile_flags=plan.get("compile_flags", ()),
            )
        except build_patch.BuildPatchError as error:
            raise err_cls(
                "REUSE_MISMATCH" if is_reuse else "INVALID_MANIFEST",
                f"build/diagnose_patches.json failed verification [{error.sub_reason}]: {error}",
            ) from error
        effective_build_spec = replayed["effective_build_spec"]
        effective_build_spec_digest = replayed["effective_build_spec_digest"]
        diagnose_patches_digest: str | None = _digest(data["build/diagnose_patches.json"])
        expected_counts = (
            (0, 0, 0, 0)
            if is_reuse
            else (
                replayed["rounds_used"],
                replayed["applied_patches_count"],
                replayed["rule_patches_count"],
                replayed["model_patches_count"],
            )
        )
    else:
        effective_build_spec = plan["build_spec"]
        effective_build_spec_digest = _digest_json(
            effective_build_spec, "plan.build_spec", err_cls
        )
        diagnose_patches_digest = None
        expected_counts = (0, 0, 0, 0)

    rep_diag = report.get("build_diagnose")
    if not isinstance(rep_diag, dict) or set(rep_diag) != _REPORT_BUILD_DIAGNOSE_FIELDS:
        raise err_cls("INVALID_MANIFEST", "report.build_diagnose must be a closed 5-field object")
    actual_counts = (
        rep_diag["rounds_used"],
        rep_diag["applied_patches_count"],
        rep_diag["rule_patches_count"],
        rep_diag["model_patches_count"],
    )
    if (
        not all(type(val) is int for val in actual_counts)
        or actual_counts != expected_counts
        or rep_diag["effective_build_spec_digest"] != effective_build_spec_digest
    ):
        raise err_cls("INVALID_MANIFEST", "report.build_diagnose does not match build/diagnose_patches.json")

    # Check build/{ver}/metadata.json.build_recipe_digest == effective_build_spec_digest
    build_metas: dict[str, dict[str, Any]] = {}
    for ver in _REPLAY_VERSIONS:
        meta_path = f"build/{ver}/metadata.json"
        if meta_path in listed:
            meta = _parse_json(data, meta_path, err_cls)
            if meta.get("build_recipe_digest") != effective_build_spec_digest:
                raise err_cls(
                    "INVALID_MANIFEST",
                    f"{meta_path} build_recipe_digest must equal effective_build_spec_digest",
                )
            build_metas[ver] = meta

    # Ecosystem-specific build provenance vs dependency provenance
    if ecosystem == "python":
        if report.get("build_provenance") is not None:
            raise err_cls("INVALID_MANIFEST", "python bundle requires report.build_provenance=null")
        validated_deps: dict[str, dict[str, Any]] = {}
        for ver in _REPLAY_VERSIONS:
            dep_path = f"build/{ver}/dependency_provenance.json"
            if dep_path in listed:
                validated_deps[ver] = _validate_dependency_provenance_doc(
                    _parse_json(data, dep_path, err_cls),
                    label=dep_path,
                    err_cls=err_cls,
                )
        has_both_dep = len(validated_deps) == 2
        if not partial_execution and not has_both_dep:
            raise err_cls("INVALID_MANIFEST", "complete python bundle requires both dependency_provenance.json files")
        if has_both_dep:
            vuln_dep = validated_deps["vulnerable"]
            fixed_dep = validated_deps["fixed"]
            comparable = (
                vuln_dep["interpreter_version"] == fixed_dep["interpreter_version"]
                and vuln_dep["python_flags"] == fixed_dep["python_flags"]
                and vuln_dep["lock_digest"] == fixed_dep["lock_digest"]
                and (
                    plan.get("dependency_lock_digest") is None
                    or vuln_dep["lock_digest"] == plan["dependency_lock_digest"]
                )
                and _comparable_dep_packages(vuln_dep) == _comparable_dep_packages(fixed_dep)
            )
            if not partial_execution and not comparable:
                raise err_cls("INVALID_MANIFEST", "python dependency_provenance is not comparable across versions")
            rep_dep = report.get("dependency_provenance")
            if not isinstance(rep_dep, dict) or set(rep_dep) != _REPORT_DEP_PROV_FIELDS:
                raise err_cls("INVALID_MANIFEST", "report.dependency_provenance must be a closed 5-field object")
            if (
                rep_dep["interpreter_version"] != vuln_dep["interpreter_version"]
                or rep_dep["python_flags"] != vuln_dep["python_flags"]
                or rep_dep["lock_digest"] != vuln_dep["lock_digest"]
                or type(rep_dep["packages_count"]) is not int
                or rep_dep["packages_count"] != len(vuln_dep["packages"])
                or rep_dep["comparable"] is not comparable
            ):
                raise err_cls("INVALID_MANIFEST", "report.dependency_provenance does not match archived files")
        elif partial_execution and report.get("dependency_provenance") is not None:
            raise err_cls(
                "INVALID_MANIFEST",
                "partial python bundle without dependency_provenance files must set report.dependency_provenance=null",
            )
    else:
        rep_bp = report.get("build_provenance")
        if rep_bp is None:
            if not partial_execution:
                raise err_cls("INVALID_MANIFEST", "c_cpp bundle requires non-null report.build_provenance")
        else:
            if not isinstance(rep_bp, dict) or set(rep_bp) != {"vulnerable", "fixed", "comparable"}:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "c_cpp report.build_provenance must be a closed 3-field object",
                )
            if type(rep_bp["comparable"]) is not bool:
                raise err_cls("INVALID_MANIFEST", "report.build_provenance.comparable must be boolean")
            if not partial_execution and not rep_bp["comparable"]:
                raise err_cls(
                    "INVALID_MANIFEST",
                    "complete c_cpp bundle requires report.build_provenance.comparable=true",
                )

    # Reuse round closed-loop build_inputs_digest & byte digest verification (§7.3 / §8.1)
    if is_reuse:
        if plan.get("build_ref") != manifest.get("build_ref") or report.get("build_ref") != manifest.get("build_ref"):
            raise err_cls("REUSE_MISMATCH", "build_ref mismatch across plan, manifest and report")
        if report.get("reuse_origin") != manifest.get("reuse_origin"):
            raise err_cls("REUSE_MISMATCH", "reuse_origin mismatch between manifest and report")
        assert source_plan_digest is not None
        expected_reused_from = {
            "source_job_id": manifest["reuse_origin"]["source_job_id"],
            "source_kind": manifest["reuse_origin"]["source_kind"],
            "generation": manifest["reuse_origin"]["generation"],
            "source_bundle_digest": manifest["reuse_origin"]["source_bundle_digest"],
            "source_plan_digest": source_plan_digest,
        }
        staged_by_ver: dict[str, Any] = {}
        for ver in _REPLAY_VERSIONS:
            reuse_meta = build_metas.get(ver)
            if reuse_meta is None:
                raise err_cls("REUSE_MISMATCH", f"reuse bundle missing build/{ver}/metadata.json")
            staged = reuse_meta.get("staged_materials")
            if not isinstance(staged, dict):
                raise err_cls("REUSE_MISMATCH", f"build/{ver}/metadata.json must carry object staged_materials")
            reused_from = reuse_meta.get("reused_from")
            if not isinstance(reused_from, dict) or reused_from != expected_reused_from:
                raise err_cls(
                    "REUSE_MISMATCH",
                    f"build/{ver}/metadata.json reused_from does not match reuse_origin",
                )
            staged_by_ver[ver] = staged

        recomputed_inputs_digest = _digest_json(
            {
                "schema_version": 3,
                "source_plan_digest": source_plan_digest,
                "diagnose_patches_digest": diagnose_patches_digest,
                "effective_build_spec_digest": effective_build_spec_digest,
                "effective_build_spec": effective_build_spec,
                "compile_flags": plan["build_spec"].get("declared_compile_flags", []),
                "image_digest": plan["image_digest"],
                "dependency_lock_digest": plan["dependency_lock_digest"],
                "staged_materials": staged_by_ver,
            },
            "v3 build_inputs",
            err_cls,
        )
        if recomputed_inputs_digest != plan["build_ref"]["build_inputs_digest"]:
            raise err_cls(
                "REUSE_MISMATCH",
                "recomputed v3 build_inputs_digest does not match plan.build_ref.build_inputs_digest",
            )

        # Verify archived build bytes against build_ref.artifacts
        for ver in _REPLAY_VERSIONS:
            prefix = f"build/{ver}/"
            expected_art = plan["build_ref"]["artifacts"][ver]
            build_log_bytes = data.get(prefix + "build.log")
            if build_log_bytes is None or _digest(build_log_bytes) != expected_art["build_log_digest"]:
                raise err_cls("REUSE_MISMATCH", f"{prefix}build.log missing or digest mismatch with build_ref")
            if ecosystem == "python":
                env_tar_bytes = data.get(prefix + "python-env.tar")
                if env_tar_bytes is None or _digest(env_tar_bytes) != expected_art["artifact_digest"]:
                    raise err_cls("REUSE_MISMATCH", f"{prefix}python-env.tar missing or digest mismatch with build_ref")
                dep_bytes = data.get(prefix + "dependency_provenance.json")
                if (
                    dep_bytes is None
                    or _digest(dep_bytes) != expected_art.get("dependency_provenance_digest")
                    or _digest(dep_bytes) != manifest["reuse_origin"]["artifacts"][ver].get("dependency_provenance_digest")
                ):
                    raise err_cls(
                        "REUSE_MISMATCH",
                        f"{prefix}dependency_provenance.json sha256 does not match build_ref/reuse_origin dependency_provenance_digest",
                    )
            else:
                outputs = plan["build_spec"].get("outputs", ["parser"])
                if (
                    not isinstance(outputs, list)
                    or not outputs
                    or not all(isinstance(o, str) and bool(o) for o in outputs)
                ):
                    raise err_cls(
                        "REUSE_MISMATCH",
                        "plan.build_spec.outputs must be a non-empty list of strings",
                    )
                primary_rel = outputs[0]
                primary_bytes = data.get(prefix + primary_rel)
                if primary_bytes is None or _digest(primary_bytes) != expected_art["artifact_digest"]:
                    raise err_cls("REUSE_MISMATCH", f"{prefix}{primary_rel} missing or digest mismatch with build_ref")
                if "fuzzer_digest" in expected_art:
                    fuzzer_rel = next((o for o in outputs if "fuzzer" in o), "fuzzer")
                    fuzzer_bytes = data.get(prefix + fuzzer_rel)
                    if fuzzer_bytes is None or _digest(fuzzer_bytes) != expected_art["fuzzer_digest"]:
                        raise err_cls("REUSE_MISMATCH", f"{prefix}{fuzzer_rel} missing or digest mismatch with build_ref")
    else:
        if plan.get("build_ref") is not None or report.get("build_ref") is not None or report.get("reuse_origin") is not None:
            raise err_cls("INVALID_MANIFEST", "non-reuse bundle must not carry build_ref or reuse_origin")

    # Offline Oracle verification for complete execution bundles
    if bundle_kind == "execution" and not partial_execution:
        _verify_v3_oracle_trace(
            manifest=manifest,
            plan=plan,
            report=report,
            listed=listed,
            data=data,
            err_cls=err_cls,
        )

    return verification_cls(
        root=root_path,
        manifest=manifest,
        manifest_digest=manifest_digest,
        manifest_bytes=manifest_bytes,
        file_data=data,
    )
