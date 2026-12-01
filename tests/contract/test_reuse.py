"""T12/TC-16: a validation round reuses the campaign build and stays self-contained.

The validation plan's ``build_ref`` is the single authority for the two build
artifact/log digests. The bundle must ship its own copy of the build records,
replays, envelope and budget snapshot, plus a ``reuse_origin`` that points back
to the archived campaign (job, generation, bundle digest and both artifacts).
Any per-version digest disagreement is a ``REUSE_MISMATCH`` and must not be
silently accepted as reusable evidence.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from uuid import uuid4

import pytest
from test_evidence_v2 import (
    AUDIT_SUMMARY,
    INTEL_SUMMARY,
    PLAN_INTEL,
    _base_files,
    _manifest,
    _report_build_provenance,
    _write_v2_bundle,
    bind_registry_case_config,
    registry_case_config,
)
from test_plan_family import ROUND_PLAN_V2

from datacon import jsonutil
from datacon.contracts import plan_digest
from datacon.evidence import BundleError, _verify_v2_reuse_artifacts, verify_bundle

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
VERSIONS = ("vulnerable", "fixed")
BUILD_LOG = b"build ok\n"
BUILD_ARTIFACT = b"binary\n"
BUILD_LOG_DIGEST = "sha256:" + hashlib.sha256(BUILD_LOG).hexdigest()
BUILD_ARTIFACT_DIGEST = "sha256:" + hashlib.sha256(BUILD_ARTIFACT).hexdigest()
_UNSET = object()


def _artifacts() -> dict[str, dict[str, str]]:
    # Both build versions ship the same fixture bytes, so their digests are
    # real SHA-256 values of build.log / parser rather than arbitrary tokens.
    return {
        "vulnerable": {
            "artifact_digest": BUILD_ARTIFACT_DIGEST,
            "build_log_digest": BUILD_LOG_DIGEST,
        },
        "fixed": {
            "artifact_digest": BUILD_ARTIFACT_DIGEST,
            "build_log_digest": BUILD_LOG_DIGEST,
        },
    }


def _campaign_build_ref() -> dict:
    return {
        "source_job_id": str(uuid4()),
        "generation": 3,
        "build_inputs_digest": OTHER_DIGEST,
        "artifacts": _artifacts(),
    }


def _reuse_origin(
    build_ref: dict,
    *,
    artifacts: dict | None = None,
    source_job_id: str | None = None,
    generation: int | None = None,
) -> dict:
    return {
        "source_job_id": source_job_id or build_ref["source_job_id"],
        "generation": build_ref["generation"] if generation is None else generation,
        "campaign_bundle_digest": DIGEST,
        "artifacts": deepcopy(artifacts or build_ref["artifacts"]),
    }


def _with_build_spec_outputs(plan: dict, outputs: list[str]) -> dict:
    updated = deepcopy(plan)
    updated["build_spec"]["outputs"] = list(outputs)
    updated["build_recipe_digest"] = jsonutil.digest_json(updated["build_spec"])
    # T14/T15: the frozen intel summary names the archived fixture snapshot.
    updated["intel"] = deepcopy(PLAN_INTEL)
    # P2 #73 R5-B3: the registered BuildSpec is bound through case_config.
    bind_registry_case_config(updated)
    return updated


def _validation_plan(build_ref: dict) -> dict:
    plan = _with_build_spec_outputs(ROUND_PLAN_V2, ["parser"])
    plan["build_ref"] = deepcopy(build_ref)
    return plan


def _validation_manifest(
    plan: dict,
    build_ref: dict,
    reuse_origin: dict,
    *,
    plan_digest_override: str | object = _UNSET,
) -> dict:
    manifest = _manifest("execution")
    manifest["experiment_digest"] = OTHER_DIGEST
    manifest["plan_digest"] = (
        plan_digest(plan)
        if plan_digest_override is _UNSET
        else plan_digest_override
    )
    manifest["build_ref"] = build_ref
    manifest["reuse_origin"] = reuse_origin
    return manifest


def _validation_files(
    plan: dict,
    *,
    report_build_ref: dict | None | object = _UNSET,
    report_reuse_origin: dict | None | object = _UNSET,
) -> dict:
    files = _base_files(execution=True, campaign=False)
    files["plan.json"] = (
        "plan",
        json.dumps(plan, sort_keys=True).encode() + b"\n",
    )
    # P2 #73 R5-B3: the archived case_config whose digest the plan froze.
    files["metadata/case.json"] = (
        "case_config",
        jsonutil.canonical_bytes(
            {"case_config": registry_case_config(plan["build_spec"])}
        )
        + b"\n",
    )
    # A complete validation report mirrors the manifest provenance pointers.
    report = {
        "schema_version": 2,
        "build_ref": None,
        "reuse_origin": None,
    }
    files["report.json"] = (
        "report_json",
        json.dumps(report, sort_keys=True).encode() + b"\n",
    )
    return files


def _write_validation(
    tmp_path,
    name: str,
    *,
    build_ref: dict | None = None,
    plan: dict | None = None,
    manifest_build_ref: dict | None = None,
    reuse_origin: dict | None = None,
    plan_digest_override: str | object = _UNSET,
    report_build_ref: dict | None | object = _UNSET,
    report_reuse_origin: dict | None | object = _UNSET,
    drop_paths: tuple[str, ...] = (),
):
    build_ref = _campaign_build_ref() if build_ref is None else build_ref
    plan = _validation_plan(build_ref) if plan is None else plan
    origin = _reuse_origin(build_ref) if reuse_origin is None else reuse_origin
    manifest = _validation_manifest(
        plan,
        build_ref if manifest_build_ref is None else manifest_build_ref,
        origin,
        plan_digest_override=plan_digest_override,
    )
    files = _validation_files(plan)
    resolved_report_build_ref = (
        manifest["build_ref"]
        if report_build_ref is _UNSET
        else report_build_ref
    )
    resolved_report_origin = (
        manifest["reuse_origin"]
        if report_reuse_origin is _UNSET
        else report_reuse_origin
    )
    report = {
        "schema_version": 2,
        "plan_digest": manifest["plan_digest"],
        "build_provenance_rules_version": manifest["build_provenance_rules_version"],
        "build_provenance": _report_build_provenance(),
        "build_ref": resolved_report_build_ref,
        "reuse_origin": resolved_report_origin,
        "model_audit": AUDIT_SUMMARY,
        "intel": INTEL_SUMMARY,
    }
    files["report.json"] = (
        "report_json",
        json.dumps(report, sort_keys=True).encode() + b"\n",
    )
    for path in drop_paths:
        del files[path]
    return _write_v2_bundle(tmp_path, manifest, files, name=name)


def _rewrite_manifested_file(root, relative: str, data: bytes) -> None:
    target = root / relative
    target.write_bytes(data)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"] == relative:
            entry["size_bytes"] = len(data)
            entry["sha256"] = hashlib.sha256(data).hexdigest()
            break
    else:
        raise AssertionError(f"{relative} is not listed in the manifest")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def _rename_manifested_file(root, old: str, new: str) -> None:
    source = root / old
    target = root / new
    target.parent.mkdir(parents=True, exist_ok=True)
    source.rename(target)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"] == old:
            entry["path"] = new
            break
    else:
        raise AssertionError(f"{old} is not listed in the manifest")
    manifest["files"].sort(key=lambda item: item["path"])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def _add_manifested_file(root, relative: str, data: bytes) -> None:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"].append(
        {
            "path": relative,
            "role": "build_artifact",
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    )
    manifest["files"].sort(key=lambda item: item["path"])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def _remove_manifested_file(root, relative: str) -> None:
    (root / relative).unlink()
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"] = [
        entry for entry in manifest["files"] if entry["path"] != relative
    ]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def test_validation_reuses_campaign_build_and_detects_mismatch(tmp_path):
    build_ref = _campaign_build_ref()
    root = _write_validation(tmp_path, "reuse-validation", build_ref=build_ref)

    verified = verify_bundle(root)
    assert verified.manifest["reuse_origin"]["artifacts"] == build_ref["artifacts"]
    assert verified.manifest["build_ref"]["artifacts"] == build_ref["artifacts"]
    # The validation bundle is self-contained: no campaign directory exists
    # next to it, yet its own build bytes and six replays verify offline.
    assert not list(tmp_path.glob("campaign*"))
    assert len(
        [path for path in verified.file_data if path.startswith("replay/")]
    ) == 18
    assert verified.file_data["build/vulnerable/build.log"] == BUILD_LOG
    assert verified.file_data["build/vulnerable/parser"] == BUILD_ARTIFACT

    # Any per-version artifact or build-log digest disagreement between the
    # reuse pointer and the authoritative build_ref is a REUSE_MISMATCH.
    for version in VERSIONS:
        for field in ("artifact_digest", "build_log_digest"):
            mismatched = deepcopy(build_ref["artifacts"])
            mismatched[version][field] = "sha256:" + "f" * 64
            mismatched_manifest = _write_validation(
                tmp_path,
                f"reuse-mismatch-{version}-{field}",
                build_ref=build_ref,
                reuse_origin=_reuse_origin(build_ref, artifacts=mismatched),
            )
            with pytest.raises(BundleError) as raised:
                verify_bundle(mismatched_manifest)
            assert raised.value.reason_code == "REUSE_MISMATCH", (
                f"{version} {field} mismatch was not a REUSE_MISMATCH"
            )


def test_validation_rejects_tampered_build_bytes(tmp_path):
    """Manifest self-hashes are not proof that the campaign build was reused."""
    for relative in ("build/vulnerable/build.log", "build/fixed/parser"):
        root = _write_validation(
            tmp_path,
            "reuse-tampered-" + relative.replace("/", "-"),
        )
        _rewrite_manifested_file(root, relative, b"tampered build bytes\n")
        with pytest.raises(BundleError) as raised:
            verify_bundle(root)
        assert raised.value.reason_code == "REUSE_MISMATCH"
        assert relative in raised.value.message


def test_validation_plan_digest_and_report_are_bound(tmp_path):
    build_ref = _campaign_build_ref()

    # The plan is the authority: a plan whose build_ref differs from the
    # manifest/reuse_origin digests must be rejected even when those two agree.
    stale_plan = _validation_plan(build_ref)
    stale_plan["build_ref"]["artifacts"]["fixed"]["artifact_digest"] = (
        "sha256:" + "e" * 64
    )
    stale_root = _write_validation(
        tmp_path,
        "reuse-plan-mismatch",
        build_ref=build_ref,
        plan=stale_plan,
        manifest_build_ref=build_ref,
        plan_digest_override=plan_digest(stale_plan),
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(stale_root)
    assert raised.value.reason_code == "REUSE_MISMATCH"

    # A plan edit that does not update manifest.plan_digest is caught as a
    # digest mismatch instead of silently being treated as the authority.
    tampered_plan = _validation_plan(build_ref)
    tampered_root = _write_validation(tmp_path, "reuse-plan-tamper")
    tampered_plan["round_no"] = 3
    _rewrite_manifested_file(
        tampered_root,
        "plan.json",
        json.dumps(tampered_plan, sort_keys=True).encode() + b"\n",
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(tampered_root)
    assert raised.value.reason_code == "DIGEST_MISMATCH"

    # The report cannot disagree with the manifest about the reused build.
    report_mismatch_root = _write_validation(
        tmp_path,
        "reuse-report-mismatch",
        build_ref=build_ref,
        report_build_ref={
            **build_ref,
            "generation": build_ref["generation"] + 1,
        },
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(report_mismatch_root)
    assert raised.value.reason_code == "REUSE_MISMATCH"


    # report.plan_digest must agree with manifest/plan, not just build_ref.
    report_plan_digest_root = _write_validation(
        tmp_path, "reuse-report-plan-digest"
    )
    report = json.loads(
        (report_plan_digest_root / "report.json").read_text(encoding="utf-8")
    )
    report["plan_digest"] = "sha256:" + "c" * 64
    _rewrite_manifested_file(
        report_plan_digest_root,
        "report.json",
        json.dumps(report, sort_keys=True).encode() + b"\n",
    )
    with pytest.raises(BundleError, match="report.plan_digest"):
        verify_bundle(report_plan_digest_root)


def test_validation_rejects_non_default_build_artifact_layout(tmp_path):
    """Without build_spec.outputs, reuse binds only the default ``parser``.

    A renamed or additional artifact fails closed. Custom single-output reuse
    is covered by ``test_validation_supports_custom_build_spec_single_output_reuse``;
    multi-output reuse stays fail-closed because §3
    ``build_ref.artifacts.<version>.artifact_digest`` is a single digest.
    """
    # Single custom output: no default parser.
    custom_root = _write_validation(tmp_path, "reuse-custom-artifact")
    _rename_manifested_file(
        custom_root,
        "build/vulnerable/parser",
        "build/vulnerable/custom-parser",
    )
    with pytest.raises(BundleError, match="default parser"):
        verify_bundle(custom_root)

    # Default parser plus an additional artifact: the extra bytes are unbound.
    extra_root = _write_validation(tmp_path, "reuse-extra-artifact")
    _add_manifested_file(
        extra_root,
        "build/vulnerable/second-parser",
        b"second parser\n",
    )
    with pytest.raises(BundleError, match="default parser"):
        verify_bundle(extra_root)

    # Missing parser and no other artifact: deterministic rejection, no KeyError.
    missing_root = _write_validation(tmp_path, "reuse-missing-artifact")
    _remove_manifested_file(missing_root, "build/vulnerable/parser")
    with pytest.raises(BundleError):
        verify_bundle(missing_root)


def test_validation_supports_custom_build_spec_single_output_reuse(tmp_path):
    """T13a: reuse byte binding honors a single custom BuildSpec.outputs[0] path."""
    build_ref = _campaign_build_ref()
    custom_plan = _with_build_spec_outputs(
        _validation_plan(build_ref), ["bin/custom_target"]
    )
    root = _write_validation(
        tmp_path,
        "reuse-custom-declared-output",
        build_ref=build_ref,
        plan=custom_plan,
        plan_digest_override=plan_digest(custom_plan),
    )
    for version in VERSIONS:
        _rename_manifested_file(
            root,
            f"build/{version}/parser",
            f"build/{version}/bin/custom_target",
        )
    verified = verify_bundle(root)
    assert "build/vulnerable/bin/custom_target" in verified.file_data
    assert "build/fixed/bin/custom_target" in verified.file_data

    # Tampering the bound custom artifact bytes triggers REUSE_MISMATCH.
    _rewrite_manifested_file(
        root, "build/fixed/bin/custom_target", b"tampered custom target\n"
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(root)
    assert raised.value.reason_code == "REUSE_MISMATCH"


def test_validation_rejects_parser_fallback_for_custom_or_multi_output_build_spec(
    tmp_path,
):
    """T13a: non-null build_spec never falls back to default parser for custom/multi outputs."""
    build_ref = _campaign_build_ref()

    # (a) Plan declares custom outputs=['bin/custom_target'], but bundle only ships parser.
    custom_plan = _with_build_spec_outputs(
        _validation_plan(build_ref), ["bin/custom_target"]
    )
    custom_root = _write_validation(
        tmp_path,
        "reuse-custom-decl-but-parser-shipped",
        build_ref=build_ref,
        plan=custom_plan,
        plan_digest_override=plan_digest(custom_plan),
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(custom_root)
    assert raised.value.reason_code == "INVALID_MANIFEST"

    # (b) Plan declares multi-output outputs=['bin/a', 'bin/b']: fail closed even if
    # bundle ships default parser, one declared path, or both declared paths.
    multi_plan = _with_build_spec_outputs(
        _validation_plan(build_ref), ["bin/a", "bin/b"]
    )
    multi_parser_root = _write_validation(
        tmp_path,
        "reuse-multi-decl-parser-shipped",
        build_ref=build_ref,
        plan=multi_plan,
        plan_digest_override=plan_digest(multi_plan),
    )
    with pytest.raises(BundleError) as raised:
        verify_bundle(multi_parser_root)
    assert raised.value.reason_code == "INVALID_MANIFEST"

    for version in VERSIONS:
        _rename_manifested_file(
            multi_parser_root,
            f"build/{version}/parser",
            f"build/{version}/bin/a",
        )
        _add_manifested_file(
            multi_parser_root,
            f"build/{version}/bin/b",
            BUILD_ARTIFACT,
        )
    with pytest.raises(BundleError) as raised:
        verify_bundle(multi_parser_root)
    assert raised.value.reason_code == "INVALID_MANIFEST"

    # Only plan_build_spec=None falls back to default parser.
    default_data = {
        "build/vulnerable/build.log": BUILD_LOG,
        "build/vulnerable/parser": BUILD_ARTIFACT,
        "build/fixed/build.log": BUILD_LOG,
        "build/fixed/parser": BUILD_ARTIFACT,
    }
    _verify_v2_reuse_artifacts(build_ref, default_data, plan_build_spec=None)
    with pytest.raises(BundleError) as raised:
        _verify_v2_reuse_artifacts(
            build_ref,
            {
                **default_data,
                "build/fixed/bin/custom_target": BUILD_ARTIFACT,
            },
            plan_build_spec=None,
        )
    assert raised.value.reason_code == "INVALID_MANIFEST"


FUZZER_ARTIFACT = b"fuzzer\n"
FUZZER_DIGEST = "sha256:" + hashlib.sha256(FUZZER_ARTIFACT).hexdigest()


def test_guided_validation_binds_campaign_parser_and_fuzzer(tmp_path):
    """改9 (T12 C): build_ref binds both campaign products per version."""
    build_ref = _campaign_build_ref()
    for version in VERSIONS:
        build_ref["artifacts"][version]["fuzzer_digest"] = FUZZER_DIGEST
    plan = _with_build_spec_outputs(ROUND_PLAN_V2, ["parser", "fuzzer"])
    plan["build_ref"] = deepcopy(build_ref)
    root = _write_validation(tmp_path, "reuse-both", build_ref=build_ref, plan=plan)
    for version in VERSIONS:
        _add_manifested_file(root, f"build/{version}/fuzzer", FUZZER_ARTIFACT)

    verified = verify_bundle(root)
    assert verified.manifest["build_ref"]["artifacts"]["fixed"]["fuzzer_digest"] == FUZZER_DIGEST
    assert verified.file_data["build/vulnerable/fuzzer"] == FUZZER_ARTIFACT

    # A rewritten fuzzer is a REUSE_MISMATCH, like a rewritten parser.
    _rewrite_manifested_file(root, "build/fixed/fuzzer", b"other fuzzer\n")
    with pytest.raises(BundleError) as raised:
        verify_bundle(root)
    assert raised.value.reason_code == "REUSE_MISMATCH"
    assert "fuzzer_digest" in raised.value.message

    # The fuzzer must be bound for both versions or neither.
    half = deepcopy(build_ref)
    del half["artifacts"]["fixed"]["fuzzer_digest"]
    with pytest.raises(ValueError, match="both versions or neither"):
        plan_digest({**plan, "build_ref": half})
    # A missing fuzzer product does not verify.
    missing = _write_validation(
        tmp_path, "reuse-missing-fuzzer", build_ref=build_ref, plan=plan
    )
    with pytest.raises(BundleError, match="campaign products"):
        verify_bundle(missing)


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("model/audit.json", "model_audit"),
        ("intel/snapshot.json", "intel_snapshot"),
        ("intel/license.json", "license_record"),
    ],
)
def test_reuse_validation_bundle_requires_model_audit_and_intel_roles(
    tmp_path, path, role
):
    """T14/T15 (delta §8): a reuse validation execution bundle needs all three.

    The validation bundle with ``model/audit.json``, ``intel/snapshot.json``
    and ``intel/license.json`` verifies; dropping any one of them is
    ``INVALID_MANIFEST`` naming the missing role.
    """
    root = _write_validation(tmp_path, "validation-audit-clean")
    verified = verify_bundle(root)
    assert verified.manifest["reuse_origin"] is not None
    assert path in verified.file_data
    root = _write_validation(tmp_path, f"validation-no-{role}", drop_paths=(path,))
    with pytest.raises(BundleError) as caught:
        verify_bundle(root)
    assert caught.value.reason_code == "INVALID_MANIFEST", caught.value
    assert role in str(caught.value), caught.value
