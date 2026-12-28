"""TC-17 / TC-21 / TC-22 / T17b: Evidence v3, 45 roles, BuildPatch, _ref tightening, family.json v3."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import pytest

from datacon import agent_contracts, contracts, evidence, experiment_spec, jsonutil, verdict
from datacon.evidence import BundleError, EvidenceRefError, verify_bundle

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
DIGEST_D = "sha256:" + "d" * 64
DIGEST_E = "sha256:" + "e" * 64
COMMIT_VULN = "1" * 40
COMMIT_FIXED = "2" * 40


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(data: bytes) -> str:
    return "sha256:" + _sha256_hex(data)


def _canonical_bytes(doc: object) -> bytes:
    return jsonutil.canonical_bytes(doc) + b"\n"


def _report_md(verdict_value: str | None, reason: str | None) -> bytes:
    v_text = verdict_value if verdict_value is not None else "PENDING"
    r_text = reason if reason is not None else ""
    return f"# Report\n\n- Verdict: **{v_text}**\n- Reason: `{r_text}`\n".encode("utf-8")


def _make_v3_model_audit(job_id: str, output_kinds: list[str]) -> tuple[dict, dict]:
    calls = []
    summaries = []
    for idx, kind in enumerate(output_kinds, start=1):
        call_body = {
            "call_id": f"call-{idx:03d}",
            "output_kind": kind,
            "job_id": job_id,
            "stage": (
                "hypothesis_aggregator"
                if kind == "hypothesis"
                else "driver_prepare"
                if kind == "driver_draft"
                else "build_diagnose"
            ),
            "provider": "offline",
            "model_version": None,
            "prompt_version": None,
            "allowed_fields_digest": DIGEST_A,
            "redaction_version": "redaction-v1",
            "request_digest": None,
            "response_digest": None,
            "duration_seconds": 0,
            "outcome": "offline",
        }
        rec_digest = jsonutil.digest_json(call_body)
        full_call = call_body | {"record_digest": rec_digest}
        calls.append(full_call)
        summaries.append(
            {
                "call_id": full_call["call_id"],
                "output_kind": full_call["output_kind"],
                "provider": full_call["provider"],
                "model_version": full_call["model_version"],
                "prompt_version": full_call["prompt_version"],
                "allowed_fields_digest": full_call["allowed_fields_digest"],
                "redaction_version": full_call["redaction_version"],
                "outcome": full_call["outcome"],
                "record_digest": full_call["record_digest"],
            }
        )
    audit_doc = {"schema_version": 3, "job_id": job_id, "calls": calls}
    report_summary = {
        "schema_version": 3,
        "calls_count": len(calls),
        "calls": summaries,
    }
    return audit_doc, report_summary


def _make_v3_intake_and_intel(ecosystem: str = "c_cpp") -> tuple[dict, dict, dict, dict]:
    body_b64 = base64.b64encode(b'{"id":"CVE-2024-00001"}').decode("ascii")
    source_entry = {
        "provider": "nvd",
        "source_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "fetched_at": "2026-01-01T00:00:00.000000Z",
        "http_status": 200,
        "snapshot_digest": DIGEST_A,
        "redirect_chain_digest": DIGEST_B,
        "body_base64": body_b64,
    }
    sources = [source_entry]
    content_digest = jsonutil.digest_json(sources)
    intake_manifest = {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "ecosystem": ecosystem,
        "cwe_ids": ["CWE-122"],
        "artifact_source": {
            "kind": "git_commit_pair",
            "repo_url": "https://github.com/example/repo",
            "bundle_digest": DIGEST_C,
            "vulnerable_commit": COMMIT_VULN,
            "fixed_commit": COMMIT_FIXED,
            "patch_digest": DIGEST_D,
        },
        "advisory_sources": [
            {
                "provider": "nvd",
                "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                "fetched_at": "2026-01-01T00:00:00.000000Z",
                "snapshot_digest": DIGEST_A,
                "redirect_chain_digest": DIGEST_B,
            }
        ],
        "license_record": {
            "spdx_id": "MIT",
            "permitted_uses": ["reproduction"],
            "source_url": "https://github.com/example/repo/blob/main/LICENSE",
            "detection_source": "host_api",
        },
        "materialized_at": "2026-01-01T00:00:00.000000Z",
        "intake_rules_version": "intake-v1",
    }
    intake_digest = jsonutil.digest_json(intake_manifest)
    intel_snapshot = {
        "schema_version": 3,
        "case_id": None,
        "cve_id": "CVE-2024-00001",
        "collected_at": "2026-01-01T00:00:00.000000Z",
        "sources": sources,
        "content_digest": content_digest,
    }
    report_intel = {
        "mode": "cve_auto",
        "content_digest": content_digest,
        "sources_count": 1,
        "spdx_id": "MIT",
        "redirect_chain_digests": [DIGEST_B],
    }
    report_intake = {
        "cve_id": "CVE-2024-00001",
        "ecosystem": ecosystem,
        "intake_digest": intake_digest,
        "artifact_source_kind": "git_commit_pair",
    }
    return intake_manifest, intel_snapshot, report_intel, report_intake


def _write_v3_bundle(
    root: Path,
    manifest: dict,
    files: dict[str, tuple[str, bytes]],
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    entries = []
    for rel, (role, data) in sorted(files.items()):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        entries.append(
            {
                "path": rel,
                "role": role,
                "size_bytes": len(data),
                "sha256": _sha256_hex(data),
            }
        )
    full_manifest = copy.deepcopy(manifest)
    full_manifest["files"] = entries
    (root / "manifest.json").write_bytes(_canonical_bytes(full_manifest))
    return root


def _build_complete_v3_execution_bundle(
    tmp_path: Path,
    *,
    name: str,
    ecosystem: str = "c_cpp",
    oracle_kind: str = "sanitizer_crash",
    driver_origin: str = "fix_commit_test_diff",
    parent_approval_digest: str | None = None,
    round_no: int = 1,
    with_patches: bool = False,
    reuse_source_plan_digest: str | None = None,
    patch_source: str = "rule",
    partial_failed: bool = False,
) -> tuple[Path, dict, dict]:
    job_id = str(uuid4())
    family_id = str(uuid4())
    intake_manifest, intel_snapshot, report_intel, report_intake = _make_v3_intake_and_intel(
        ecosystem=ecosystem
    )
    intake_digest = report_intake["intake_digest"]

    if ecosystem == "c_cpp":
        toolchain_profile = "c_cpp-clang19-v2"
        build_spec = {
            "kind": "cmake",
            "configure": ["cmake", "-S", ".", "-B", "build", "-DBUILD_DOCS=ON"],
            "build": ["cmake", "--build", "build"],
            "env": {},
            "outputs": ["parser"],
            "declared_compile_flags": ["-fsanitize=address", "-g"],
        }
        driver_kind = "c_standalone"
        entrypoint = "driver/repro.c"
        asan_options = "detect_leaks=0:exitcode=86"
        compile_flags = ["-fsanitize=address", "-g"]
        dep_lock_digest = None
    else:
        toolchain_profile = "python-3.12-v1"
        build_spec = {
            "kind": "python_wheelhouse",
            "build": ["python3", "-m", "pip", "wheel"],
            "env": {},
            "outputs": ["python-env.tar"],
            "declared_compile_flags": [],
        }
        driver_kind = "python_script"
        entrypoint = "driver/repro.py"
        asan_options = None
        compile_flags = []
        dep_lock_digest = DIGEST_E

    driver_spec = {
        "driver_kind": driver_kind,
        "execution_mode": "targeted_repro",
        "topology": "single_container",
        "origin": driver_origin,
        "entrypoint": entrypoint,
        "files": [{"path": entrypoint, "sha256": DIGEST_A, "bytes": 64}],
        "seed_inputs": [
            {
                "name": "normal",
                "role": "normal",
                "path": "seeds/normal.bin",
                "sha256": DIGEST_B,
                "bytes": 8,
            },
            {
                "name": "candidate",
                "role": "candidate",
                "path": "seeds/candidate.bin",
                "sha256": DIGEST_C,
                "bytes": 16,
            },
        ],
    }
    driver_digest = jsonutil.digest_json(driver_spec)

    if oracle_kind == "sanitizer_crash":
        oracle_spec = {
            "kind": "sanitizer_crash",
            "match_mode": "patch_anchored",
            "target_anchors": [
                {
                    "source": "src/parser.c",
                    "function": "parse_token",
                    "line_range": [40, 52],
                    "anchor_kind": "patch_modified",
                }
            ],
            "params": {
                "sanitizers": ["asan"],
                "error_classes": ["heap-buffer-overflow"],
                "max_stack_depth": 8,
                "accepted_signature_set": None,
            },
            "oracle_rules_version": "oracle-v1",
        }
        expected_reason = "SANITIZER_PATCH_ANCHORED_MATCHED"
    elif oracle_kind == "exception_differential":
        oracle_spec = {
            "kind": "exception_differential",
            "match_mode": "strict",
            "target_anchors": [
                {
                    "source": "pkg/parser.py",
                    "function": "parse",
                    "line_range": [10, 25],
                    "anchor_kind": "patch_modified",
                }
            ],
            "params": {
                "vulnerable_exceptions": ["IndexError"],
                "fixed_expected_outcome": "clean_exit",
                "fixed_allowed_exceptions": None,
                "message_pattern": None,
                "require_anchor_in_traceback": True,
            },
            "oracle_rules_version": "oracle-v1",
        }
        expected_reason = "EXCEPTION_DIFFERENTIAL_MATCHED"
    else:
        oracle_spec = {
            "kind": "security_canary",
            "match_mode": "strict",
            "target_anchors": [],
            "params": {
                "canary_kind": "file_read_token",
                "canary_mount_path": "secret.token",
                "expect_vuln_triggered": True,
                "expect_fixed_triggered": False,
            },
            "oracle_rules_version": "oracle-v1",
        }
        expected_reason = "SECURITY_CANARY_TRIGGERED"
    oracle_spec_digest = jsonutil.digest_json(oracle_spec)

    envelope = {
        "schema_version": 3,
        "mode": "targeted_repro",
        "ecosystem": ecosystem,
        "toolchain_profile": toolchain_profile,
        "allowed_mutation_families": ["boundary_value"] if round_no > 1 else [],
        "mutation_limits": (
            {"allowed_ops": ["append"], "max_input_bytes": 1024}
            if round_no > 1
            else {"allowed_ops": [], "max_input_bytes": 0}
        ),
        "seed_corpus_digest": None,
        "fuzz_image_digest": None,
        "driver_digest": driver_digest,
        "oracle_spec_digest": oracle_spec_digest,
        "max_rounds": 4 if round_no > 1 else 1,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 0,
        "max_build_diagnose_rounds": 2,
        "admission_predicate_version": "admission-v2",
    }
    envelope_digest = contracts.envelope_digest(envelope)

    output_kinds = ["hypothesis"]
    if driver_origin == "llm_drafted" and parent_approval_digest is None:
        output_kinds.append("driver_draft")
    if with_patches and patch_source == "model" and reuse_source_plan_digest is None:
        output_kinds.append("build_patch_suggestion")
    model_audit_doc, report_model_audit = _make_v3_model_audit(job_id, output_kinds)

    # Effective build spec after optional BuildPatch
    effective_build_spec = copy.deepcopy(build_spec)
    diagnose_patches_bytes: bytes | None = None
    diagnose_patches_digest: str | None = None
    if with_patches:
        from datacon.build_patch import apply_build_patch

        op = (
            {"op": "add_configure_arg", "option": "BUILD_TESTING", "value": "OFF"}
            if ecosystem == "c_cpp"
            else {"op": "set_env_flag", "name": "TZ", "value": "UTC"}
        )
        effective_build_spec = apply_build_patch(
            build_spec,
            op,
            ecosystem=ecosystem,
            probed_options=["BUILD_DOCS", "BUILD_TESTING"] if ecosystem == "c_cpp" else None,
        )
    effective_build_spec_digest = jsonutil.digest_json(effective_build_spec)

    # Dependency provenance (python) & build files
    dep_prov_doc = {
        "schema_version": 3,
        "ecosystem": "python",
        "interpreter_version": "3.12.16",
        "python_flags": ["-I", "-B"],
        "cutoff_timestamp": "2026-01-01T00:00:00.000000Z",
        "packages": [
            {
                "name": "example-dep",
                "version": "1.2.3",
                "filename": "example_dep-1.2.3-py3-none-any.whl",
                "sha256": DIGEST_A,
                "source_url": "https://files.pythonhosted.org/example_dep-1.2.3-py3-none-any.whl",
            }
        ],
        "lock_digest": dep_lock_digest or DIGEST_E,
    }
    dep_prov_bytes = _canonical_bytes(dep_prov_doc)
    dep_prov_digest = _digest(dep_prov_bytes)
    artifact_bytes = b"binary-or-tar-payload"
    artifact_digest = _digest(artifact_bytes)
    build_log_bytes = b"build ok\n"
    build_log_digest = _digest(build_log_bytes)

    staged_materials = {"source": DIGEST_C}
    experiment_digest = DIGEST_D if parent_approval_digest is not None else None

    # First build diagnose_patches_doc if reuse_source_plan_digest is known
    is_reuse = reuse_source_plan_digest is not None
    source_job_id = str(uuid4()) if is_reuse else None

    def _make_diagnose_doc(p_digest: str, src_plan_digest: str) -> dict:
        if ecosystem == "c_cpp":
            op = {"op": "add_configure_arg", "option": "BUILD_TESTING", "value": "OFF"}
            probed = ["BUILD_DOCS", "BUILD_TESTING"]
            probed_d = jsonutil.digest_json(probed)
        else:
            op = {"op": "set_env_flag", "name": "TZ", "value": "UTC"}
            probed = None
            probed_d = None
        if patch_source == "model":
            if is_reuse:
                m_digest = DIGEST_E  # From source build's model audit (not in reuse round's audit)
            else:
                m_digest = next(
                    c["record_digest"]
                    for c in model_audit_doc["calls"]
                    if c["output_kind"] == "build_patch_suggestion"
                )
        else:
            m_digest = None
        return {
            "schema_version": 3,
            "plan_digest": p_digest,
            "source_plan_digest": src_plan_digest,
            "initial_build_spec_digest": jsonutil.digest_json(build_spec),
            "effective_build_spec_digest": effective_build_spec_digest,
            "probed_options": probed,
            "probed_options_digest": probed_d,
            "patches": [
                {
                    "schema_version": 3,
                    "diagnose_round": 1,
                    "ecosystem": ecosystem,
                    "base_build_spec_digest": jsonutil.digest_json(build_spec),
                    "effective_build_spec_digest": effective_build_spec_digest,
                    "operations": [op],
                    "rationale": "disable optional test build",
                    "failed_build_log_digest": DIGEST_B,
                    "failed_build_log_excerpt": "missing optional test dep",
                    "evidence_refs": ["intake/manifest#artifact_source"],
                    "source": patch_source,
                    "model_audit_digest": m_digest,
                }
            ],
        }

    build_ref = None
    reuse_origin = None
    if is_reuse:
        assert reuse_source_plan_digest is not None
        assert source_job_id is not None
        if with_patches:
            diag_doc = _make_diagnose_doc(reuse_source_plan_digest, reuse_source_plan_digest)
            diagnose_patches_bytes = _canonical_bytes(diag_doc)
            diagnose_patches_digest = _digest(diagnose_patches_bytes)
        build_inputs_doc = {
            "schema_version": 3,
            "source_plan_digest": reuse_source_plan_digest,
            "diagnose_patches_digest": diagnose_patches_digest,
            "effective_build_spec_digest": effective_build_spec_digest,
            "effective_build_spec": effective_build_spec,
            "compile_flags": build_spec["declared_compile_flags"],
            "image_digest": DIGEST_A,
            "dependency_lock_digest": dep_lock_digest,
            "staged_materials": {
                "vulnerable": staged_materials,
                "fixed": staged_materials,
            },
        }
        build_inputs_digest = jsonutil.digest_json(build_inputs_doc)
        per_ver_art = {
            "artifact_digest": artifact_digest,
            "build_log_digest": build_log_digest,
        }
        if ecosystem == "python":
            per_ver_art["dependency_provenance_digest"] = dep_prov_digest
        build_ref = {
            "source_job_id": source_job_id,
            "generation": 1,
            "build_inputs_digest": build_inputs_digest,
            "artifacts": {
                "vulnerable": dict(per_ver_art),
                "fixed": dict(per_ver_art),
            },
        }
        reuse_origin = {
            "source_job_id": source_job_id,
            "source_kind": "round",
            "generation": 1,
            "source_bundle_digest": DIGEST_C,
            "source_plan_digest": reuse_source_plan_digest,
            "artifacts": {
                "vulnerable": dict(per_ver_art),
                "fixed": dict(per_ver_art),
            },
        }

    analysis = {
        "diff_digest": DIGEST_A,
        "changed_paths": ["src/parser.c" if ecosystem == "c_cpp" else "pkg/parser.py"],
        "symbols": [],
        "findings": [
            {
                "kind": "fact",
                "statement": "patch changes bounds check",
                "confidence": "high",
                "evidence_refs": ["intake/manifest#artifact_source"],
            }
        ],
    }
    plan = {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "case_id": None,
        "case_config_digest": None,
        "family_id": family_id,
        "parent_job_id": family_id,
        "round_no": round_no,
        "parent_approval_digest": parent_approval_digest,
        "envelope_digest": envelope_digest,
        "policy_version": "policy-v3",
        "ecosystem": ecosystem,
        "toolchain_profile": toolchain_profile,
        "intake_digest": intake_digest,
        "repository": {
            "origin": "https://github.com/example/repo",
            "bundle_digest": DIGEST_C,
            "patch_digest": DIGEST_D,
        },
        "revisions": {"vulnerable": COMMIT_VULN, "fixed": COMMIT_FIXED},
        "dependencies_digest": None,
        "dependency_lock_digest": dep_lock_digest,
        "image_digest": DIGEST_A,
        "platform": "linux/amd64",
        "toolchain": {"profile": toolchain_profile},
        "asan_options": asan_options,
        "build_spec": build_spec,
        "build_recipe_digest": jsonutil.digest_json(build_spec),
        "compile_flags": compile_flags,
        "build_ref": build_ref,
        "driver_spec": driver_spec,
        "driver_digest": driver_digest,
        "build_provenance_rules_version": "provenance-v3",
        "oracle_spec": oracle_spec,
        "oracle_spec_digest": oracle_spec_digest,
        "inputs": {"normal": DIGEST_B, "candidate": DIGEST_C},
        "expected_exit": (
            {"normal": 0, "candidate_clean": 0, "candidate_asan": 86}
            if oracle_kind == "sanitizer_crash"
            else {"normal": 0, "candidate_clean": 0}
        ),
        "limits": {
            "prepare_seconds": 600,
            "execute_seconds": 1200,
            "replay_seconds": 10,
            "cpu": 2,
            "memory_mib": 2048,
            "pids": 128,
            "scratch_mib": 1024,
            "max_build_diagnose_rounds": 2,
        },
        "isolation": {
            "network": "none",
            "user": "65534:65534",
            "read_only_root": True,
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "seccomp": "runtime/default",
            "seccomp_profile_digest": DIGEST_A,
        },
        "intel": {
            "snapshot": "intel/snapshot.json",
            "collected_at": "2026-01-01T00:00:00.000000Z",
            "content_digest": report_intel["content_digest"],
            "sources": ["https://services.nvd.nist.gov/rest/json/cves/2.0"],
        },
        "analysis": analysis,
        "analysis_digest": contracts.analysis_digest(analysis, schema_version=3),
        "experiment_digest": experiment_digest,
    }
    plan_digest = contracts.plan_digest(plan)

    if with_patches and not is_reuse:
        diag_doc = _make_diagnose_doc(plan_digest, plan_digest)
        diagnose_patches_bytes = _canonical_bytes(diag_doc)
        diagnose_patches_digest = _digest(diagnose_patches_bytes)

    verdict_val = "FAILED" if partial_failed else "REPRODUCED"
    reason_val = "BUILD_FAILED" if partial_failed else expected_reason
    md_bytes = _report_md(verdict_val, reason_val)

    report = {
        "schema_version": 3,
        "bundle_kind": "execution",
        "job_id": job_id,
        "plan_digest": plan_digest,
        "verdict": verdict_val,
        "state": verdict_val,
        "reason_code": reason_val,
        "created_at": "2026-01-01T00:00:00Z",
        "missing": [],
        "error": "build failed" if partial_failed else None,
        "evidence_complete": not partial_failed,
        "rule": None if partial_failed else {"verdict": verdict_val, "reason_code": reason_val},
        "build_provenance_rules_version": "provenance-v3",
        "build_provenance": (
            None
            if ecosystem == "python"
            else {
                "vulnerable": {
                    "face": "compile_commands.json",
                    "declared": ["-fsanitize=address", "-g"],
                    "effective": ["-fsanitize=address", "-g"],
                },
                "fixed": {
                    "face": "compile_commands.json",
                    "declared": ["-fsanitize=address", "-g"],
                    "effective": ["-fsanitize=address", "-g"],
                },
                "comparable": not partial_failed,
            }
        ),
        "dependency_provenance": (
            None
            if (ecosystem == "c_cpp" or partial_failed)
            else {
                "interpreter_version": "3.12.16",
                "python_flags": ["-I", "-B"],
                "lock_digest": dep_lock_digest,
                "packages_count": 1,
                "comparable": True,
            }
        ),
        "intake": report_intake,
        "oracle": {
            "kind": oracle_kind,
            "match_mode": oracle_spec["match_mode"],
            "oracle_rules_version": "oracle-v1",
            "oracle_spec_digest": oracle_spec_digest,
        },
        "build_diagnose": {
            "rounds_used": 0 if (is_reuse or not with_patches) else 1,
            "applied_patches_count": 0 if (is_reuse or not with_patches) else 1,
            "rule_patches_count": (
                1 if (with_patches and not is_reuse and patch_source == "rule") else 0
            ),
            "model_patches_count": (
                1 if (with_patches and not is_reuse and patch_source == "model") else 0
            ),
            "effective_build_spec_digest": effective_build_spec_digest,
        },
        "detected_ecosystem": None,
        "model_audit": report_model_audit,
        "intel": report_intel,
        "build_ref": build_ref,
        "reuse_origin": reuse_origin,
        "report_markdown_sha256": _sha256_hex(md_bytes),
    }

    files: dict[str, tuple[str, bytes]] = {
        "report.json": ("report_json", _canonical_bytes(report)),
        "report.md": ("report_markdown", md_bytes),
        "plan.json": ("plan", _canonical_bytes(plan)),
        "envelope.json": ("envelope", _canonical_bytes(envelope)),
        "budget/snapshot.json": ("budget_snapshot", _canonical_bytes({"remaining_seconds": 100})),
        "metadata/execution.json": ("execution_metadata", _canonical_bytes({"job_id": job_id})),
        "model/audit.json": ("model_audit", _canonical_bytes(model_audit_doc)),
        "intel/snapshot.json": ("intel_snapshot", _canonical_bytes(intel_snapshot)),
        "intake/manifest.json": ("intake_manifest", _canonical_bytes(intake_manifest)),
    }
    if parent_approval_digest is None:
        review_doc = {"decision": "approve", "plan_digest": plan_digest}
        review_digest = jsonutil.digest_json(review_doc)
        files["review.json"] = ("review", _canonical_bytes(review_doc))
    else:
        review_digest = None
        files["admission.json"] = (
            "admission",
            _canonical_bytes(
                {
                    "envelope_digest": envelope_digest,
                    "parent_approval_digest": parent_approval_digest,
                }
            ),
        )

    if driver_origin == "llm_drafted" and parent_approval_digest is None:
        draft_call = next(
            c for c in model_audit_doc["calls"] if c["output_kind"] == "driver_draft"
        )
        draft_audit = {
            "schema_version": 3,
            "model_audit_digest": draft_call["record_digest"],
            "prompt_version": "driver-v1",
            "static_policy_version": "static-v1",
            "static_analyzer": (
                "tree_sitter_c_cpp" if ecosystem == "c_cpp" else "python_ast_whitelist"
            ),
            "static_check_passed": True,
            "static_findings": [],
            "driver_digest": driver_digest,
            "approved_by_review_digest": review_digest,
        }
        files["driver/draft_audit.json"] = (
            "driver_draft_audit",
            _canonical_bytes(draft_audit),
        )

    if diagnose_patches_bytes is not None:
        files["build/diagnose_patches.json"] = (
            "build_diagnose_patches",
            diagnose_patches_bytes,
        )

    if not partial_failed:
        files["metadata/probe.json"] = ("probe", _canonical_bytes({"ok": True}))
        for ver in ("vulnerable", "fixed"):
            meta: dict = {
                "version": ver,
                "status": "completed",
                "build_recipe_digest": effective_build_spec_digest,
                "staged_materials": staged_materials,
            }
            if is_reuse:
                meta["reused_from"] = {
                    "source_job_id": source_job_id,
                    "source_kind": "round",
                    "generation": 1,
                    "source_bundle_digest": DIGEST_C,
                    "source_plan_digest": reuse_source_plan_digest,
                }
            files[f"build/{ver}/metadata.json"] = ("build_metadata", _canonical_bytes(meta))
            files[f"build/{ver}/build.log"] = ("build_log", build_log_bytes)
            if ecosystem == "c_cpp":
                files[f"build/{ver}/parser"] = ("build_artifact", artifact_bytes)
                files[f"build/{ver}/build_provenance/compile_commands.json"] = (
                    "build_provenance",
                    b"[]",
                )
            else:
                files[f"build/{ver}/python-env.tar"] = ("build_artifact", artifact_bytes)
                files[f"build/{ver}/dependency_provenance.json"] = (
                    "dependency_provenance",
                    dep_prov_bytes,
                )

        # Build 6 replays + oracle_trace.json
        trace_replays = []
        for ver in ("vulnerable", "fixed"):
            for phase in ("normal", "candidate_1", "candidate_2"):
                is_vuln_cand = ver == "vulnerable" and phase != "normal"
                if oracle_kind == "sanitizer_crash":
                    if is_vuln_cand:
                        stderr = (
                            b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
                            b"    #0 0x1 in parse_token src/parser.c:45\n"
                        )
                        exit_code = 86
                    else:
                        stderr = b""
                        exit_code = 0
                    stdout = b"ok\n"
                    trace_replays.append(
                        {
                            "version": ver,
                            "phase": phase,
                            "attempt_no": 1,
                            "observed_signal": "heap-buffer-overflow" if is_vuln_cand else "clean",
                            "matched_anchors": ["src/parser.c:parse_token"] if is_vuln_cand else [],
                            "canary_token": None,
                            "canary_token_digest": None,
                            "canary_triggered": False,
                            "pass": True,
                        }
                    )
                elif oracle_kind == "exception_differential":
                    if is_vuln_cand:
                        stderr = (
                            b'Traceback (most recent call last):\n'
                            b'  File "pkg/parser.py", line 15, in parse\n'
                            b'IndexError: list index out of range\n'
                        )
                        exit_code = 1
                    else:
                        stderr = b""
                        exit_code = 0
                    stdout = b"ok\n"
                    trace_replays.append(
                        {
                            "version": ver,
                            "phase": phase,
                            "attempt_no": 1,
                            "observed_signal": "IndexError" if is_vuln_cand else "clean",
                            "matched_anchors": ["pkg/parser.py:parse"] if is_vuln_cand else [],
                            "canary_token": None,
                            "canary_token_digest": None,
                            "canary_triggered": False,
                            "pass": True,
                        }
                    )
                else:
                    token = f"tok_{ver}_{phase}_" + "a" * 32
                    tok_digest = _digest(token.encode("utf-8"))
                    if is_vuln_cand:
                        stdout = f"leaked={token}\n".encode("utf-8")
                        stderr = b""
                        exit_code = 0
                    else:
                        stdout = b"denied\n"
                        stderr = b""
                        exit_code = 0 if phase == "normal" else 1
                    trace_replays.append(
                        {
                            "version": ver,
                            "phase": phase,
                            "attempt_no": 1,
                            "observed_signal": "canary_triggered" if is_vuln_cand else "clean",
                            "matched_anchors": [],
                            "canary_token": token,
                            "canary_token_digest": tok_digest,
                            "canary_triggered": is_vuln_cand,
                            "pass": True,
                        }
                    )

                meta_replay = {
                    "version": ver,
                    "phase": phase,
                    "status": "completed",
                    "exit_code": exit_code,
                    "log_truncated": False,
                    "capture_error": None,
                }
                if phase == "normal":
                    files[f"replay/{ver}/normal/stdout.log"] = ("normal_output", stdout)
                    files[f"replay/{ver}/normal/stderr.log"] = ("normal_error", stderr)
                    files[f"replay/{ver}/normal/metadata.json"] = (
                        "replay_metadata",
                        _canonical_bytes(meta_replay),
                    )
                else:
                    files[f"replay/{ver}/{phase}/stdout.log"] = ("replay_stdout", stdout)
                    if oracle_kind == "sanitizer_crash":
                        files[f"replay/{ver}/{phase}/asan.log"] = ("asan_log", stderr)
                    else:
                        files[f"replay/{ver}/{phase}/stderr.log"] = ("replay_stderr", stderr)
                    files[f"replay/{ver}/{phase}/metadata.json"] = (
                        "replay_metadata",
                        _canonical_bytes(meta_replay),
                    )
        oracle_trace = {
            "schema_version": 3,
            "oracle_spec_digest": oracle_spec_digest,
            "oracle_rules_version": "oracle-v1",
            "replays": trace_replays,
            "verdict": verdict_val,
            "reason_code": reason_val,
        }
        files["verify/oracle_trace.json"] = ("oracle_trace", _canonical_bytes(oracle_trace))

    manifest = {
        "schema_version": 3,
        "bundle_kind": "execution",
        "job_id": job_id,
        "family_id": family_id,
        "parent_job_id": family_id,
        "round_no": round_no,
        "plan_digest": plan_digest,
        "envelope_digest": envelope_digest,
        "experiment_digest": experiment_digest,
        "build_provenance_rules_version": "provenance-v3",
        "verdict": verdict_val,
        "reason_code": reason_val,
        "created_at": "2026-01-01T00:00:00Z",
        "build_ref": build_ref,
        "reuse_origin": reuse_origin,
        "ecosystem": ecosystem,
        "toolchain_profile": toolchain_profile,
        "oracle_spec_digest": oracle_spec_digest,
        "driver_digest": driver_digest,
        "intake_digest": intake_digest,
    }
    bundle_dir = _write_v3_bundle(tmp_path / name, manifest, files)
    return bundle_dir, manifest, plan


def test_verify_bundle_dispatches_v1_v2_and_v3_independently(tmp_path):
    # 1. verdict.py V3_* reason code tables (§10.1)
    assert verdict.reason_allowed_v3("REPRODUCED", "SANITIZER_PATCH_ANCHORED_MATCHED")
    assert verdict.reason_allowed_v3("REPRODUCED", "EXCEPTION_DIFFERENTIAL_MATCHED")
    assert verdict.reason_allowed_v3("REPRODUCED", "SECURITY_CANARY_TRIGGERED")
    for code in (
        "UNSUPPORTED_ECOSYSTEM",
        "INTAKE_FAILED",
        "UNSUPPORTED_ORACLE",
        "DRIVER_UNAPPROVED",
        "DRIVER_INVALID",
        "DEPENDENCY_MISMATCH",
    ):
        assert verdict.reason_allowed_v3("BLOCKED", code)
        assert not verdict.reason_allowed_v2("BLOCKED", code)
    assert verdict.reason_allowed_v3("FAILED", "BUILD_PATCH_REJECTED")
    assert verdict.reason_allowed_v3("FAILED", "DEPENDENCY_MISMATCH")
    assert not verdict.reason_allowed_v3("FAILED", "ANALYSIS_ERROR")
    assert not verdict.reason_allowed_v3("FAILED", "RUN_INCOMPLETE")

    # 2. Unknown schema_version fails closed
    bad_dir = tmp_path / "unknown-v4"
    bad_dir.mkdir()
    (bad_dir / "manifest.json").write_text(json.dumps({"schema_version": 4}), encoding="utf-8")
    with pytest.raises(BundleError) as exc:
        verify_bundle(bad_dir)
    assert exc.value.reason_code == "INVALID_MANIFEST"

    # 3. Valid v3 bundle with multi-call model/audit.json & multi-source cve_auto intel verifies
    bundle_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-cpp-exec",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        driver_origin="llm_drafted",
    )
    verified = verify_bundle(bundle_dir)
    assert verified.manifest["schema_version"] == 3

    # Tampering report.model_audit breaks two-way binding
    report_path = bundle_dir / "report.json"
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    rep["model_audit"]["calls_count"] = 99
    new_bytes = _canonical_bytes(rep)
    report_path.write_bytes(new_bytes)
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"] == "report.json":
            entry["size_bytes"] = len(new_bytes)
            entry["sha256"] = _sha256_hex(new_bytes)
    (bundle_dir / "manifest.json").write_bytes(_canonical_bytes(manifest))
    with pytest.raises(BundleError) as exc2:
        verify_bundle(bundle_dir)
    assert exc2.value.reason_code == "INVALID_MANIFEST"


def test_three_evidence_ref_validators_reject_unknown_and_v3_prefixes_in_v1_v2(tmp_path):
    # v1/v2 controlled prefixes accepted across all 3 validators
    v1_v2_valid = [
        "git:diff/a..b/parser.c",
        "patch:fix.patch#hunk-1",
        "source/harness.c#L10",
        "source:target.c#L1",
        "material/advisory.json",
        "intel/nvd",
        "log/build:vulnerable#L1-3",
        "log/fuzz:0#L2",
    ]
    for ref in v1_v2_valid:
        assert contracts._evidence_ref(ref) == ref
        assert experiment_spec._ref(ref) == ref
        assert agent_contracts._ref(ref) == ref

    # Unknown prefixes & v3-only prefixes rejected in v1/v2 across all 3 validators
    rejected_in_v1_v2 = [
        "unknown:something",
        "http://example.com/a",
        "log/oracle:vulnerable#L1",
        "verify/oracle_trace#vulnerable:candidate_1",
        "intake/manifest#artifact_source",
    ]
    for bad in rejected_in_v1_v2:
        with pytest.raises(ValueError):
            contracts._evidence_ref(bad)
        with pytest.raises(experiment_spec.ExperimentSpecError):
            experiment_spec._ref(bad)
        with pytest.raises(agent_contracts.ContractError):
            agent_contracts._ref(bad)

    # v3 paths accept the two new structured prefixes
    v3_valid = [
        "verify/oracle_trace#vulnerable:candidate_1",
        "verify/oracle_trace#fixed:normal",
        "intake/manifest#artifact_source",
        "intake/manifest#license_record.spdx_id",
    ]
    for ref in v3_valid:
        assert contracts._evidence_ref(ref, schema_version=3) == ref
        assert experiment_spec._ref(ref, schema_version=3) == ref
        assert agent_contracts._ref(ref, schema_version=3) == ref

    # Malformed v3 refs & unknown schema_version rejected
    for bad_v3 in (
        "verify/oracle_trace#both:candidate_1",
        "verify/oracle_trace#vulnerable:candidate_3",
        "intake/manifest#BAD_UPPER",
        "unknown:foo",
    ):
        with pytest.raises(ValueError):
            contracts._evidence_ref(bad_v3, schema_version=3)
    with pytest.raises(ValueError):
        contracts.validate_evidence_ref("git:diff/a..b/c.c", schema_version=99)
    # N5: agent_contracts Finding supports optional schema_version=3
    v3_finding = agent_contracts.Finding.from_mapping(
        {
            "kind": "hypothesis",
            "statement": "oracle trace matches",
            "confidence": "high",
            "evidence_refs": ["verify/oracle_trace#vulnerable:candidate_1"],
        },
        schema_version=3,
    )
    assert agent_contracts.validate_findings(
        [v3_finding],
        {"verify/oracle_trace#vulnerable:candidate_1"},
        schema_version=3,
    ) == (v3_finding,)

    # evidence.resolve_evidence_ref supports {2, 3} and v3 new prefixes on v3 bundles only
    bundle_v3, _, _ = _build_complete_v3_execution_bundle(
        tmp_path, name="v3-resolve-refs", ecosystem="c_cpp", oracle_kind="sanitizer_crash"
    )
    assert evidence.resolve_evidence_ref(bundle_v3, "log/build:vulnerable#L1") == ["build ok"]
    resolved_trace = evidence.resolve_evidence_ref(
        bundle_v3, "verify/oracle_trace#vulnerable:candidate_1"
    )
    assert len(resolved_trace) == 1
    assert "heap-buffer-overflow" in resolved_trace[0]
    resolved_intake = evidence.resolve_evidence_ref(bundle_v3, "intake/manifest#cve_id")
    assert len(resolved_intake) == 1
    assert "CVE-2024-00001" in resolved_intake[0]

    # v2 bundle rejects v3 prefixes
    v2_dir = tmp_path / "v2-refs"
    v2_files = {
        "report.json": ("report_json", b"{}"),
        "report.md": ("report_markdown", b"# x\n"),
        "build/vulnerable/build.log": ("build_log", b"line 1\n"),
    }
    v2_manifest = {
        "schema_version": 2,
        "bundle_kind": "execution",
        "job_id": str(uuid4()),
        "family_id": str(uuid4()),
        "parent_job_id": str(uuid4()),
        "round_no": 1,
        "plan_digest": DIGEST_A,
        "envelope_digest": DIGEST_B,
        "experiment_digest": None,
        "build_provenance_rules_version": "v2",
        "verdict": "REPRODUCED",
        "reason_code": "ASAN_SIGNATURE_MATCHED",
        "created_at": "2026-01-01T00:00:00Z",
        "build_ref": None,
        "reuse_origin": None,
    }
    _write_v3_bundle(v2_dir, v2_manifest, v2_files)
    with pytest.raises(EvidenceRefError) as exc:
        evidence.resolve_evidence_ref(v2_dir, "verify/oracle_trace#vulnerable:candidate_1")
    assert exc.value.reason_code == "INVALID_REFERENCE"
    with pytest.raises(EvidenceRefError) as exc2:
        evidence.resolve_evidence_ref(v2_dir, "intake/manifest#cve_id")
    assert exc2.value.reason_code == "INVALID_REFERENCE"


def test_v3_bundle_enforces_intake_dependency_oracle_and_driver_roles(tmp_path):
    # 1. Pure contract apply_build_patch & BuildPatch static allowlist validator (§6)
    from datacon.build_patch import (
        BuildPatchError,
        apply_build_patch,
        validate_build_patch_op,
    )

    cmake_spec = {
        "kind": "cmake",
        "configure": ["cmake", "-S", ".", "-B", "build", "-DBUILD_DOCS=ON"],
        "build": ["cmake", "--build", "build"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address", "-DKEEP_ME=1"],
    }
    patched = apply_build_patch(
        cmake_spec,
        {"op": "add_configure_arg", "option": "BUILD_TESTING", "value": "OFF"},
        probed_options=["BUILD_DOCS", "BUILD_TESTING"],
    )
    assert "-DBUILD_TESTING=OFF" in patched["configure"]
    assert cmake_spec["configure"] != patched["configure"]  # pure, non-mutating

    # add_env_flag must NOT rewrite declared_compile_flags
    env_patched = apply_build_patch(
        cmake_spec,
        {"op": "add_env_flag", "name": "CPPFLAGS", "value": "-Wno-error=implicit-function-declaration"},
    )
    assert env_patched["env"]["CPPFLAGS"] == "-Wno-error=implicit-function-declaration"
    assert env_patched["declared_compile_flags"] == cmake_spec["declared_compile_flags"]

    # remove_configure_arg miss must raise (no silent no-op)
    with pytest.raises(BuildPatchError):
        apply_build_patch(
            cmake_spec,
            {"op": "remove_configure_arg", "option": "BUILD_TESTING", "value": None},
            probed_options=["BUILD_DOCS", "BUILD_TESTING"],
        )

    # Disallowed flags & ops rejected
    for bad_op in (
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-Werror"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-Dfree=nop"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-D_FORTIFY_SOURCE=0"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-U__ASAN__"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-DNDEBUG"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-fno-sanitize=address"},
        {"op": "add_env_flag", "name": "CFLAGS", "value": "-UKEEP_ME"},
        {"op": "select_build_target", "target": "-i"},
        {"op": "add_configure_arg", "option": "CMAKE_C_COMPILER", "value": "gcc"},
    ):
        with pytest.raises(BuildPatchError):
            validate_build_patch_op(
                bad_op,
                ecosystem="c_cpp",
                build_kind="cmake",
                probed_options=["CMAKE_C_COMPILER"],
                declared_compile_flags=cmake_spec["declared_compile_flags"],
            )

    # Autotools polarity replacement, make configure prohibition & select_build_target
    autotools_spec = {
        "kind": "autotools",
        "configure": ["./configure", "--enable-shared"],
        "build": ["make", "-j2", "all"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address"],
    }
    auto_patched = apply_build_patch(
        autotools_spec,
        {"op": "add_configure_arg", "option": "--disable-shared", "value": None},
        probed_options=["--enable-shared", "--disable-shared"],
    )
    assert auto_patched["configure"] == ["./configure", "--disable-shared"]
    auto_target = apply_build_patch(
        autotools_spec, {"op": "select_build_target", "target": "parser_bin"}
    )
    assert auto_target["build"] == ["make", "-j2", "parser_bin"]
    cmake_target = apply_build_patch(
        cmake_spec, {"op": "select_build_target", "target": "parser_bin"}
    )
    assert cmake_target["build"] == ["cmake", "--build", "build", "--target", "parser_bin"]

    with pytest.raises(BuildPatchError):
        validate_build_patch_op(
            {"op": "add_configure_arg", "option": "FOO", "value": "ON"},
            ecosystem="c_cpp",
            build_kind="make",
            probed_options=None,
        )

    # R2-5: apply_build_patch fails closed when probed_options=None on configure args
    with pytest.raises(BuildPatchError) as exc_unprobed:
        apply_build_patch(
            cmake_spec,
            {"op": "add_configure_arg", "option": "UNPROBED_SECRET_OPT", "value": "ON"},
        )
    assert exc_unprobed.value.sub_reason == "BUILD_PATCH_OPTION_NOT_PROBED"

    # R2-5: select_build_target preserves GNU Make --jobs <N> argument
    make_jobs_spec = {
        "kind": "make",
        "build": ["make", "--jobs", "4", "all"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address"],
    }
    assert apply_build_patch(
        make_jobs_spec, {"op": "select_build_target", "target": "parser_bin"}
    )["build"] == ["make", "--jobs", "4", "parser_bin"]

    # N3: split two-token ["-D", "KEEP_ME"] in declared_compile_flags blocks -UKEEP_ME
    with pytest.raises(BuildPatchError) as exc_split:
        validate_build_patch_op(
            {"op": "add_env_flag", "name": "CFLAGS", "value": "-UKEEP_ME"},
            ecosystem="c_cpp",
            build_kind="cmake",
            probed_options=[],
            declared_compile_flags=["-fsanitize=address", "-D", "KEEP_ME"],
        )
    assert exc_split.value.sub_reason == "BUILD_PATCH_SANITIZER_DROP"

    # Python 5-key allowlist
    py_spec = {
        "kind": "python_wheelhouse",
        "build": ["python3", "-m", "pip", "wheel"],
        "env": {},
        "outputs": ["python-env.tar"],
        "declared_compile_flags": [],
    }
    py_patched = apply_build_patch(
        py_spec, {"op": "set_env_flag", "name": "TZ", "value": "UTC"}
    )
    assert py_patched["env"]["TZ"] == "UTC"
    for bad_py_op in (
        {"op": "set_env_flag", "name": "PYTHONPATH", "value": "/tmp"},
        {"op": "select_optional_extra", "extra": "dev"},
    ):
        with pytest.raises(BuildPatchError):
            validate_build_patch_op(
                bad_py_op, ecosystem="python", build_kind="python_wheelhouse"
            )

    # 2. 45 roles + Python full execution + exception_differential + security_canary
    assert len(evidence._V3_ROLE_NAMES) == 45
    py_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-py-exc",
        ecosystem="python",
        oracle_kind="exception_differential",
    )
    assert verify_bundle(py_dir).manifest["ecosystem"] == "python"

    py_canary_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-py-canary",
        ecosystem="python",
        oracle_kind="security_canary",
    )
    assert verify_bundle(py_canary_dir).manifest["reason_code"] == "SECURITY_CANARY_TRIGGERED"

    # Python partial_execution (FAILED/BUILD_FAILED) exempts dependency_provenance
    py_partial_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-py-partial-failed",
        ecosystem="python",
        oracle_kind="exception_differential",
        partial_failed=True,
    )
    assert verify_bundle(py_partial_dir).manifest["verdict"] == "FAILED"

    # 3. Derived round (parent_approval_digest != None) with llm_drafted exempts driver/draft_audit.json
    derived_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-derived-llm",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        driver_origin="llm_drafted",
        parent_approval_digest=DIGEST_E,
        round_no=2,
    )
    assert not (derived_dir / "driver/draft_audit.json").exists()
    assert verify_bundle(derived_dir).manifest["round_no"] == 2

    # 4. Source build with BuildPatch + Reuse round with source="model" BuildPatch + Python reuse dep_prov check
    patched_dir, _, patched_plan = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-cpp-patched",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        with_patches=True,
        patch_source="model",
    )
    assert verify_bundle(patched_dir).manifest["schema_version"] == 3

    reuse_cpp_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-cpp-reuse-patched",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        parent_approval_digest=DIGEST_E,
        round_no=2,
        with_patches=True,
        patch_source="model",
        reuse_source_plan_digest=contracts.plan_digest(patched_plan),
    )
    assert verify_bundle(reuse_cpp_dir).manifest["reuse_origin"] is not None

    reuse_py_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-py-reuse",
        ecosystem="python",
        oracle_kind="exception_differential",
        parent_approval_digest=DIGEST_E,
        round_no=2,
        reuse_source_plan_digest=DIGEST_A,
    )
    assert verify_bundle(reuse_py_dir).manifest["ecosystem"] == "python"

    # Tampering Python reuse dependency_provenance_digest raises REUSE_MISMATCH
    py_manifest = json.loads((reuse_py_dir / "manifest.json").read_text(encoding="utf-8"))
    py_manifest["build_ref"]["artifacts"]["fixed"]["dependency_provenance_digest"] = DIGEST_D
    py_manifest["reuse_origin"]["artifacts"]["fixed"]["dependency_provenance_digest"] = DIGEST_D
    (reuse_py_dir / "manifest.json").write_bytes(_canonical_bytes(py_manifest))
    with pytest.raises(BundleError) as exc_reuse:
        verify_bundle(reuse_py_dir)
    assert exc_reuse.value.reason_code == "REUSE_MISMATCH"

    # 5. child vs family BLOCKED bundles (UNSUPPORTED_ECOSYSTEM + REVIEW_REJECTED llm_drafted)
    fam_job = str(uuid4())
    fam_md = _report_md("BLOCKED", "UNSUPPORTED_ECOSYSTEM")
    fam_report = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": fam_job,
        "plan_digest": None,
        "verdict": "BLOCKED",
        "state": "BLOCKED",
        "reason_code": "UNSUPPORTED_ECOSYSTEM",
        "created_at": "2026-01-01T00:00:00Z",
        "missing": [],
        "error": "java is unsupported",
        "evidence_complete": False,
        "review": None,
        "intake": None,
        "oracle": None,
        "build_diagnose": None,
        "dependency_provenance": None,
        "detected_ecosystem": "java",
        "model_audit": None,
        "intel": None,
        "report_markdown_sha256": _sha256_hex(fam_md),
    }
    fam_manifest = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": fam_job,
        "family_id": fam_job,
        "parent_job_id": None,
        "round_no": None,
        "plan_digest": None,
        "envelope_digest": None,
        "experiment_digest": None,
        "build_provenance_rules_version": None,
        "verdict": "BLOCKED",
        "reason_code": "UNSUPPORTED_ECOSYSTEM",
        "created_at": "2026-01-01T00:00:00Z",
        "build_ref": None,
        "reuse_origin": None,
        "ecosystem": None,
        "toolchain_profile": None,
        "oracle_spec_digest": None,
        "driver_digest": None,
        "intake_digest": None,
    }
    fam_dir = _write_v3_bundle(
        tmp_path / "v3-blocked-unsupported",
        fam_manifest,
        {
            "report.json": ("report_json", _canonical_bytes(fam_report)),
            "report.md": ("report_markdown", fam_md),
        },
    )
    assert verify_bundle(fam_dir).manifest["reason_code"] == "UNSUPPORTED_ECOSYSTEM"

    # Child REVIEW_REJECTED + llm_drafted blocked bundle must carry driver/draft_audit.json
    # (approved_by_review_digest=null) + model/audit.json
    _, _, rej_plan = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-seed-for-rejected",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        driver_origin="llm_drafted",
    )
    rej_job = str(uuid4())
    rej_plan_digest = contracts.plan_digest(rej_plan)
    rej_audit_doc, rej_report_audit = _make_v3_model_audit(
        rej_job, ["hypothesis", "driver_draft"]
    )
    rej_draft_call = next(
        c for c in rej_audit_doc["calls"] if c["output_kind"] == "driver_draft"
    )
    rej_draft_audit = {
        "schema_version": 3,
        "model_audit_digest": rej_draft_call["record_digest"],
        "prompt_version": "driver-v1",
        "static_policy_version": "static-v1",
        "static_analyzer": "tree_sitter_c_cpp",
        "static_check_passed": True,
        "static_findings": [],
        "driver_digest": rej_plan["driver_digest"],
        "approved_by_review_digest": None,
    }
    rej_md = _report_md("BLOCKED", "REVIEW_REJECTED")
    rej_report = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": rej_job,
        "plan_digest": rej_plan_digest,
        "verdict": "BLOCKED",
        "state": "BLOCKED",
        "reason_code": "REVIEW_REJECTED",
        "created_at": "2026-01-01T00:00:00Z",
        "missing": [],
        "error": "reviewer rejected",
        "evidence_complete": False,
        "review": None,
        "intake": None,
        "oracle": None,
        "build_diagnose": None,
        "dependency_provenance": None,
        "detected_ecosystem": None,
        "model_audit": rej_report_audit,
        "intel": None,
        "report_markdown_sha256": _sha256_hex(rej_md),
    }
    rej_manifest = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": rej_job,
        "family_id": rej_plan["family_id"],
        "parent_job_id": rej_plan["parent_job_id"],
        "round_no": 1,
        "plan_digest": rej_plan_digest,
        "envelope_digest": rej_plan["envelope_digest"],
        "experiment_digest": None,
        "build_provenance_rules_version": "provenance-v3",
        "verdict": "BLOCKED",
        "reason_code": "REVIEW_REJECTED",
        "created_at": "2026-01-01T00:00:00Z",
        "build_ref": None,
        "reuse_origin": None,
        "ecosystem": "c_cpp",
        "toolchain_profile": "c_cpp-clang19-v2",
        "oracle_spec_digest": rej_plan["oracle_spec_digest"],
        "driver_digest": rej_plan["driver_digest"],
        "intake_digest": None,
    }
    rej_files = {
        "report.json": ("report_json", _canonical_bytes(rej_report)),
        "report.md": ("report_markdown", rej_md),
        "plan.json": ("plan", _canonical_bytes(rej_plan)),
        "model/audit.json": ("model_audit", _canonical_bytes(rej_audit_doc)),
        "driver/draft_audit.json": ("driver_draft_audit", _canonical_bytes(rej_draft_audit)),
    }
    rej_dir = _write_v3_bundle(tmp_path / "v3-child-rejected-llm", rej_manifest, rej_files)
    assert verify_bundle(rej_dir).manifest["reason_code"] == "REVIEW_REJECTED"

    # Removing driver/draft_audit.json from child REVIEW_REJECTED + llm_drafted must fail closed
    rej_missing_draft_files = {
        k: v for k, v in rej_files.items() if k != "driver/draft_audit.json"
    }
    rej_missing_dir = _write_v3_bundle(
        tmp_path / "v3-child-rejected-missing-draft", rej_manifest, rej_missing_draft_files
    )
    with pytest.raises(BundleError) as exc_draft:
        verify_bundle(rej_missing_dir)
    assert exc_draft.value.reason_code == "INVALID_MANIFEST"

    # Tampering canary oracle_trace fails closed offline
    canary_trace_path = py_canary_dir / "verify/oracle_trace.json"
    bad_trace = json.loads(canary_trace_path.read_text(encoding="utf-8"))
    bad_trace["replays"][1]["canary_triggered"] = False
    bad_trace_bytes = _canonical_bytes(bad_trace)
    canary_trace_path.write_bytes(bad_trace_bytes)
    canary_manifest = json.loads((py_canary_dir / "manifest.json").read_text(encoding="utf-8"))
    for entry in canary_manifest["files"]:
        if entry["path"] == "verify/oracle_trace.json":
            entry["size_bytes"] = len(bad_trace_bytes)
            entry["sha256"] = _sha256_hex(bad_trace_bytes)
    (py_canary_dir / "manifest.json").write_bytes(_canonical_bytes(canary_manifest))
    with pytest.raises(BundleError):
        verify_bundle(py_canary_dir)

    # B1: normal control failure (canary leak or non-zero exit) fails closed on REPRODUCED
    def _resign_file(bdir: Path, rel: str, new_bytes: bytes) -> None:
        (bdir / rel).write_bytes(new_bytes)
        m = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
        for item in m["files"]:
            if item["path"] == rel:
                item["size_bytes"] = len(new_bytes)
                item["sha256"] = _sha256_hex(new_bytes)
        (bdir / "manifest.json").write_bytes(_canonical_bytes(m))

    b1_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-b1-normal-fail",
        ecosystem="python",
        oracle_kind="security_canary",
    )
    bad_norm_meta = {
        "version": "vulnerable",
        "phase": "normal",
        "status": "completed",
        "exit_code": 139,
        "log_truncated": False,
        "capture_error": None,
    }
    _resign_file(b1_dir, "replay/vulnerable/normal/metadata.json", _canonical_bytes(bad_norm_meta))
    with pytest.raises(BundleError) as exc_b1:
        verify_bundle(b1_dir)
    assert exc_b1.value.reason_code == "INVALID_MANIFEST"

    # B1: replay log_truncated=True fails closed on REPRODUCED
    b1_trunc_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-b1-truncated",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    trunc_meta = {
        "version": "vulnerable",
        "phase": "candidate_1",
        "status": "completed",
        "exit_code": 86,
        "log_truncated": True,
        "capture_error": None,
    }
    _resign_file(b1_trunc_dir, "replay/vulnerable/candidate_1/metadata.json", _canonical_bytes(trunc_meta))
    with pytest.raises(BundleError):
        verify_bundle(b1_trunc_dir)

    # B1: patch_anchored candidate exit_code=0 without ASan diagnostic fails closed
    b1_pa_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-b1-pa-exit0",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    _resign_file(b1_pa_dir, "replay/vulnerable/candidate_1/asan.log", b"heap-buffer-overflow parse_token\n")
    _resign_file(
        b1_pa_dir,
        "replay/vulnerable/candidate_1/metadata.json",
        _canonical_bytes(
            {
                "version": "vulnerable",
                "phase": "candidate_1",
                "status": "completed",
                "exit_code": 0,
                "log_truncated": False,
                "capture_error": None,
            }
        ),
    )
    with pytest.raises(BundleError):
        verify_bundle(b1_pa_dir)

    # B2: mismatched admission.json fails closed & v2 envelope fails with BundleError (not KeyError)
    b2_adm_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-b2-bad-admission",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        parent_approval_digest=DIGEST_E,
        round_no=2,
    )
    _resign_file(
        b2_adm_dir,
        "admission.json",
        _canonical_bytes({"envelope_digest": DIGEST_D, "parent_approval_digest": DIGEST_E}),
    )
    with pytest.raises(BundleError) as exc_b2_adm:
        verify_bundle(b2_adm_dir)
    assert exc_b2_adm.value.reason_code == "INVALID_MANIFEST"

    b2_reuse_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-b2-bad-reused-from",
        ecosystem="python",
        oracle_kind="exception_differential",
        parent_approval_digest=DIGEST_E,
        round_no=2,
        reuse_source_plan_digest=DIGEST_A,
    )
    bad_bm = json.loads((b2_reuse_dir / "build/fixed/metadata.json").read_text(encoding="utf-8"))
    bad_bm["reused_from"]["source_job_id"] = str(uuid4())
    _resign_file(b2_reuse_dir, "build/fixed/metadata.json", _canonical_bytes(bad_bm))
    with pytest.raises(BundleError) as exc_b2_rf:
        verify_bundle(b2_reuse_dir)
    assert exc_b2_rf.value.reason_code == "REUSE_MISMATCH"

    # B4: diagnose_patches rejects self-referencing reuse & max_build_diagnose_rounds=0
    from datacon.build_patch import validate_diagnose_patches_document

    diag_doc = json.loads((patched_dir / "build/diagnose_patches.json").read_text(encoding="utf-8"))
    with pytest.raises(BuildPatchError):
        validate_diagnose_patches_document(
            diag_doc,
            initial_build_spec=patched_plan["build_spec"],
            ecosystem="c_cpp",
            expected_plan_digest=diag_doc["plan_digest"],
            expected_source_plan_digest=diag_doc["source_plan_digest"],
            is_reuse=True,
        )
    with pytest.raises(BuildPatchError):
        validate_diagnose_patches_document(
            diag_doc,
            initial_build_spec=patched_plan["build_spec"],
            ecosystem="c_cpp",
            expected_plan_digest=diag_doc["plan_digest"],
            is_reuse=False,
            max_rounds=0,
        )

    # B5: evidence.write_bundle supports schema_version=3 blocked bundles & v3 size dispatch
    wb_job = str(uuid4())
    wb_report = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": wb_job,
        "plan_digest": None,
        "verdict": "BLOCKED",
        "state": "BLOCKED",
        "reason_code": "UNSUPPORTED_ECOSYSTEM",
        "created_at": "2026-01-01T00:00:00Z",
        "missing": [],
        "error": "go is unsupported",
        "evidence_complete": False,
        "review": None,
        "intake": None,
        "oracle": None,
        "build_diagnose": None,
        "dependency_provenance": None,
        "build_provenance": None,
        "detected_ecosystem": "go",
        "model_audit": None,
        "intel": None,
    }
    wb_info = evidence.write_bundle(
        tmp_path / "v3-write-bundle-blocked",
        job_id=wb_job,
        plan_digest=None,
        report=wb_report,
        report_markdown=_report_md("BLOCKED", "UNSUPPORTED_ECOSYSTEM").decode("utf-8"),
        bundle_kind="blocked",
        schema_version=3,
        family_id=wb_job,
    )
    assert verify_bundle(wb_info.root).manifest_digest == wb_info.manifest_digest

    # R2-1: write_bundle malformed family_id raises BundleError (never raw ValueError)
    with pytest.raises(BundleError):
        evidence.write_bundle(
            tmp_path / "v3-write-bundle-bad-fam",
            job_id=wb_job,
            plan_digest=None,
            report=wb_report,
            report_markdown=_report_md("BLOCKED", "UNSUPPORTED_ECOSYSTEM").decode("utf-8"),
            bundle_kind="blocked",
            schema_version=3,
            family_id="not-a-uuid",
        )

    # R2-2: verify_v3_model_audit validates all 11 inner v2 fields
    bad_audit_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r2-bad-model-audit",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    bad_audit_doc = json.loads((bad_audit_dir / "model/audit.json").read_text(encoding="utf-8"))
    bad_call = dict(bad_audit_doc["calls"][0])
    bad_call["duration_seconds"] = -999
    bad_call["allowed_fields_digest"] = "NOT-A-DIGEST"
    bad_body = {k: v for k, v in bad_call.items() if k != "record_digest"}
    bad_call["record_digest"] = jsonutil.digest_json(bad_body)
    bad_audit_doc["calls"][0] = bad_call
    _resign_file(bad_audit_dir, "model/audit.json", _canonical_bytes(bad_audit_doc))
    bad_rep = json.loads((bad_audit_dir / "report.json").read_text(encoding="utf-8"))
    bad_rep["model_audit"]["calls"][0]["allowed_fields_digest"] = "NOT-A-DIGEST"
    bad_rep["model_audit"]["calls"][0]["record_digest"] = bad_call["record_digest"]
    _resign_file(bad_audit_dir, "report.json", _canonical_bytes(bad_rep))
    with pytest.raises(BundleError) as exc_r2_audit:
        verify_bundle(bad_audit_dir)
    assert exc_r2_audit.value.reason_code == "INVALID_MANIFEST"

    # R2-3: patch_anchored honors max_stack_depth (anchor at #20 rejected when max_stack_depth=8)
    depth_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r2-stack-depth",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    deep_asan = (
        b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        b"    #0 0x1 in unrelated_fn other.c:1\n"
        b"    #20 0x2 in parse_token src/parser.c:45\n"
    )
    _resign_file(depth_dir, "replay/vulnerable/candidate_1/asan.log", deep_asan)
    with pytest.raises(BundleError):
        verify_bundle(depth_dir)

    # R2-3: exception_differential requires controlled non-zero exit (1..127), rejects exit_code=0
    exc0_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r2-exc-exit0",
        ecosystem="python",
        oracle_kind="exception_differential",
    )
    _resign_file(
        exc0_dir,
        "replay/vulnerable/candidate_1/metadata.json",
        _canonical_bytes(
            {
                "version": "vulnerable",
                "phase": "candidate_1",
                "status": "completed",
                "exit_code": 0,
                "log_truncated": False,
                "capture_error": None,
            }
        ),
    )
    with pytest.raises(BundleError):
        verify_bundle(exc0_dir)

    # R2-3: security_canary rejects exit_code=None even if token leaked
    can_none_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r2-canary-none-exit",
        ecosystem="python",
        oracle_kind="security_canary",
    )
    _resign_file(
        can_none_dir,
        "replay/vulnerable/candidate_1/metadata.json",
        _canonical_bytes(
            {
                "version": "vulnerable",
                "phase": "candidate_1",
                "status": "completed",
                "exit_code": None,
                "log_truncated": False,
                "capture_error": None,
            }
        ),
    )
    with pytest.raises(BundleError):
        verify_bundle(can_none_dir)

    # R2-4: blocked bundle with plan_digest=None must not carry review.json
    rev_blocked_dir = _write_v3_bundle(
        tmp_path / "v3-r2-blocked-stray-review",
        fam_manifest,
        {
            "report.json": ("report_json", _canonical_bytes(fam_report)),
            "report.md": ("report_markdown", fam_md),
            "review.json": ("review", _canonical_bytes({"decision": "reject"})),
        },
    )
    with pytest.raises(BundleError):
        verify_bundle(rev_blocked_dir)

    # R3-1: non-list declared_compile_flags raises BuildPatchError, never TypeError/KeyError
    for bad_flags in (123, None, {"a": 1}, ["-DKEEP", 42]):
        with pytest.raises(BuildPatchError):
            apply_build_patch(
                cmake_spec | {"declared_compile_flags": bad_flags},
                {"op": "add_env_flag", "name": "CFLAGS", "value": "-Wno-unused"},
            )
        with pytest.raises(BuildPatchError):
            validate_diagnose_patches_document(
                diag_doc,
                initial_build_spec=patched_plan["build_spec"] | {"declared_compile_flags": bad_flags},
                ecosystem="c_cpp",
            )

    # R3-2: execution bundle forbids verdict=BLOCKED, reason_code=None, and non-partial FAILED
    r3_blocked_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r3-exec-verdict-blocked",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    r3_m = json.loads((r3_blocked_dir / "manifest.json").read_text(encoding="utf-8"))
    r3_m["verdict"] = "BLOCKED"
    r3_m["reason_code"] = "POLICY_DENIED"
    (r3_blocked_dir / "manifest.json").write_bytes(_canonical_bytes(r3_m))
    with pytest.raises(BundleError) as exc_r3_blk:
        verify_bundle(r3_blocked_dir)
    assert exc_r3_blk.value.reason_code == "INVALID_MANIFEST"

    r3_null_reason_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r3-exec-null-reason",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    r3_m2 = json.loads((r3_null_reason_dir / "manifest.json").read_text(encoding="utf-8"))
    r3_m2["verdict"] = "INCONCLUSIVE"
    r3_m2["reason_code"] = None
    (r3_null_reason_dir / "manifest.json").write_bytes(_canonical_bytes(r3_m2))
    with pytest.raises(BundleError) as exc_r3_null:
        verify_bundle(r3_null_reason_dir)
    assert exc_r3_null.value.reason_code == "INVALID_MANIFEST"

    r3_nonpartial_fail_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r3-exec-nonpartial-failed",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    r3_md_fail = _report_md("FAILED", "BUILD_FAILED")
    r3_rep_fail = json.loads((r3_nonpartial_fail_dir / "report.json").read_text(encoding="utf-8"))
    r3_rep_fail["verdict"] = "FAILED"
    r3_rep_fail["state"] = "FAILED"
    r3_rep_fail["reason_code"] = "BUILD_FAILED"
    r3_rep_fail["evidence_complete"] = True
    r3_rep_fail["rule"] = {"verdict": "FAILED", "reason_code": "BUILD_FAILED"}
    r3_rep_fail["report_markdown_sha256"] = _sha256_hex(r3_md_fail)
    _resign_file(r3_nonpartial_fail_dir, "report.md", r3_md_fail)
    _resign_file(r3_nonpartial_fail_dir, "report.json", _canonical_bytes(r3_rep_fail))
    r3_trace_fail = json.loads(
        (r3_nonpartial_fail_dir / "verify/oracle_trace.json").read_text(encoding="utf-8")
    )
    r3_trace_fail["verdict"] = "FAILED"
    r3_trace_fail["reason_code"] = "BUILD_FAILED"
    _resign_file(
        r3_nonpartial_fail_dir,
        "verify/oracle_trace.json",
        _canonical_bytes(r3_trace_fail),
    )
    r3_m3 = json.loads((r3_nonpartial_fail_dir / "manifest.json").read_text(encoding="utf-8"))
    r3_m3["verdict"] = "FAILED"
    r3_m3["reason_code"] = "BUILD_FAILED"
    (r3_nonpartial_fail_dir / "manifest.json").write_bytes(_canonical_bytes(r3_m3))
    with pytest.raises(BundleError) as exc_r3_npf:
        verify_bundle(r3_nonpartial_fail_dir)
    assert exc_r3_npf.value.reason_code == "INVALID_MANIFEST"

    # R4-1: child REVIEW_REJECTED blocked bundle rejects mismatched/null driver_digest in draft_audit
    for bad_drv in (None, "sha256:" + "0" * 64):
        r4_draft = dict(rej_draft_audit)
        r4_draft["driver_digest"] = bad_drv
        r4_files = dict(rej_files)
        r4_files["driver/draft_audit.json"] = ("driver_draft_audit", _canonical_bytes(r4_draft))
        r4_dir = _write_v3_bundle(
            tmp_path / f"v3-r4-bad-draft-{bad_drv is None}", rej_manifest, r4_files
        )
        with pytest.raises(BundleError) as exc_r4_drv:
            verify_bundle(r4_dir)
        assert exc_r4_drv.value.reason_code == "INVALID_MANIFEST"

    # R4-2: child blocked bundle with plan.json rejects null manifest.ecosystem/driver_digest
    r4_null_manifest = dict(rej_manifest)
    r4_null_manifest["ecosystem"] = None
    r4_null_dir = _write_v3_bundle(tmp_path / "v3-r4-null-manifest", r4_null_manifest, rej_files)
    with pytest.raises(BundleError) as exc_r4_null:
        verify_bundle(r4_null_dir)
    assert exc_r4_null.value.reason_code == "INVALID_MANIFEST"

    # R4-3: stray invalid driver/draft_audit.json on non-llm_drafted first child & single invalid
    # dependency_provenance.json on Python partial_execution must both fail closed
    r4_stray_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r4-stray-draft-audit",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
        driver_origin="fix_commit_test_diff",
    )
    stray_bytes = b"NOT EVEN JSON!!!"
    (r4_stray_dir / "driver").mkdir(exist_ok=True)
    (r4_stray_dir / "driver/draft_audit.json").write_bytes(stray_bytes)
    r4_stray_m = json.loads((r4_stray_dir / "manifest.json").read_text(encoding="utf-8"))
    r4_stray_m["files"].append(
        {
            "path": "driver/draft_audit.json",
            "role": "driver_draft_audit",
            "size_bytes": len(stray_bytes),
            "sha256": _sha256_hex(stray_bytes),
        }
    )
    (r4_stray_dir / "manifest.json").write_bytes(_canonical_bytes(r4_stray_m))
    with pytest.raises(BundleError) as exc_r4_stray:
        verify_bundle(r4_stray_dir)
    assert exc_r4_stray.value.reason_code == "INVALID_MANIFEST"

    r4_pdep_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r4-single-bad-dep-prov",
        ecosystem="python",
        oracle_kind="exception_differential",
        partial_failed=True,
    )
    (r4_pdep_dir / "build/vulnerable").mkdir(parents=True, exist_ok=True)
    (r4_pdep_dir / "build/vulnerable/dependency_provenance.json").write_bytes(stray_bytes)
    r4_pdep_m = json.loads((r4_pdep_dir / "manifest.json").read_text(encoding="utf-8"))
    r4_pdep_m["files"].append(
        {
            "path": "build/vulnerable/dependency_provenance.json",
            "role": "dependency_provenance",
            "size_bytes": len(stray_bytes),
            "sha256": _sha256_hex(stray_bytes),
        }
    )
    (r4_pdep_dir / "manifest.json").write_bytes(_canonical_bytes(r4_pdep_m))
    with pytest.raises(BundleError) as exc_r4_pdep:
        verify_bundle(r4_pdep_dir)
    assert exc_r4_pdep.value.reason_code == "INVALID_MANIFEST"

    # R4-4: lone surrogate (\ud800) in failed_build_log_excerpt & canary_token raises
    # BuildPatchError / BundleError instead of unhandled UnicodeEncodeError
    surrogate_diag = copy.deepcopy(diag_doc)
    surrogate_diag["patches"][0]["failed_build_log_excerpt"] = "\ud800"
    with pytest.raises(BuildPatchError):
        validate_diagnose_patches_document(
            surrogate_diag,
            initial_build_spec=patched_plan["build_spec"],
            ecosystem="c_cpp",
        )

    r4_surr_canary_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r4-canary-surrogate",
        ecosystem="python",
        oracle_kind="security_canary",
    )
    raw_trace_text = (r4_surr_canary_dir / "verify/oracle_trace.json").read_text(encoding="utf-8")
    parsed_trace = json.loads(raw_trace_text)
    tok_old = parsed_trace["replays"][0]["canary_token"]
    surrogate_trace_bytes = raw_trace_text.replace(
        f'"{tok_old}"', r'"\ud800"', 1
    ).encode("utf-8")
    _resign_file(r4_surr_canary_dir, "verify/oracle_trace.json", surrogate_trace_bytes)
    with pytest.raises(BundleError) as exc_r4_surr:
        verify_bundle(r4_surr_canary_dir)
    assert exc_r4_surr.value.reason_code == "INVALID_MANIFEST"

    # R5-1: lone UTF-16 surrogate (\ud800) in manifest.json and archived JSON files
    # raises BundleError("INVALID_MANIFEST"), never unhandled UnicodeEncodeError
    r5_manifest_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r5-manifest-surrogate",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    raw_manifest_text = (r5_manifest_dir / "manifest.json").read_text(encoding="utf-8")
    surrogate_manifest_bytes = raw_manifest_text.replace(
        '"c_cpp-clang19-v2"', r'"\ud800"', 1
    ).encode("utf-8")
    (r5_manifest_dir / "manifest.json").write_bytes(surrogate_manifest_bytes)
    with pytest.raises(BundleError) as exc_r5_manifest:
        verify_bundle(r5_manifest_dir)
    assert exc_r5_manifest.value.reason_code == "INVALID_MANIFEST"

    r5_audit_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r5-audit-surrogate",
        ecosystem="c_cpp",
        oracle_kind="sanitizer_crash",
    )
    raw_audit_text = (r5_audit_dir / "model/audit.json").read_text(encoding="utf-8")
    parsed_audit = json.loads(raw_audit_text)
    call_id_old = parsed_audit["calls"][0]["call_id"]
    surrogate_audit_bytes = raw_audit_text.replace(
        f'"{call_id_old}"', r'"\ud800"', 1
    ).encode("utf-8")
    _resign_file(r5_audit_dir, "model/audit.json", surrogate_audit_bytes)
    with pytest.raises(BundleError) as exc_r5_audit:
        verify_bundle(r5_audit_dir)
    assert exc_r5_audit.value.reason_code == "INVALID_MANIFEST"

    # R5-2: lone UTF-16 surrogate in build_patch.py (set_env_flag.value, probed_options, rationale)
    # raises BuildPatchError, never unhandled UnicodeEncodeError
    with pytest.raises(BuildPatchError) as exc_r5_env:
        validate_build_patch_op(
            {"op": "set_env_flag", "name": "TZ", "value": "\ud800"},
            ecosystem="python",
            build_kind="python_pip",
        )
    assert exc_r5_env.value.sub_reason == "BUILD_PATCH_FORBIDDEN_ENV"

    surrogate_probed_diag = copy.deepcopy(diag_doc)
    surrogate_probed_diag["probed_options"] = ["\ud800"]
    with pytest.raises(BuildPatchError) as exc_r5_probed:
        validate_diagnose_patches_document(
            surrogate_probed_diag,
            initial_build_spec=patched_plan["build_spec"],
            ecosystem="c_cpp",
        )
    assert exc_r5_probed.value.sub_reason == "BUILD_PATCH_OPTION_NOT_PROBED"

    surrogate_rat_diag = copy.deepcopy(diag_doc)
    surrogate_rat_diag["patches"][0]["rationale"] = "\ud800"
    with pytest.raises(BuildPatchError) as exc_r5_rat:
        validate_diagnose_patches_document(
            surrogate_rat_diag,
            initial_build_spec=patched_plan["build_spec"],
            ecosystem="c_cpp",
        )
    assert exc_r5_rat.value.sub_reason == "BUILD_PATCH_FORBIDDEN_OP"

    # R5-3: lone UTF-16 surrogate in intake/manifest.json & verify/oracle_trace.json
    # raises EvidenceRefError("INVALID_REFERENCE") in resolve_evidence_ref
    r5_ref_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-r5-ref-surrogate",
        ecosystem="python",
        oracle_kind="exception_differential",
    )
    raw_intake_text = (r5_ref_dir / "intake/manifest.json").read_text(encoding="utf-8")
    surrogate_intake_bytes = raw_intake_text.replace(
        '"CVE-2024-00001"', r'"\ud800"', 1
    ).encode("utf-8")
    _resign_file(r5_ref_dir, "intake/manifest.json", surrogate_intake_bytes)
    with pytest.raises(EvidenceRefError) as exc_r5_ref_intake:
        evidence.resolve_evidence_ref(r5_ref_dir, "intake/manifest#cve_id")
    assert exc_r5_ref_intake.value.reason_code == "INVALID_REFERENCE"

    raw_ot_text = (r5_ref_dir / "verify/oracle_trace.json").read_text(encoding="utf-8")
    assert '"clean"' in raw_ot_text
    surrogate_ot_bytes = raw_ot_text.replace(
        '"clean"', r'"\ud800"', 1
    ).encode("utf-8")
    _resign_file(r5_ref_dir, "verify/oracle_trace.json", surrogate_ot_bytes)
    with pytest.raises(EvidenceRefError) as exc_r5_ref_trace:
        evidence.resolve_evidence_ref(r5_ref_dir, "verify/oracle_trace#vulnerable:normal")
    assert exc_r5_ref_trace.value.reason_code == "INVALID_REFERENCE"

    # P2-1: exception_differential with fixed_expected_outcome='guarded_exception'
    # accepts benign NOT_REPRODUCED/CANDIDATE_CLEAN (exit 0 on both versions)
    # and rejects REPRODUCED if fixed exits 0 instead of raising an allowed exception
    p2_guarded_dir, p2_guarded_manifest, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-p2-guarded-not-repro",
        ecosystem="python",
        oracle_kind="exception_differential",
    )
    g_plan = json.loads((p2_guarded_dir / "plan.json").read_text(encoding="utf-8"))
    g_plan["oracle_spec"]["params"]["fixed_expected_outcome"] = "guarded_exception"
    g_plan["oracle_spec"]["params"]["fixed_allowed_exceptions"] = ["ValueError"]
    new_os_digest = jsonutil.digest_json(g_plan["oracle_spec"])
    g_plan["oracle_spec_digest"] = new_os_digest
    g_env = json.loads((p2_guarded_dir / "envelope.json").read_text(encoding="utf-8"))
    g_env["oracle_spec_digest"] = new_os_digest
    new_env_digest = contracts.envelope_digest(g_env)
    g_plan["envelope_digest"] = new_env_digest
    new_plan_digest = contracts.plan_digest(g_plan)
    g_rev = json.loads((p2_guarded_dir / "review.json").read_text(encoding="utf-8"))
    g_rev["plan_digest"] = new_plan_digest
    g_rep = json.loads((p2_guarded_dir / "report.json").read_text(encoding="utf-8"))
    g_rep["plan_digest"] = new_plan_digest
    g_rep["verdict"] = "NOT_REPRODUCED"
    g_rep["state"] = "NOT_REPRODUCED"
    g_rep["reason_code"] = "CANDIDATE_CLEAN"
    g_rep["oracle"]["oracle_spec_digest"] = new_os_digest
    g_md = _report_md("NOT_REPRODUCED", "CANDIDATE_CLEAN")
    g_rep["report_markdown_sha256"] = _sha256_hex(g_md)
    g_trace = json.loads((p2_guarded_dir / "verify/oracle_trace.json").read_text(encoding="utf-8"))
    g_trace["oracle_spec_digest"] = new_os_digest
    g_trace["verdict"] = "NOT_REPRODUCED"
    g_trace["reason_code"] = "CANDIDATE_CLEAN"
    for item in g_trace["replays"]:
        item["pass"] = True
        if item["phase"] != "normal":
            item["observed_signal"] = "clean_exit"
            item["matched_anchors"] = []
    _resign_file(p2_guarded_dir, "plan.json", _canonical_bytes(g_plan))
    _resign_file(p2_guarded_dir, "envelope.json", _canonical_bytes(g_env))
    _resign_file(p2_guarded_dir, "review.json", _canonical_bytes(g_rev))
    _resign_file(p2_guarded_dir, "report.md", g_md)
    _resign_file(p2_guarded_dir, "report.json", _canonical_bytes(g_rep))
    _resign_file(p2_guarded_dir, "verify/oracle_trace.json", _canonical_bytes(g_trace))
    for ver in ("vulnerable", "fixed"):
        for phase in ("candidate_1", "candidate_2"):
            _resign_file(p2_guarded_dir, f"replay/{ver}/{phase}/stderr.log", b"")
            meta_p = f"replay/{ver}/{phase}/metadata.json"
            m_doc = json.loads((p2_guarded_dir / meta_p).read_text(encoding="utf-8"))
            m_doc["exit_code"] = 0
            _resign_file(p2_guarded_dir, meta_p, _canonical_bytes(m_doc))
    g_m = json.loads((p2_guarded_dir / "manifest.json").read_text(encoding="utf-8"))
    g_m["plan_digest"] = new_plan_digest
    g_m["envelope_digest"] = new_env_digest
    g_m["oracle_spec_digest"] = new_os_digest
    g_m["verdict"] = "NOT_REPRODUCED"
    g_m["reason_code"] = "CANDIDATE_CLEAN"
    (p2_guarded_dir / "manifest.json").write_bytes(_canonical_bytes(g_m))
    assert verify_bundle(p2_guarded_dir).manifest["verdict"] == "NOT_REPRODUCED"

    # P2-2: Python dependency_provenance.lock_digest mismatch with plan.dependency_lock_digest fails closed
    p2_lock_dir, _, _ = _build_complete_v3_execution_bundle(
        tmp_path,
        name="v3-p2-lock-mismatch",
        ecosystem="python",
        oracle_kind="exception_differential",
    )
    for ver in ("vulnerable", "fixed"):
        dp = json.loads(
            (p2_lock_dir / f"build/{ver}/dependency_provenance.json").read_text(encoding="utf-8")
        )
        dp["lock_digest"] = DIGEST_D
        _resign_file(p2_lock_dir, f"build/{ver}/dependency_provenance.json", _canonical_bytes(dp))
    with pytest.raises(BundleError) as exc_p2_lock:
        verify_bundle(p2_lock_dir)
    assert exc_p2_lock.value.reason_code == "INVALID_MANIFEST"

    # P2-3: campaign bundle forbids stray replay/* evidence
    from datacon import _evidence_v3

    with pytest.raises(BundleError) as exc_p2_camp:
        _evidence_v3._verify_v3_layout(
            {
                "review.json": {"path": "review.json", "role": "review"},
                "replay/vulnerable/normal/stdout.log": {
                    "path": "replay/vulnerable/normal/stdout.log",
                    "role": "normal_output",
                },
            },
            bundle_kind="campaign",
            ecosystem="c_cpp",
            oracle_kind="sanitizer_crash",
            partial_execution=True,
            err_cls=BundleError,
        )
    assert exc_p2_camp.value.reason_code == "INVALID_MANIFEST"

    # P2-4: Envelope v3 rejects ecosystem='python' with mode='guided'
    with pytest.raises(ValueError, match="GUIDED_UNSUPPORTED_FOR_ECOSYSTEM"):
        contracts.normalize_envelope(
            {
                "schema_version": 3,
                "mode": "guided",
                "ecosystem": "python",
                "toolchain_profile": "python-3.12-v1",
                "allowed_mutation_families": ["bitflip"],
                "mutation_limits": {"allowed_ops": ["bitflip"], "max_input_bytes": 1024},
                "seed_corpus_digest": DIGEST_A,
                "fuzz_image_digest": DIGEST_B,
                "driver_digest": DIGEST_C,
                "oracle_spec_digest": DIGEST_D,
                "max_rounds": 3,
                "max_total_seconds": 900,
                "max_fuzz_seconds": 300,
                "max_build_diagnose_rounds": 2,
                "admission_predicate_version": "admission-v2",
            }
        )

    # R6-1: resolve_evidence_ref rejects unhashable manifest.bundle_kind with EvidenceRefError
    r6_ref_dir = tmp_path / "v3-r6-unhashable-bundle-kind"
    r6_ref_dir.mkdir(parents=True, exist_ok=True)
    (r6_ref_dir / "manifest.json").write_bytes(
        _canonical_bytes(
            {"schema_version": 3, "bundle_kind": ["unhashable"], "files": []}
        )
    )
    with pytest.raises(EvidenceRefError) as exc_r6_ref:
        evidence.resolve_evidence_ref(r6_ref_dir, "verify/oracle_trace#vulnerable:normal")
    assert exc_r6_ref.value.reason_code == "INVALID_REFERENCE"

    # R6-2: validate_diagnose_patches_document rejects non-mapping initial_build_spec with BuildPatchError
    r6_bad_spec_diag = copy.deepcopy(diag_doc)
    r6_bad_spec_diag["initial_build_spec_digest"] = jsonutil.digest_json({})
    with pytest.raises(BuildPatchError) as exc_r6_spec:
        validate_diagnose_patches_document(
            r6_bad_spec_diag,
            initial_build_spec=[],  # type: ignore[arg-type]
            ecosystem="c_cpp",
        )
    assert exc_r6_spec.value.sub_reason == "BUILD_PATCH_FORBIDDEN_OP"

    # R6-3: write_bundle (v3) rejects non-mapping build_ref / reuse_origin with BundleError
    r6_job_id = str(uuid4())
    r6_md_text = _report_md("BLOCKED", "UNSUPPORTED_ECOSYSTEM").decode("utf-8")
    r6_report = {
        "schema_version": 3,
        "bundle_kind": "blocked",
        "job_id": r6_job_id,
        "plan_digest": None,
        "verdict": "BLOCKED",
        "state": "BLOCKED",
        "reason_code": "UNSUPPORTED_ECOSYSTEM",
        "created_at": "2026-01-01T00:00:00Z",
        "evidence_complete": False,
        "missing": [],
        "error": "rust unsupported",
        "intake": None,
        "detected_ecosystem": "rust",
        "model_audit": None,
        "build_provenance": None,
        "dependency_provenance": None,
    }
    for bad_kwargs in (
        {"build_ref": "not-a-dict"},
        {"reuse_origin": 123},
    ):
        bad_field = next(iter(bad_kwargs))
        with pytest.raises(BundleError) as exc_r6_wb:
            evidence.write_bundle(
                tmp_path / f"v3-r6-write-bundle-{bad_field}",
                job_id=r6_job_id,
                plan_digest=None,
                report=r6_report,
                report_markdown=r6_md_text,
                verdict="BLOCKED",
                schema_version=3,
                bundle_kind="blocked",
                created_at="2026-01-01T00:00:00Z",
                **bad_kwargs,  # type: ignore[arg-type]
            )
        assert exc_r6_wb.value.reason_code == "INVALID_MANIFEST"
        assert bad_field in exc_r6_wb.value.message

    # 6. Size limit constants & dispatch: 128/256 MiB (v1/v2) vs 256/640 MiB (v3)
    assert evidence.MAX_FILE_BYTES == 128 * 1024 * 1024
    assert evidence.MAX_TOTAL_BYTES == 256 * 1024 * 1024
    assert evidence.MAX_FILE_BYTES_V3 == 256 * 1024 * 1024
    assert evidence.MAX_TOTAL_BYTES_V3 == 640 * 1024 * 1024

    big_v3_entry = {
        "path": "build/vulnerable/python-env.tar",
        "role": "build_artifact",
        "size_bytes": 200 * 1024 * 1024,
        "sha256": "a" * 64,
    }
    # Accepted under v3 size cap (256 MiB)
    validated = evidence._validate_entry(
        big_v3_entry, set(), evidence._V3_ROLE_NAMES, max_file_bytes=evidence.MAX_FILE_BYTES_V3
    )
    assert validated["size_bytes"] == 200 * 1024 * 1024
    # Rejected under v1/v2 size cap (128 MiB)
    with pytest.raises(BundleError):
        evidence._validate_entry(big_v3_entry, set(), evidence._V2_ROLE_NAMES)


def test_family_index_v3_closed_11_keys_and_export_dispatch(tmp_path):
    family_id = str(uuid4())
    round1_id = str(uuid4())
    budget = {
        "max_total_seconds": 900,
        "max_fuzz_seconds": 0,
        "spent_seconds": 120,
        "spent_fuzz_seconds": 0,
        "remaining_seconds": 780,
        "remaining_fuzz_seconds": 0,
    }

    # Build a valid v3 round bundle to export
    round_dir, round_manifest, _ = _build_complete_v3_execution_bundle(
        tmp_path, name="export-round1", ecosystem="python", oracle_kind="exception_differential"
    )
    round_verified = verify_bundle(round_dir)
    round_entry = {
        "round_no": 1,
        "job_id": round_manifest["job_id"],
        "plan_digest": round_manifest["plan_digest"],
        "state": "REPRODUCED",
        "evidence_digest": round_verified.manifest_digest,
    }

    # 1. family.json v3 closed 11 keys
    doc_v3 = evidence.build_family_index(
        family_id=family_id,
        created_at="2026-01-01T00:00:00Z",
        family_approval_digest=DIGEST_A,
        rounds=[round_entry],
        campaign=None,
        budget=budget,
        schema_version=3,
        ecosystem="python",
        intake_digest=round_manifest["intake_digest"],
    )
    assert len(doc_v3) == 11
    assert doc_v3["schema_version"] == 3
    assert doc_v3["ecosystem"] == "python"
    assert doc_v3["intake_digest"] == round_manifest["intake_digest"]

    # Missing ecosystem or unknown key fails closed
    bad_v3 = copy.deepcopy(doc_v3)
    del bad_v3["ecosystem"]
    with pytest.raises(BundleError):
        evidence.validate_family_index(bad_v3)

    with pytest.raises(BundleError):
        evidence.validate_family_index(doc_v3 | {"extra": 1})

    # v2 stays strictly 9 keys (ecosystem forbidden on v2)
    doc_v2 = evidence.build_family_index(
        family_id=family_id,
        created_at="2026-01-01T00:00:00Z",
        family_approval_digest=DIGEST_A,
        rounds=[
            {
                "round_no": 1,
                "job_id": round1_id,
                "plan_digest": DIGEST_B,
                "state": "REPRODUCED",
                "evidence_digest": DIGEST_C,
            }
        ],
        campaign=None,
        budget=budget,
    )
    assert len(doc_v2) == 9
    assert doc_v2["schema_version"] == 2
    with pytest.raises(BundleError):
        evidence.validate_family_index(doc_v2 | {"ecosystem": "c_cpp", "intake_digest": None})

    # 2. finalize_family_index + load_family_index + export_family v3
    fam_path = tmp_path / "family-store" / "family.json"
    info = evidence.finalize_family_index(fam_path, doc_v3)
    loaded = evidence.load_family_index(fam_path)
    assert loaded.digest == info.digest
    assert loaded.document["schema_version"] == 3

    exported = evidence.export_family(
        fam_path,
        tmp_path / "family-out",
        rounds=[(1, round_dir)],
        expected_family_digest=info.digest,
    )
    assert exported.family_digest == info.digest
    assert exported.round_digests == {1: round_verified.manifest_digest}

    # 3. Cross-generation mixing rejected by export_family (v2 family.json + v3 round bundle)
    doc_v2_mix = evidence.build_family_index(
        family_id=family_id,
        created_at="2026-01-01T00:00:00Z",
        family_approval_digest=DIGEST_A,
        rounds=[round_entry],
        campaign=None,
        budget=budget,
        schema_version=2,
    )
    fam_v2_path = tmp_path / "family-v2-mix" / "family.json"
    evidence.finalize_family_index(fam_v2_path, doc_v2_mix)
    with pytest.raises(BundleError) as exc_mix:
        evidence.export_family(
            fam_v2_path,
            tmp_path / "family-mix-out",
            rounds=[(1, round_dir)],
        )
    assert exc_mix.value.reason_code == "INVALID_MANIFEST"


def test_v1_and_v2_frozen_vectors_unchanged_by_v3(tmp_path):
    from test_evidence import make_bundle
    from test_evidence_v2 import _v2_blocked_report, _write_blocked_report

    assert evidence.SCHEMA_VERSION_V3 == 3
    # v1 execution bundle verifies unchanged
    v1_info = make_bundle(tmp_path / "v1-frozen")
    v1_verified = verify_bundle(v1_info.root)
    assert v1_verified.manifest["schema_version"] == 1
    assert v1_verified.manifest_digest == v1_info.manifest_digest

    # v2 blocked bundle verifies unchanged
    v2_info = _write_blocked_report(tmp_path, _v2_blocked_report(), "v2-frozen")
    v2_verified = verify_bundle(v2_info.root)
    assert v2_verified.manifest["schema_version"] == 2
    assert v2_verified.manifest["verdict"] == "BLOCKED"
    assert v2_verified.manifest_digest == v2_info.manifest_digest
