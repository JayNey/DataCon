"""TC-17 / T17b: Request v3, limits 3-table + zero-swap, Envelope v3, Plan v3, ExperimentSpec v3."""

from __future__ import annotations

import copy
import json
from uuid import uuid4

import pytest

from datacon import cli, contracts, experiment_spec, jsonutil
from datacon.contracts import InvalidRequest, parse_request
from datacon.tools.sandbox import ResourceLimits, SandboxPolicyError

DIGEST_A = "sha256:" + "1" * 64
DIGEST_B = "sha256:" + "2" * 64
DIGEST_C = "sha256:" + "3" * 64
DIGEST_D = "sha256:" + "4" * 64
DIGEST_E = "sha256:" + "5" * 64
DIGEST_F = "sha256:" + "6" * 64
COMMIT_VULN = "a" * 40
COMMIT_FIXED = "b" * 40


def _cve_auto_request(**overrides):
    base = {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "ecosystem_hint": None,
            "repo_override": None,
            "advisory_sources": ["nvd", "osv", "ghsa"],
            "commit_override": None,
            "goal": "自动物化源码与依赖，提取或草拟复现驱动并执行双版本六次回放",
        },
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
        "exploration": {
            "mode": "targeted_repro",
            "allowed_mutation_families": ["boundary_value"],
            "max_rounds": 4,
            "max_total_seconds": 900,
            "max_fuzz_seconds": 0,
        },
    }
    base.update(overrides)
    return base


def _sample_driver_spec(origin: str = "fix_commit_test_diff") -> dict:
    return {
        "driver_kind": "c_standalone",
        "execution_mode": "targeted_repro",
        "topology": "single_container",
        "origin": origin,
        "entrypoint": "driver/repro.c",
        "files": [
            {"path": "driver/repro.c", "sha256": DIGEST_A, "bytes": 128},
        ],
        "seed_inputs": [
            {
                "name": "normal",
                "role": "normal",
                "path": "seeds/normal.bin",
                "sha256": DIGEST_B,
                "bytes": 16,
            },
            {
                "name": "candidate",
                "role": "candidate",
                "path": "seeds/candidate.bin",
                "sha256": DIGEST_C,
                "bytes": 32,
            },
        ],
    }


def _sample_oracle_spec() -> dict:
    return {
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
            "sanitizers": ["asan", "ubsan"],
            "error_classes": ["heap-buffer-overflow"],
            "max_stack_depth": 8,
            "accepted_signature_set": None,
        },
        "oracle_rules_version": "oracle-v1",
    }


def _sample_plan_v3(*, mode: str = "cve_auto") -> dict:
    family_id = str(uuid4())
    driver_spec = _sample_driver_spec()
    oracle_spec = _sample_oracle_spec()
    build_spec = {
        "kind": "cmake",
        "configure": ["cmake", "-S", ".", "-B", "build"],
        "build": ["cmake", "--build", "build"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address", "-g"],
    }
    analysis = {
        "diff_digest": DIGEST_A,
        "changed_paths": ["src/parser.c"],
        "symbols": [
            {
                "name": "parse_token",
                "path": "src/parser.c",
                "role": "definition",
                "revision": "vulnerable",
                "start_line": 40,
                "end_line": 52,
            }
        ],
        "findings": [
            {
                "kind": "fact",
                "statement": "patch modifies parse_token bounds check",
                "confidence": "high",
                "evidence_refs": [
                    "intake/manifest#artifact_source",
                    "verify/oracle_trace#vulnerable:candidate_1",
                ],
            }
        ],
    }
    analysis_d = contracts.analysis_digest(analysis, schema_version=3)
    return {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "case_id": None if mode == "cve_auto" else "fixture-c-parser",
        "case_config_digest": None if mode == "cve_auto" else DIGEST_A,
        "family_id": family_id,
        "parent_job_id": family_id,
        "round_no": 1,
        "parent_approval_digest": None,
        "envelope_digest": DIGEST_B,
        "policy_version": "policy-v3",
        "ecosystem": "c_cpp",
        "toolchain_profile": "c_cpp-clang19-v2",
        "intake_digest": DIGEST_C if mode == "cve_auto" else None,
        "repository": {
            "origin": "https://github.com/example/repo",
            "bundle_digest": DIGEST_D,
            "patch_digest": DIGEST_E,
        },
        "revisions": {
            "vulnerable": COMMIT_VULN,
            "fixed": COMMIT_FIXED,
        },
        "dependencies_digest": None if mode == "cve_auto" else DIGEST_F,
        "dependency_lock_digest": None,
        "image_digest": DIGEST_A,
        "platform": "linux/amd64",
        "toolchain": {"compiler": "clang-19"},
        "asan_options": "detect_leaks=0:exitcode=86",
        "build_spec": build_spec,
        "build_recipe_digest": jsonutil.digest_json(build_spec),
        "compile_flags": ["-fsanitize=address", "-g"],
        "build_ref": None,
        "driver_spec": driver_spec,
        "driver_digest": jsonutil.digest_json(driver_spec),
        "build_provenance_rules_version": "provenance-v3",
        "oracle_spec": oracle_spec,
        "oracle_spec_digest": jsonutil.digest_json(oracle_spec),
        "inputs": {"normal": DIGEST_B, "candidate": DIGEST_C},
        "expected_exit": {"normal": 0, "candidate_clean": 0, "candidate_asan": 86},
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
            "content_digest": DIGEST_B,
            "sources": ["https://services.nvd.nist.gov/rest/json/cves/2.0"],
        },
        "analysis": analysis,
        "analysis_digest": analysis_d,
        "experiment_digest": None,
    }


def test_cve_auto_request_accepts_cve_id_without_case_id():
    # 1. SCHEMA_VERSION_V3 constant & cve_auto without case_id
    assert contracts.SCHEMA_VERSION_V3 == 3
    parsed = parse_request(json.dumps(_cve_auto_request()))
    assert parsed["schema_version"] == 3
    assert parsed["target"]["mode"] == "cve_auto"
    assert parsed["target"]["case_id"] is None
    assert parsed["target"]["advisory_sources"] == ["nvd", "osv", "ghsa"]
    assert parsed["limits"]["scratch_mib"] == 1024
    assert parsed["limits"]["max_build_diagnose_rounds"] == 2
    assert parsed["exploration"]["mode"] == "targeted_repro"

    # Omitted optional fields in cve_auto + targeted_repro defaults (§1.2)
    minimal_cve_auto = {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "goal": "reproduce cve",
        },
        "exploration": {"mode": "targeted_repro"},
    }
    min_parsed = parse_request(json.dumps(minimal_cve_auto))
    assert min_parsed["target"]["advisory_sources"] == ["nvd", "osv", "ghsa"]
    assert min_parsed["limits"] == {
        "prepare_seconds": 600,
        "execute_seconds": 1200,
        "replay_seconds": 10,
        "cpu": 2,
        "memory_mib": 2048,
        "pids": 128,
        "scratch_mib": 1024,
        "max_build_diagnose_rounds": 2,
    }
    assert min_parsed["exploration"] == {
        "mode": "targeted_repro",
        "allowed_mutation_families": [],
        "max_rounds": 1,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 0,
    }

    # targeted_repro with max_rounds > 1 defaults allowed_mutation_families to ["boundary_value"]
    multi_round = copy.deepcopy(minimal_cve_auto)
    multi_round["exploration"] = {"mode": "targeted_repro", "max_rounds": 3}
    multi_parsed = parse_request(json.dumps(multi_round))
    assert multi_parsed["exploration"]["allowed_mutation_families"] == ["boundary_value"]
    assert multi_parsed["exploration"]["max_rounds"] == 3
    assert multi_parsed["exploration"]["max_fuzz_seconds"] == 0

    # Dual-mode mutual exclusion (§1.1)
    bad_cve_auto = _cve_auto_request()
    bad_cve_auto["target"]["case_id"] = "fixture-c-parser"
    with pytest.raises(InvalidRequest):
        parse_request(json.dumps(bad_cve_auto))

    reg_req = {
        "schema_version": 3,
        "cve_id": "CVE-2099-0001",
        "target": {
            "mode": "registered_case",
            "kind": "source",
            "case_id": "fixture-c-parser",
            "goal": "registered v3",
        },
    }
    reg_parsed = parse_request(json.dumps(reg_req))
    assert reg_parsed["target"]["mode"] == "registered_case"
    assert reg_parsed["target"]["case_id"] == "fixture-c-parser"

    for forbidden_key, val in (
        ("ecosystem_hint", "c_cpp"),
        ("repo_override", "https://github.com/example/repo"),
        ("advisory_sources", ["nvd"]),
        (
            "commit_override",
            {"vulnerable_commit": COMMIT_VULN, "fixed_commit": COMMIT_FIXED},
        ),
    ):
        bad_reg = copy.deepcopy(reg_req)
        bad_reg["target"][forbidden_key] = val
        with pytest.raises(InvalidRequest):
            parse_request(json.dumps(bad_reg))

    # commit_override distinct OIDs + repo_override HTTPS host checks
    good_override = _cve_auto_request()
    good_override["target"]["repo_override"] = "https://github.com/example/repo"
    good_override["target"]["commit_override"] = {
        "vulnerable_commit": COMMIT_VULN,
        "fixed_commit": COMMIT_FIXED,
    }
    assert parse_request(json.dumps(good_override))["target"]["commit_override"] == {
        "vulnerable_commit": COMMIT_VULN,
        "fixed_commit": COMMIT_FIXED,
    }

    same_commit = copy.deepcopy(good_override)
    same_commit["target"]["commit_override"]["fixed_commit"] = COMMIT_VULN
    with pytest.raises(InvalidRequest):
        parse_request(json.dumps(same_commit))

    http_repo = copy.deepcopy(good_override)
    http_repo["target"]["repo_override"] = "http://github.com/example/repo"
    with pytest.raises(InvalidRequest):
        parse_request(json.dumps(http_repo))

    # 2. v3 limits 3-table (min/default/max) & zero-swap memory_mib - scratch_mib >= 512
    high_mem = _cve_auto_request(
        limits={"memory_mib": 4096, "scratch_mib": 2048, "max_build_diagnose_rounds": 3}
    )
    high_parsed = parse_request(json.dumps(high_mem))
    assert high_parsed["limits"]["memory_mib"] == 4096
    assert high_parsed["limits"]["scratch_mib"] == 2048
    assert high_parsed["limits"]["max_build_diagnose_rounds"] == 3

    zero_diag = _cve_auto_request(limits={"max_build_diagnose_rounds": 0})
    assert parse_request(json.dumps(zero_diag))["limits"]["max_build_diagnose_rounds"] == 0

    for bad_limits in (
        {"memory_mib": 4097, "scratch_mib": 1024},
        {"memory_mib": 511, "scratch_mib": 32},
        {"memory_mib": 2048, "scratch_mib": 31},
        {"memory_mib": 4096, "scratch_mib": 2049},
        {"memory_mib": 2048, "scratch_mib": 1537},  # diff = 511 < 512
        {"memory_mib": 2048, "scratch_mib": 2048},  # diff = 0 < 512
        {"max_build_diagnose_rounds": -1},
        {"max_build_diagnose_rounds": 4},
    ):
        with pytest.raises(InvalidRequest):
            parse_request(json.dumps(_cve_auto_request(limits=bad_limits)))

    # ResourceLimits.validate() enforces the same zero-swap memory_mib - scratch_mib >= 512
    ResourceLimits(cpu=2, memory_mib=2560, pids=128, scratch_mib=2048).validate()
    with pytest.raises(SandboxPolicyError):
        ResourceLimits(cpu=2, memory_mib=2559, pids=128, scratch_mib=2048).validate()

    # 3. CLI `datacon submit --cve` normalization helper & CLI parser dispatch
    cli_req = cli.build_cve_submit_request(
        "CVE-2024-00001", mode="targeted_repro", max_rounds=3
    )
    assert cli_req["schema_version"] == 3
    assert cli_req["target"]["mode"] == "cve_auto"
    assert cli_req["exploration"]["mode"] == "targeted_repro"
    assert cli_req["exploration"]["max_rounds"] == 3
    assert cli_req["exploration"]["allowed_mutation_families"] == ["boundary_value"]

    parsed_cli_args = cli._parser().parse_args(
        ["submit", "--cve", "CVE-2024-00001", "--mode", "targeted_repro", "--max-rounds", "2"]
    )
    assert parsed_cli_args.cve == "CVE-2024-00001"
    assert parsed_cli_args.mode == "targeted_repro"
    assert parsed_cli_args.max_rounds == 2
    assert parsed_cli_args.request is None

    # 4. Envelope v3 closed 15 keys (§7.1)
    env_v3 = {
        "schema_version": 3,
        "mode": "targeted_repro",
        "ecosystem": "c_cpp",
        "toolchain_profile": "c_cpp-clang19-v2",
        "allowed_mutation_families": [],
        "mutation_limits": {"allowed_ops": [], "max_input_bytes": 0},
        "seed_corpus_digest": None,
        "fuzz_image_digest": None,
        "driver_digest": DIGEST_A,
        "oracle_spec_digest": DIGEST_B,
        "max_rounds": 1,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 0,
        "max_build_diagnose_rounds": 2,
        "admission_predicate_version": "admission-v2",
    }
    norm_env = contracts.normalize_envelope(env_v3)
    assert len(norm_env) == 15
    assert contracts.envelope_digest(env_v3).startswith("sha256:")
    with pytest.raises(ValueError):
        contracts.normalize_envelope(env_v3 | {"harness_digest": DIGEST_A})

    # 5. Plan v3: 38 input keys / 37 hashed keys + digest binding + plan_summary v3
    plan = _sample_plan_v3(mode="cve_auto")
    assert len(plan) == 38
    canonical_bytes = contracts.canonical_plan_bytes(plan)
    canonical_doc = json.loads(canonical_bytes.decode("utf-8"))
    assert len(canonical_doc) == 37
    assert "analysis" not in canonical_doc
    assert "driver_spec" in canonical_doc
    assert "oracle_spec" in canonical_doc
    p_digest = contracts.plan_digest(plan)
    assert p_digest.startswith("sha256:")

    # Mismatched driver_digest / oracle_spec_digest rejected
    bad_driver_plan = copy.deepcopy(plan)
    bad_driver_plan["driver_digest"] = DIGEST_F
    with pytest.raises(ValueError):
        contracts.plan_digest(bad_driver_plan)

    bad_oracle_plan = copy.deepcopy(plan)
    bad_oracle_plan["oracle_spec_digest"] = DIGEST_F
    with pytest.raises(ValueError):
        contracts.plan_digest(bad_oracle_plan)

    # plan_summary v3
    summary = contracts.plan_summary(plan)
    assert summary["ecosystem"] == "c_cpp"
    assert summary["toolchain_profile"] == "c_cpp-clang19-v2"
    assert summary["intake_digest"] == DIGEST_C
    assert summary["driver_digest"] == plan["driver_digest"]
    assert summary["oracle_spec_digest"] == plan["oracle_spec_digest"]
    assert summary["case_id"] is None
    assert summary["dependencies_digest"] is None
    assert "asan_signature" not in summary

    # 6. ExperimentSpec v3 closed 10 keys (§7.2.1)
    exp_v3 = {
        "schema_version": 3,
        "target_symbol": "parse_token",
        "target_path": "src/parser.c",
        "target_line": 42,
        "input_family": "boundary_value",
        "mutation_constraints": {"allowed_ops": ["append"], "max_input_bytes": 1024},
        "oracle_spec_digest": plan["oracle_spec_digest"],
        "rationale": "boundary input triggers overflow",
        "evidence_refs": [
            "intake/manifest#artifact_source",
            "verify/oracle_trace#vulnerable:candidate_1",
        ],
        "confidence": "high",
    }
    parsed_exp = experiment_spec.parse_experiment_spec_v3(exp_v3)
    assert parsed_exp.schema_version == 3
    assert parsed_exp.oracle_spec_digest == plan["oracle_spec_digest"]
    with pytest.raises(experiment_spec.ExperimentSpecError):
        experiment_spec.parse_experiment_spec_v3(exp_v3 | {"extra": 1})

    # B3: check_experiment_against_envelope supports Envelope v3 / ExperimentSpec v3
    env_v3_multi = env_v3 | {
        "allowed_mutation_families": ["boundary_value"],
        "mutation_limits": {"allowed_ops": ["append"], "max_input_bytes": 2048},
        "max_rounds": 4,
        "oracle_spec_digest": plan["oracle_spec_digest"],
    }
    contracts.check_experiment_against_envelope(exp_v3, env_v3_multi)
    with pytest.raises(contracts.EnvelopeViolation):
        contracts.check_experiment_against_envelope(
            exp_v3 | {"oracle_spec_digest": DIGEST_F}, env_v3_multi
        )

    # N6: malformed port in repo_override rejected
    bad_port = copy.deepcopy(good_override)
    bad_port["target"]["repo_override"] = "https://github.com:abc/example/repo"
    with pytest.raises(InvalidRequest):
        parse_request(json.dumps(bad_port))

    # R2-1: unhashable JSON values raise InvalidRequest / ValueError, never TypeError
    for bad_req in (
        {
            "schema_version": 3,
            "cve_id": "CVE-2024-00001",
            "target": {"mode": [], "kind": "source", "goal": "x"},
        },
        {
            "schema_version": 3,
            "cve_id": "CVE-2024-00001",
            "target": {
                "mode": "cve_auto",
                "kind": "source",
                "ecosystem_hint": {},
                "goal": "x",
            },
        },
    ):
        with pytest.raises(InvalidRequest):
            parse_request(json.dumps(bad_req))

    with pytest.raises(ValueError):
        contracts.validate_oracle_spec(
            {
                "kind": "security_canary",
                "match_mode": "strict",
                "target_anchors": [],
                "params": {
                    "canary_kind": [],
                    "canary_mount_path": "secret.token",
                    "expect_vuln_triggered": True,
                    "expect_fixed_triggered": False,
                },
                "oracle_rules_version": "oracle-v1",
            }
        )

    # N1: OracleSpec validation catches empty anchors, duplicate exceptions & bad regex
    bad_patch_anchored = _sample_oracle_spec()
    bad_patch_anchored["target_anchors"] = []
    with pytest.raises(ValueError):
        contracts.validate_oracle_spec(bad_patch_anchored)

    with pytest.raises(ValueError):
        contracts.validate_oracle_spec(
            {
                "kind": "exception_differential",
                "match_mode": "strict",
                "target_anchors": [
                    {
                        "source": "a.py",
                        "function": "f",
                        "line_range": [1, 2],
                        "anchor_kind": "patch_modified",
                    }
                ],
                "params": {
                    "vulnerable_exceptions": ["ValueError", "ValueError"],
                    "fixed_expected_outcome": "clean_exit",
                    "fixed_allowed_exceptions": None,
                    "message_pattern": None,
                    "require_anchor_in_traceback": True,
                },
                "oracle_rules_version": "oracle-v1",
            }
        )

    with pytest.raises(ValueError):
        contracts.validate_oracle_spec(
            {
                "kind": "exception_differential",
                "match_mode": "strict",
                "target_anchors": [
                    {
                        "source": "a.py",
                        "function": "f",
                        "line_range": [1, 2],
                        "anchor_kind": "patch_modified",
                    }
                ],
                "params": {
                    "vulnerable_exceptions": ["ValueError"],
                    "fixed_expected_outcome": "clean_exit",
                    "fixed_allowed_exceptions": None,
                    "message_pattern": "[unclosed",
                    "require_anchor_in_traceback": True,
                },
                "oracle_rules_version": "oracle-v1",
            }
        )
