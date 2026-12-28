"""TC-17 / T17b: Reserved extension points fail closed (artifact_source, topology, sandbox_backend, Oracle)."""

from __future__ import annotations

import pytest

from datacon import contracts

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
COMMIT_VULN = "1" * 40
COMMIT_FIXED = "2" * 40


def _valid_intake_manifest() -> dict:
    return {
        "schema_version": 3,
        "cve_id": "CVE-2024-00001",
        "ecosystem": "c_cpp",
        "cwe_ids": ["CWE-122"],
        "artifact_source": {
            "kind": "git_commit_pair",
            "repo_url": "https://github.com/example/repo",
            "bundle_digest": DIGEST_A,
            "vulnerable_commit": COMMIT_VULN,
            "fixed_commit": COMMIT_FIXED,
            "patch_digest": DIGEST_B,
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


def _valid_driver_spec() -> dict:
    return {
        "driver_kind": "python_script",
        "execution_mode": "targeted_repro",
        "topology": "single_container",
        "origin": "in_repo_test",
        "entrypoint": "repro.py",
        "files": [{"path": "repro.py", "sha256": DIGEST_A, "bytes": 64}],
        "seed_inputs": [
            {
                "name": "normal",
                "role": "normal",
                "path": "seeds/normal.txt",
                "sha256": DIGEST_A,
                "bytes": 8,
            },
            {
                "name": "candidate",
                "role": "candidate",
                "path": "seeds/candidate.txt",
                "sha256": DIGEST_B,
                "bytes": 16,
            },
        ],
    }


def _valid_toolchain_profile() -> dict:
    return {
        "profile_id": "python-3.12-v1",
        "ecosystem": "python",
        "image_ref": f"ghcr.io/datacon/python-3.12-v1@{DIGEST_A}",
        "image_digest": DIGEST_A,
        "platform": "linux/amd64",
        "sandbox_backend": "docker_ephemeral",
        "tools_inventory": [
            "setuptools",
            "wheel",
            "flit_core",
            "hatchling",
            "poetry-core",
        ],
        "pytest_wheels_digest": DIGEST_B,
        "provenance_kind": "wheelhouse_hash_lock",
    }


def test_reserved_topology_backend_and_source_kinds_fail_closed():
    # 1. IntakeManifest artifact_source.kind: only git_commit_pair is permitted
    valid_intake = _valid_intake_manifest()
    assert contracts.validate_intake_manifest(valid_intake)["artifact_source"]["kind"] == "git_commit_pair"
    for reserved_source in ("package_pair", "binary_pair", "tarball"):
        bad = _valid_intake_manifest()
        bad["artifact_source"]["kind"] = reserved_source
        with pytest.raises(ValueError):
            contracts.validate_intake_manifest(bad)

    # 2. DriverSpec topology: only single_container is permitted
    valid_driver = _valid_driver_spec()
    assert contracts.validate_driver_spec(valid_driver)["topology"] == "single_container"
    for reserved_topology in ("loopback_service", "isolated_multi_container", "host_network"):
        bad = _valid_driver_spec()
        bad["topology"] = reserved_topology
        with pytest.raises(ValueError):
            contracts.validate_driver_spec(bad)

    # 3. ToolchainProfile sandbox_backend: only docker_ephemeral is permitted
    valid_profile = _valid_toolchain_profile()
    assert contracts.validate_toolchain_profile(valid_profile)["sandbox_backend"] == "docker_ephemeral"
    for reserved_backend in ("vm_ephemeral", "firecracker", "local_host"):
        bad = _valid_toolchain_profile()
        bad["sandbox_backend"] = reserved_backend
        with pytest.raises(ValueError):
            contracts.validate_toolchain_profile(bad)

    # N2: python ToolchainProfile must include all 5 frozen PEP 517 build backends
    bad_py_tools = _valid_toolchain_profile()
    bad_py_tools["tools_inventory"] = ["setuptools", "wheel"]
    with pytest.raises(ValueError, match="PEP 517"):
        contracts.validate_toolchain_profile(bad_py_tools)

    # 4. OracleSpec reserved kinds and reserved security_canary kinds fail closed
    for reserved_oracle_kind in ("http_differential", "oob_canary", "resource_exhaustion"):
        with pytest.raises(ValueError, match="UNSUPPORTED_ORACLE"):
            contracts.validate_oracle_spec(
                {
                    "kind": reserved_oracle_kind,
                    "match_mode": "strict",
                    "target_anchors": [],
                    "params": {},
                    "oracle_rules_version": "oracle-v1",
                }
            )

    for reserved_canary in ("file_write_sentinel", "command_exec_sentinel"):
        with pytest.raises(ValueError, match="RESERVED_CANARY_KIND|UNSUPPORTED_ORACLE"):
            contracts.validate_oracle_spec(
                {
                    "kind": "security_canary",
                    "match_mode": "strict",
                    "target_anchors": [],
                    "params": {
                        "canary_kind": reserved_canary,
                        "canary_mount_path": "secret.token",
                        "expect_vuln_triggered": True,
                        "expect_fixed_triggered": False,
                    },
                    "oracle_rules_version": "oracle-v1",
                }
            )
