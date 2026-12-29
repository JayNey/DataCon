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


def test_ecosystem_router_dispatches_cpp_and_python_and_blocks_others(tmp_path):
    """T17c coordinate 1: pre-block unsupported ecosystems and python+guided before Git fetch."""
    from datacon.tools.intake import IntakeBlocked, materialize_intake, route_ecosystem

    # 1. route_ecosystem dispatches c_cpp and python, and blocks all others
    assert route_ecosystem("c_cpp") == "c_cpp"
    assert route_ecosystem("python") == "python"
    for unsupported in ("javascript", "go", "java", "rust", "other", "ruby"):
        with pytest.raises(IntakeBlocked) as caught:
            route_ecosystem(unsupported)
        assert caught.value.reason_code == "UNSUPPORTED_ECOSYSTEM"
        assert caught.value.detected_ecosystem == unsupported

    # 2. materialize_intake blocks unsupported ecosystem BEFORE touching Git or creating bundle
    git_sockets_opened = []

    class TrackingSocketFactory:
        def __init__(self, responses):
            self._responses = list(responses)
            self.calls = 0

        def __call__(self, *, connect_timeout=None, read_timeout=None):
            self.calls += 1
            if not self._responses:
                git_sockets_opened.append(self.calls)
                raise AssertionError("Git fetch must not run after unsupported ecosystem block")
            return self._responses.pop(0)

    class SimpleFakeSocket:
        def __init__(self, payload: bytes):
            self._chunks = [
                (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n\r\n"
                ).encode("ascii"),
                payload,
            ]
            self._addr = None

        def connect(self, addr):
            self._addr = addr

        def wrap_tls(self, sni=None, **options):
            return self

        def getpeername(self):
            return self._addr

        def sendall(self, data):
            pass

        def recv(self, size):
            return self._chunks.pop(0) if self._chunks else b""

        def close(self):
            pass

    import json

    osv_java = json.dumps(
        {
            "id": "GHSA-java-0001",
            "aliases": ["CVE-2024-12345"],
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://github.com/example/java-demo",
                            "events": [{"fixed": COMMIT_FIXED}],
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")

    request_java = {
        "schema_version": 3,
        "cve_id": "CVE-2024-12345",
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "ecosystem_hint": None,
            "repo_override": None,
            "advisory_sources": ["osv"],
            "commit_override": None,
            "goal": "reproduce",
        },
        "exploration": {"mode": "targeted_repro"},
    }
    bundle_out = tmp_path / "source-repo.bundle"
    factory = TrackingSocketFactory([SimpleFakeSocket(osv_java)])
    with pytest.raises(IntakeBlocked) as blocked:
        materialize_intake(
            request_java,
            destination_bundle=bundle_out,
            resolver=lambda host: ["93.184.216.34"],
            socket_factory=factory,
        )
    assert blocked.value.reason_code == "UNSUPPORTED_ECOSYSTEM"
    assert blocked.value.detected_ecosystem == "java"
    assert factory.calls == 1  # only OSV advisory fetched, zero Git fetch
    assert not bundle_out.exists()
    assert git_sockets_opened == []

    # 3. ecosystem_hint=None + normalized python + guided mode blocks BEFORE Git fetch
    osv_python = json.dumps(
        {
            "id": "PYSEC-2024-0001",
            "aliases": ["CVE-2024-54321"],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "example-py"},
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://github.com/example/py-demo",
                            "events": [{"fixed": COMMIT_FIXED}],
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")
    request_py_guided = {
        "schema_version": 3,
        "cve_id": "CVE-2024-54321",
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "ecosystem_hint": None,
            "repo_override": None,
            "advisory_sources": ["osv"],
            "commit_override": None,
            "goal": "reproduce",
        },
        "exploration": {"mode": "guided"},
    }
    factory_py = TrackingSocketFactory([SimpleFakeSocket(osv_python)])
    with pytest.raises(IntakeBlocked) as py_blocked:
        materialize_intake(
            request_py_guided,
            destination_bundle=bundle_out,
            resolver=lambda host: ["93.184.216.34"],
            socket_factory=factory_py,
        )
    assert py_blocked.value.reason_code == "POLICY_DENIED"
    assert py_blocked.value.sub_reason == "GUIDED_UNSUPPORTED_FOR_ECOSYSTEM"
    assert factory_py.calls == 1
    assert not bundle_out.exists()


def test_intake_normalizes_nvd_osv_ghsa_and_detects_conflict(monkeypatch):
    """T17c coordinate 2: multi-source normalization, branch disambiguation, unsupported shapes, licenses, configurable Git host allowlist."""
    import json
    from datacon.tools.intake import (
        IntakeBlocked,
        normalize_advisories,
        resolve_license,
    )
    from datacon.tools.safe_http import normalize_git_host_allowlist

    base_target = {
        "mode": "cve_auto",
        "kind": "source",
        "ecosystem_hint": None,
        "repo_override": None,
        "advisory_sources": ["nvd", "osv", "ghsa"],
        "commit_override": None,
        "goal": "reproduce",
    }

    # 1. Configurable Git host allowlist: default github.com/gitlab.com, custom host allowed, wildcards rejected
    assert normalize_git_host_allowlist(None) == ("github.com", "gitlab.com")
    custom_hosts = normalize_git_host_allowlist(("github.com", "git.internal.example"))
    assert "git.internal.example" in custom_hosts
    with pytest.raises(ValueError):
        normalize_git_host_allowlist(("*.github.com",))

    # DATACON_GIT_HOST_ALLOWLIST wires cleanly into contracts.parse_request(target.repo_override=...)
    req_custom_repo = json.dumps(
        {
            "schema_version": 3,
            "cve_id": "CVE-2024-0001",
            "target": {
                "mode": "cve_auto",
                "kind": "source",
                "repo_override": "https://git.internal.example/org/libfoo",
                "goal": "reproduce",
            },
        }
    )
    monkeypatch.delenv("DATACON_GIT_HOST_ALLOWLIST", raising=False)
    with pytest.raises(contracts.InvalidRequest):
        contracts.parse_request(req_custom_repo)
    monkeypatch.setenv(
        "DATACON_GIT_HOST_ALLOWLIST", "github.com,gitlab.com,git.internal.example"
    )
    parsed_custom = contracts.parse_request(req_custom_repo)
    assert parsed_custom["target"]["repo_override"] == "https://git.internal.example/org/libfoo"
    monkeypatch.setenv("DATACON_GIT_HOST_ALLOWLIST", "*.internal.example")
    with pytest.raises(contracts.InvalidRequest):
        contracts.parse_request(req_custom_repo)
    monkeypatch.delenv("DATACON_GIT_HOST_ALLOWLIST", raising=False)

    # 2. Multi-branch disambiguation: default branch (main) vs maintenance branch (release-1.x) -> default branch wins, NOT SOURCE_CONFLICT
    commit_main = "a" * 40
    commit_maint = "b" * 40
    advisories_multi_branch = [
        {
            "provider": "nvd",
            "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-0001",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-0001",
                            "weaknesses": [{"description": [{"value": "CWE-122"}]}],
                            "references": [
                                {
                                    "url": f"https://github.com/example/libfoo/commit/{commit_main}",
                                    "tags": ["Patch"],
                                    "branch": "main",
                                }
                            ],
                        }
                    }
                ]
            },
        },
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0001",
            "fetched_at": "2026-01-01T00:00:01.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "OSS-Fuzz", "name": "libfoo"},
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/example/libfoo",
                                "branch": "release-1.x",
                                "events": [{"fixed": commit_maint}],
                            }
                        ],
                    }
                ]
            },
        },
        {
            "provider": "ghsa",
            "url": "https://api.github.com/advisories/GHSA-1111-2222-3333",
            "fetched_at": "2026-01-01T00:00:02.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "cwes": [{"cwe_id": "CWE-787"}],
                "vulnerabilities": [{"package": {"ecosystem": "C_CPP", "name": "libfoo"}}],
                "references": [f"https://github.com/example/libfoo/commit/{commit_main}"],
                "default_branch": "main",
            },
        },
    ]
    normalized = normalize_advisories(
        "CVE-2024-0001",
        advisories_multi_branch,
        target=base_target,
        exploration={"mode": "targeted_repro"},
    )
    assert normalized.ecosystem == "c_cpp"
    assert normalized.repo_url == "https://github.com/example/libfoo"
    assert normalized.fixed_commit == commit_main
    assert normalized.cwe_ids == ("CWE-122", "CWE-787")

    # 3. True repo conflict across sources -> SOURCE_CONFLICT
    advisories_repo_conflict = [
        {
            "provider": "nvd",
            "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-0002",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-0002",
                            "references": [
                                {"url": f"https://github.com/org-a/repo/commit/{commit_main}"}
                            ],
                        }
                    }
                ]
            },
        },
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0002",
            "fetched_at": "2026-01-01T00:00:01.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "repo"},
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/org-b/other-repo",
                                "events": [{"fixed": commit_main}],
                            }
                        ],
                    }
                ]
            },
        },
    ]
    with pytest.raises(IntakeBlocked) as conflict_err:
        normalize_advisories("CVE-2024-0002", advisories_repo_conflict, target=base_target)
    assert conflict_err.value.reason_code == "SOURCE_CONFLICT"

    # 4. Same-branch conflicting fix commits across sources -> SOURCE_CONFLICT
    advisories_same_branch_conflict = [
        {
            "provider": "nvd",
            "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-0003",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-0003",
                            "references": [
                                {
                                    "url": f"https://github.com/example/libfoo/commit/{commit_main}",
                                    "branch": "main",
                                }
                            ],
                        }
                    }
                ]
            },
        },
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0003",
            "fetched_at": "2026-01-01T00:00:01.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "libfoo"},
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/example/libfoo",
                                "branch": "main",
                                "events": [{"fixed": commit_maint}],
                            }
                        ],
                    }
                ]
            },
        },
    ]
    with pytest.raises(IntakeBlocked) as same_branch_err:
        normalize_advisories("CVE-2024-0003", advisories_same_branch_conflict, target=base_target)
    assert same_branch_err.value.reason_code == "SOURCE_CONFLICT"

    # 5. Three unsupported source shapes -> INTAKE_FAILED with exact sub_reason
    # 5a. Multi-commit fix
    multi_commit_adv = [
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0004",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "demo"},
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/example/demo",
                                "branch": "main",
                                "events": [{"fixed": commit_main}, {"fixed": commit_maint}],
                            }
                        ],
                    }
                ]
            },
        }
    ]
    with pytest.raises(IntakeBlocked) as mc_err:
        normalize_advisories("CVE-2024-0004", multi_commit_adv, target=base_target)
    assert mc_err.value.reason_code == "INTAKE_FAILED"
    assert mc_err.value.sub_reason == "MULTI_COMMIT_FIX_UNSUPPORTED"

    # 5b. Backport chain
    backport_adv = [
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0005",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "demo"},
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/example/demo",
                                "backport_chain": [commit_main, commit_maint],
                                "events": [{"fixed": commit_maint}],
                            }
                        ],
                    }
                ]
            },
        }
    ]
    with pytest.raises(IntakeBlocked) as bp_err:
        normalize_advisories("CVE-2024-0005", backport_adv, target=base_target)
    assert bp_err.value.reason_code == "INTAKE_FAILED"
    assert bp_err.value.sub_reason == "BACKPORT_CHAIN_UNSUPPORTED"

    # 5c. Monorepo subdirectory
    monorepo_adv = [
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0006",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {
                            "ecosystem": "PyPI",
                            "name": "subpkg",
                            "subdir": "packages/subpkg",
                        },
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/example/monorepo",
                                "events": [{"fixed": commit_main}],
                            }
                        ],
                    }
                ]
            },
        }
    ]
    with pytest.raises(IntakeBlocked) as mono_err:
        normalize_advisories("CVE-2024-0006", monorepo_adv, target=base_target)
    assert mono_err.value.reason_code == "INTAKE_FAILED"
    assert mono_err.value.sub_reason == "MONOREPO_SUBDIR_UNSUPPORTED"

    # 5d. Fix commit not found without commit_override
    no_fix_adv = [
        {
            "provider": "osv",
            "url": "https://api.osv.dev/v1/vulns/CVE-2024-0007",
            "fetched_at": "2026-01-01T00:00:00.000000Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "demo"},
                        "ranges": [{"type": "GIT", "repo": "https://github.com/example/demo", "events": []}],
                    }
                ]
            },
        }
    ]
    with pytest.raises(IntakeBlocked) as nf_err:
        normalize_advisories("CVE-2024-0007", no_fix_adv, target=base_target)
    assert nf_err.value.reason_code == "INTAKE_FAILED"
    assert nf_err.value.sub_reason == "FIX_COMMIT_NOT_FOUND"

    # 6. License detection priority: host_api > repo_license_file > POLICY_DENIED
    lic_api = resolve_license(
        host_api_spdx="Apache-2.0",
        host_api_url="https://api.github.com/repos/example/demo/license",
        repo_url="https://github.com/example/demo",
        license_file_name="LICENSE",
        license_file_bytes=b"MIT License\nPermission is hereby granted, free of charge...",
    )
    assert lic_api["detection_source"] == "host_api"
    assert lic_api["spdx_id"] == "Apache-2.0"

    lic_file = resolve_license(
        host_api_spdx=None,
        host_api_url=None,
        repo_url="https://github.com/example/demo",
        license_file_name="LICENSE",
        license_file_bytes=b"MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy",
    )
    assert lic_file["detection_source"] == "repo_license_file"
    assert lic_file["spdx_id"] == "MIT"

    with pytest.raises(IntakeBlocked) as lic_denied:
        resolve_license(
            host_api_spdx="PROPRIETARY-CLOSED",
            host_api_url="https://api.github.com/repos/example/demo/license",
            repo_url="https://github.com/example/demo",
            license_file_name=None,
            license_file_bytes=None,
        )
    assert lic_denied.value.reason_code == "POLICY_DENIED"


def test_git_materializer_disables_hooks_submodules_and_bounds_size(tmp_path, monkeypatch):
    """T17c coordinate 3: safe_http gaps (chunked/multi-IP/timeouts/POST 307-308/cred strip), packfile bomb cap, offline git lockdown, size & timeout limits."""
    import hashlib
    import struct
    import zlib

    from datacon.tools import git_smart_http, safe_http
    from datacon.tools.safe_http import SafeHttpError, connect_guarded, guarded_request

    # 1. safe_http gap #1: streaming byte-counted Transfer-Encoding: chunked
    class ScriptedSocket:
        def __init__(self, chunks, *, fail_connect=False):
            self._chunks = list(chunks)
            self._fail_connect = fail_connect
            self.connect_calls = []
            self.sent = []
            self.closed = False
            self.sni = None

        def connect(self, addr):
            self.connect_calls.append(addr)
            if self._fail_connect:
                raise OSError("connection refused")

        def wrap_tls(self, sni=None, **options):
            self.sni = sni
            return self

        def getpeername(self):
            return self.connect_calls[-1]

        def sendall(self, data):
            self.sent.append(bytes(data))

        def recv(self, size):
            return self._chunks.pop(0) if self._chunks else b""

        def close(self):
            self.closed = True

    recorded_timeouts = []

    class ParameterizedFactory:
        def __init__(self, sockets):
            self._sockets = list(sockets)
            self.issued = []

        def __call__(self, *, connect_timeout=None, read_timeout=None):
            recorded_timeouts.append((connect_timeout, read_timeout))
            sock = self._sockets.pop(0)
            self.issued.append(sock)
            return sock

    # Chunked OK within cap
    chunked_ok = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    ]
    resp = guarded_request(
        "https://github.com/example/repo/info/refs?service=git-upload-pack",
        allowlist=("github.com",),
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=ParameterizedFactory([ScriptedSocket(chunked_ok)]),
        max_bytes=64,
        connect_timeout=4.5,
        read_timeout=11.5,
    )
    assert resp.body == b"hello world"
    # safe_http gap #3: connect_timeout & read_timeout truly forwarded to socket_factory
    assert recorded_timeouts[-1] == (4.5, 11.5)

    # Chunked exceeding max_bytes aborts mid-stream with SIZE_LIMIT_EXCEEDED
    chunked_big = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"10\r\n" + b"A" * 16 + b"\r\n",
        b"10\r\n" + b"B" * 16 + b"\r\n0\r\n\r\n",
    ]
    with pytest.raises(SafeHttpError) as over_cap:
        guarded_request(
            "https://github.com/example/repo/git-upload-pack",
            allowlist=("github.com",),
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([ScriptedSocket(chunked_big)]),
            max_bytes=20,
        )
    assert over_cap.value.reason == "SIZE_LIMIT_EXCEEDED"

    # 2. safe_http gap #2: multi-IP fallback only across ALL-validated IPs
    sock_fail = ScriptedSocket([], fail_connect=True)
    sock_ok = ScriptedSocket([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])
    factory_multi = ParameterizedFactory([sock_fail, sock_ok])
    conn = connect_guarded(
        "https://github.com/example/repo",
        resolver=lambda h: ["93.184.216.34", "198.35.26.96"],
        socket_factory=factory_multi,
    )
    conn.close()
    assert sock_fail.connect_calls == [("93.184.216.34", 443)]
    assert sock_fail.closed is True
    assert sock_ok.connect_calls == [("198.35.26.96", 443)]

    # Poisoned second IP still fails closed before ANY socket opens
    factory_poison = ParameterizedFactory([ScriptedSocket([])])
    with pytest.raises(SafeHttpError) as poison_err:
        connect_guarded(
            "https://github.com/example/repo",
            resolver=lambda h: ["93.184.216.34", "127.0.0.1"],
            socket_factory=factory_poison,
        )
    assert poison_err.value.reason == "ADDRESS_DENIED"
    assert factory_poison.issued == []

    # 3. safe_http gap #4: POST rejects 301/302/303, allows 307/308, strips credential headers across hops (even same-host)
    for bad_status in (301, 302, 303):
        redir = ScriptedSocket(
            [
                f"HTTP/1.1 {bad_status} Redirect\r\nLocation: https://github.com/new/repo/git-upload-pack\r\nContent-Length: 0\r\n\r\n".encode(
                    "ascii"
                )
            ]
        )
        with pytest.raises(SafeHttpError) as post_err:
            guarded_request(
                "https://github.com/old/repo/git-upload-pack",
                method="POST",
                body=b"0000",
                allowlist=("github.com",),
                resolver=lambda h: ["93.184.216.34"],
                socket_factory=ParameterizedFactory([redir]),
            )
        assert post_err.value.reason == "POST_REDIRECT_REJECTED"

    hop1 = ScriptedSocket(
        [
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://github.com/new/repo/git-upload-pack\r\nContent-Length: 0\r\n\r\n"
        ]
    )
    hop2 = ScriptedSocket([b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n0000"])
    post_factory = ParameterizedFactory([hop1, hop2])
    post_resp = guarded_request(
        "https://github.com/old/repo/git-upload-pack",
        method="POST",
        headers={
            "Authorization": "Bearer super-secret-token",
            "Cookie": "session=abc",
            "Proxy-Authorization": "Basic xyz",
            "Git-Protocol": "version=2",
        },
        body=b"0000",
        allowlist=("github.com",),
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=post_factory,
    )
    assert post_resp.status == 200
    hop2_wire = b"".join(hop2.sent).lower()
    assert b"authorization:" not in hop2_wire
    assert b"cookie:" not in hop2_wire
    assert b"proxy-authorization:" not in hop2_wire
    assert b"git-protocol: version=2" in hop2_wire

    # 4. Offline git lockdown env + CLI config flags
    dirty_env = {
        "PATH": "/usr/bin:/bin",
        "GIT_SSH_COMMAND": "evil",
        "GIT_CONFIG_PARAMETERS": "'core.hooksPath=/tmp/evil'",
        "GIT_EXTERNAL_DIFF": "/tmp/evil",
        "HTTP_PROXY": "http://127.0.0.1:8080",
        "https_proxy": "http://127.0.0.1:8080",
        "ALL_PROXY": "socks5://127.0.0.1:1080",
    }
    clean_env = git_smart_http.build_offline_git_env(dirty_env)
    for forbidden in ("GIT_SSH_COMMAND", "GIT_CONFIG_PARAMETERS", "GIT_EXTERNAL_DIFF", "HTTP_PROXY", "https_proxy", "ALL_PROXY"):
        assert forbidden not in clean_env
    assert clean_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert clean_env["GIT_CONFIG_GLOBAL"] == "/dev/null"

    cmd = git_smart_http.build_offline_git_command(["fsck", "--strict"], repo_dir=tmp_path)
    joined = " ".join(cmd)
    assert "protocol.allow=never" in joined
    assert "core.hooksPath=/dev/null" in joined
    assert "core.fsmonitor=false" in joined
    assert "core.symlinks=false" in joined
    assert "submodule.recurse=false" in joined
    assert "transfer.fsckObjects=true" in joined
    assert "fetch.fsckObjects=true" in joined

    # 5. Host-side packfile decompression hard cap (anti zip/delta bomb)
    # Build a valid small packfile containing 1 blob of 2048 zero bytes compressed to ~20 bytes
    blob_payload = b"\x00" * 2048
    # Encode git pack object header: type=3 (blob), size=2048
    size_val = len(blob_payload)
    first_byte = 0x80 | (3 << 4) | (size_val & 0x0F)
    size_val >>= 4
    hdr_bytes = bytearray([first_byte])
    while size_val >= 0x80:
        hdr_bytes.append(0x80 | (size_val & 0x7F))
        size_val >>= 7
    hdr_bytes.append(size_val)
    raw_pack_body = b"PACK" + struct.pack(">II", 2, 1) + bytes(hdr_bytes) + zlib.compress(blob_payload)
    pack_with_sha = raw_pack_body + hashlib.sha1(raw_pack_body).digest()

    with pytest.raises(git_smart_http.GitMaterializeError) as bomb_err:
        git_smart_http.inspect_packfile_bounded(pack_with_sha, max_unpacked_bytes=1024)
    assert bomb_err.value.reason_code == "INTAKE_FAILED"
    assert bomb_err.value.sub_reason == "REPO_SIZE_EXCEEDED"

    # 6. Fetch timeout (>120s) blocks with INTAKE_FAILED / GIT_FETCH_TIMEOUT
    class JumpingClock:
        def __init__(self):
            self.t = 0.0

        def __call__(self):
            val = self.t
            self.t += 125.0
            return val

    client = git_smart_http.GitSmartHttpClient(
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=ParameterizedFactory([ScriptedSocket([b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n0000"])]),
        total_timeout=120.0,
        clock=JumpingClock(),
    )
    with pytest.raises(git_smart_http.GitMaterializeError) as timeout_err:
        client.materialize_commit_pair(
            "https://github.com/example/repo",
            fixed_commit=COMMIT_FIXED,
            destination_bundle=tmp_path / "out.bundle",
        )
    assert timeout_err.value.reason_code == "INTAKE_FAILED"
    assert timeout_err.value.sub_reason == "GIT_FETCH_TIMEOUT"
    assert not (tmp_path / "out.bundle").exists()
    assert safe_http.DEFAULT_GIT_HOST_ALLOWLIST == ("github.com", "gitlab.com")

    # 7. Additional security hardening assertions (CL+TE smuggling, malformed chunk, EOF truncation,
    #    POST 308, IPv4-mapped IPv6, non-positive timeout, REF_DELTA bomb, MAX_PACK_OBJECTS,
    #    symlink ancestor rejection, merge-commit first-parent, resilient multi-provider & host_api license)
    import gzip

    # 7a. CL + Transfer-Encoding smuggling rejected
    smuggled = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ]
    with pytest.raises(SafeHttpError) as smuggle_err:
        guarded_request(
            "https://github.com/example/repo",
            allowlist=("github.com",),
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([ScriptedSocket(smuggled)]),
        )
    assert smuggle_err.value.reason == "RESPONSE_UNFRAMED"

    # 7b. Malformed chunk-size (leading whitespace) and early EOF truncation in chunked mode
    bad_chunk_line = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n"
    ]
    with pytest.raises(SafeHttpError) as bad_hex:
        guarded_request(
            "https://github.com/example/repo",
            allowlist=("github.com",),
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([ScriptedSocket(bad_chunk_line)]),
        )
    assert bad_hex.value.reason == "RESPONSE_UNFRAMED"

    trunc_chunked = [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"
    ]
    with pytest.raises(SafeHttpError) as trunc_err:
        guarded_request(
            "https://github.com/example/repo",
            allowlist=("github.com",),
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([ScriptedSocket(trunc_chunked)]),
        )
    assert trunc_err.value.reason == "CONTENT_TRUNCATED"

    # 7c. Chunked + gzip bomb capped at max_bytes
    gz_bomb = gzip.compress(b"\x00" * 65536)
    chunked_gz = [
        f"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n{len(gz_bomb):x}\r\n".encode(
            "ascii"
        )
        + gz_bomb
        + b"\r\n0\r\n\r\n"
    ]
    with pytest.raises(SafeHttpError) as gz_err:
        guarded_request(
            "https://github.com/example/repo",
            allowlist=("github.com",),
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([ScriptedSocket(chunked_gz)]),
            max_bytes=1024,
        )
    assert gz_err.value.reason == "SIZE_LIMIT_EXCEEDED"

    # 7d. POST 308 allowed & preserves method while stripping credentials
    hop308_1 = ScriptedSocket(
        [
            b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://github.com/new/repo/git-upload-pack\r\nContent-Length: 0\r\n\r\n"
        ]
    )
    hop308_2 = ScriptedSocket([b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n0000"])
    resp308 = guarded_request(
        "https://github.com/old/repo/git-upload-pack",
        method="POST",
        headers={"Authorization": "Bearer secret"},
        body=b"0000",
        allowlist=("github.com",),
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=ParameterizedFactory([hop308_1, hop308_2]),
    )
    assert resp308.status == 200
    assert b"POST /new/repo/git-upload-pack" in hop308_2.sent[0]
    assert b"authorization:" not in b"".join(hop308_2.sent).lower()

    # 7e. IPv4-mapped IPv6 loopback rejected and non-positive timeout rejected
    with pytest.raises(SafeHttpError) as v6_err:
        connect_guarded(
            "https://github.com/example/repo",
            resolver=lambda h: ["::ffff:127.0.0.1"],
            socket_factory=ParameterizedFactory([]),
        )
    assert v6_err.value.reason == "ADDRESS_DENIED"
    with pytest.raises(SafeHttpError):
        connect_guarded(
            "https://github.com/example/repo",
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=ParameterizedFactory([]),
            connect_timeout=0.0,
        )

    # 7f. REF_DELTA bomb (tiny compressed delta claiming huge result_size) & MAX_PACK_OBJECTS cap
    # Delta header varints: base_size=1, result_size=2048 -> varints [0x01, 0x80, 0x10]
    delta_payload = bytes([0x01, 0x80, 0x10, 0x00])
    d_hdr = bytes([(7 << 4) | len(delta_payload)])
    ref_pack_body = (
        b"PACK"
        + struct.pack(">II", 2, 1)
        + d_hdr
        + (b"\x11" * 20)
        + zlib.compress(delta_payload)
    )
    ref_pack = ref_pack_body + hashlib.sha1(ref_pack_body).digest()
    with pytest.raises(git_smart_http.GitMaterializeError) as delta_bomb_err:
        git_smart_http.inspect_packfile_bounded(ref_pack, max_unpacked_bytes=512)
    assert delta_bomb_err.value.sub_reason == "REPO_SIZE_EXCEEDED"

    # MAX_PACK_OBJECTS cap
    with pytest.raises(git_smart_http.GitMaterializeError) as obj_cap_err:
        git_smart_http.inspect_packfile_bounded(pack_with_sha, max_objects=0)
    assert obj_cap_err.value.sub_reason == "REPO_SIZE_EXCEEDED"

    # 7g. Symlink ancestor in bundle_root is rejected by _write_bundle_symlink_safe
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    root_dir = tmp_path / "run_root"
    (root_dir / "families").mkdir(parents=True)
    (root_dir / "families" / "evil").symlink_to(outside_dir)
    with pytest.raises(git_smart_http.GitMaterializeError):
        git_smart_http._write_bundle_symlink_safe(
            root_dir / "families" / "evil" / "intake" / "source-repo.bundle",
            b"bundle-bytes",
            bundle_root=root_dir,
        )
    assert not (outside_dir / "intake").exists()

    # 7h. Versioned OSV ecosystem ("Debian:12"), GitLab subgroup URLs, commit_override bypassing multi-commit check,
    #     and resilient fetch_advisory_sources when one provider returns empty list
    import json
    from datacon.tools import intake as intake_mod

    assert intake_mod.normalize_ecosystem_name("Debian:12") == "c_cpp"
    assert intake_mod.normalize_ecosystem_name("Alpine:v3.19") == "c_cpp"

    override_target = {
        "mode": "cve_auto",
        "kind": "source",
        "ecosystem_hint": None,
        "repo_override": None,
        "advisory_sources": ["nvd"],
        "commit_override": {
            "vulnerable_commit": COMMIT_VULN,
            "fixed_commit": COMMIT_FIXED,
        },
        "goal": "reproduce",
    }
    nvd_multi_with_gitlab_subgroup = [
        {
            "provider": "nvd",
            "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-88888",
            "fetched_at": "2026-01-01T00:00:00Z",
            "snapshot_digest": DIGEST_A,
            "redirect_chain_digest": DIGEST_B,
            "payload": {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-88888",
                            "ecosystem": "Debian:12",
                            "references": [
                                {"url": f"https://gitlab.com/org/sub/repo/-/commit/{COMMIT_VULN.upper()}"},
                                {"url": f"https://gitlab.com/org/sub/repo/-/commit/{COMMIT_FIXED.upper()}"},
                            ],
                        }
                    }
                ]
            },
        }
    ]
    norm_ov = intake_mod.normalize_advisories(
        "CVE-2024-88888",
        nvd_multi_with_gitlab_subgroup,
        target=override_target,
    )
    assert norm_ov.repo_url == "https://gitlab.com/org/sub/repo"
    assert norm_ov.vulnerable_commit == COMMIT_VULN
    assert norm_ov.fixed_commit == COMMIT_FIXED

    # Resilient fetch: GHSA returns [] while OSV returns valid payload -> succeeds
    osv_ok_bytes = json.dumps(
        {
            "affected": [
                {
                    "package": {"ecosystem": "Debian:12", "name": "demo"},
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://github.com/example/demo",
                            "events": [{"fixed": COMMIT_FIXED}],
                        }
                    ],
                }
            ]
        }
    ).encode("utf-8")
    empty_ghsa = b"[]"
    resilient_factory = ParameterizedFactory(
        [
            ScriptedSocket(
                [
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(empty_ghsa)}\r\n\r\n".encode("ascii")
                    + empty_ghsa
                ]
            ),
            ScriptedSocket(
                [
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(osv_ok_bytes)}\r\n\r\n".encode("ascii")
                    + osv_ok_bytes
                ]
            ),
        ]
    )
    fetched_advs = intake_mod.fetch_advisory_sources(
        "CVE-2024-88888",
        ["ghsa", "osv"],
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=resilient_factory,
    )
    assert len(fetched_advs) == 1
    assert fetched_advs[0]["provider"] == "osv"

    # Built-in GitHub host_api license fetcher
    gh_lic_body = json.dumps({"license": {"spdx_id": "MIT"}}).encode("utf-8")
    gh_lic_factory = ParameterizedFactory(
        [
            ScriptedSocket(
                [
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(gh_lic_body)}\r\n\r\n".encode("ascii")
                    + gh_lic_body
                ]
            )
        ]
    )
    spdx_id, lic_api_url = intake_mod.fetch_host_api_license(
        "https://github.com/example/demo",
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=gh_lic_factory,
    )
    assert spdx_id == "MIT"
    assert lic_api_url == "https://api.github.com/repos/example/demo/license"

    # 7i. Offline tree validation rejects symlinks (120000) and submodules (160000)
    import subprocess

    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    git_env = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    subprocess.run(["git", "-C", str(sym_repo), "init", "-b", "main"], env=git_env, check=True, capture_output=True)
    (sym_repo / "escape").symlink_to("/etc/passwd")
    subprocess.run(["git", "-C", str(sym_repo), "add", "escape"], env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(sym_repo), "commit", "-m", "add symlink"], env=git_env, check=True, capture_output=True)
    sym_oid = subprocess.check_output(["git", "-C", str(sym_repo), "rev-parse", "HEAD"], env=git_env, text=True).strip()
    val_client = git_smart_http.GitSmartHttpClient(
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=ParameterizedFactory([]),
    )
    with pytest.raises(git_smart_http.GitMaterializeError, match="symlink"):
        val_client._validate_commit_tree(sym_repo, sym_oid, deadline=val_client._clock() + 30.0)

    # 7j. P2 edge-case hardening assertions:
    # (1) Unsupported ecosystem takes precedence over monorepo_subdir / backport_chain
    with pytest.raises(intake_mod.IntakeBlocked) as eco_shape_exc:
        intake_mod.normalize_advisories(
            "CVE-2026-9999",
            [
                {
                    "provider": "osv",
                    "url": "https://api.osv.dev/v1/vulns/CVE-2026-9999",
                    "fetched_at": "2026-01-01T00:00:00Z",
                    "snapshot_digest": "sha256:" + "a" * 64,
                    "redirect_chain_digest": "sha256:" + "b" * 64,
                    "payload": {
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": "Maven",
                                    "subdir": "modules/core",
                                }
                            }
                        ]
                    },
                }
            ],
            target={"advisory_sources": ["osv"]},
        )
    assert eco_shape_exc.value.reason_code == "UNSUPPORTED_ECOSYSTEM"
    assert eco_shape_exc.value.detected_ecosystem == "java"

    # (2) DATACON_GIT_HOST_ALLOWLIST honored by library defaults & malformed raises StateError in record_intake
    from datacon import state as state_mod

    monkeypatch.setenv("DATACON_GIT_HOST_ALLOWLIST", "git.corp.example")
    env_client = git_smart_http.GitSmartHttpClient(
        resolver=lambda h: ["93.184.216.34"],
        socket_factory=ParameterizedFactory([]),
    )
    assert "git.corp.example" in env_client._git_host_allowlist
    monkeypatch.setenv("DATACON_GIT_HOST_ALLOWLIST", "*.wildcard.example")
    with pytest.raises(state_mod.StateError, match="invalid IntakeManifest"):
        state_mod.record_intake(
            "postgresql://unused",
            family_id="00000000-0000-0000-0000-000000000001",
            manifest={},
            bundle_digest="sha256:" + "0" * 64,
        )
    monkeypatch.delenv("DATACON_GIT_HOST_ALLOWLIST", raising=False)

    # (3) connect_guarded closes tls_socket (not raw_socket) when tls_socket.settimeout fails
    tls_closed = False

    class _FailingTimeoutTlsSocket(ScriptedSocket):
        def settimeout(self, timeout: float | None) -> None:
            raise OSError("tls settimeout failed")

        def close(self) -> None:
            nonlocal tls_closed
            tls_closed = True
            super().close()

    class _WrapToFailingTlsSocket(ScriptedSocket):
        def wrap_tls(self, *, sni: str) -> safe_http.GuardedSocket:
            return _FailingTimeoutTlsSocket([])

    with pytest.raises(safe_http.SafeHttpError):
        safe_http.connect_guarded(
            "https://github.com/org/repo",
            resolver=lambda h: ["93.184.216.34"],
            socket_factory=lambda: _WrapToFailingTlsSocket([]),
        )
    assert tls_closed is True




