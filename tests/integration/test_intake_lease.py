"""T17c coordinate 4 (postgres): prepare-phase attempts checkpoint & generation heartbeat."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from uuid import UUID

import pytest

from datacon import contracts, evidence, jsonutil, state, store, workflow
from datacon.tools import intake as intake_tool

pytestmark = pytest.mark.postgres

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
COMMIT_VULN = "1" * 40
COMMIT_FIXED = "2" * 40


def _v3_cve_auto_request() -> dict:
    return contracts.parse_request(
        """
        {
          "schema_version": 3,
          "cve_id": "CVE-2024-90001",
          "target": {
            "mode": "cve_auto",
            "kind": "source",
            "goal": "verify prepare checkpoint and lease heartbeat"
          },
          "limits": {
            "prepare_seconds": 60,
            "execute_seconds": 300,
            "replay_seconds": 10,
            "cpu": 2,
            "memory_mib": 2048,
            "pids": 128,
            "scratch_mib": 1024,
            "max_build_diagnose_rounds": 2
          },
          "exploration": {
            "mode": "targeted_repro",
            "max_rounds": 1
          }
        }
        """
    )


def _valid_manifest() -> dict:
    return {
        "schema_version": 3,
        "cve_id": "CVE-2024-90001",
        "ecosystem": "c_cpp",
        "cwe_ids": ["CWE-122"],
        "artifact_source": {
            "kind": "git_commit_pair",
            "repo_url": "https://github.com/example/demo",
            "bundle_digest": DIGEST_A,
            "vulnerable_commit": COMMIT_VULN,
            "fixed_commit": COMMIT_FIXED,
            "patch_digest": DIGEST_B,
        },
        "advisory_sources": [
            {
                "provider": "osv",
                "url": "https://api.osv.dev/v1/vulns/CVE-2024-90001",
                "fetched_at": "2026-01-01T00:00:00Z",
                "snapshot_digest": DIGEST_A,
                "redirect_chain_digest": DIGEST_B,
            }
        ],
        "license_record": {
            "spdx_id": "MIT",
            "permitted_uses": ["reproduction"],
            "source_url": "https://github.com/example/demo/blob/main/LICENSE",
            "detection_source": "repo_license_file",
        },
        "materialized_at": "2026-01-01T00:00:00.000000Z",
        "intake_rules_version": "intake-v1",
    }


def test_prepare_phase_attempts_checkpoint_and_generation_heartbeat(isolated_database):
    dsn = isolated_database.dsn
    conn = isolated_database.connection

    submitted = store.submit(dsn, _v3_cve_auto_request())
    family_id = UUID(submitted["job_id"])

    claimed = state.claim_next(
        dsn,
        "worker-lease-1",
        lease_seconds=10,
        job_contract_versions=state.FAMILY_JOB_CONTRACT_VERSIONS,
        v2_worker_scope=True,
    )
    assert claimed is not None
    child_id = claimed["job_id"]
    gen1 = claimed["generation"]
    assert claimed["state"] == "PREPARING"

    # 1. Prepare-phase step checkpoints stored in attempts(stage='prepare')
    assert (
        state.completed_prepare_checkpoint(
            dsn, child_id, step_key="prepare:intake_advisory"
        )
        is None
    )
    stored = state.record_prepare_checkpoint(
        dsn,
        child_id,
        step_key="prepare:intake_advisory",
        attempt_no=1,
        generation=gen1,
        input_digest=DIGEST_A,
        status="completed",
        result={"ecosystem": "c_cpp", "repo_url": "https://github.com/example/demo"},
    )
    assert stored is True
    checkpoint = state.completed_prepare_checkpoint(
        dsn, child_id, step_key="prepare:intake_advisory"
    )
    assert checkpoint == {
        "ecosystem": "c_cpp",
        "repo_url": "https://github.com/example/demo",
    }

    # 2. Lease renewal caps at LEAST(now + lease_seconds, prepare_deadline_at)
    # Set prepare_deadline_at = now + 20s and lease_expires_at = now + 5s
    conn.execute(
        "UPDATE jobs "
        "SET lease_expires_at = clock_timestamp() + interval '5 seconds', "
        "    prepare_deadline_at = clock_timestamp() + interval '20 seconds' "
        "WHERE job_id = %s",
        (child_id,),
    )
    before = state.load_job(dsn, child_id)
    assert before is not None
    renewed_at = state.renew_prepare_lease(
        dsn, child_id, generation=gen1, lease_seconds=120
    )
    assert renewed_at is not None
    # Must be clamped to prepare_deadline_at, NOT now + 120s
    assert renewed_at <= before["prepare_deadline_at"] + timedelta(milliseconds=5)

    # 3. Stale generation returns None (0 rows) and does not alter lease
    assert (
        state.renew_prepare_lease(
            dsn, child_id, generation=gen1 + 99, lease_seconds=30
        )
        is None
    )

    # 4. prepare_deadline_at IS NULL must NOT renew (prevents LEAST(ts, NULL) infinite renewal)
    conn.execute(
        "UPDATE jobs SET prepare_deadline_at = NULL WHERE job_id = %s",
        (child_id,),
    )
    assert (
        state.renew_prepare_lease(dsn, child_id, generation=gen1, lease_seconds=30)
        is None
    )

    # 5. prepare_deadline_at <= now < lease_expires_at must return None (prevents self-revocation!)
    conn.execute(
        "UPDATE jobs "
        "SET lease_expires_at = clock_timestamp() + interval '60 seconds', "
        "    prepare_deadline_at = clock_timestamp() - interval '2 seconds' "
        "WHERE job_id = %s",
        (child_id,),
    )
    lease_before_expired_deadline = state.load_job(dsn, child_id)["lease_expires_at"]
    assert (
        state.renew_prepare_lease(dsn, child_id, generation=gen1, lease_seconds=30)
        is None
    )
    # Verify lease_expires_at was NOT overwritten backwards (no self-revocation)
    assert (
        state.load_job(dsn, child_id)["lease_expires_at"]
        == lease_before_expired_deadline
    )

    # 6. PrepareLeaseHeartbeat background thread renews live lease and stops cleanly when fencing fails
    conn.execute(
        "UPDATE jobs "
        "SET lease_expires_at = clock_timestamp() + interval '15 seconds', "
        "    prepare_deadline_at = clock_timestamp() + interval '90 seconds' "
        "WHERE job_id = %s",
        (child_id,),
    )
    with state.PrepareLeaseHeartbeat(
        dsn, child_id, generation=gen1, lease_seconds=30, interval_seconds=0.05
    ) as hb:
        deadline_wait = time.monotonic() + 2.0
        while hb.renewals < 1 and time.monotonic() < deadline_wait:
            time.sleep(0.02)
        assert hb.renewals >= 1
        assert hb.is_lost is False
        # Simulate another worker taking over (generation bump)
        conn.execute(
            "UPDATE jobs SET generation = generation + 1 WHERE job_id = %s",
            (child_id,),
        )
        assert hb.lost_event.wait(timeout=2.0) is True
        assert hb.is_lost is True

    # 7. Crash recovery under new generation: earlier completed prepare checkpoint is still reusable
    gen2 = state.load_job(dsn, child_id)["generation"]
    assert gen2 == gen1 + 1
    assert (
        state.completed_prepare_checkpoint(
            dsn, child_id, step_key="prepare:intake_advisory"
        )
        == {"ecosystem": "c_cpp", "repo_url": "https://github.com/example/demo"}
    )

    # 8. intake_records idempotent write & backfill on jobs.ecosystem / jobs.intake_digest
    manifest = _valid_manifest()
    rec1 = state.record_intake(
        dsn,
        family_id,
        manifest=manifest,
        bundle_digest=DIGEST_A,
        job_id=child_id,
        generation=gen2,
    )
    rec2 = state.record_intake(
        dsn,
        family_id,
        manifest=manifest,
        bundle_digest=DIGEST_A,
        job_id=child_id,
        generation=gen2,
    )
    assert rec1["intake_digest"] == rec2["intake_digest"] == jsonutil.digest_json(manifest)
    family_row = state.load_job(dsn, family_id)
    child_row = state.load_job(dsn, child_id)
    assert family_row["ecosystem"] == "c_cpp"
    assert family_row["intake_digest"] == rec1["intake_digest"]
    assert child_row["ecosystem"] == "c_cpp"
    assert child_row["intake_digest"] == rec1["intake_digest"]

    # Conflicting intake for same family fails closed with IntakeConflict
    conflicting = _valid_manifest()
    conflicting["cwe_ids"] = ["CWE-787"]
    with pytest.raises(state.IntakeConflict):
        state.record_intake(
            dsn,
            family_id,
            manifest=conflicting,
            bundle_digest=DIGEST_A,
            job_id=child_id,
            generation=gen2,
        )
    # Passing family_id as job_id must be rejected by child kind/parent guard
    with pytest.raises(state.StateError):
        state.record_intake(
            dsn,
            family_id,
            manifest=manifest,
            bundle_digest=DIGEST_A,
            job_id=family_id,
            generation=gen2,
        )
    assert isinstance(rec1["created_at"], datetime)
    assert rec1["created_at"].tzinfo is not None or rec1["created_at"].tzinfo == timezone.utc


def test_workflow_cve_auto_blocks_unsupported_ecosystem_without_intake_record(
    isolated_database, tmp_path, monkeypatch
):
    """End-to-end workflow prepare block: UNSUPPORTED_ECOSYSTEM writes no intake_records and archives detected_ecosystem."""
    dsn = isolated_database.dsn
    run_root = tmp_path / "runs"
    evidence_root = tmp_path / "evidence"
    monkeypatch.setenv("DATACON_RUN_ROOT", str(run_root))
    monkeypatch.setenv("DATACON_EVIDENCE_ROOT", str(evidence_root))

    def _fake_run_cve_auto_intake(*args, **kwargs):
        raise intake_tool.IntakeBlocked(
            "UNSUPPORTED_ECOSYSTEM",
            None,
            "ecosystem 'java' is not supported in v0.3",
            detected_ecosystem="java",
        )

    monkeypatch.setattr(workflow, "run_cve_auto_intake", _fake_run_cve_auto_intake)

    submitted = store.submit(dsn, _v3_cve_auto_request())
    family_id = UUID(submitted["job_id"])
    claimed = state.claim_next(
        dsn,
        "worker-eco-1",
        lease_seconds=30,
        job_contract_versions=state.FAMILY_JOB_CONTRACT_VERSIONS,
        v2_worker_scope=True,
    )
    assert claimed is not None
    child_id = claimed["job_id"]

    result = workflow._prepare_v2_first_plan(
        dsn,
        claimed,
        case_root=None,
        run_root=str(run_root),
        lease_seconds=30,
    )
    assert result["state"] == "BLOCKED"

    # Must NOT write intake_records
    assert state.get_intake_record(dsn, family_id) is None

    # audit_events.detail.detected_ecosystem must record "java"
    audit_detail = state.latest_blocked_audit_detail(dsn, child_id)
    assert audit_detail is not None
    assert audit_detail.get("detected_ecosystem") == "java"

    # Child and converged family blocked bundles must both pass verify_bundle v3
    # with report.detected_ecosystem == "java" and no intake/manifest.json
    child_row = state.load_job(dsn, child_id)
    assert child_row is not None
    assert child_row["evidence_status"] == "archived"
    verified_child = evidence.verify_bundle(child_row["evidence_path"])
    assert verified_child.manifest["ecosystem"] is None
    assert verified_child.manifest["intake_digest"] is None
    assert "intake/manifest.json" not in verified_child.file_data
    child_report = jsonutil.loads_strict(verified_child.file_data["report.json"])
    assert child_report["detected_ecosystem"] == "java"
    assert child_report["intake"] is None

    family_row = state.load_job(dsn, family_id)
    assert family_row is not None
    assert family_row["state"] == "BLOCKED"
    assert family_row["reason_code"] == "UNSUPPORTED_ECOSYSTEM"
    assert family_row["evidence_status"] == "archived"
    verified_family = evidence.verify_bundle(family_row["evidence_path"])
    family_report = jsonutil.loads_strict(verified_family.file_data["report.json"])
    assert family_report["detected_ecosystem"] == "java"
    assert family_report["intake"] is None
    assert "intake/manifest.json" not in verified_family.file_data

    # Verify custom DATACON_GIT_HOST_ALLOWLIST works consistently across record_intake -> archive_blocked -> verify_bundle v3
    monkeypatch.setenv("DATACON_GIT_HOST_ALLOWLIST", "github.com,gitlab.com,git.internal.example")
    custom_req = _v3_cve_auto_request()
    sub2 = store.submit(dsn, custom_req)
    fam2 = UUID(sub2["job_id"])
    cl2 = state.claim_next(
        dsn,
        "worker-eco-2",
        lease_seconds=30,
        job_contract_versions=state.FAMILY_JOB_CONTRACT_VERSIONS,
        v2_worker_scope=True,
    )
    assert cl2 is not None
    child2 = cl2["job_id"]
    gen2 = cl2["generation"]
    custom_manifest = _valid_manifest()
    custom_manifest["artifact_source"]["repo_url"] = "https://git.internal.example/org/demo"
    state.record_intake(
        dsn,
        fam2,
        manifest=custom_manifest,
        bundle_digest=DIGEST_A,
        job_id=child2,
        generation=gen2,
        git_host_allowlist=frozenset({"github.com", "gitlab.com", "git.internal.example"}),
    )

    def _fake_already_materialized(*args, **kwargs):
        return state.get_intake_record(dsn, fam2)

    monkeypatch.setattr(workflow, "run_cve_auto_intake", _fake_already_materialized)
    res2 = workflow._prepare_v2_first_plan(
        dsn, cl2, case_root=None, run_root=str(run_root), lease_seconds=30
    )
    assert res2["state"] == "BLOCKED"
    c2_row = state.load_job(dsn, child2)
    assert c2_row is not None
    assert c2_row["state"] == "BLOCKED"
    assert c2_row["evidence_status"] == "archived"
    v_custom = evidence.verify_bundle(c2_row["evidence_path"])
    assert "intake/manifest.json" in v_custom.file_data


