"""T17-pre rollback guard against unsupported future contract rows (TC-10, TC-17).

Originally landed in ``v0.2.1`` to guard against ``job_contract_version = 3``
rows; on ``v0.3+`` (after T17a enables contract version 3), the same guard
protects against unsupported future versions (``NOT IN (1, 2, 3)``, simulated
here as version 4). Verifies that every write/transition/claim/execution/submit
entry point explicitly rejects unsupported contract versions without modifying
row state, ``status()`` returns a read-only ``unsupported_contract_version``
view on both family and child branches, and ``_ACTIVE_SLOT_SQL`` counts all
non-terminal / unsynced-BLOCKED future-version rows as active drain slots.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from psycopg.types.json import Jsonb

from datacon import cli, contracts, execution, jsonutil, state, store
from datacon.agents.analysis import analyze_case

pytestmark = pytest.mark.postgres

_DUMMY_DIGEST = "sha256:" + "a" * 64
_DUMMY_DIGEST_2 = "sha256:" + "b" * 64
_DUMMY_DIGEST_3 = "sha256:" + "c" * 64


_UNSUPPORTED_VERSION = 4


def _v3_request(*, mode: str = "targeted_repro") -> dict:
    return {
        "schema_version": _UNSUPPORTED_VERSION,
        "cve_id": "CVE-2099-0003",
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "goal": "synthetic unsupported-version rollback guard test",
        },
        "limits": dict(contracts.DEFAULT_LIMITS),
        "exploration": {
            "mode": mode,
            "allowed_mutation_families": ["boundary_value"],
            "max_rounds": 2,
            "max_total_seconds": 600,
            "max_fuzz_seconds": 0,
        },
    }


def _valid_v2_envelope() -> dict:
    return {
        "mode": "fixed",
        "allowed_mutation_families": [],
        "mutation_limits": {"allowed_ops": [], "max_input_bytes": 0},
        "seed_corpus_digest": None,
        "fuzz_image_digest": None,
        "harness_digest": _DUMMY_DIGEST,
        "accepted_signature_set": [
            {
                "error": "heap-buffer-overflow",
                "function": "parse_packet",
                "source": "parser.c",
                "operation": "WRITE",
                "access_size": 4,
            }
        ],
        "max_rounds": 1,
        "max_total_seconds": 600,
        "max_fuzz_seconds": 0,
        "admission_predicate_version": "admission-v1",
    }


def _valid_v2_round_plan(family_id: UUID, round_no: int) -> dict:
    """Build a contract-valid Plan v2 so create_round_child reaches the DB guard."""
    request = contracts.parse_request(
        json.dumps(
            {
                "schema_version": 1,
                "cve_id": "CVE-2099-0001",
                "target": {
                    "kind": "source",
                    "case_id": "fixture-c-parser",
                    "goal": "valid v2 round plan fixture",
                },
                "limits": dict(contracts.DEFAULT_LIMITS),
            }
        )
    )
    analyzed = analyze_case(request)
    plan = dict(analyzed.plan)
    compile_flags = ["-fsanitize=address", "-g", "-fno-omit-frame-pointer"]
    build_spec = {
        "kind": "make",
        "build": ["make"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": list(compile_flags),
    }
    plan.update(
        {
            "schema_version": 2,
            "family_id": str(family_id),
            "parent_job_id": str(family_id),
            "round_no": round_no,
            "envelope_digest": contracts.envelope_digest(_valid_v2_envelope()),
            "parent_approval_digest": _DUMMY_DIGEST,
            "build_ref": None,
            "build_spec": build_spec,
            "compile_flags": list(compile_flags),
            "build_recipe_digest": jsonutil.digest_json(build_spec),
            "experiment_digest": None,
            "build_provenance_rules_version": "build-provenance-v1",
        }
    )
    return plan


def _simulate_014_schema(connection) -> None:
    """Relax 014 constraints inside the isolated test schema to allow version 4."""
    connection.execute(
        """
        ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_job_contract_version_check;
        ALTER TABLE jobs ADD CONSTRAINT jobs_job_contract_version_check
            CHECK (job_contract_version IN (1, 2, 3, 4));

        ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_identity_check;
        ALTER TABLE jobs ADD CONSTRAINT jobs_identity_check
            CHECK (
                (job_contract_version = 1
                 AND family_id IS NULL AND job_kind IS NULL
                 AND parent_job_id IS NULL AND round_no IS NULL)
                OR
                (job_contract_version IN (2, 3, 4) AND (
                    (job_kind = 'family' AND parent_job_id IS NULL
                     AND round_no IS NULL AND family_id = job_id)
                    OR
                    (job_kind = 'campaign' AND parent_job_id IS NOT NULL
                     AND round_no IS NULL AND family_id = parent_job_id
                     AND parent_job_id <> job_id)
                    OR
                    (job_kind = 'round' AND parent_job_id IS NOT NULL
                     AND round_no IS NOT NULL AND round_no >= 1
                     AND family_id = parent_job_id
                     AND parent_job_id <> job_id)
                ))
            );

        CREATE OR REPLACE FUNCTION datacon_jobs_parent_guard()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            parent_kind text;
            parent_version integer;
            parent_state text;
        BEGIN
            IF NEW.parent_job_id IS NULL THEN
                RETURN NEW;
            END IF;
            SELECT job_kind, job_contract_version, state
              INTO parent_kind, parent_version, parent_state
              FROM jobs
             WHERE job_id = NEW.parent_job_id
               FOR KEY SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'jobs_parent_job_id_must_reference_v2_family'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_version NOT IN (2, 3, 4)
               OR NEW.job_contract_version IS DISTINCT FROM parent_version
               OR parent_kind IS DISTINCT FROM 'family' THEN
                RAISE EXCEPTION 'jobs_parent_job_id_must_reference_v2_family'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_state IS DISTINCT FROM 'AGGREGATING' THEN
                RAISE EXCEPTION 'jobs_parent_job_id_must_be_aggregating_family'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END
        $$;

        DROP TRIGGER IF EXISTS jobs_parent_guard ON jobs;
        CREATE TRIGGER jobs_parent_guard
            BEFORE INSERT OR UPDATE OF parent_job_id, job_contract_version ON jobs
            FOR EACH ROW EXECUTE FUNCTION datacon_jobs_parent_guard();

        CREATE OR REPLACE FUNCTION datacon_jobs_parent_demotion_guard()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF OLD.job_contract_version IN (2, 3, 4) AND OLD.job_kind = 'family' THEN
                IF NEW.job_contract_version IS DISTINCT FROM OLD.job_contract_version
                   OR NEW.job_kind IS DISTINCT FROM 'family' THEN
                    IF EXISTS (
                        SELECT 1 FROM jobs WHERE parent_job_id = OLD.job_id
                    ) THEN
                        RAISE EXCEPTION 'jobs_family_parent_demotion_with_live_child'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
            END IF;
            RETURN NEW;
        END
        $$;
        """
    )


def _insert_v3_family(
    connection,
    *,
    state_name: str = "AGGREGATING",
    stage: str = "family",
    reason_code: str | None = None,
    workflow_synced: bool = True,
    evidence_status: str | None = None,
    evidence_path: str | None = None,
    evidence_digest: str | None = None,
) -> UUID:
    family_id = uuid4()
    connection.execute(
        "INSERT INTO jobs "
        "(job_id, request, state, stage, reason_code, workflow_synced, "
        "job_contract_version, family_id, job_kind, parent_job_id, round_no, "
        "evidence_status, evidence_path, evidence_digest) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'family', NULL, NULL, %s, %s, %s)",
        (
            family_id,
            Jsonb(_v3_request()),
            state_name,
            stage,
            reason_code,
            workflow_synced,
            _UNSUPPORTED_VERSION,
            family_id,
            evidence_status,
            evidence_path,
            evidence_digest,
        ),
    )
    return family_id


def _insert_v3_child(
    connection,
    family_id: UUID,
    *,
    job_kind: str = "round",
    round_no: int | None = 1,
    state_name: str = "QUEUED",
    stage: str = "prepare",
    reason_code: str | None = None,
    workflow_synced: bool = False,
    generation: int = 1,
    active_lease: bool = False,
    expired_review: bool = False,
    evidence_status: str | None = None,
    evidence_path: str | None = None,
    evidence_digest: str | None = None,
    verdict: str | None = None,
    verdict_reason: str | None = None,
) -> UUID:
    job_id = uuid4()
    connection.execute(
        "INSERT INTO jobs "
        "(job_id, request, state, stage, reason_code, workflow_synced, "
        "generation, lease_owner, lease_expires_at, prepare_deadline_at, "
        "review_deadline_at, execute_deadline_at, "
        "job_contract_version, family_id, job_kind, parent_job_id, round_no, "
        "evidence_status, evidence_path, evidence_digest, verdict, verdict_reason) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, "
        "%s, "
        "CASE WHEN %s THEN clock_timestamp() + interval '10 minutes' ELSE NULL END, "
        "clock_timestamp() + interval '10 minutes', "
        "CASE WHEN %s THEN clock_timestamp() - interval '1 minute' ELSE NULL END, "
        "clock_timestamp() + interval '10 minutes', "
        "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            job_id,
            Jsonb(_v3_request()),
            state_name,
            stage,
            reason_code,
            workflow_synced,
            generation,
            "worker-v4" if active_lease else None,
            active_lease,
            expired_review,
            _UNSUPPORTED_VERSION,
            family_id,
            job_kind,
            family_id,
            round_no,
            evidence_status,
            evidence_path,
            evidence_digest,
            verdict,
            verdict_reason,
        ),
    )
    return job_id


def _row_snapshot(connection, job_id: UUID) -> dict:
    row = connection.execute(
        "SELECT state, stage, reason_code, state_version, generation, "
        "workflow_synced, evidence_status, evidence_path, evidence_digest, "
        "evidence_error, job_contract_version "
        "FROM jobs WHERE job_id = %s",
        (job_id,),
    ).fetchone()
    assert row is not None
    cols = (
        "state",
        "stage",
        "reason_code",
        "state_version",
        "generation",
        "workflow_synced",
        "evidence_status",
        "evidence_path",
        "evidence_digest",
        "evidence_error",
        "job_contract_version",
    )
    return dict(zip(cols, row))


def test_v021_control_plane_rejects_v3_rows_and_counts_active_slots(
    isolated_database, tmp_path, monkeypatch, capsys
):
    """T17-pre: v0.2.1 refuses every v3 mutation, returns read-only status, and drains v3."""
    conn = isolated_database.connection
    dsn = isolated_database.dsn
    _simulate_014_schema(conn)

    # 1. Seed synthetic v3 families and children covering every relevant state.
    agg_family = _insert_v3_family(conn, state_name="AGGREGATING")
    childless_agg_family = _insert_v3_family(conn, state_name="AGGREGATING")
    terminal_agg_family = _insert_v3_family(conn, state_name="AGGREGATING")
    completed_family = _insert_v3_family(
        conn,
        state_name="COMPLETED",
        stage="done",
        workflow_synced=True,
        evidence_status="archived",
        evidence_path=f"/evidence/{uuid4()}/family.json",
        evidence_digest=_DUMMY_DIGEST,
    )
    blocked_synced_family = _insert_v3_family(
        conn,
        state_name="BLOCKED",
        stage="blocked",
        reason_code="UNSUPPORTED_ECOSYSTEM",
        workflow_synced=True,
    )
    blocked_archived_unsynced_family = _insert_v3_family(
        conn,
        state_name="BLOCKED",
        stage="blocked",
        reason_code="UNSUPPORTED_ECOSYSTEM",
        workflow_synced=False,
        evidence_status="archived",
        evidence_path=f"/evidence/{uuid4()}/blocked",
        evidence_digest=_DUMMY_DIGEST_2,
    )

    # Active children under agg_family
    v3_queued = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=1, state_name="QUEUED",
        stage="prepare", workflow_synced=False, generation=0, active_lease=False,
    )
    v3_preparing = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=2, state_name="PREPARING",
        stage="prepare", workflow_synced=False, generation=1, active_lease=True,
    )
    v3_awaiting = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=3, state_name="AWAITING_REVIEW",
        stage="review", workflow_synced=False, generation=1, active_lease=True,
        expired_review=True,
    )
    v3_ready = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=4, state_name="READY",
        stage="ready", workflow_synced=True, generation=1, active_lease=True,
    )
    v3_ready_admission = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=5, state_name="READY",
        stage="admission", workflow_synced=True, generation=0, active_lease=False,
    )
    v3_running = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=6, state_name="RUNNING",
        stage="execute", workflow_synced=True, generation=1, active_lease=True,
    )
    v3_archiving = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=7, state_name="ARCHIVING",
        stage="archive", workflow_synced=True, generation=1, active_lease=True,
    )
    v3_blocked_unsynced = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=8, state_name="BLOCKED",
        stage="blocked", reason_code="UNSUPPORTED_ECOSYSTEM",
        workflow_synced=False, generation=1, active_lease=True,
    )
    v3_blocked_synced = _insert_v3_child(
        conn, agg_family, job_kind="round", round_no=9, state_name="BLOCKED",
        stage="blocked", reason_code="UNSUPPORTED_ECOSYSTEM",
        workflow_synced=True, generation=0, active_lease=False,
    )
    v3_campaign_completed = _insert_v3_child(
        conn, agg_family, job_kind="campaign", round_no=None,
        state_name="COMPLETED", stage="done", workflow_synced=True,
        generation=1, active_lease=False, evidence_status="archived",
        evidence_path=f"/evidence/{uuid4()}/campaign",
        evidence_digest=_DUMMY_DIGEST_3,
    )
    # Terminal-only children under terminal_agg_family (so it has NO active child)
    v3_terminal_failed = _insert_v3_child(
        conn, terminal_agg_family, job_kind="round", round_no=1,
        state_name="FAILED", stage="failed", reason_code="BUILD_FAILED",
        workflow_synced=True, generation=1, active_lease=False,
    )
    v3_terminal_reproduced = _insert_v3_child(
        conn, terminal_agg_family, job_kind="round", round_no=2,
        state_name="REPRODUCED", stage="done", workflow_synced=True,
        generation=1, active_lease=False, evidence_status="archived",
        evidence_path=f"/evidence/{uuid4()}/round-2",
        evidence_digest=_DUMMY_DIGEST,
        verdict="REPRODUCED", verdict_reason="SECURITY_CANARY_TRIGGERED",
    )

    # ------------------------------------------------------------------
    # 2. _locked_job covered entrypoints reject v3 rows and never mutate.
    # ------------------------------------------------------------------
    before_preparing = _row_snapshot(conn, v3_preparing)
    with pytest.raises(state.UnsupportedContractVersion):
        state.freeze_plan(
            dsn,
            v3_preparing,
            generation=1,
            plan={"schema_version": _UNSUPPORTED_VERSION},
            plan_digest=_DUMMY_DIGEST,
            summary={},
        )
    assert _row_snapshot(conn, v3_preparing) == before_preparing

    with pytest.raises(state.UnsupportedContractVersion):
        state.ensure_awaiting_review(dsn, v3_preparing, generation=1)
    assert _row_snapshot(conn, v3_preparing) == before_preparing

    with pytest.raises(state.UnsupportedContractVersion):
        state.block_job(
            dsn,
            v3_preparing,
            generation=1,
            reason_code="POLICY_DENIED",
            message="must not block v3 row",
        )
    assert _row_snapshot(conn, v3_preparing) == before_preparing

    before_ready = _row_snapshot(conn, v3_ready)
    with pytest.raises(state.UnsupportedContractVersion):
        state.begin_execution(dsn, v3_ready, generation=1)
    assert _row_snapshot(conn, v3_ready) == before_ready

    before_running = _row_snapshot(conn, v3_running)
    with pytest.raises(state.UnsupportedContractVersion):
        state.mark_archiving(dsn, v3_running, generation=1)
    assert _row_snapshot(conn, v3_running) == before_running

    with pytest.raises(state.UnsupportedContractVersion):
        state.finish_execution(
            dsn,
            v3_running,
            generation=1,
            state="FAILED",
            reason_code="BUILD_FAILED",
            verdict=None,
            verdict_reason=None,
            evidence_status="failed",
            evidence_error="must not finish v3 row",
        )
    assert _row_snapshot(conn, v3_running) == before_running

    # ------------------------------------------------------------------
    # 3. High-risk: state.record_blocked_evidence & execution.record_blocked
    #    must reject v3 BLOCKED rows (including generation=None and with a
    #    persisted v3 plan row) and NEVER overwrite them to
    #    FAILED/EVIDENCE_WRITE_FAILED or write any blocked bundle files.
    # ------------------------------------------------------------------
    blocked_evidence_dir = tmp_path / "blocked-evidence"
    blocked_run_dir = tmp_path / "runs"
    monkeypatch.setenv("DATACON_EVIDENCE_ROOT", str(blocked_evidence_dir))
    conn.execute(
        "INSERT INTO plans (plan_id, job_id, plan_digest, plan, summary) "
        "VALUES (%s, %s, %s, %s, %s)",
        (
            uuid4(),
            v3_blocked_unsynced,
            _DUMMY_DIGEST,
            Jsonb({"schema_version": _UNSUPPORTED_VERSION, "family_id": str(agg_family)}),
            Jsonb({}),
        ),
    )

    before_blocked_child = _row_snapshot(conn, v3_blocked_unsynced)
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_blocked_evidence(
            dsn,
            v3_blocked_unsynced,
            generation=1,
            evidence_error="simulated archive error",
            reason_code="UNSUPPORTED_ECOSYSTEM",
        )
    assert _row_snapshot(conn, v3_blocked_unsynced) == before_blocked_child

    with pytest.raises(state.UnsupportedContractVersion):
        state.record_blocked_evidence(
            dsn,
            v3_blocked_unsynced,
            generation=None,
            evidence_error="simulated default-generation archive error",
            reason_code="UNSUPPORTED_ECOSYSTEM",
        )
    assert _row_snapshot(conn, v3_blocked_unsynced) == before_blocked_child

    with pytest.raises(state.UnsupportedContractVersion):
        state.record_blocked_evidence(
            dsn,
            v3_blocked_unsynced,
            generation=1,
            evidence_digest=_DUMMY_DIGEST,
            evidence_path=str(tmp_path / "blocked"),
            reason_code="UNSUPPORTED_ECOSYSTEM",
        )
    assert _row_snapshot(conn, v3_blocked_unsynced) == before_blocked_child

    with pytest.raises(state.UnsupportedContractVersion):
        execution.record_blocked(
            dsn,
            v3_blocked_unsynced,
            reason_code="UNSUPPORTED_ECOSYSTEM",
            message="must not overwrite v3 BLOCKED child",
            generation=1,
            run_root=blocked_run_dir,
        )
    with pytest.raises(state.UnsupportedContractVersion):
        execution.record_blocked(
            dsn,
            v3_blocked_unsynced,
            reason_code="UNSUPPORTED_ECOSYSTEM",
            message="must not overwrite v3 BLOCKED child (generation=None)",
            generation=None,
            run_root=blocked_run_dir,
        )
    after_blocked_child = _row_snapshot(conn, v3_blocked_unsynced)
    assert after_blocked_child == before_blocked_child
    assert after_blocked_child["state"] == "BLOCKED"
    assert after_blocked_child["reason_code"] == "UNSUPPORTED_ECOSYSTEM"
    assert not blocked_evidence_dir.exists()
    assert not blocked_run_dir.exists()

    before_blocked_family = _row_snapshot(conn, blocked_synced_family)
    with pytest.raises(state.UnsupportedContractVersion):
        execution.record_blocked(
            dsn,
            blocked_synced_family,
            reason_code="UNSUPPORTED_ECOSYSTEM",
            message="must not overwrite v3 BLOCKED family",
            generation=None,
            run_root=blocked_run_dir,
        )
    assert _row_snapshot(conn, blocked_synced_family) == before_blocked_family
    assert not blocked_evidence_dir.exists()

    # archive_blocked must reject bool job_contract_version (True == 1 in Python).
    digest_bool, path_bool, err_bool = execution.archive_blocked(
        {"job_id": str(v3_blocked_unsynced), "request": _v3_request()},
        generation=1,
        reason_code="POLICY_DENIED",
        message="bool version must be rejected",
        run_root=blocked_run_dir,
        job_contract_version=True,  # type: ignore[arg-type]
    )
    assert digest_bool is None and path_bool is None
    assert err_bool is not None and "job_contract_version must be 1, 2 or 3" in err_bool

    # ------------------------------------------------------------------
    # 4. All other state.py write / transition / fence / claim entrypoints.
    # ------------------------------------------------------------------
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_attempt(
            dsn,
            v3_running,
            stage="execute",
            step_key="build:vulnerable",
            attempt_no=1,
            generation=1,
            input_digest=_DUMMY_DIGEST,
            status="started",
        )
    assert (
        conn.execute(
            "SELECT COUNT(*) FROM attempts WHERE job_id = %s", (v3_running,)
        ).fetchone()[0]
        == 0
    )

    with pytest.raises(state.UnsupportedContractVersion):
        state.close_abandoned_attempts(
            dsn,
            v3_running,
            generation=1,
            stage="execute",
            step_key="build:vulnerable",
        )

    before_archiving = _row_snapshot(conn, v3_archiving)
    with pytest.raises(state.UnsupportedContractVersion):
        state.assert_archive_fence(dsn, v3_archiving, generation=1)
    assert _row_snapshot(conn, v3_archiving) == before_archiving

    with pytest.raises(state.UnsupportedContractVersion):
        state.finalize_workflow(dsn, v3_blocked_unsynced, generation=1)
    assert _row_snapshot(conn, v3_blocked_unsynced) == before_blocked_child

    with pytest.raises(state.UnsupportedContractVersion):
        state.prepare_deadline_passed(dsn, v3_preparing, generation=1)

    before_awaiting = _row_snapshot(conn, v3_awaiting)
    with pytest.raises(state.UnsupportedContractVersion):
        state.expire_review(dsn, v3_awaiting, generation=1)
    assert _row_snapshot(conn, v3_awaiting) == before_awaiting

    # claim_next never claims any v4 row under versions 1, 2 or 3, and rejects 4 / bool.
    assert state.claim_next(dsn, "worker-v1", job_contract_version=1) is None
    assert state.claim_next(dsn, "worker-v2", job_contract_version=2) is None
    assert state.claim_next(dsn, "worker-v3", job_contract_version=3) is None
    assert (
        state.claim_next(
            dsn,
            "worker-family",
            job_contract_versions=(2, 3),
            v2_worker_scope=True,
        )
        is None
    )
    with pytest.raises(state.UnsupportedContractVersion):
        state.claim_next(dsn, "worker-v4", job_contract_version=_UNSUPPORTED_VERSION)
    with pytest.raises(state.UnsupportedContractVersion):
        state.claim_next(dsn, "worker-bool", job_contract_version=True)  # type: ignore[arg-type]
    assert _row_snapshot(conn, v3_queued)["state"] == "QUEUED"

    with pytest.raises(state.UnsupportedContractVersion):
        state.record_review(
            dsn,
            agg_family,
            plan_digest=_DUMMY_DIGEST,
            decision="approve",
            reviewer_id="reviewer-1",
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_review(
            dsn,
            v3_awaiting,
            plan_digest=_DUMMY_DIGEST,
            decision="approve",
            reviewer_id="reviewer-1",
        )
    assert _row_snapshot(conn, v3_awaiting) == before_awaiting

    with pytest.raises(state.UnsupportedContractVersion):
        state.propose_envelope(dsn, agg_family, _valid_v2_envelope())

    with pytest.raises(state.UnsupportedContractVersion):
        state.archive_family(dsn, agg_family, evidence_root=tmp_path / "ev")

    with pytest.raises(state.UnsupportedContractVersion):
        state.record_family_archive_failure(dsn, agg_family, "must reject v3")
    assert (
        conn.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE job_id = %s AND event_type = 'family_archive_failed'",
            (agg_family,),
        ).fetchone()[0]
        == 0
    )

    # record_family_archive_failure must only allow job_contract_version = 2
    # (rejecting v1 as well as v3).
    v1_job_id = UUID(
        store.submit(
            dsn,
            {
                "schema_version": 1,
                "cve_id": "CVE-2099-0001",
                "target": {
                    "kind": "source",
                    "case_id": "fixture-c-parser",
                    "goal": "verify record_family_archive_failure rejects v1",
                },
                "limits": dict(contracts.DEFAULT_LIMITS),
            },
        )["job_id"]
    )
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_family_archive_failure(dsn, v1_job_id, "must reject v1")
    assert (
        conn.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE job_id = %s AND event_type = 'family_archive_failed'",
            (v1_job_id,),
        ).fetchone()[0]
        == 0
    )

    # Verify execution.record_blocked also validates DB-loaded plan.schema_version.
    v1_blocked_id = uuid4()
    conn.execute(
        "INSERT INTO jobs (job_id, request, state, stage, reason_code, "
        "workflow_synced, job_contract_version) "
        "VALUES (%s, %s, 'BLOCKED', 'blocked', 'POLICY_DENIED', false, 1)",
        (v1_blocked_id, Jsonb({"schema_version": 1, "target": {"kind": "source"}})),
    )
    conn.execute(
        "INSERT INTO plans (plan_id, job_id, plan_digest, plan, summary) "
        "VALUES (%s, %s, %s, %s, %s)",
        (uuid4(), v1_blocked_id, _DUMMY_DIGEST_2, Jsonb({"schema_version": _UNSUPPORTED_VERSION}), Jsonb({})),
    )
    before_v1_blocked = _row_snapshot(conn, v1_blocked_id)
    with pytest.raises(state.UnsupportedContractVersion):
        execution.record_blocked(
            dsn,
            v1_blocked_id,
            reason_code="POLICY_DENIED",
            message="must reject DB-loaded v3 plan",
            run_root=blocked_run_dir,
        )
    assert _row_snapshot(conn, v1_blocked_id) == before_v1_blocked
    conn.execute("DELETE FROM plans WHERE job_id = %s", (v1_blocked_id,))
    conn.execute("DELETE FROM jobs WHERE job_id = %s", (v1_blocked_id,))

    # Extra public DB write entrypoints in state.py: zero escape hatches.
    with pytest.raises(state.UnsupportedContractVersion):
        state.create_round_child(
            dsn,
            family_id=agg_family,
            round_no=10,
            plan=_valid_v2_round_plan(agg_family, 10),
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.complete_family(
            dsn,
            agg_family,
            f"/evidence/{agg_family}/family.json",
            _DUMMY_DIGEST,
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.initialize_budget_ledger(
            dsn, agg_family, max_total_seconds=600, max_fuzz_seconds=0
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.charge_step_budget(
            dsn,
            family_id=agg_family,
            job_id=v3_running,
            step_key="build:vulnerable",
            attempt_no=1,
            charge_kind="general",
            elapsed_seconds=1,
            generation=1,
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.block_round_child(
            dsn,
            v3_ready_admission,
            reason_code="ADMISSION_DENIED",
            message="must not block v3 round",
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.settle_archived_blocked_family(dsn, blocked_archived_unsynced_family)
    with pytest.raises(state.UnsupportedContractVersion):
        state.recover_uncharged_attempts(dsn, job_id=v3_running)
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_family_transition_decision(
            dsn,
            agg_family,
            campaign_job_id=v3_campaign_completed,
            after_round_no=0,
            decision="no_next_round",
            reason_code="NO_CANDIDATE_SEED",
            candidate_seed_count=0,
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.record_admission(
            dsn,
            family_id=agg_family,
            job_id=v3_ready_admission,
            round_no=5,
            envelope=_valid_v2_envelope(),
            seed_digest=_DUMMY_DIGEST,
            budget_snapshot={"remaining_total_seconds": 100},
        )
    with pytest.raises(state.UnsupportedContractVersion):
        state.family_export_sources(dsn, completed_family)

    # Worker background sweeps must ignore v3 rows without crashing or mutating.
    v3_env_id = uuid4()
    conn.execute(
        "INSERT INTO family_approvals "
        "(approval_id, family_id, approval_digest, envelope_digest, "
        "first_plan_digest, reviewer_id, decided_at) "
        "VALUES (%s, %s, %s, %s, %s, 'rev-v3', clock_timestamp())",
        (uuid4(), agg_family, _DUMMY_DIGEST, _DUMMY_DIGEST_2, _DUMMY_DIGEST_3),
    )
    conn.execute(
        "INSERT INTO family_envelopes "
        "(envelope_id, family_id, envelope_digest, envelope_json, status, "
        "review_deadline_at) "
        "VALUES (%s, %s, %s, %s, 'pending', clock_timestamp() - interval '1 minute')",
        (v3_env_id, agg_family, _DUMMY_DIGEST_3, Jsonb({"schema_version": _UNSUPPORTED_VERSION})),
    )
    v3_attempt_id = uuid4()
    conn.execute(
        "INSERT INTO attempts "
        "(attempt_id, job_id, stage, step_key, attempt_no, generation, "
        "status, result) "
        "VALUES (%s, %s, 'execute', 'build:vulnerable:r0', 1, 0, 'started', %s)",
        (
            v3_attempt_id,
            v3_running,
            Jsonb({"budget": {"charge_kind": "general", "ceiling_seconds": 60}}),
        ),
    )
    assert state.expire_pending_envelopes(dsn) == 0
    convergence = state.converge_families_detailed(
        dsn, evidence_root=tmp_path / "conv-ev"
    )
    assert convergence.converged == []
    assert convergence.terminated == []
    assert state.recover_uncharged_attempts(dsn) == 0
    assert (
        conn.execute(
            "SELECT status FROM family_envelopes WHERE envelope_id = %s",
            (v3_env_id,),
        ).fetchone()[0]
        == "pending"
    )
    assert (
        conn.execute(
            "SELECT status FROM attempts WHERE attempt_id = %s",
            (v3_attempt_id,),
        ).fetchone()[0]
        == "started"
    )
    assert _row_snapshot(conn, agg_family)["state"] == "AGGREGATING"
    conn.execute("DELETE FROM attempts WHERE attempt_id = %s", (v3_attempt_id,))
    conn.execute("DELETE FROM family_envelopes WHERE envelope_id = %s", (v3_env_id,))
    conn.execute("DELETE FROM family_approvals WHERE family_id = %s", (agg_family,))

    # ------------------------------------------------------------------
    # 5. execution._load_context, _budget_family_id, _build_report reject v3.
    # ------------------------------------------------------------------
    with pytest.raises(state.UnsupportedContractVersion):
        execution._load_context(
            dsn, v3_running, generation=1, case_root=None, run_root=tmp_path
        )

    fake_v3_ctx = SimpleNamespace(
        job={
            "job_id": v3_running,
            "job_contract_version": _UNSUPPORTED_VERSION,
            "job_kind": "round",
            "family_id": agg_family,
            "request": _v3_request(),
        },
        plan={"schema_version": _UNSUPPORTED_VERSION},
        job_id_text=str(v3_running),
        plan_digest=_DUMMY_DIGEST,
    )
    with pytest.raises(state.UnsupportedContractVersion):
        execution._budget_family_id(fake_v3_ctx)  # type: ignore[arg-type]

    with pytest.raises(state.UnsupportedContractVersion):
        execution._build_report(
            fake_v3_ctx,  # type: ignore[arg-type]
            verdict=None,
            verdict_reason=None,
            decision=None,
            builds={},
            runs=[],
            probe=None,
            evidence_refs=[],
            missing=[],
        )

    # ------------------------------------------------------------------
    # 6. store.submit rejects schema_version = 4, unknown, None, bool, str, missing.
    # ------------------------------------------------------------------
    jobs_count_before = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
    for bad_version in (_UNSUPPORTED_VERSION, 99, None, True, "2"):
        bad_req = _v3_request()
        bad_req["schema_version"] = bad_version
        with pytest.raises(contracts.InvalidRequest):
            store.submit(dsn, bad_req)
    missing_ver_req = _v3_request()
    missing_ver_req.pop("schema_version")
    with pytest.raises(contracts.InvalidRequest):
        store.submit(dsn, missing_ver_req)
    assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == jobs_count_before

    # ------------------------------------------------------------------
    # 7. state.status() returns read-only unsupported_contract_version view
    #    on both family and child branches (and direct branch helpers),
    #    and CLI status/review behave cleanly on v3 rows.
    # ------------------------------------------------------------------
    family_status = state.status(dsn, agg_family)
    assert family_status is not None
    assert family_status["status"] == "unsupported_contract_version"
    assert family_status["read_only"] is True
    assert family_status["job_id"] == str(agg_family)
    assert family_status["state"] == "AGGREGATING"
    assert family_status["stage"] == "family"
    assert family_status["job_contract_version"] == _UNSUPPORTED_VERSION
    assert "rounds" not in family_status
    assert "budget" not in family_status

    completed_family_status = state.status(dsn, completed_family)
    assert completed_family_status is not None
    assert completed_family_status["status"] == "unsupported_contract_version"
    assert completed_family_status["job_contract_version"] == _UNSUPPORTED_VERSION
    assert completed_family_status["state"] == "COMPLETED"

    blocked_child_status = state.status(dsn, v3_blocked_synced)
    assert blocked_child_status is not None
    assert blocked_child_status["status"] == "unsupported_contract_version"
    assert blocked_child_status["state"] == "BLOCKED"
    assert blocked_child_status["job_contract_version"] == _UNSUPPORTED_VERSION

    child_status = state.status(dsn, v3_running)
    assert child_status is not None
    assert child_status["status"] == "unsupported_contract_version"
    assert child_status["read_only"] is True
    assert child_status["job_id"] == str(v3_running)
    assert child_status["state"] == "RUNNING"
    assert child_status["stage"] == "execute"
    assert child_status["job_contract_version"] == _UNSUPPORTED_VERSION
    assert "pending_plan" not in child_status

    # CLI end-to-end: status exits 0 with read-only unsupported view; review exits 3.
    monkeypatch.setenv("DATACON_DATABASE_URL", dsn)
    monkeypatch.setenv("DATACON_OPERATOR_ID", "reviewer-v021")
    capsys.readouterr()
    status_exit = cli.main(["status", str(completed_family)])
    assert status_exit == 0
    cli_status_payload = json.loads(capsys.readouterr().out)
    assert cli_status_payload["status"] == "unsupported_contract_version"
    assert cli_status_payload["read_only"] is True
    assert cli_status_payload["job_contract_version"] == _UNSUPPORTED_VERSION

    review_exit = cli.main(
        [
            "review",
            str(agg_family),
            "--plan-digest",
            _DUMMY_DIGEST,
            "--decision",
            "approve",
        ]
    )
    assert review_exit == 3
    cli_review_err = json.loads(capsys.readouterr().err)
    assert cli_review_err["reason_code"] == "REVIEW_ERROR"
    assert "unsupported job_contract_version" in cli_review_err["message"]

    # Verify direct calls to both internal branches also enforce the guard.
    with state._connect(dsn) as ro_conn:
        fam_row = ro_conn.execute(state._STATUS_ROW_QUERY, (agg_family,)).fetchone()
        child_row = ro_conn.execute(state._STATUS_ROW_QUERY, (v3_running,)).fetchone()
        assert fam_row is not None and fam_row["job_contract_version"] == _UNSUPPORTED_VERSION
        assert child_row is not None and child_row["job_contract_version"] == _UNSUPPORTED_VERSION
        direct_family = state._family_status(ro_conn, fam_row)
        direct_child = state._job_status_payload(child_row)
        assert direct_family["status"] == "unsupported_contract_version"
        assert direct_child["status"] == "unsupported_contract_version"

    # ------------------------------------------------------------------
    # 8. _ACTIVE_SLOT_SQL (via ReleaseStore.active_slots) counts all
    #    non-terminal / unsynced-BLOCKED v3 rows and active-childless
    #    AGGREGATING families, while excluding terminal synced v3 rows.
    # ------------------------------------------------------------------
    # Expected active slots among our seeded rows:
    # - agg_family: NOT counted itself (has active v3 children)
    # - childless_agg_family: +1 (AGGREGATING with no active child)
    # - terminal_agg_family: +1 (AGGREGATING with only terminal synced children)
    # - completed_family: 0 (terminal)
    # - blocked_synced_family: 0 (BLOCKED + workflow_synced=true)
    # - blocked_archived_unsynced_family: +1 (BLOCKED + workflow_synced=false)
    # - v3_queued: +1
    # - v3_preparing: +1
    # - v3_awaiting: +1
    # - v3_ready: +1
    # - v3_ready_admission: +1
    # - v3_running: +1
    # - v3_archiving: +1
    # - v3_blocked_unsynced: +1
    # - v3_blocked_synced: 0
    # - v3_campaign_completed: 0
    # - v3_terminal_failed: 0
    # - v3_terminal_reproduced: 0
    # Total expected = 11
    release_store = state.ReleaseStore(dsn)
    assert release_store.active_slots() == 11

    # Verify terminal/synced v3 rows (plus our v1 QUEUED row) yield 0 active
    # slots once all non-terminal/unsynced v3 rows are removed.
    conn.execute("DELETE FROM plans WHERE job_id = %s", (v3_blocked_unsynced,))
    conn.execute(
        "DELETE FROM jobs WHERE job_id = ANY(%s)",
        (
            [
                v3_queued,
                v3_preparing,
                v3_awaiting,
                v3_ready,
                v3_ready_admission,
                v3_running,
                v3_archiving,
                v3_blocked_unsynced,
                childless_agg_family,
                terminal_agg_family,
                blocked_archived_unsynced_family,
                v3_terminal_failed,
                v3_terminal_reproduced,
            ],
        ),
    )
    # Now agg_family has only terminal synced children (v3_blocked_synced,
    # v3_campaign_completed) so agg_family itself becomes 1 residual active slot!
    assert release_store.active_slots() == 1

    # Once agg_family is marked COMPLETED (terminal), active_slots drops to 0.
    conn.execute(
        "UPDATE jobs SET state = 'COMPLETED', stage = 'done' WHERE job_id = %s",
        (agg_family,),
    )
    assert release_store.active_slots() == 0
