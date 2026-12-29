import json
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from datacon import evidence, release

pytestmark = pytest.mark.postgres

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "migrations" / "001_create_jobs.sql"

LEGACY_JOBS_DDL = """
CREATE TABLE jobs (
    job_id uuid PRIMARY KEY,
    request jsonb NOT NULL,
    state text NOT NULL DEFAULT 'QUEUED',
    submitted_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX jobs_queue_idx ON jobs (state, submitted_at);
"""


def _relation_kind(connection, schema_name, relation_name):
    row = connection.execute(
        "SELECT c.relkind FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relname = %s",
        (schema_name, relation_name),
    ).fetchone()
    return row[0] if row is not None else None


def test_legacy_jobs_table_is_upgraded_in_isolated_schema(postgres_dsn):
    """Exercise the upgrade path from a jobs table that predates reason_code.

    The session ``database`` fixture already applies the latest migration to
    ``public.jobs``, so re-running the migration there cannot prove that an old
    table is upgraded. This test builds the previous schema in its own schema
    and never reads or writes ``public.jobs``.
    """
    schema_name = f"datacon_migration_{uuid4().hex}"
    sentinel_id = uuid4()
    sentinel_request = {
        "sentinel": "legacy-jobs-upgrade",
        "target": {"kind": "source"},
        "note": "旧表行必须保留",
    }
    migration_sql = MIGRATION.read_text(encoding="utf-8")

    with psycopg.connect(
        postgres_dsn, autocommit=True, connect_timeout=5
    ) as connection:
        connection.execute(
            sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name))
        )
        try:
            connection.execute(
                sql.SQL("SET search_path TO {}").format(sql.Identifier(schema_name))
            )
            connection.execute(LEGACY_JOBS_DDL)
            connection.execute(
                "INSERT INTO jobs (job_id, request) VALUES (%s, %s)",
                (sentinel_id, Jsonb(sentinel_request)),
            )

            assert connection.execute(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = 'jobs' "
                "AND column_name = 'reason_code'",
                (schema_name,),
            ).fetchone() is None, "legacy table must not have reason_code before migration"

            connection.execute(migration_sql)
            connection.execute(migration_sql)

            row = connection.execute(
                sql.SQL(
                    "SELECT request, state, reason_code FROM {}.jobs "
                    "WHERE job_id = %s"
                ).format(sql.Identifier(schema_name)),
                (sentinel_id,),
            ).fetchone()
            assert row is not None, "re-running the migration deleted the legacy job"
            request, state, reason_code = row
            assert request == sentinel_request
            assert state == "QUEUED"
            assert reason_code is None

            assert connection.execute(
                "SELECT data_type, is_nullable FROM information_schema.columns "
                "WHERE table_schema = %s AND table_name = 'jobs' "
                "AND column_name = 'reason_code'",
                (schema_name,),
            ).fetchone() == ("text", "YES")
            assert _relation_kind(connection, schema_name, "jobs") == "r"
            assert _relation_kind(connection, schema_name, "jobs_queue_idx") == "i"
        finally:
            connection.rollback()
            connection.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(schema_name)
                )
            )


def test_migration_can_be_applied_repeatedly(database, postgres_dsn):
    migration_sql = MIGRATION.read_text(encoding="utf-8")
    sentinel_id = uuid4()
    sentinel_request = {"sentinel": "migration-must-preserve-existing-job"}
    database.execute(
        "INSERT INTO jobs (job_id, request) VALUES (%s, %s)",
        (sentinel_id, Jsonb(sentinel_request)),
    )

    try:
        before = database.execute("SELECT count(*) FROM jobs").fetchone()[0]

        with psycopg.connect(
            postgres_dsn, autocommit=True, connect_timeout=5
        ) as connection:
            connection.execute(migration_sql)
            connection.execute(migration_sql)

        row = database.execute(
            "SELECT request, state, reason_code FROM jobs WHERE job_id = %s",
            (sentinel_id,),
        ).fetchone()
        assert row is not None, "re-running the migration deleted an existing job"
        request, state, reason_code = row
        assert request == sentinel_request
        assert state == "QUEUED"
        assert reason_code is None

        assert database.execute("SELECT count(*) FROM jobs").fetchone()[0] == before
        assert (
            database.execute("SELECT to_regclass('public.jobs')").fetchone()[0]
            == "jobs"
        )
        assert (
            database.execute("SELECT to_regclass('public.jobs_queue_idx')").fetchone()[0]
            == "jobs_queue_idx"
        )
        assert database.execute(
            "SELECT data_type, is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'jobs' "
            "AND column_name = 'reason_code'"
        ).fetchone() == ("text", "YES")
    finally:
        database.execute("DELETE FROM jobs WHERE job_id = %s", (sentinel_id,))


# --- T10: jobs v2 identity, migration registration and COMPLETED evidence ---


def _insert_identity_job(
    database,
    job_id,
    *,
    job_contract_version=2,
    job_kind="round",
    family_id=None,
    parent_job_id=None,
    round_no=1,
    state_name="QUEUED",
):
    database.connection.execute(
        "INSERT INTO jobs (job_id, request, state, submitted_at, "
        "job_contract_version, family_id, job_kind, parent_job_id, round_no) "
        "VALUES (%s, %s, %s, clock_timestamp(), %s, %s, %s, %s, %s)",
        (
            job_id,
            Jsonb({"schema_version": 2}),
            state_name,
            job_contract_version,
            family_id,
            job_kind,
            parent_job_id,
            round_no,
        ),
    )


def _insert_family(database):
    family_id = uuid4()
    _insert_identity_job(
        database,
        family_id,
        job_kind="family",
        family_id=family_id,
        parent_job_id=None,
        round_no=None,
        state_name="AGGREGATING",
    )
    return family_id


def test_jobs_parent_round_unique_rejects_duplicate(isolated_database):
    family_id = _insert_family(isolated_database)
    round_one = uuid4()
    _insert_identity_job(
        isolated_database,
        round_one,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
    )
    with pytest.raises(
        psycopg.errors.UniqueViolation, match="jobs_parent_round_key"
    ):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=family_id,
            parent_job_id=family_id,
            round_no=1,
        )


def test_jobs_parent_round_checks_reject_half_null(isolated_database):
    family_id = _insert_family(isolated_database)
    half_null_rows = [
        # round with no round_no
        dict(
            job_kind="round",
            family_id=family_id,
            parent_job_id=family_id,
            round_no=None,
        ),
        # round with no parent
        dict(
            job_kind="round",
            family_id=None,
            parent_job_id=None,
            round_no=1,
        ),
        # v1 row carrying a v2 identity column
        dict(
            job_contract_version=1,
            job_kind=None,
            family_id=family_id,
            parent_job_id=None,
            round_no=None,
        ),
    ]
    for fields in half_null_rows:
        with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
            _insert_identity_job(isolated_database, uuid4(), **fields)


def test_jobs_round_no_rejects_zero(isolated_database):
    family_id = _insert_family(isolated_database)
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=family_id,
            parent_job_id=family_id,
            round_no=0,
        )


def test_jobs_v2_identity_columns_cannot_all_be_null(isolated_database):
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=2,
            job_kind=None,
            family_id=None,
            parent_job_id=None,
            round_no=None,
        )


def test_jobs_rejects_self_parent(isolated_database):
    job_id = uuid4()
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
        _insert_identity_job(
            isolated_database,
            job_id,
            job_kind="round",
            family_id=job_id,
            parent_job_id=job_id,
            round_no=1,
        )


def test_new_migration_sequence_register_rollback_compatibility(isolated_database):
    migrations = sorted((ROOT / "migrations").glob("*.sql"))
    new_migrations = [
        migration for migration in migrations if int(migration.name[:3]) >= 10
    ]
    assert new_migrations, "migration 010 missing from rollback allowlist"

    registry = dict(release.ROLLBACK_COMPATIBLE_MIGRATIONS)
    for migration in new_migrations:
        expected = "sha256:" + sha256(migration.read_bytes()).hexdigest()
        assert migration.name in registry, (
            f"migration {migration.name} missing from rollback allowlist"
        )
        assert registry[migration.name] == expected, (
            f"migration {migration.name} rollback digest is not the reviewed file"
        )
        assert migration.name[:3] != "009"

    # Every migration is re-runnable; applying the whole sequence again must not
    # change the ledger or fail on an existing constraint.
    connection = isolated_database.connection
    for migration in migrations:
        connection.execute(migration.read_text(encoding="utf-8"))
    for migration in migrations:
        connection.execute(migration.read_text(encoding="utf-8"))
    applied = connection.execute("SELECT count(*) FROM schema_migrations").fetchone()[0]
    assert applied == len(migrations)


def test_family_completed_satisfies_archived_evidence_check(
    isolated_database, tmp_path
):
    family_id = uuid4()
    family_json = tmp_path / "family.json"
    family_json.write_text('{"kind":"family_index","rounds":[]}', encoding="utf-8")
    digest = "sha256:" + "a" * 64
    isolated_database.connection.execute(
        "INSERT INTO jobs (job_id, request, state, stage, submitted_at, verdict, "
        "reason_code, evidence_status, evidence_path, evidence_digest, "
        "job_contract_version, family_id, job_kind) "
        "VALUES (%s, %s, 'COMPLETED', 'done', clock_timestamp(), NULL, NULL, "
        "'archived', %s, %s, 2, %s, 'family')",
        (
            family_id,
            Jsonb({"schema_version": 2}),
            str(family_json),
            digest,
            family_id,
        ),
    )
    row = isolated_database.connection.execute(
        "SELECT state, verdict, reason_code, evidence_status, evidence_path "
        "FROM jobs WHERE job_id = %s",
        (family_id,),
    ).fetchone()
    assert row == (
        "COMPLETED",
        None,
        None,
        "archived",
        str(family_json),
    )

    with pytest.raises(
        psycopg.errors.CheckViolation, match="jobs_archived_evidence_check"
    ):
        isolated_database.connection.execute(
            "INSERT INTO jobs (job_id, request, state, submitted_at, verdict, "
            "reason_code, evidence_status, evidence_path, evidence_digest, "
            "job_contract_version, family_id, job_kind) "
            "VALUES (%s, %s, 'COMPLETED', clock_timestamp(), NULL, NULL, "
            "'archived', NULL, %s, 2, %s, 'family')",
            (uuid4(), Jsonb({"schema_version": 2}), digest, uuid4()),
        )

    manifest_dir = tmp_path / "family-bundle"
    manifest_dir.mkdir()
    (manifest_dir / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "bundle_kind": "family",
                "job_id": str(uuid4()),
                "plan_digest": None,
                "verdict": None,
                "reason_code": None,
                "files": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(evidence.BundleError, match="bundle_kind"):
        evidence.verify_bundle(manifest_dir)


def test_jobs_parent_job_id_must_be_v2_family(isolated_database):
    family_id = _insert_family(isolated_database)

    v1_parent = uuid4()
    _insert_identity_job(
        isolated_database,
        v1_parent,
        job_contract_version=1,
        job_kind=None,
        family_id=None,
        parent_job_id=None,
        round_no=None,
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=v1_parent,
            parent_job_id=v1_parent,
            round_no=1,
        )

    campaign_id = uuid4()
    _insert_identity_job(
        isolated_database,
        campaign_id,
        job_kind="campaign",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=None,
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=campaign_id,
            parent_job_id=campaign_id,
            round_no=1,
        )

    round_one = uuid4()
    _insert_identity_job(
        isolated_database,
        round_one,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=round_one,
            parent_job_id=round_one,
            round_no=2,
        )

    accepted = uuid4()
    _insert_identity_job(
        isolated_database,
        accepted,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=2,
    )
    assert isolated_database.connection.execute(
        "SELECT parent_job_id FROM jobs WHERE job_id = %s", (accepted,)
    ).fetchone()[0] == family_id


def test_jobs_parent_guard_rejects_update_to_non_family(isolated_database):
    family_id = _insert_family(isolated_database)
    campaign_id = uuid4()
    _insert_identity_job(
        isolated_database,
        campaign_id,
        job_kind="campaign",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=None,
    )
    round_id = uuid4()
    _insert_identity_job(
        isolated_database,
        round_id,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
    )

    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        isolated_database.connection.execute(
            "UPDATE jobs SET parent_job_id = %s, family_id = %s "
            "WHERE job_id = %s",
            (campaign_id, campaign_id, round_id),
        )


def test_jobs_family_campaign_key_rejects_second_campaign(isolated_database):
    family_id = _insert_family(isolated_database)
    _insert_identity_job(
        isolated_database,
        uuid4(),
        job_kind="campaign",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=None,
    )
    with pytest.raises(
        psycopg.errors.UniqueViolation, match="jobs_family_campaign_key"
    ):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="campaign",
            family_id=family_id,
            parent_job_id=family_id,
            round_no=None,
        )


# --- 012: demoting a family parent with live children ----------------------


def test_family_parent_cannot_be_demoted_with_live_child(isolated_database):
    family_id = _insert_family(isolated_database)
    child_id = uuid4()
    _insert_identity_job(
        isolated_database,
        child_id,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
    )

    with pytest.raises(psycopg.errors.CheckViolation, match="parent_demot"):
        isolated_database.connection.execute(
            "UPDATE jobs SET job_contract_version = 1, family_id = NULL, "
            "job_kind = NULL, parent_job_id = NULL, round_no = NULL "
            "WHERE job_id = %s",
            (family_id,),
        )

    assert isolated_database.connection.execute(
        "SELECT job_contract_version, job_kind, family_id FROM jobs "
        "WHERE job_id = %s",
        (family_id,),
    ).fetchone() == (2, "family", family_id)
    assert isolated_database.connection.execute(
        "SELECT parent_job_id FROM jobs WHERE job_id = %s",
        (child_id,),
    ).fetchone()[0] == family_id, "the demotion attempt rewrote the child parent"


def test_family_parent_can_be_demoted_without_children(isolated_database):
    family_id = _insert_family(isolated_database)

    isolated_database.connection.execute(
        "UPDATE jobs SET job_contract_version = 1, family_id = NULL, "
        "job_kind = NULL, parent_job_id = NULL, round_no = NULL "
        "WHERE job_id = %s",
        (family_id,),
    )

    assert isolated_database.connection.execute(
        "SELECT job_contract_version, job_kind, family_id, parent_job_id, "
        "round_no FROM jobs WHERE job_id = %s",
        (family_id,),
    ).fetchone() == (1, None, None, None, None)


# --- 013: a child may only be inserted under an AGGREGATING family ---------


MIGRATION_013 = ROOT / "migrations" / "013_v2_child_insert_parent_state_guard.sql"


def test_013_parent_state_guard_is_reentrant_and_registered(isolated_database):
    sql = MIGRATION_013.read_text(encoding="utf-8")
    isolated_database.connection.execute(sql)
    isolated_database.connection.execute(sql)

    expected = "sha256:" + sha256(MIGRATION_013.read_bytes()).hexdigest()
    assert release.ROLLBACK_COMPATIBLE_MIGRATIONS[MIGRATION_013.name] == expected

    family_id = _insert_family(isolated_database)
    first_child = uuid4()
    _insert_identity_job(
        isolated_database,
        first_child,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
    )
    isolated_database.connection.execute(
        "UPDATE jobs SET state = 'COMPLETED', stage = 'done' WHERE job_id = %s",
        (family_id,),
    )

    with pytest.raises(psycopg.errors.CheckViolation, match="aggregating_family"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_kind="round",
            family_id=family_id,
            parent_job_id=family_id,
            round_no=2,
        )

    other_family = _insert_family(isolated_database)
    other_child = uuid4()
    _insert_identity_job(
        isolated_database,
        other_child,
        job_kind="round",
        family_id=other_family,
        parent_job_id=other_family,
        round_no=1,
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="aggregating_family"):
        isolated_database.connection.execute(
            "UPDATE jobs SET parent_job_id = %s, family_id = %s WHERE job_id = %s",
            (family_id, family_id, other_child),
        )


def test_rollback_gate_fails_closed_when_013_is_not_registered(
    isolated_database, monkeypatch
):
    from types import MappingProxyType

    import datacon.release as release_module

    migrations = sorted((ROOT / "migrations").glob("*.sql"))
    applied = {
        migration.name: "sha256:" + sha256(migration.read_bytes()).hexdigest()
        for migration in migrations
    }
    registry = {
        name: digest
        for name, digest in release_module.ROLLBACK_COMPATIBLE_MIGRATIONS.items()
        if not name.startswith("013_")
    }
    monkeypatch.setattr(
        release_module,
        "ROLLBACK_COMPATIBLE_MIGRATIONS",
        MappingProxyType(registry),
    )
    with pytest.raises(
        release.ReleaseGateError,
        match="without a declared.*013_v2_child_insert_parent_state_guard",
    ):
        release_module._verify_rollback_migrations(
            target_version="009_b03_acceptance.sql",
            current_version=migrations[-1].name,
            applied=applied,
        )


def test_budget_ledger_has_no_cross_remaining_check(isolated_database):
    """D41: bounds and max_fuzz <= max_total exist; no remaining cross CHECK.

    A general build/replay charge drains only the total budget, so a valid
    ledger can have remaining_fuzz_seconds > remaining_total_seconds. Adding
    that cross CHECK would reject legitimate rows.
    """
    from datacon import state

    family_id = _insert_family(isolated_database)
    child_id = uuid4()
    _insert_identity_job(
        isolated_database,
        child_id,
        job_kind="round",
        family_id=family_id,
        parent_job_id=family_id,
        round_no=1,
        state_name="RUNNING",
    )
    isolated_database.connection.execute(
        "UPDATE jobs SET generation = 1, lease_owner = 'worker-a', "
        "lease_expires_at = clock_timestamp() + interval '1 hour' "
        "WHERE job_id = %s",
        (child_id,),
    )
    try:
        ledger = state.initialize_budget_ledger(
            isolated_database.dsn,
            family_id,
            max_total_seconds=100,
            max_fuzz_seconds=60,
        )
    except psycopg.errors.CheckViolation as error:
        pytest.fail(f"cross remaining check rejected a valid ledger: {error}")

    assert ledger["remaining_total_seconds"] == 100
    assert ledger["remaining_fuzz_seconds"] == 60

    try:
        first_charge = state.charge_step_budget(
            isolated_database.dsn,
            generation=1,
            family_id=family_id,
            job_id=child_id,
            step_key="prepare-build",
            attempt_no=1,
            charge_kind="general",
            elapsed_seconds=80,
        )
    except psycopg.errors.CheckViolation as error:
        pytest.fail(f"cross remaining check rejected a valid ledger: {error}")
    assert first_charge.status == "charged", first_charge.status
    assert first_charge.ledger["remaining_total_seconds"] == 20
    assert first_charge.ledger["remaining_fuzz_seconds"] == 60

    outcome = state.charge_step_budget(
        isolated_database.dsn,
        generation=1,
        family_id=family_id,
        job_id=child_id,
        step_key="build",
        attempt_no=1,
        charge_kind="general",
        elapsed_seconds=5,
    )
    assert outcome.status == "charged", outcome.status

    summary = state.family_budget_summary(isolated_database.dsn, family_id)
    assert summary["remaining_seconds"] == 15
    assert summary["remaining_fuzz_seconds"] == 60
    assert summary["spent_seconds"] == 85
    assert summary["spent_fuzz_seconds"] == 0

    checks = isolated_database.connection.execute(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = 'budget_ledger'::regclass AND contype = 'c'"
    ).fetchall()
    definitions = {name: definition for name, definition in checks}
    expected = {
        "budget_ledger_max_total_positive",
        "budget_ledger_max_fuzz_non_negative",
        "budget_ledger_total_non_negative",
        "budget_ledger_fuzz_non_negative",
        "budget_ledger_remaining_within_max_total",
        "budget_ledger_remaining_within_max_fuzz",
        "budget_ledger_fuzz_within_total",
    }
    assert expected <= set(definitions), sorted(set(definitions))
    for name, definition in definitions.items():
        if (
            "remaining_fuzz_seconds" in definition
            and "remaining_total_seconds" in definition
        ):
            pytest.fail(
                "cross remaining check rejected a valid ledger: "
                f"{name} {definition}"
            )


# --- T17a: migration 014, v3 DB constraints, control-plane convergence & IN (2, 3) drain ---


def _v3_intake_manifest(ecosystem: str = "c_cpp") -> dict:
    digest_a = "sha256:" + "a" * 64
    digest_b = "sha256:" + "b" * 64
    digest_c = "sha256:" + "c" * 64
    digest_d = "sha256:" + "d" * 64
    return {
        "schema_version": 3,
        "cve_id": "CVE-2024-00017",
        "ecosystem": ecosystem,
        "cwe_ids": ["CWE-122"],
        "artifact_source": {
            "kind": "git_commit_pair",
            "repo_url": "https://github.com/example/repo",
            "bundle_digest": digest_c,
            "vulnerable_commit": "1" * 40,
            "fixed_commit": "2" * 40,
            "patch_digest": digest_d,
        },
        "advisory_sources": [
            {
                "provider": "nvd",
                "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                "fetched_at": "2026-01-01T00:00:00.000000Z",
                "snapshot_digest": digest_a,
                "redirect_chain_digest": digest_b,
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


def _v3_plan_and_envelope(
    family_id,
    *,
    intake_digest: str,
    driver_origin: str = "llm_drafted",
    round_no: int = 1,
    parent_approval_digest: str | None = None,
) -> tuple[dict, dict, str]:
    from datacon import contracts, jsonutil

    digest_a = "sha256:" + "a" * 64
    digest_b = "sha256:" + "b" * 64
    digest_c = "sha256:" + "c" * 64
    digest_d = "sha256:" + "d" * 64
    build_spec = {
        "kind": "cmake",
        "configure": ["cmake", "-S", ".", "-B", "build"],
        "build": ["cmake", "--build", "build"],
        "env": {},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address", "-g"],
    }
    driver_spec = {
        "driver_kind": "c_standalone",
        "execution_mode": "targeted_repro",
        "topology": "single_container",
        "origin": driver_origin,
        "entrypoint": "driver/repro.c",
        "files": [{"path": "driver/repro.c", "sha256": digest_a, "bytes": 42}],
        "seed_inputs": [
            {
                "name": "normal",
                "role": "normal",
                "path": "seeds/normal.bin",
                "sha256": digest_b,
                "bytes": 4,
            },
            {
                "name": "candidate",
                "role": "candidate",
                "path": "seeds/candidate.bin",
                "sha256": digest_c,
                "bytes": 8,
            },
        ],
    }
    driver_digest = jsonutil.digest_json(driver_spec)
    oracle_spec = {
        "kind": "sanitizer_crash",
        "match_mode": "patch_anchored",
        "target_anchors": [
            {
                "source": "src/parser.c",
                "function": "parse_token",
                "line_range": [10, 20],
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
    oracle_spec_digest = jsonutil.digest_json(oracle_spec)
    envelope = {
        "schema_version": 3,
        "mode": "targeted_repro",
        "ecosystem": "c_cpp",
        "toolchain_profile": "c_cpp-clang19-v2",
        "allowed_mutation_families": ["boundary_value"],
        "mutation_limits": {"allowed_ops": ["append"], "max_input_bytes": 1024},
        "seed_corpus_digest": None,
        "fuzz_image_digest": None,
        "driver_digest": driver_digest,
        "oracle_spec_digest": oracle_spec_digest,
        "max_rounds": 3,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 0,
        "max_build_diagnose_rounds": 2,
        "admission_predicate_version": "admission-v2",
    }
    envelope_digest = contracts.envelope_digest(envelope)
    analysis = {
        "diff_digest": digest_a,
        "changed_paths": ["src/parser.c"],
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
        "cve_id": "CVE-2024-00017",
        "case_id": None,
        "case_config_digest": None,
        "family_id": str(family_id),
        "parent_job_id": str(family_id),
        "round_no": round_no,
        "parent_approval_digest": parent_approval_digest,
        "envelope_digest": envelope_digest,
        "policy_version": "policy-v3",
        "ecosystem": "c_cpp",
        "toolchain_profile": "c_cpp-clang19-v2",
        "intake_digest": intake_digest,
        "repository": {
            "origin": "https://github.com/example/repo",
            "bundle_digest": digest_c,
            "patch_digest": digest_d,
        },
        "revisions": {"vulnerable": "1" * 40, "fixed": "2" * 40},
        "dependencies_digest": None,
        "dependency_lock_digest": None,
        "image_digest": digest_a,
        "platform": "linux/amd64",
        "toolchain": {"profile": "c_cpp-clang19-v2"},
        "asan_options": "detect_leaks=0:exitcode=86",
        "build_spec": build_spec,
        "build_recipe_digest": jsonutil.digest_json(build_spec),
        "compile_flags": ["-fsanitize=address", "-g"],
        "build_ref": None,
        "driver_spec": driver_spec,
        "driver_digest": driver_digest,
        "build_provenance_rules_version": "provenance-v3",
        "oracle_spec": oracle_spec,
        "oracle_spec_digest": oracle_spec_digest,
        "inputs": {"normal": digest_b, "candidate": digest_c},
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
            "seccomp_profile_digest": digest_a,
        },
        "intel": {
            "snapshot": "intel/snapshot.json",
            "collected_at": "2026-01-01T00:00:00.000000Z",
            "content_digest": digest_b,
            "sources": ["https://services.nvd.nist.gov/rest/json/cves/2.0"],
        },
        "analysis": analysis,
        "analysis_digest": contracts.analysis_digest(analysis, schema_version=3),
        "experiment_digest": None,
    }
    return plan, envelope, contracts.plan_digest(plan)


def _v3_model_audit_and_draft_audit(job_id: str, driver_digest: str) -> tuple[dict, dict]:
    from datacon import jsonutil

    digest_a = "sha256:" + "a" * 64
    call_body = {
        "call_id": "call-001",
        "output_kind": "driver_draft",
        "job_id": job_id,
        "stage": "driver_prepare",
        "provider": "offline",
        "model_version": None,
        "prompt_version": None,
        "allowed_fields_digest": digest_a,
        "redaction_version": "redaction-v1",
        "request_digest": None,
        "response_digest": None,
        "duration_seconds": 0,
        "outcome": "offline",
    }
    rec_digest = jsonutil.digest_json(call_body)
    model_audit = {
        "schema_version": 3,
        "job_id": job_id,
        "calls": [call_body | {"record_digest": rec_digest}],
    }
    draft_audit = {
        "schema_version": 3,
        "model_audit_digest": rec_digest,
        "prompt_version": "driver-v1",
        "static_policy_version": "static-v1",
        "static_analyzer": "tree_sitter_c_cpp",
        "static_check_passed": True,
        "static_findings": [],
        "driver_digest": driver_digest,
        "approved_by_review_digest": None,
    }
    return model_audit, draft_audit


def test_v3_job_contract_version_and_intake_records_constraints(
    isolated_database, tmp_path, monkeypatch
):
    """T17a (TC-17 / TC-10): 014 schema, rollback allowlist, control-plane convergence, drain gate."""
    from types import SimpleNamespace
    from uuid import UUID

    from datacon import contracts, execution, jsonutil, state, store, workflow

    conn = isolated_database.connection
    dsn = isolated_database.dsn

    # 1. Migration 014 exists, 001..014 double-run is idempotent, and release
    #    rollback verification passes while CONTRACT_VERSION stays 1.
    migrations = sorted((ROOT / "migrations").glob("*.sql"))
    mig_014_list = [m for m in migrations if m.name.startswith("014_")]
    assert len(mig_014_list) == 1, "expected exactly one 014_*.sql migration"
    mig_014 = mig_014_list[0]
    assert release.CONTRACT_VERSION == 1

    for _ in range(2):
        for migration in migrations:
            conn.execute(migration.read_text(encoding="utf-8"))

    applied = {
        m.name: "sha256:" + sha256(m.read_bytes()).hexdigest()
        for m in migrations
    }
    assert release.ROLLBACK_COMPATIBLE_MIGRATIONS[mig_014.name] == applied[mig_014.name]
    release._verify_rollback_migrations(
        target_version="013_v2_child_insert_parent_state_guard.sql",
        current_version=mig_014.name,
        applied=applied,
    )

    # Verify nullable columns on jobs and intake_records table exist.
    for col in ("ecosystem", "toolchain_profile", "intake_digest"):
        col_info = conn.execute(
            "SELECT data_type, is_nullable FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'jobs' "
            "AND column_name = %s",
            (col,),
        ).fetchone()
        assert col_info == ("text", "YES"), f"missing nullable column jobs.{col}"

    # 2. DB constraints & triggers: version check, identity check, parent guard,
    #    demotion guard, and intake_records UNIQUE + sha256 CHECK.
    v3_family = uuid4()
    _insert_identity_job(
        isolated_database,
        v3_family,
        job_contract_version=3,
        job_kind="family",
        family_id=v3_family,
        parent_job_id=None,
        round_no=None,
        state_name="AGGREGATING",
    )
    v3_round1 = uuid4()
    _insert_identity_job(
        isolated_database,
        v3_round1,
        job_contract_version=3,
        job_kind="round",
        family_id=v3_family,
        parent_job_id=v3_family,
        round_no=1,
    )
    v2_family = _insert_family(isolated_database)

    # Verify jobs_job_contract_version_check definition in pg_constraint and
    # that unknown version 4 is rejected.
    ver_check_def = conn.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = 'jobs'::regclass "
        "AND conname = 'jobs_job_contract_version_check'"
    ).fetchone()
    assert ver_check_def is not None
    assert "ARRAY[1, 2, 3]" in ver_check_def[0] or "1, 2, 3" in ver_check_def[0]
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=4,
            job_kind="family",
            family_id=uuid4(),
            parent_job_id=None,
            round_no=None,
            state_name="AGGREGATING",
        )

    # v3 malformed identity rejected by jobs_identity_check.
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=3,
            job_kind="round",
            family_id=v3_family,
            parent_job_id=v3_family,
            round_no=None,
        )

    # Cross-generation parent-child inserts rejected (v3 child -> v2 family, v2 child -> v3 family).
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=3,
            job_kind="round",
            family_id=v2_family,
            parent_job_id=v2_family,
            round_no=1,
        )
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=2,
            job_kind="round",
            family_id=v3_family,
            parent_job_id=v3_family,
            round_no=2,
        )

    # UPDATE job_contract_version on a child rejected by jobs_parent_guard.
    with pytest.raises(psycopg.errors.CheckViolation, match="jobs_parent"):
        conn.execute(
            "UPDATE jobs SET job_contract_version = 2 WHERE job_id = %s",
            (v3_round1,),
        )

    # Demotion guard rejects changing a v3 family with a live child to v2, v1, or non-family.
    with pytest.raises(
        psycopg.errors.CheckViolation,
        match="jobs_family_parent_demotion_with_live_child",
    ):
        conn.execute(
            "UPDATE jobs SET job_contract_version = 2 WHERE job_id = %s",
            (v3_family,),
        )
    with pytest.raises(
        psycopg.errors.CheckViolation,
        match="jobs_family_parent_demotion_with_live_child",
    ):
        conn.execute(
            "UPDATE jobs SET job_contract_version = 1, family_id = NULL, "
            "job_kind = NULL, parent_job_id = NULL, round_no = NULL "
            "WHERE job_id = %s",
            (v3_family,),
        )

    # Non-AGGREGATING v3 family rejects new child inserts.
    v3_closed_family = uuid4()
    _insert_identity_job(
        isolated_database,
        v3_closed_family,
        job_contract_version=3,
        job_kind="family",
        family_id=v3_closed_family,
        parent_job_id=None,
        round_no=None,
        state_name="COMPLETED",
    )
    with pytest.raises(psycopg.errors.CheckViolation, match="aggregating_family"):
        _insert_identity_job(
            isolated_database,
            uuid4(),
            job_contract_version=3,
            job_kind="round",
            family_id=v3_closed_family,
            parent_job_id=v3_closed_family,
            round_no=1,
        )

    # intake_records UNIQUE(family_id) + sha256 CHECK constraints.
    intake_doc = _v3_intake_manifest("c_cpp")
    intake_digest = jsonutil.digest_json(intake_doc)
    bundle_digest = "sha256:" + "c" * 64
    conn.execute(
        "INSERT INTO intake_records "
        "(intake_id, family_id, cve_id, ecosystem, intake_digest, manifest_json, bundle_digest) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (uuid4(), v3_family, "CVE-2024-00017", "c_cpp", intake_digest, Jsonb(intake_doc), bundle_digest),
    )
    with pytest.raises(
        psycopg.errors.UniqueViolation, match="intake_records_family_unique"
    ):
        conn.execute(
            "INSERT INTO intake_records "
            "(intake_id, family_id, cve_id, ecosystem, intake_digest, manifest_json, bundle_digest) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (uuid4(), v3_family, "CVE-2024-00017", "c_cpp", intake_digest, Jsonb(intake_doc), bundle_digest),
        )
    with pytest.raises(
        psycopg.errors.CheckViolation, match="intake_records_digest_format"
    ):
        conn.execute(
            "INSERT INTO intake_records "
            "(intake_id, family_id, cve_id, ecosystem, intake_digest, manifest_json, bundle_digest) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (uuid4(), v3_closed_family, "CVE-2024-00017", "c_cpp", "bad-digest", Jsonb(intake_doc), bundle_digest),
        )
    with pytest.raises(
        psycopg.errors.CheckViolation, match="intake_records_bundle_digest_format"
    ):
        conn.execute(
            "INSERT INTO intake_records "
            "(intake_id, family_id, cve_id, ecosystem, intake_digest, manifest_json, bundle_digest) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (uuid4(), v3_closed_family, "CVE-2024-00017", "c_cpp", intake_digest, Jsonb(intake_doc), "md5:1234"),
        )

    # Clean up raw rows before exercising high-level store/state/workflow/execution.
    conn.execute("DELETE FROM intake_records")
    conn.execute("DELETE FROM jobs")

    # 3. store.submit v3 (targeted_repro -> round 1, guided -> campaign) & FIFO claim_next((2, 3)).
    req_v3_targeted = contracts.parse_request(
        json.dumps(
            {
                "schema_version": 3,
                "cve_id": "CVE-2024-00017",
                "target": {
                    "mode": "cve_auto",
                    "kind": "source",
                    "goal": "t17a targeted repro submit",
                },
                "exploration": {
                    "mode": "targeted_repro",
                    "allowed_mutation_families": ["boundary_value"],
                    "max_rounds": 3,
                    "max_total_seconds": 900,
                    "max_fuzz_seconds": 0,
                },
            }
        )
    )
    sub_v3 = store.submit(dsn, req_v3_targeted)
    assert sub_v3["state"] == "AGGREGATING"
    v3_fam_id = UUID(sub_v3["job_id"])
    v3_child_row = conn.execute(
        "SELECT job_id, job_contract_version, job_kind, round_no, state "
        "FROM jobs WHERE parent_job_id = %s",
        (v3_fam_id,),
    ).fetchone()
    assert v3_child_row is not None
    assert v3_child_row[1:] == (3, "round", 1, "QUEUED")
    v3_child_id = v3_child_row[0]

    req_v2_fixed = contracts.parse_request(
        json.dumps(
            {
                "schema_version": 2,
                "cve_id": "CVE-2099-0001",
                "target": {
                    "kind": "source",
                    "case_id": "fixture-c-parser",
                    "goal": "t17a fifo v2 submit",
                },
                "exploration": {"mode": "fixed"},
            }
        )
    )
    sub_v2 = store.submit(dsn, req_v2_fixed)
    v2_fam_id = UUID(sub_v2["job_id"])

    # FIFO claim across (2, 3): v3 submitted first -> claimed first with job_contract_version & family_id.
    first_claim = state.claim_next(
        dsn,
        "worker-t17a",
        job_contract_versions=(2, 3),
        v2_worker_scope=True,
    )
    assert first_claim is not None
    assert first_claim["job_id"] == v3_child_id
    assert first_claim["job_contract_version"] == 3
    assert first_claim["family_id"] == v3_fam_id

    second_claim = state.claim_next(
        dsn,
        "worker-t17a",
        job_contract_versions=(2, 3),
        v2_worker_scope=True,
    )
    assert second_claim is not None
    assert second_claim["job_contract_version"] == 2
    assert second_claim["family_id"] == v2_fam_id

    # Verify workflow prepare-time blocked whitelist and deduplication of _POLICY_DENIED_REASONS.
    assert not hasattr(workflow, "_POLICY_DENIED_REASONS")
    for code in (
        "UNSUPPORTED_ECOSYSTEM",
        "INTAKE_FAILED",
        "UNSUPPORTED_ORACLE",
        "DRIVER_INVALID",
        "DRIVER_UNAPPROVED",
        "DEPENDENCY_MISMATCH",
    ):
        assert code in workflow._BLOCKED_EVIDENCE_REASONS

    # Verify state.py helpers: _family_terminal_state (v3), _is_policy_denied_round,
    # _HIDDEN_PLAN_SUMMARY_KEYS, record_family_archive_failure.
    assert state._family_terminal_state(
        {"state": "FAILED", "reason_code": "RUN_INCOMPLETE", "job_contract_version": 3}
    ) == ("FAILED", "RUN_INCOMPLETE")
    assert state._family_terminal_state(
        {"state": "FAILED", "reason_code": "BUILD_PATCH_REJECTED", "job_contract_version": 3}
    ) == ("FAILED", "BUILD_PATCH_REJECTED")
    assert state._family_terminal_state(
        {"state": "BLOCKED", "reason_code": "UNSUPPORTED_ECOSYSTEM", "job_contract_version": 3}
    ) == ("BLOCKED", "UNSUPPORTED_ECOSYSTEM")
    assert "DRIVER_UNAPPROVED" in state._POLICY_DENIED_ROUND_REASONS
    assert {"driver_draft_audit", "model_audit"} <= state._HIDDEN_PLAN_SUMMARY_KEYS

    # Human-reviewed round 1 in targeted_repro/fixed is NEVER a policy-denied round.
    round1_blocked = {
        "job_id": v3_child_id,
        "job_kind": "round",
        "round_no": 1,
        "state": "BLOCKED",
        "reason_code": "DRIVER_UNAPPROVED",
    }
    assert state._is_policy_denied_round(round1_blocked, set(), req_v3_targeted) is False
    # Round 2 in targeted_repro IS a policy-denied round when unadmitted.
    round2_blocked = dict(round1_blocked, job_id=uuid4(), round_no=2)
    assert state._is_policy_denied_round(round2_blocked, set(), req_v3_targeted) is True

    # record_family_archive_failure accepts v3 family and rejects v1.
    state.record_family_archive_failure(dsn, v3_fam_id, "v3 transient archive error")
    assert (
        conn.execute(
            "SELECT COUNT(*) FROM audit_events "
            "WHERE job_id = %s AND event_type = 'family_archive_failed'",
            (v3_fam_id,),
        ).fetchone()[0]
        == 1
    )

    # 4. freeze_plan + status() driver_source visibility + child vs family BLOCKED split.
    evidence_root = tmp_path / "evidence"
    monkeypatch.setenv("DATACON_EVIDENCE_ROOT", str(evidence_root))

    conn.execute(
        "INSERT INTO intake_records "
        "(intake_id, family_id, cve_id, ecosystem, intake_digest, manifest_json, bundle_digest) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (uuid4(), v3_fam_id, "CVE-2024-00017", "c_cpp", intake_digest, Jsonb(intake_doc), bundle_digest),
    )
    conn.execute(
        "UPDATE jobs SET ecosystem = 'c_cpp', toolchain_profile = 'c_cpp-clang19-v2', "
        "intake_digest = %s WHERE job_id = %s",
        (intake_digest, v3_fam_id),
    )
    plan_v3, env_v3, plan_v3_digest = _v3_plan_and_envelope(
        v3_fam_id, intake_digest=intake_digest, driver_origin="llm_drafted"
    )
    model_audit_v3, draft_audit_v3 = _v3_model_audit_and_draft_audit(
        str(v3_child_id), plan_v3["driver_digest"]
    )
    plan_summary_v3 = {
        **contracts.plan_summary(plan_v3),
        "risk_banner": "LLM_DRAFTED_DRIVER",
        "driver_source": "int main(void) { return 0; }\n",
        "driver_draft_audit": draft_audit_v3,
        "model_audit": model_audit_v3,
    }
    assert state.freeze_plan(
        dsn,
        v3_child_id,
        generation=first_claim["generation"],
        plan=plan_v3,
        plan_digest=plan_v3_digest,
        summary=plan_summary_v3,
        envelope=env_v3,
    )

    # status() exposes driver_source ONLY on _family_status while awaiting review,
    # hides driver_draft_audit & model_audit everywhere, and hides driver_source on child status.
    fam_status = state.status(dsn, v3_fam_id)
    assert fam_status is not None
    assert fam_status["pending_plan"]["summary"]["driver_source"] == "int main(void) { return 0; }\n"
    assert "driver_draft_audit" not in fam_status["pending_plan"]["summary"]
    assert "model_audit" not in fam_status["pending_plan"]["summary"]

    child_status = state.status(dsn, v3_child_id)
    assert child_status is not None
    assert "driver_source" not in child_status["pending_plan"]["summary"]
    assert "driver_draft_audit" not in child_status["pending_plan"]["summary"]
    assert "model_audit" not in child_status["pending_plan"]["summary"]

    # Rejecting review triggers cross-process child + family BLOCKED bundles that pass verify_bundle v3.
    review_outcome = state.record_review(
        dsn,
        v3_fam_id,
        plan_digest=plan_v3_digest,
        decision="reject",
        reviewer_id="reviewer-t17a",
    )
    assert review_outcome.status == "applied"
    assert review_outcome.state == "BLOCKED"

    # After rejection (non-awaiting), driver_source is no longer exposed on family status.
    fam_status_after = state.status(dsn, v3_fam_id)
    assert fam_status_after is not None
    assert "pending_plan" not in fam_status_after

    child_after = state.load_job(dsn, v3_child_id)
    fam_after = state.load_job(dsn, v3_fam_id)
    assert child_after is not None and child_after["evidence_status"] == "archived"
    assert fam_after is not None and fam_after["evidence_status"] == "archived"

    verified_child_blocked = evidence.verify_bundle(child_after["evidence_path"])
    assert verified_child_blocked.manifest["schema_version"] == 3
    assert "driver/draft_audit.json" in verified_child_blocked.file_data
    assert "model/audit.json" in verified_child_blocked.file_data
    draft_loaded = json.loads(verified_child_blocked.file_data["driver/draft_audit.json"])
    assert draft_loaded["approved_by_review_digest"] is None

    verified_fam_blocked = evidence.verify_bundle(fam_after["evidence_path"])
    assert verified_fam_blocked.manifest["schema_version"] == 3
    assert "driver/draft_audit.json" not in verified_fam_blocked.file_data
    assert "model/audit.json" not in verified_fam_blocked.file_data
    assert "intake/manifest.json" in verified_fam_blocked.file_data

    # execution._budget_family_id returns family_id for v3 children (never falls into v1 None).
    fake_v3_ctx = SimpleNamespace(
        job={
            "job_id": v3_child_id,
            "job_contract_version": 3,
            "job_kind": "round",
            "family_id": v3_fam_id,
            "request": req_v3_targeted,
        },
        plan=plan_v3,
    )
    assert execution._budget_family_id(fake_v3_ctx) == str(v3_fam_id)

    # 5. targeted_repro: round 1 BLOCKED converges immediately; round 1 INCONCLUSIVE +
    #    record_family_transition_decision(campaign_job_id=None) JSONB null + archive_family v3 (11 keys).
    sub_blocked_r1 = store.submit(dsn, req_v3_targeted)
    fam_b_id = UUID(sub_blocked_r1["job_id"])
    child_b_id = conn.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (fam_b_id,)
    ).fetchone()[0]
    plan_b, _, plan_b_digest = _v3_plan_and_envelope(
        fam_b_id, intake_digest=intake_digest, driver_origin="fix_commit_test_diff"
    )
    conn.execute(
        "INSERT INTO plans (plan_id, job_id, plan_digest, plan, summary) "
        "VALUES (%s, %s, %s, %s, %s)",
        (uuid4(), child_b_id, plan_b_digest, Jsonb(plan_b), Jsonb({})),
    )
    conn.execute(
        "UPDATE jobs SET state = 'BLOCKED', stage = 'blocked', "
        "reason_code = 'DRIVER_UNAPPROVED', workflow_synced = true, "
        "evidence_status = 'archived', evidence_path = %s, evidence_digest = %s "
        "WHERE job_id = %s",
        (str(tmp_path / "r1-blocked"), "sha256:" + "f" * 64, child_b_id),
    )
    conv_b = state.converge_families_detailed(dsn, evidence_root=evidence_root)
    assert str(fam_b_id) in conv_b.terminated
    assert state.load_job(dsn, fam_b_id)["state"] == "BLOCKED"

    # Now test targeted_repro round 1 INCONCLUSIVE -> no_next_round(campaign_job_id=None) -> archive_family v3 (11 keys).
    sub_inc = store.submit(dsn, req_v3_targeted)
    fam_inc_id = UUID(sub_inc["job_id"])
    child_inc_id = conn.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (fam_inc_id,)
    ).fetchone()[0]
    conn.execute(
        "UPDATE jobs SET ecosystem = 'c_cpp', toolchain_profile = 'c_cpp-clang19-v2', "
        "intake_digest = %s WHERE job_id = %s",
        (intake_digest, fam_inc_id),
    )
    plan_inc, env_inc, plan_inc_digest = _v3_plan_and_envelope(
        fam_inc_id, intake_digest=intake_digest, driver_origin="fix_commit_test_diff"
    )
    conn.execute(
        "INSERT INTO plans (plan_id, job_id, plan_digest, plan, summary) "
        "VALUES (%s, %s, %s, %s, %s)",
        (uuid4(), child_inc_id, plan_inc_digest, Jsonb(plan_inc), Jsonb({})),
    )
    conn.execute(
        "INSERT INTO family_envelopes (envelope_id, family_id, envelope_digest, envelope_json, status) "
        "VALUES (%s, %s, %s, %s, 'approved')",
        (uuid4(), fam_inc_id, contracts.envelope_digest(env_inc), Jsonb(env_inc)),
    )
    conn.execute(
        "INSERT INTO family_approvals (approval_id, family_id, approval_digest, envelope_digest, "
        "first_plan_digest, reviewer_id, decided_at) "
        "VALUES (%s, %s, %s, %s, %s, 'rev-t17a', clock_timestamp())",
        (uuid4(), fam_inc_id, "sha256:" + "1" * 64, contracts.envelope_digest(env_inc), plan_inc_digest),
    )
    state.initialize_budget_ledger(dsn, fam_inc_id, max_total_seconds=900, max_fuzz_seconds=0)
    conn.execute(
        "UPDATE jobs SET state = 'INCONCLUSIVE', stage = 'done', verdict = 'INCONCLUSIVE', "
        "verdict_reason = 'EVIDENCE_INCOMPLETE', workflow_synced = true, "
        "evidence_status = 'archived', evidence_path = %s, evidence_digest = %s "
        "WHERE job_id = %s",
        (str(tmp_path / "r1-inc"), "sha256:" + "2" * 64, child_inc_id),
    )
    dec = state.record_family_transition_decision(
        dsn,
        fam_inc_id,
        campaign_job_id=None,
        after_round_no=1,
        decision="no_next_round",
        reason_code="NO_REMAINING_SEEDS",
        candidate_seed_count=0,
    )
    assert dec["campaign_job_id"] is None
    # Verify real JSON null in audit_events (never string "None").
    raw_null_check = conn.execute(
        "SELECT detail->'campaign_job_id' = 'null'::jsonb, detail->>'campaign_job_id' "
        "FROM audit_events WHERE job_id = %s AND event_type = 'family_transition_decided'",
        (fam_inc_id,),
    ).fetchone()
    assert raw_null_check == (True, None)

    archived_fam = state.archive_family(dsn, fam_inc_id, evidence_root=evidence_root)
    assert archived_fam["state"] == "COMPLETED"
    fam_index = evidence.load_family_index(archived_fam["evidence_path"])
    assert fam_index.document["schema_version"] == 3
    assert len(fam_index.document) == 11
    assert fam_index.document["ecosystem"] == "c_cpp"
    assert fam_index.document["intake_digest"] == intake_digest

    # 5b. Review findings regression coverage:
    # (a) UNSUPPORTED_ECOSYSTEM child -> family convergence preserves detected_ecosystem
    #     and archives valid v3 BLOCKED bundles on both child and family (no overwrite to FAILED).
    conn.execute("UPDATE jobs SET workflow_synced = true WHERE state = 'BLOCKED'")
    sub_unsup_eco = store.submit(dsn, req_v3_targeted)
    fam_eco_id = UUID(sub_unsup_eco["job_id"])
    child_eco_id = conn.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (fam_eco_id,)
    ).fetchone()[0]
    eco_claim = state.claim_next(
        dsn, "worker-eco", job_contract_versions=(2, 3), v2_worker_scope=True
    )
    assert eco_claim is not None and eco_claim["job_id"] == child_eco_id
    state.block_job(
        dsn,
        child_eco_id,
        generation=eco_claim["generation"],
        reason_code="UNSUPPORTED_ECOSYSTEM",
        message="detected unsupported ecosystem java",
        audit_detail={"detected_ecosystem": "java"},
    )
    assert execution.record_blocked(
        dsn,
        child_eco_id,
        reason_code="UNSUPPORTED_ECOSYSTEM",
        message="detected unsupported ecosystem java",
        generation=eco_claim["generation"],
    )
    assert state.finalize_workflow(dsn, child_eco_id, eco_claim["generation"])
    conv_eco = state.converge_families_detailed(dsn, evidence_root=evidence_root)
    assert str(fam_eco_id) in conv_eco.terminated
    assert workflow.recover_unarchived_blocked_families(dsn) >= 1
    fam_eco_row = state.load_job(dsn, fam_eco_id)
    assert fam_eco_row is not None
    assert fam_eco_row["state"] == "BLOCKED"
    assert fam_eco_row["reason_code"] == "UNSUPPORTED_ECOSYSTEM"
    assert fam_eco_row["evidence_status"] == "archived"
    verified_fam_eco = evidence.verify_bundle(fam_eco_row["evidence_path"])
    assert verified_fam_eco.manifest["ecosystem"] is None
    assert verified_fam_eco.manifest["intake_digest"] is None
    assert json.loads(verified_fam_eco.file_data["report.json"])["detected_ecosystem"] == "java"

    # (b) store.submit v3 binary target (BLOCKED/UNSUPPORTED_TARGET) & guided mode (campaign child).
    req_v3_binary = contracts.parse_request(
        json.dumps(
            {
                "schema_version": 3,
                "cve_id": "CVE-2024-00018",
                "target": {"mode": "cve_auto", "kind": "binary", "goal": "binary target"},
            }
        )
    )
    sub_v3_bin = store.submit(dsn, req_v3_binary)
    assert sub_v3_bin["state"] == "BLOCKED"
    bin_row = state.load_job(dsn, UUID(sub_v3_bin["job_id"]))
    assert bin_row is not None and bin_row["evidence_status"] == "archived"
    assert evidence.verify_bundle(bin_row["evidence_path"]).manifest["schema_version"] == 3

    req_v3_guided = contracts.parse_request(
        json.dumps(
            {
                "schema_version": 3,
                "cve_id": "CVE-2024-00019",
                "target": {"mode": "cve_auto", "kind": "source", "goal": "guided target"},
                "exploration": {
                    "mode": "guided",
                    "allowed_mutation_families": ["byte_flip"],
                    "max_rounds": 2,
                    "max_total_seconds": 600,
                    "max_fuzz_seconds": 120,
                },
            }
        )
    )
    sub_v3_guided = store.submit(dsn, req_v3_guided)
    guided_child = conn.execute(
        "SELECT job_contract_version, job_kind, round_no FROM jobs WHERE parent_job_id = %s",
        (UUID(sub_v3_guided["job_id"]),),
    ).fetchone()
    assert guided_child == (3, "campaign", None)

    # (c) v3 propose_envelope (rejects immutable anchor drift / widening, accepts tightening),
    #     create_round_child + workflow.derive_and_admit_round (source_bundle_digest & DRIVER_UNAPPROVED),
    #     and archive_family fallback for intake_digest when jobs.ecosystem is set.
    sub_v3_multi = store.submit(dsn, req_v3_targeted)
    fam_m_id = UUID(sub_v3_multi["job_id"])
    r1_m_id = conn.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (fam_m_id,)
    ).fetchone()[0]
    plan_m1, env_m1, plan_m1_digest = _v3_plan_and_envelope(
        fam_m_id, intake_digest=intake_digest, driver_origin="fix_commit_test_diff"
    )
    # freeze_plan rejects first plan with max_build_diagnose_rounds > envelope.max_build_diagnose_rounds.
    tight_diag_env = dict(env_m1, max_build_diagnose_rounds=1)
    tight_diag_plan = dict(
        plan_m1, envelope_digest=contracts.envelope_digest(tight_diag_env)
    )
    conn.execute(
        "UPDATE jobs SET state = 'PREPARING', generation = 1, lease_owner = 'w-m', "
        "lease_expires_at = clock_timestamp() + interval '10 minutes' WHERE job_id = %s",
        (r1_m_id,),
    )
    with pytest.raises(state.StateError, match="max_build_diagnose_rounds"):
        state.freeze_plan(
            dsn,
            r1_m_id,
            generation=1,
            plan=tight_diag_plan,
            plan_digest=contracts.plan_digest(tight_diag_plan),
            summary=contracts.plan_summary(tight_diag_plan),
            envelope=tight_diag_env,
        )
    assert state.freeze_plan(
        dsn,
        r1_m_id,
        generation=1,
        plan=plan_m1,
        plan_digest=plan_m1_digest,
        summary=contracts.plan_summary(plan_m1),
        envelope=env_m1,
    )
    app_outcome = state.record_review(
        dsn,
        fam_m_id,
        plan_digest=plan_m1_digest,
        decision="approve",
        reviewer_id="rev-multi",
    )
    assert app_outcome.status == "applied"
    approval_tail_digest = conn.execute(
        "SELECT approval_digest FROM family_approvals WHERE family_id = %s",
        (fam_m_id,),
    ).fetchone()[0]

    # propose_envelope rejects changing oracle_spec_digest, driver_digest, ecosystem, toolchain_profile,
    # widening max_build_diagnose_rounds, or widening targeted_repro -> guided.
    for field, bad_val in (
        ("driver_digest", "sha256:" + "9" * 64),
        ("oracle_spec_digest", "sha256:" + "8" * 64),
        ("ecosystem", "python"),
        ("toolchain_profile", "c_cpp-clang19-v1"),
        ("max_build_diagnose_rounds", 3),
    ):
        bad_env = dict(env_m1, **{field: bad_val})
        with pytest.raises(state.StateError):
            state.propose_envelope(dsn, fam_m_id, bad_env)
    with pytest.raises(state.StateError):
        state.propose_envelope(
            dsn,
            fam_m_id,
            dict(
                env_m1,
                mode="guided",
                seed_corpus_digest="sha256:" + "7" * 64,
                fuzz_image_digest="sha256:" + "6" * 64,
                max_fuzz_seconds=60,
            ),
        )

    # Mark round 1 INCONCLUSIVE + archived so targeted_repro can derive round 2.
    conn.execute(
        "UPDATE jobs SET state = 'INCONCLUSIVE', stage = 'done', verdict = 'INCONCLUSIVE', "
        "verdict_reason = 'EVIDENCE_INCOMPLETE', workflow_synced = true, "
        "evidence_status = 'archived', evidence_path = %s, evidence_digest = %s "
        "WHERE job_id = %s",
        (str(tmp_path / "m-r1"), "sha256:" + "4" * 64, r1_m_id),
    )
    # Derive round 2 via workflow.derive_and_admit_round with source_bundle_digest (recomputable=False).
    plan_m2, _, _ = _v3_plan_and_envelope(
        fam_m_id,
        intake_digest=intake_digest,
        driver_origin="fix_commit_test_diff",
        round_no=2,
        parent_approval_digest=approval_tail_digest,
    )
    r2_derived = workflow.derive_and_admit_round(
        dsn,
        family_id=fam_m_id,
        round_no=2,
        plan=plan_m2,
        envelope=env_m1,
        seed_digest=plan_m2["inputs"]["candidate"],
        experiment=None,
        recomputable=False,
        source_bundle_digest="sha256:" + "4" * 64,
    )
    assert r2_derived["admitted"] is True
    assert r2_derived["state"] == "READY"
    assert state.get_admission(dsn, UUID(r2_derived["job_id"]))["supporting_bundle_digest"] == "sha256:" + "4" * 64

    # Verify _admit_derived_round preserves DRIVER_UNAPPROVED (never rewrites to ADMISSION_DENIED).
    assert "DRIVER_UNAPPROVED" in workflow._DENIED_ROUND_BLOCK_REASONS
    conn.execute(
        "UPDATE jobs SET state = 'INCONCLUSIVE', stage = 'done', verdict = 'INCONCLUSIVE', "
        "verdict_reason = 'EVIDENCE_INCOMPLETE', workflow_synced = true, "
        "evidence_status = 'archived', evidence_path = %s, evidence_digest = %s "
        "WHERE job_id = %s",
        (str(tmp_path / "m-r2"), "sha256:" + "5" * 64, UUID(r2_derived["job_id"])),
    )
    plan_m3, _, plan_m3_digest = _v3_plan_and_envelope(
        fam_m_id,
        intake_digest=intake_digest,
        driver_origin="fix_commit_test_diff",
        round_no=3,
        parent_approval_digest=approval_tail_digest,
    )
    r3_created = state.create_round_child(
        dsn, family_id=fam_m_id, round_no=3, plan=plan_m3
    )
    r3_id = UUID(r3_created["job_id"])
    # Tamper stored plan driver_digest to trigger DRIVER_UNAPPROVED during admission.
    tampered_plan_m3 = dict(plan_m3, driver_digest="sha256:" + "0" * 64)
    conn.execute(
        "UPDATE plans SET plan = %s WHERE job_id = %s",
        (Jsonb(tampered_plan_m3), r3_id),
    )
    r3_denied = workflow._admit_derived_round(
        dsn,
        job_id=r3_id,
        family_id=fam_m_id,
        round_no=3,
        admission_inputs={
            "envelope": env_m1,
            "seed_digest": plan_m3["inputs"]["candidate"],
            "recomputable": False,
            "source_bundle_digest": "sha256:" + "4" * 64,
        },
        run_root=None,
    )
    assert r3_denied["admitted"] is False
    assert r3_denied["reason_code"] == "DRIVER_UNAPPROVED"
    assert state.load_job(dsn, r3_id)["reason_code"] == "DRIVER_UNAPPROVED"

    # (d) archive_family v3 resolves intake_digest from first plan even when jobs.ecosystem is set.
    conn.execute(
        "UPDATE jobs SET ecosystem = 'c_cpp', intake_digest = NULL WHERE job_id = %s",
        (fam_m_id,),
    )
    conn.execute(
        "UPDATE jobs SET workflow_synced = true WHERE job_id = %s",
        (r3_id,),
    )
    archived_m = state.archive_family(dsn, fam_m_id, evidence_root=evidence_root)
    assert evidence.load_family_index(archived_m["evidence_path"]).document["intake_digest"] == intake_digest

    # (e) execution.record_blocked rejects cross-version plan.schema_version != job_contract_version.
    cross_v2_id = uuid4()
    conn.execute(
        "INSERT INTO jobs (job_id, request, state, stage, reason_code, workflow_synced, "
        "job_contract_version, family_id, job_kind) "
        "VALUES (%s, %s, 'BLOCKED', 'blocked', 'POLICY_DENIED', false, 2, %s, 'family')",
        (cross_v2_id, Jsonb({"schema_version": 2}), cross_v2_id),
    )
    conn.execute(
        "INSERT INTO plans (plan_id, job_id, plan_digest, plan, summary) "
        "VALUES (%s, %s, %s, %s, %s)",
        (uuid4(), cross_v2_id, plan_m1_digest, Jsonb(plan_m1), Jsonb({})),
    )
    with pytest.raises(state.UnsupportedContractVersion):
        execution.record_blocked(
            dsn, cross_v2_id, reason_code="POLICY_DENIED", message="cross version plan"
        )

    # (f) expire_review v3 (REVIEW_EXPIRED + llm_drafted) archives valid child + family BLOCKED bundles.
    sub_exp = store.submit(dsn, req_v3_targeted)
    fam_exp_id = UUID(sub_exp["job_id"])
    child_exp_id = conn.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (fam_exp_id,)
    ).fetchone()[0]
    conn.execute(
        "UPDATE jobs SET state = 'PREPARING', generation = 1, lease_owner = 'w-exp', "
        "lease_expires_at = clock_timestamp() + interval '10 minutes' WHERE job_id = %s",
        (child_exp_id,),
    )
    plan_exp, env_exp, plan_exp_digest = _v3_plan_and_envelope(
        fam_exp_id, intake_digest=intake_digest, driver_origin="llm_drafted"
    )
    ma_exp, da_exp = _v3_model_audit_and_draft_audit(
        str(child_exp_id), plan_exp["driver_digest"]
    )
    assert state.freeze_plan(
        dsn,
        child_exp_id,
        generation=1,
        plan=plan_exp,
        plan_digest=plan_exp_digest,
        summary={
            **contracts.plan_summary(plan_exp),
            "driver_draft_audit": da_exp,
            "model_audit": ma_exp,
        },
        envelope=env_exp,
    )
    conn.execute(
        "UPDATE jobs SET review_deadline_at = clock_timestamp() - interval '1 minute' "
        "WHERE job_id = %s",
        (child_exp_id,),
    )
    assert state.expire_review(dsn, child_exp_id, generation=1) is True
    exp_child_row = state.load_job(dsn, child_exp_id)
    exp_fam_row = state.load_job(dsn, fam_exp_id)
    assert exp_child_row is not None and exp_child_row["reason_code"] == "REVIEW_EXPIRED"
    assert exp_child_row["evidence_status"] == "archived"
    assert exp_fam_row is not None and exp_fam_row["reason_code"] == "REVIEW_EXPIRED"
    assert exp_fam_row["evidence_status"] == "archived"
    v_exp_child = evidence.verify_bundle(exp_child_row["evidence_path"])
    assert "driver/draft_audit.json" in v_exp_child.file_data
    assert "model/audit.json" in v_exp_child.file_data
    v_exp_fam = evidence.verify_bundle(exp_fam_row["evidence_path"])
    assert "driver/draft_audit.json" not in v_exp_fam.file_data
    assert "model/audit.json" not in v_exp_fam.file_data

    # 6. _ACTIVE_SLOT_SQL counts non-terminal / unsynced-BLOCKED IN (2, 3) rows accurately.
    conn.execute("DELETE FROM audit_events")
    conn.execute("DELETE FROM admissions")
    conn.execute("DELETE FROM budget_charges")
    conn.execute("DELETE FROM budget_ledger")
    conn.execute("DELETE FROM family_approvals")
    conn.execute("DELETE FROM family_envelopes")
    conn.execute("DELETE FROM reviews")
    conn.execute("DELETE FROM plans")
    conn.execute("DELETE FROM intake_records")
    conn.execute("DELETE FROM jobs")

    release_store = state.ReleaseStore(dsn)
    assert release_store.active_slots() == 0

    drain_v2_fam = UUID(store.submit(dsn, req_v2_fixed)["job_id"])
    drain_v3_fam = UUID(store.submit(dsn, req_v3_targeted)["job_id"])
    # Each family has 1 QUEUED child -> 2 active slots (families not double-counted).
    assert release_store.active_slots() == 2

    # Mark children terminal+synced -> both AGGREGATING families become residual active slots.
    conn.execute(
        "UPDATE jobs SET state = 'FAILED', stage = 'failed', workflow_synced = true "
        "WHERE parent_job_id IN (%s, %s)",
        (drain_v2_fam, drain_v3_fam),
    )
    assert release_store.active_slots() == 2

    # Unsynced BLOCKED v3 family also counts; synced BLOCKED v2 family does not.
    conn.execute(
        "UPDATE jobs SET state = 'BLOCKED', stage = 'blocked', workflow_synced = true "
        "WHERE job_id = %s",
        (drain_v2_fam,),
    )
    conn.execute(
        "UPDATE jobs SET state = 'BLOCKED', stage = 'blocked', workflow_synced = false "
        "WHERE job_id = %s",
        (drain_v3_fam,),
    )
    assert release_store.active_slots() == 1

    conn.execute(
        "UPDATE jobs SET workflow_synced = true WHERE job_id = %s",
        (drain_v3_fam,),
    )
    assert release_store.active_slots() == 0

