"""PostgreSQL persistence for the task entry point."""

from __future__ import annotations

import json
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Jsonb

from datacon import contracts, state


def initial_state(request: dict) -> tuple[str, str | None]:
    """Return the submit-time state and reason code for a valid request.

    Binary targets are structurally valid but outside the MVP scope, so they
    are archived as BLOCKED instead of being queued for a Supervisor.
    """
    if request["target"]["kind"] == "binary":
        return "BLOCKED", "UNSUPPORTED_TARGET"
    return "QUEUED", None


def _require_normalized_family_request(
    request: dict, *, schema_version: int
) -> None:
    """Refuse a v2/v3 request that is not exactly ``contracts.parse_request``'s output.

    The CLI and release paths always submit a parsed request; a direct Python
    caller must too. Re-validating with the contract's own parser (rather than
    a second rule set here) rejects an unknown ``exploration.mode``, missing
    ``limits`` or an unfilled ``exploration`` block before anything is
    written, so a family never gets a first child no worker can claim or a
    ceiling the envelope recheck reads differently (S-3).
    """
    try:
        normalized = contracts.parse_request(json.dumps(request, allow_nan=False))
    except (TypeError, ValueError) as error:
        raise contracts.InvalidRequest(
            f"store.submit requires a valid v{schema_version} request: {error}"
        ) from error
    if normalized != request:
        raise contracts.InvalidRequest(
            f"store.submit requires a normalized v{schema_version} request "
            "(the output of contracts.parse_request)"
        )


def _require_normalized_v2(request: dict) -> None:
    _require_normalized_family_request(
        request, schema_version=contracts.SCHEMA_VERSION_V2
    )


def _submit_family(
    dsn: str,
    request: dict,
    *,
    schema_version: int,
    operator_id: str | None = None,
) -> dict:
    """Insert a v2 or v3 family row and its QUEUED first child in one transaction.

    A family submit creates one family job and, in the same transaction, its
    QUEUED first child (``guided`` -> ``campaign``, ``fixed``/``targeted_repro``
    -> ``round 1``); the first plan is frozen later by the worker's prepare
    entry, so this path must not depend on ``initial_state`` nor write a plan.
    Binary targets remain structurally valid but outside the MVP scope; they
    get the same family identity, archived as BLOCKED like a v1 submit.
    """
    _require_normalized_family_request(request, schema_version=schema_version)
    family_id = uuid4()
    binary = request["target"]["kind"] == "binary"
    job_state = "BLOCKED" if binary else "AGGREGATING"
    reason_code = "UNSUPPORTED_TARGET" if binary else None
    with psycopg.connect(dsn, connect_timeout=5) as connection:
        # Same transaction-scoped release lock as the v1 path and claim_next.
        connection.execute(
            "SELECT pg_advisory_xact_lock_shared(hashtext(%s))",
            (state.RELEASE_LOCK_PREFIX + state.RELEASE_ENVIRONMENT,),
        )
        connection.execute(
            "INSERT INTO jobs "
            "(job_id, request, state, stage, reason_code, operator_id, "
            "workflow_synced, job_contract_version, family_id, job_kind, "
            "parent_job_id, round_no) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                family_id,
                Jsonb(request),
                job_state,
                "family",
                reason_code,
                operator_id,
                True,
                schema_version,
                family_id,
                "family",
                None,
                None,
            ),
        )
        exploration = request.get("exploration")
        guided = isinstance(exploration, dict) and exploration.get("mode") == "guided"
        if not binary:
            # guided -> campaign; fixed / targeted_repro -> round 1 (QUEUED).
            job_kind, round_no = ("campaign", None) if guided else ("round", 1)
            connection.execute(
                "INSERT INTO jobs "
                "(job_id, request, state, reason_code, operator_id, "
                "workflow_synced, job_contract_version, family_id, job_kind, "
                "parent_job_id, round_no) "
                "VALUES (%s, %s, 'QUEUED', NULL, %s, false, %s, %s, %s, %s, %s)",
                (
                    uuid4(),
                    Jsonb(request),
                    operator_id,
                    schema_version,
                    family_id,
                    job_kind,
                    family_id,
                    round_no,
                ),
            )
    if binary:
        # A submit-time rejection never enters a worker claim, so it has no
        # lease and must use the same direct blocked-evidence path as v1. A
        # family row has no plan yet; record_blocked tolerates that and archives
        # the block without inventing one.
        from datacon import execution

        execution.record_blocked(
            dsn,
            family_id,
            generation=0,
            reason_code="UNSUPPORTED_TARGET",
            message=(
                "binary targets are not supported; only source targets can be "
                "analyzed"
            ),
        )
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            current = connection.execute(
                "SELECT state FROM jobs WHERE job_id = %s", (family_id,)
            ).fetchone()
        if current is not None:
            job_state = current[0]
    return {"job_id": str(family_id), "state": job_state}


def _submit_v2(dsn: str, request: dict, *, operator_id: str | None = None) -> dict:
    return _submit_family(
        dsn,
        request,
        schema_version=contracts.SCHEMA_VERSION_V2,
        operator_id=operator_id,
    )


def submit(dsn: str, request: dict, *, operator_id: str | None = None) -> dict:
    """Insert one job and return its identity and initial state."""
    if not isinstance(request, dict):
        raise contracts.InvalidRequest("request must be a JSON object")
    schema_version = request.get("schema_version")
    if type(schema_version) is not int or schema_version not in (
        contracts.SCHEMA_VERSION,
        contracts.SCHEMA_VERSION_V2,
        contracts.SCHEMA_VERSION_V3,
    ):
        raise contracts.InvalidRequest(
            f"unsupported schema_version: {schema_version!r}; "
            "supported versions are 1, 2 and 3"
        )
    if schema_version in (
        contracts.SCHEMA_VERSION_V2,
        contracts.SCHEMA_VERSION_V3,
    ):
        return _submit_family(
            dsn,
            request,
            schema_version=schema_version,
            operator_id=operator_id,
        )
    job_id = uuid4()
    job_state, reason_code = initial_state(request)
    with psycopg.connect(dsn, connect_timeout=5) as connection:
        # A submit may run while a release is being promoted. Take the shared
        # side of the same release lock that claim_next takes so a promotion
        # holding the exclusive side cannot interleave with a new job going
        # in; submit waits for the promotion and then targets the new release.
        # The lock is transaction-scoped and released when the with block
        # commits, after the INSERT.
        connection.execute(
            "SELECT pg_advisory_xact_lock_shared(hashtext(%s))",
            (state.RELEASE_LOCK_PREFIX + state.RELEASE_ENVIRONMENT,),
        )
        connection.execute(
            "INSERT INTO jobs "
            "(job_id, request, state, reason_code, operator_id, workflow_synced) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (
                job_id,
                Jsonb(request),
                job_state,
                reason_code,
                operator_id,
                job_state == "BLOCKED",
            ),
        )
    if job_state == "BLOCKED":
        # Submit-time rejection never enters a worker claim, so it has no lease
        # and cannot use the execution archive path. Archive the standalone
        # blocked evidence bundle and record it directly.
        from datacon import execution

        execution.record_blocked(
            dsn,
            job_id,
            generation=0,
            reason_code=reason_code or "UNSUPPORTED_TARGET",
            message=(
                "binary targets are not supported; only source targets can be "
                "analyzed"
            ),
        )
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            current = connection.execute(
                "SELECT state FROM jobs WHERE job_id = %s", (job_id,)
            ).fetchone()
        if current is not None:
            job_state = current[0]
    return {"job_id": str(job_id), "state": job_state}


def status(dsn: str, job_id: UUID) -> dict | None:
    """Read one job; return None when the identifier is unknown."""
    return state.status(dsn, job_id)
