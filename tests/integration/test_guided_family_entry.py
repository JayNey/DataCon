"""T12 (改9 增补): a guided family runs end to end from its own submit.

``datacon submit`` of a guided v2 request creates the family and its campaign
child; the worker prepares the campaign (offline analysis → campaign plan +
envelope from the case registry → frozen, awaiting review); a human approves
the family; the worker then runs the campaign, derives and admits round 1,
replays it and archives the family. Marker group ``postgres`` (fake sandbox,
fake step clock). Registered in docs/spec/v0.2/test-plan-delta.md.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from datacon import contracts, evidence, execution, fuzz, jsonutil, state, store, workflow

_CONTRACT_DIR = str(Path(__file__).resolve().parents[1] / "contract")
if _CONTRACT_DIR not in sys.path:
    sys.path.append(_CONTRACT_DIR)

from test_build_spec_execution import (  # noqa: E402
    FIXTURE_CASES,
    _configure_isolated_roots,
)
from test_fuzz import (  # noqa: E402
    _Clock,
    _FakeCampaignSandbox,
    assert_registry_binding_fails_closed,
)

pytestmark = pytest.mark.postgres

# The fixture build's reviewed shell face (both versions, normalized).
FIXTURE_SHELL_FACE = b"datacon-build-runner: warning: chmod -R u+w /work failed\n"


def _guided_request() -> dict:
    manifest = json.loads((FIXTURE_CASES / "manifest.json").read_text())
    return contracts.parse_request(
        json.dumps(
            {
                "schema_version": 2,
                "cve_id": manifest["cve_id"],
                "target": {
                    "kind": "source",
                    "case_id": "fixture-c-parser",
                    "goal": "search the parser with the fixed fuzz shim",
                },
                "limits": manifest["limits"],
                "exploration": {
                    "mode": "guided",
                    "allowed_mutation_families": ["byte_flip", "length_boundary"],
                    "max_rounds": 8,
                    "max_total_seconds": 900,
                    "max_fuzz_seconds": 60,
                },
            }
        )
    )


def _children(database, family_id):
    return {
        (row[0], row[1]): (row[2], row[3])
        for row in database.connection.execute(
            "SELECT job_kind, round_no, job_id, state FROM jobs "
            "WHERE parent_job_id = %s",
            (family_id,),
        ).fetchall()
    }


def test_guided_submit_runs_end_to_end_through_human_review(
    isolated_database, tmp_path, monkeypatch
):
    database = isolated_database
    run_root, _evidence_root = _configure_isolated_roots(tmp_path, monkeypatch)
    monkeypatch.setenv("DATACON_CASE_ROOT", str(FIXTURE_CASES))
    clock = _Clock()
    monkeypatch.setattr(execution, "STEP_CLOCK", clock)
    sandboxes: list[_FakeCampaignSandbox] = []

    def _factory(**kwargs):
        sandbox = _FakeCampaignSandbox(
            crashes=(b"ABCD\n",),
            clock=clock,
            image_digest=kwargs["image"].split("@", 1)[1],
            build_recipe_digest="sha256:" + "0" * 64,
            faces={"vulnerable": FIXTURE_SHELL_FACE, "fixed": FIXTURE_SHELL_FACE},
            face_name="shell-face.log",
        )
        sandboxes.append(sandbox)
        return sandbox

    monkeypatch.setattr(execution, "DockerSandbox", _factory)

    def _worker():
        return workflow.run_worker(
            database.dsn, once=True, case_root=str(FIXTURE_CASES), run_root=str(run_root)
        )

    submitted = store.submit(database.dsn, _guided_request())
    family_id = submitted["job_id"]
    assert submitted["state"] == "AGGREGATING"
    children = _children(database, family_id)
    assert set(children) == {("campaign", None)}, children
    campaign_id, campaign_state = children[("campaign", None)]
    assert campaign_state == "QUEUED"

    # The worker prepares the campaign: plan + envelope frozen, awaiting review.
    _worker()
    campaign = state.load_job(database.dsn, campaign_id)
    assert campaign["state"] == "AWAITING_REVIEW", campaign
    plan_row = state.get_plan(database.dsn, campaign_id)
    plan = plan_row["plan"]
    assert plan["schema_version"] == 2 and plan["round_no"] is None
    assert plan["inputs"] is None and plan["build_ref"] is None
    assert plan["parent_approval_digest"] is None
    registry = json.loads((FIXTURE_CASES / "registry.json").read_text())
    assert plan["build_spec"] == registry["cases"]["fixture-c-parser"]["build_spec"]
    envelope_row = database.connection.execute(
        "SELECT envelope_json, status FROM family_envelopes WHERE family_id = %s",
        (family_id,),
    ).fetchone()
    envelope, envelope_status = envelope_row
    assert envelope_status == "pending"
    assert contracts.envelope_digest(envelope) == plan["envelope_digest"]
    manifest = json.loads((FIXTURE_CASES / "manifest.json").read_text())
    assert envelope["harness_digest"] == fuzz.guided_harness_digest(
        manifest["materials"][manifest["harness"]], fuzz.FUZZ_SHIM_REVIEWED_DIGEST
    )
    assert envelope["max_fuzz_seconds"] == 60
    # Waiting for a human: further polls neither claim nor change it.
    _worker()
    assert state.load_job(database.dsn, campaign_id)["state"] == "AWAITING_REVIEW"

    review = state.record_review(
        database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert review.status == "applied", review

    for _ in range(8):
        _worker()
        if state.load_job(database.dsn, family_id)["state"] != "AGGREGATING":
            break

    campaign = state.load_job(database.dsn, campaign_id)
    assert campaign["state"] == "COMPLETED", (
        campaign["reason_code"],
        campaign["last_error"],
        campaign["evidence_error"],
    )
    children = _children(database, family_id)
    round_id, round_state = children[("round", 1)]
    assert round_state == "REPRODUCED", children
    family = state.load_job(database.dsn, family_id)
    assert family["state"] == "COMPLETED", family
    index = json.loads(open(family["evidence_path"], "rb").read())
    assert index["campaign"]["job_id"] == str(campaign_id)
    assert [item["round_no"] for item in index["rounds"]] == [1]
    validation = evidence.verify_bundle(state.load_job(database.dsn, round_id)["evidence_path"])
    assert validation.manifest["reuse_origin"]["source_job_id"] == str(campaign_id)
    # P2 #73 R5-B3: the reuse validation bundle's registry binding is
    # fail-closed exactly like the campaign's.
    assert_registry_binding_fails_closed(
        state.load_job(database.dsn, round_id)["evidence_path"], tmp_path / "r5-b3"
    )
    # One sandbox per executed child; the validation round never rebuilt.
    assert len(sandboxes) == 2 and sandboxes[1].build_calls == []


# ---------------------------------------------------------------------------
# P2 review of #73 (改9 增补): B1, B2, S1, S2, S4.
# ---------------------------------------------------------------------------

import shutil  # noqa: E402
import time  # noqa: E402
from uuid import UUID  # noqa: E402

from datacon.agents.analysis import RetryableAnalysisError  # noqa: E402


def _raw_request(**exploration_overrides) -> dict:
    """A guided request whose values may exceed the registry ceilings.

    It still goes through ``contracts.parse_request`` (``store.submit`` only
    takes a normalized request, S-3): the request contract bounds a value by
    the request's own limits, the registry ceilings are checked at prepare.
    """
    manifest = json.loads((FIXTURE_CASES / "manifest.json").read_text())
    exploration = {
        "mode": "guided",
        "allowed_mutation_families": ["byte_flip", "length_boundary"],
        "max_rounds": 8,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 60,
        **exploration_overrides,
    }
    return contracts.parse_request(
        json.dumps(
            {
                "schema_version": 2,
                "cve_id": manifest["cve_id"],
                "target": {"kind": "source", "case_id": "fixture-c-parser", "goal": "fuzz"},
                "limits": dict(manifest["limits"]),
                "exploration": exploration,
            }
        )
    )


def _case_root_copy(tmp_path, mutate=None) -> Path:
    root = tmp_path / "cases"
    shutil.copytree(FIXTURE_CASES, root)
    if mutate is not None:
        path = root / "registry.json"
        document = json.loads(path.read_text())
        mutate(document)
        path.write_text(json.dumps(document, indent=2) + "\n")
    return root


def _rows(database, family_id, campaign_id):
    def one(job_id):
        row = database.connection.execute(
            "SELECT state, reason_code, evidence_status, workflow_synced FROM jobs "
            "WHERE job_id = %s",
            (job_id,),
        ).fetchone()
        return tuple(row)

    return one(campaign_id), one(family_id)


def _submit(database, request):
    family_id = UUID(store.submit(database.dsn, request)["job_id"])
    campaign_id = database.connection.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s AND job_kind = 'campaign'",
        (family_id,),
    ).fetchone()[0]
    return family_id, campaign_id


def _worker_for(database, run_root, case_root, **kwargs):
    def _run():
        return workflow.run_worker(
            database.dsn,
            once=True,
            case_root=str(case_root),
            run_root=str(run_root),
            **kwargs,
        )

    return _run


def _assert_blocked_together(database, family_id, campaign_id, reason, worker):
    child, family = _rows(database, family_id, campaign_id)
    assert child[:3] == ("BLOCKED", reason, "archived"), child
    assert family[:3] == ("BLOCKED", reason, "archived"), family
    worker()
    assert _rows(database, family_id, campaign_id) == (child, family)


def _env(tmp_path, monkeypatch, case_root=None):
    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    root = case_root or FIXTURE_CASES
    monkeypatch.setenv("DATACON_CASE_ROOT", str(root))
    return run_root, root


def test_prepare_block_without_build_spec_converges_the_family(
    isolated_database, tmp_path, monkeypatch
):
    """P2 B1: a campaign blocked before its first approval ends the family too."""
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


def test_prepare_block_on_an_unregistered_mutation_family_converges(
    isolated_database, tmp_path, monkeypatch
):
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(
        isolated_database,
        _raw_request(allowed_mutation_families=["byte_flip", "havoc"]),
    )
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


@pytest.mark.parametrize(
    # max_total_seconds: above the registered ceiling (900) yet within the
    # request's execute_seconds (1200), so the request itself is valid.
    "field,value", [("max_rounds", 99), ("max_total_seconds", 1200), ("max_fuzz_seconds", 899)]
)
def test_prepare_block_on_budgets_over_the_registered_ceiling(
    isolated_database, tmp_path, monkeypatch, field, value
):
    """S4: request rounds/budgets above the registry ceiling are POLICY_DENIED."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request(**{field: value}))
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


def test_prepare_block_on_a_foreign_source_url_is_source_conflict(
    isolated_database, tmp_path, monkeypatch
):
    def _foreign(doc):
        doc["cases"]["fixture-c-parser"]["advisory"]["source_url"] = (
            "https://elsewhere.invalid/not-in-the-snapshot"
        )

    root = _case_root_copy(tmp_path, _foreign)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "SOURCE_CONFLICT", worker)


def test_prepare_deadline_inside_freeze_converges_the_family(
    isolated_database, tmp_path, monkeypatch
):
    """B1: the freeze_plan timeout branch blocks the child and then the family."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    real_analyze = workflow.analyze_case

    def _slow(request, **kwargs):
        analyzed = real_analyze(request, **kwargs)
        isolated_database.connection.execute(
            "UPDATE jobs SET prepare_deadline_at = clock_timestamp() - interval '1 second' "
            "WHERE job_id = %s",
            (campaign_id,),
        )
        return analyzed

    monkeypatch.setattr(workflow, "analyze_case", _slow)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "DEADLINE_EXCEEDED", worker)


def test_family_converges_after_a_crash_between_child_block_and_family(
    isolated_database, tmp_path, monkeypatch
):
    """B1: child BLOCKED while the family is still AGGREGATING heals on the next sweep."""
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    real_converge = workflow.state_store.converge_families_detailed
    monkeypatch.setattr(
        workflow.state_store,
        "converge_families_detailed",
        lambda *a, **k: state.FamilyConvergenceResult(converged=[], terminated=[]),
    )
    monkeypatch.setattr(workflow, "_converge_after_prepare_block", lambda *a, **k: None, raising=False)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child[0] == "BLOCKED" and family[0] == "AGGREGATING", (child, family)
    monkeypatch.setattr(workflow.state_store, "converge_families_detailed", real_converge)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


def _settled(database, family_id, campaign_id, worker):
    """Another poll changes nothing: no state, attempt or audit drift."""
    def snapshot():
        rows = _rows(database, family_id, campaign_id)
        attempts = database.connection.execute(
            "SELECT count(*) FROM attempts WHERE job_id IN (%s, %s)",
            (campaign_id, family_id),
        ).fetchone()[0]
        events = database.connection.execute(
            "SELECT count(*) FROM audit_events WHERE job_id IN (%s, %s)",
            (campaign_id, family_id),
        ).fetchone()[0]
        return rows, attempts, events

    before = snapshot()
    worker()
    assert snapshot() == before


def _assert_failed_together(database, family_id, campaign_id, worker):
    child, family = _rows(database, family_id, campaign_id)
    for row in (child, family):
        assert row[:2] == ("FAILED", "ANALYSIS_ERROR"), row
        # 007: a FAILED row without a bundle carries no archived pointer.
        assert row[2] in (None, "failed"), row
        assert row[3] is True, row
    _settled(database, family_id, campaign_id, worker)


def test_prepare_retries_exhaust_two_attempts_then_fail(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R2-S4(a): transient analysis errors use exactly two attempts."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    calls = []

    def _flaky(*_args, **_kwargs):
        calls.append(1)
        raise RetryableAnalysisError("the source tool is temporarily unavailable")

    monkeypatch.setattr(workflow, "analyze_case", _flaky)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert len(calls) == 2, calls
    infra = isolated_database.connection.execute(
        "SELECT count(*) FROM attempts WHERE job_id = %s AND stage = 'prepare' "
        "AND step_key = 'v2.campaign.analysis' AND status = 'infra_error'",
        (campaign_id,),
    ).fetchone()[0]
    assert infra == 2
    _assert_failed_together(isolated_database, family_id, campaign_id, worker)


def test_prepare_past_its_deadline_blocks_before_analysis(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R2-S4(b): an expired prepare deadline blocks without analysing."""
    run_root, root = _env(tmp_path, monkeypatch)
    request = _raw_request()
    request["limits"]["prepare_seconds"] = 1
    family_id, campaign_id = _submit(isolated_database, request)
    calls = []

    def _flaky(*_args, **_kwargs):
        calls.append(1)
        isolated_database.connection.execute(
            "UPDATE jobs SET prepare_deadline_at = clock_timestamp() - interval '1 second' "
            "WHERE job_id = %s",
            (campaign_id,),
        )
        raise RetryableAnalysisError("the source tool is temporarily unavailable")

    monkeypatch.setattr(workflow, "analyze_case", _flaky)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert len(calls) <= 1, calls
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "DEADLINE_EXCEEDED", worker
    )


def test_prepare_unexpected_error_fails_closed_without_escaping_the_worker(
    isolated_database, tmp_path, monkeypatch
):
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())

    def _boom(*_args, **_kwargs):
        raise RuntimeError("analysis bug")

    monkeypatch.setattr(workflow, "analyze_case", _boom)
    worker = _worker_for(isolated_database, run_root, root)
    worker()  # must not raise
    worker()
    _assert_failed_together(isolated_database, family_id, campaign_id, worker)


def test_crash_between_freeze_and_finalize_reenters_without_reanalysis(
    isolated_database, tmp_path, monkeypatch
):
    """B2: a frozen plan is reused; one plan row, one pending envelope."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    real_analyze = workflow.analyze_case
    calls = []

    def _counting(*args, **kwargs):
        calls.append(1)
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(workflow, "analyze_case", _counting)
    real_finalize = workflow.state_store.finalize_workflow
    monkeypatch.setattr(workflow.state_store, "finalize_workflow", lambda *a, **k: False)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    monkeypatch.setattr(workflow.state_store, "finalize_workflow", real_finalize)
    isolated_database.connection.execute(
        "UPDATE jobs SET lease_expires_at = clock_timestamp() - interval '1 second' "
        "WHERE job_id = %s",
        (campaign_id,),
    )
    for _ in range(3):
        worker()
    assert len(calls) == 1
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM plans WHERE job_id = %s", (campaign_id,)
    ).fetchone()[0] == 1
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM family_envelopes WHERE family_id = %s AND status = 'pending'",
        (family_id,),
    ).fetchone()[0] == 1
    campaign = state.load_job(isolated_database.dsn, campaign_id)
    assert campaign["state"] == "AWAITING_REVIEW" and campaign["workflow_synced"] is True
    outcome = state.record_review(
        isolated_database.dsn,
        family_id,
        plan_digest=state.get_plan(isolated_database.dsn, campaign_id)["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert outcome.status == "applied"


def test_envelope_ceiling_check_uses_the_same_registry_as_the_builder(
    isolated_database, tmp_path, monkeypatch
):
    """P2 S1: case_root is the registry both building and checking the envelope."""
    narrow = _case_root_copy(
        tmp_path,
        lambda doc: doc["exploration_ceilings"]["fixture-c-parser"].update(
            {"allowed_mutation_families": ["byte_flip"]}
        ),
    )
    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    # DATACON_CASE_ROOT points at the wider default registry.
    monkeypatch.setenv("DATACON_CASE_ROOT", str(FIXTURE_CASES))
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, narrow)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


def test_freeze_refuses_a_campaign_build_spec_that_is_not_the_registered_one(
    isolated_database, tmp_path, monkeypatch
):
    """P2 S2: the campaign plan's build_spec must be the registry's, verbatim."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    real_plan = workflow.campaign_plan_for

    def _tampered(analysis_plan, *, build_spec, **kwargs):
        forged = json.loads(json.dumps(dict(build_spec)))
        forged["env"] = {"CC": "clang", "CFLAGS": "-O3"}
        return real_plan(analysis_plan, build_spec=forged, **kwargs)

    monkeypatch.setattr(workflow, "campaign_plan_for", _tampered)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM plans WHERE job_id = %s", (campaign_id,)
    ).fetchone()[0] == 0
    _assert_blocked_together(isolated_database, family_id, campaign_id, "POLICY_DENIED", worker)


def test_guided_review_expiry_blocks_campaign_and_family(
    isolated_database, tmp_path, monkeypatch
):
    """S4: AWAITING_REVIEW that times out ends both as REVIEW_EXPIRED, archived."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    claims_before = isolated_database.connection.execute(
        "SELECT count(*) FROM audit_events WHERE job_id = %s AND event_type = 'claim'",
        (campaign_id,),
    ).fetchone()[0]
    for _ in range(3):
        worker()
    # Waiting for the human: no claim at all while the window is open.
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM audit_events WHERE job_id = %s AND event_type = 'claim'",
        (campaign_id,),
    ).fetchone()[0] == claims_before
    assert state.load_job(isolated_database.dsn, campaign_id)["state"] == "AWAITING_REVIEW"
    isolated_database.connection.execute(
        "UPDATE jobs SET review_deadline_at = clock_timestamp() - interval '1 second' "
        "WHERE job_id = %s",
        (campaign_id,),
    )
    for _ in range(4):
        worker()
    _assert_blocked_together(isolated_database, family_id, campaign_id, "REVIEW_EXPIRED", worker)


def test_fixed_and_v1_submits_create_no_campaign(isolated_database):
    """S4 regression: only a guided v2 submit queues a campaign child.

    T12 改9 增补: a fixed submit queues its round 1 instead (no campaign).
    """
    fixed = _raw_request()
    fixed["exploration"] = {"mode": "fixed"}
    fixed = contracts.parse_request(json.dumps(fixed))
    family_id = store.submit(isolated_database.dsn, fixed)["job_id"]
    assert [
        tuple(row)
        for row in isolated_database.connection.execute(
            "SELECT job_kind, round_no, state FROM jobs WHERE parent_job_id = %s",
            (family_id,),
        ).fetchall()
    ] == [("round", 1, "QUEUED")]
    v1 = {key: value for key, value in _raw_request().items() if key != "exploration"}
    v1["schema_version"] = 1
    v1_job = store.submit(isolated_database.dsn, v1)
    row = isolated_database.connection.execute(
        "SELECT state, job_contract_version, job_kind FROM jobs WHERE job_id = %s",
        (v1_job["job_id"],),
    ).fetchone()
    assert tuple(row) == ("QUEUED", 1, None)
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM jobs WHERE parent_job_id = %s", (v1_job["job_id"],)
    ).fetchone()[0] == 0


def _blocked_detail(database, job_id):
    row = database.connection.execute(
        "SELECT reason_code, detail FROM audit_events WHERE job_id = %s "
        "AND event_type = 'blocked' ORDER BY event_id DESC LIMIT 1",
        (job_id,),
    ).fetchone()
    return row[0], row[1]


def _advisory_open_raises(monkeypatch, root, error, *, when=lambda: True):
    """Opening ``root``'s advisory.json raises ``error`` while ``when()`` holds.

    Injected at ``cases._open_snapshot``, where the fixed-snapshot reader opens
    the file (P2 #73 R4-S1). The returned list records each injected fault, so
    a test can prove the patch still reaches the reader.
    """
    from datacon import cases as cases_module

    real_open = cases_module._open_snapshot
    fired = []

    def _open(path):
        if (
            Path(path).name == "advisory.json"
            and str(path).startswith(str(root))
            and when()
        ):
            fired.append(path)
            raise error
        return real_open(path)

    monkeypatch.setattr(cases_module, "_open_snapshot", _open)
    return fired


def _assert_material_missing_with(database, family_id, campaign_id, worker, expected):
    """BLOCKED/MATERIAL_MISSING, archived; the sub-reason only in the audit."""
    _assert_blocked_together(
        database, family_id, campaign_id, "MATERIAL_MISSING", worker
    )
    reason, detail = _blocked_detail(database, campaign_id)
    assert reason == "MATERIAL_MISSING"
    assert (detail or {}).get("sub_reason") == expected, detail
    # The sub-reason never becomes a job or report reason code.
    job = state.load_job(database.dsn, campaign_id)
    assert job["reason_code"] == "MATERIAL_MISSING"
    report = json.loads(
        evidence.verify_bundle(job["evidence_path"]).file_data["report.json"]
    )
    assert report["reason_code"] == "MATERIAL_MISSING"


_SNAPSHOT_FAULTS = {
    "missing": "SNAPSHOT_MISSING",
    "unreadable": "SNAPSHOT_UNREADABLE",
    "empty": "EMPTY_CONTENT",
    "digest_mismatch": "DIGEST_MISMATCH",
    # P2 #73 R5-B2: valid JSON, registered digest, not an object.
    "non_object": "SNAPSHOT_UNREADABLE",
    # P2 #73 R5-S1: the snapshot is a symlink (to a copy inside the case).
    "symlink": "SNAPSHOT_UNREADABLE",
}


@pytest.mark.parametrize("fault", sorted(_SNAPSHOT_FAULTS))
def test_snapshot_faults_block_with_their_sub_reason_in_the_audit(
    isolated_database, tmp_path, monkeypatch, fault
):
    """P2 #73 R2-S1/S2, R3-S2: snapshot faults → MATERIAL_MISSING + §10 sub_reason."""
    root = _case_root_copy(tmp_path)
    advisory = root / "advisory.json"
    advisory.chmod(0o644)
    if fault == "missing":
        advisory.unlink()
    elif fault == "unreadable":
        fired = _advisory_open_raises(
            monkeypatch, root, PermissionError(13, "permission denied")
        )
    elif fault == "empty":
        advisory.write_bytes(b"")
    elif fault == "non_object":
        advisory.write_bytes(b"[]")
        _register_advisory_digest(root)
    elif fault == "symlink":
        real = root / "real-advisory.json"
        real.write_bytes(advisory.read_bytes())
        advisory.unlink()
        advisory.symlink_to(real)
    else:
        # Still the same JSON document (same sources), different bytes.
        advisory.write_bytes(advisory.read_bytes() + b"\n")
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    if fault == "unreadable":
        assert fired, "the injected PermissionError never reached the reader"
    _assert_material_missing_with(
        isolated_database, family_id, campaign_id, worker, _SNAPSHOT_FAULTS[fault]
    )


def _register_advisory_digest(root):
    path = root / "registry.json"
    document = json.loads(path.read_text())
    digest = jsonutil.digest_bytes((root / "advisory.json").read_bytes())
    for entry in document["cases"].values():
        entry["advisory"]["digest"] = digest
    path.write_text(json.dumps(document, indent=2) + "\n")


def _during_freeze(monkeypatch):
    """Return a flag that is true only while the worker is inside freeze_plan."""
    inside = []
    real_freeze = workflow.state_store.freeze_plan

    def _freeze(*args, **kwargs):
        inside.append(1)
        try:
            return real_freeze(*args, **kwargs)
        finally:
            inside.pop()

    monkeypatch.setattr(workflow.state_store, "freeze_plan", _freeze)
    return inside


def _count_analyses(monkeypatch):
    real_analyze = workflow.analyze_case
    calls = []

    def _counting(*args, **kwargs):
        calls.append(1)
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(workflow, "analyze_case", _counting)
    return calls


def test_freeze_transient_snapshot_error_stays_retryable(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R3-S1: EIO reading the snapshot inside freeze_plan is a retry."""
    import errno

    root = _case_root_copy(tmp_path)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    calls = _count_analyses(monkeypatch)
    inside = _during_freeze(monkeypatch)
    failing = [True]
    fired = _advisory_open_raises(
        monkeypatch,
        root,
        OSError(errno.EIO, "I/O error"),
        when=lambda: bool(inside) and failing[0],
    )
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    worker()
    assert fired, "the injected EIO never reached the freeze-time read"
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child[0] == "PREPARING" and family[0] == "AGGREGATING", (child, family)
    db = isolated_database.connection
    assert db.execute(
        "SELECT count(*) FROM plans WHERE job_id = %s", (campaign_id,)
    ).fetchone()[0] == 0
    assert db.execute(
        "SELECT count(*) FROM family_envelopes WHERE family_id = %s", (family_id,)
    ).fetchone()[0] == 0
    failing[0] = False
    time.sleep(1.1)
    worker()
    assert state.load_job(isolated_database.dsn, campaign_id)["state"] == "AWAITING_REVIEW"
    assert db.execute(
        "SELECT count(*) FROM plans WHERE job_id = %s", (campaign_id,)
    ).fetchone()[0] == 1
    assert db.execute(
        "SELECT count(*) FROM family_envelopes WHERE family_id = %s AND status = 'pending'",
        (family_id,),
    ).fetchone()[0] == 1
    # The completed draft is reused: the campaign is analysed exactly once.
    assert len(calls) == 1, calls


@pytest.mark.parametrize("fault", ["missing", "unreadable"])
def test_freeze_snapshot_fault_keeps_material_missing_sub_reason(
    isolated_database, tmp_path, monkeypatch, fault
):
    """P2 #73 R3-S1: a snapshot fault first seen in freeze is not POLICY_DENIED."""
    root = _case_root_copy(tmp_path)
    advisory = root / "advisory.json"
    advisory.chmod(0o644)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    calls = _count_analyses(monkeypatch)
    fired = []
    if fault == "missing":
        real_freeze = workflow.state_store.freeze_plan

        def _freeze(*args, **kwargs):
            # The snapshot disappears between the completed draft and the freeze.
            advisory.unlink(missing_ok=True)
            fired.append(1)
            return real_freeze(*args, **kwargs)

        monkeypatch.setattr(workflow.state_store, "freeze_plan", _freeze)
    else:
        inside = _during_freeze(monkeypatch)
        fired = _advisory_open_raises(
            monkeypatch,
            root,
            PermissionError(13, "permission denied"),
            when=lambda: bool(inside),
        )
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert fired, "the freeze-time fault was never injected"
    assert len(calls) == 1, calls
    expected = "SNAPSHOT_MISSING" if fault == "missing" else "SNAPSHOT_UNREADABLE"
    _assert_material_missing_with(
        isolated_database, family_id, campaign_id, worker, expected
    )


def test_freeze_persistent_snapshot_io_error_ends_at_the_deadline(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R4 N3: freeze-time EIO retries stay bounded by the prepare deadline."""
    import errno

    root = _case_root_copy(tmp_path)
    run_root, root = _env(tmp_path, monkeypatch, root)
    request = _raw_request()
    request["limits"]["prepare_seconds"] = 1
    family_id, campaign_id = _submit(isolated_database, request)
    calls = _count_analyses(monkeypatch)
    inside = _during_freeze(monkeypatch)
    fired = _advisory_open_raises(
        monkeypatch, root, OSError(errno.EIO, "I/O error"), when=lambda: bool(inside)
    )
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(3):
        worker()
        time.sleep(1.1)
    assert fired, "the injected EIO never reached the freeze-time read"
    assert len(calls) == 1, calls
    assert isolated_database.connection.execute(
        "SELECT count(*) FROM plans WHERE job_id = %s", (campaign_id,)
    ).fetchone()[0] == 0
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "DEADLINE_EXCEEDED", worker
    )


def test_prepare_transient_db_error_stays_retryable(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R2-S3: a one-off OperationalError outside analysis is not terminal."""
    import psycopg

    run_root, root = _env(tmp_path, monkeypatch)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    real_get_plan = workflow.state_store.get_plan
    failures = []

    def _once(*args, **kwargs):
        if not failures:
            failures.append(1)
            raise psycopg.OperationalError("connection reset")
        return real_get_plan(*args, **kwargs)

    monkeypatch.setattr(workflow.state_store, "get_plan", _once)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    worker()
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child[0] == "PREPARING" and family[0] == "AGGREGATING", (child, family)
    time.sleep(1.1)
    worker()
    assert state.load_job(isolated_database.dsn, campaign_id)["state"] == "AWAITING_REVIEW"


def test_prepare_persistent_db_error_ends_at_the_deadline(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R2-S3: retries stay bounded by the prepare deadline."""
    import psycopg

    run_root, root = _env(tmp_path, monkeypatch)
    request = _raw_request()
    request["limits"]["prepare_seconds"] = 1
    family_id, campaign_id = _submit(isolated_database, request)
    real_get_plan = workflow.state_store.get_plan

    def _always(dsn, job_id):
        # The database stays unreachable for the whole preparation window.
        if str(job_id) == str(campaign_id) and isolated_database.connection.execute(
            "SELECT state FROM jobs WHERE job_id = %s", (campaign_id,)
        ).fetchone()[0] in ("QUEUED", "PREPARING"):
            raise psycopg.OperationalError("connection reset")
        return real_get_plan(dsn, job_id)

    monkeypatch.setattr(workflow.state_store, "get_plan", _always)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(3):
        worker()
        time.sleep(1.1)
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "DEADLINE_EXCEEDED", worker
    )


@pytest.mark.parametrize(
    "field", ["shell_face_review", "shell_face_digest", "shell_recipe_digest"]
)
def test_shell_build_spec_without_a_review_face_blocks_build_provenance_missing(
    isolated_database, tmp_path, monkeypatch, field
):
    """P2 #73 R5-B1: no reviewed shell face → BUILD_PROVENANCE_MISSING at freeze.

    Delta §5: the freeze stage refuses a shell BuildSpec without
    ``shell_face_digest``/``shell_face_review`` (and its recipe digest) as
    ``BUILD_PROVENANCE_MISSING``, and §10 makes that a freeze-stage BLOCKED.
    The campaign, its family and the blocked bundle's report all carry it.
    """
    root = _case_root_copy(
        tmp_path,
        lambda doc: doc["cases"]["fixture-c-parser"]["build_spec"].pop(field),
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "BUILD_PROVENANCE_MISSING", worker
    )
    job = state.load_job(isolated_database.dsn, campaign_id)
    report = json.loads(
        evidence.verify_bundle(job["evidence_path"]).file_data["report.json"]
    )
    assert report["reason_code"] == "BUILD_PROVENANCE_MISSING"
    _settled(isolated_database, family_id, campaign_id, worker)


def test_deterministic_block_survives_transient_db_errors_on_its_terminal_write(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R5-S2: a deterministic block is replayed, never re-analysed.

    No registered build_spec is POLICY_DENIED. When block_job hits a transient
    OperationalError twice, the re-entries replay the recorded terminal
    outcome instead of analysing again, so the outcome is not rewritten into
    FAILED/ANALYSIS_ERROR by the attempt bound and no attempt stays started.
    ac8745f: both FAILED/ANALYSIS_ERROR, attempts [(1,'started'),(2,'started')].
    """
    import psycopg

    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    calls = _count_analyses(monkeypatch)
    real_block = workflow.state_store.block_job
    failures = []

    def _flaky_block(dsn, job_id, **kwargs):
        if str(job_id) == str(campaign_id) and len(failures) < 2:
            failures.append(1)
            raise psycopg.OperationalError("connection reset")
        return real_block(dsn, job_id, **kwargs)

    monkeypatch.setattr(workflow.state_store, "block_job", _flaky_block)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(4):
        worker()
        if state.load_job(isolated_database.dsn, campaign_id)["state"] != "PREPARING":
            break
        time.sleep(1.1)
    worker()
    assert len(failures) == 2, failures
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "POLICY_DENIED", worker
    )
    assert len(calls) == 1, calls
    attempts = isolated_database.connection.execute(
        "SELECT attempt_no, status FROM attempts WHERE job_id = %s "
        "AND stage = 'prepare' AND step_key = 'v2.campaign.analysis' "
        "ORDER BY generation, attempt_no",
        (campaign_id,),
    ).fetchall()
    assert all(row[1] != "started" for row in attempts), attempts


def _flaky_record_blocked(monkeypatch, job_id, times):
    """``execution.record_blocked`` for ``job_id`` raises StateError ``times`` times."""
    real = execution.record_blocked
    fired = []

    def _record(dsn, target, **kwargs):
        if str(target) == str(job_id) and len(fired) < times:
            fired.append(1)
            raise state.StateError("blocked bundle write failed (injected)")
        return real(dsn, target, **kwargs)

    monkeypatch.setattr(execution, "record_blocked", _record)
    return fired


def test_campaign_blocked_bundle_write_failure_heals(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R5-S3: a campaign whose blocked bundle failed is archived later.

    While record_blocked fails, the campaign is never finalized
    (workflow_synced stays false) and its family is not converged; once the
    write works again a later poll archives the campaign, then the family,
    and another poll changes nothing. ac8745f finalized the campaign after
    the second failure and left it ('BLOCKED','POLICY_DENIED',None,True).
    """
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    fired = _flaky_record_blocked(monkeypatch, campaign_id, 2)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(3):
        worker()
        child, family = _rows(isolated_database, family_id, campaign_id)
        if len(fired) >= 2 and child[2] is not None:
            break
        if child[0] == "BLOCKED" and child[2] is None:
            # Injected failure in force: not finalized, family not converged.
            assert child == ("BLOCKED", "POLICY_DENIED", None, False), child
            assert family[0] == "AGGREGATING", family
        time.sleep(1.1)
    assert len(fired) == 2, fired
    for _ in range(3):
        worker()
        time.sleep(1.1)
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "POLICY_DENIED", worker
    )
    assert _rows(isolated_database, family_id, campaign_id)[0][3] is True
    _settled(isolated_database, family_id, campaign_id, worker)


def test_campaign_blocked_claim_defers_while_its_bundle_write_fails(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R6-S1: the claim path itself defers a BLOCKED row without a bundle.

    Three injected failures: the first lands on _prepare_terminal and at least
    one on _sync_v2_claim itself (the two-failure R5-S3 coordinate never gets
    there); each failing claim returns workflow="deferred" and never
    finalizes. Meanwhile the campaign stays
    ('BLOCKED','POLICY_DENIED',None,False), the family AGGREGATING and the
    campaign in the D38 drain set (active_slots() == 1). Once the write works
    both are archived, the campaign is synced and another poll changes
    nothing. Without the deferral the claim finalizes the campaign:
    ('BLOCKED','POLICY_DENIED',None,True).
    """
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    fired = _flaky_record_blocked(monkeypatch, campaign_id, 3)
    claim_failures = []
    real_sync = workflow._sync_v2_claim

    def _sync(dsn, claimed, *, run_root):
        before = len(fired)
        result = real_sync(dsn, claimed, run_root=run_root)
        if str(claimed["job_id"]) == str(campaign_id) and len(fired) > before:
            claim_failures.append(result["workflow"])
        return result

    monkeypatch.setattr(workflow, "_sync_v2_claim", _sync)
    releases = state.ReleaseStore(isolated_database.dsn)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(6):
        worker()
        child, family = _rows(isolated_database, family_id, campaign_id)
        if child[2] is not None:
            break
        if child[0] == "BLOCKED":
            assert child == ("BLOCKED", "POLICY_DENIED", None, False), child
            assert family[0] == "AGGREGATING", family
            assert releases.active_slots() == 1
        time.sleep(1.1)
    assert len(fired) == 3, fired
    assert claim_failures, "the claim path never met a failing write"
    assert set(claim_failures) == {"deferred"}, claim_failures
    for _ in range(3):
        if _rows(isolated_database, family_id, campaign_id)[1][2] == "archived":
            break
        time.sleep(1.1)
        worker()
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "POLICY_DENIED", worker
    )
    assert _rows(isolated_database, family_id, campaign_id)[0][3] is True
    _settled(isolated_database, family_id, campaign_id, worker)


def test_blocked_campaign_sweep_alone_archives_an_expired_lease(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R6-S1: recover_unarchived_blocked_campaigns heals on its own.

    The prepare-time record_blocked fails once; no claim runs in between.
    While the campaign's lease is live the sweep skips it (returns 0, row
    unchanged); once the lease expired the sweep alone archives it (returns
    1, evidence_status='archived', workflow_synced still false, family still
    AGGREGATING) and a second sweep is a no-op. The worker then finalizes the
    campaign and converges the family. Without the sweep the call returns 0
    and the campaign keeps evidence_status NULL.
    """
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    fired = _flaky_record_blocked(monkeypatch, campaign_id, 1)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=60)
    worker()
    assert len(fired) == 1, fired
    blocked = ("BLOCKED", "POLICY_DENIED", None, False)
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child == blocked, child
    assert family[0] == "AGGREGATING", family

    def lease_live():
        return isolated_database.connection.execute(
            "SELECT lease_expires_at > clock_timestamp() FROM jobs WHERE job_id = %s",
            (campaign_id,),
        ).fetchone()[0]

    def sweep():
        return workflow.recover_unarchived_blocked_campaigns(
            isolated_database.dsn, run_root=str(run_root)
        )

    assert lease_live() is True
    assert sweep() == 0
    assert _rows(isolated_database, family_id, campaign_id)[0] == blocked
    isolated_database.connection.execute(
        "UPDATE jobs SET lease_expires_at = clock_timestamp() - interval '1 second' "
        "WHERE job_id = %s",
        (campaign_id,),
    )
    assert sweep() == 1
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child == ("BLOCKED", "POLICY_DENIED", "archived", False), child
    assert family[0] == "AGGREGATING", family
    assert sweep() == 0
    assert len(fired) == 1, fired
    for _ in range(3):
        worker()
        if _rows(isolated_database, family_id, campaign_id)[1][2] == "archived":
            break
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "POLICY_DENIED", worker
    )
    assert _rows(isolated_database, family_id, campaign_id)[0][3] is True
    _settled(isolated_database, family_id, campaign_id, worker)



def test_family_blocked_archive_window_stays_in_the_drain_set(
    isolated_database, tmp_path, monkeypatch
):
    """P2 #73 R5-S4: a converged family awaiting its bundle blocks rollback.

    _converge_family_without_index leaves the BLOCKED family
    workflow_synced=false until its blocked bundle is archived, so the D38
    drain (BLOCKED AND workflow_synced=false) counts it and the rollback
    switch is refused; after the archive the slot count is 0. ac8745f
    wrote workflow_synced=true at once: active_slots() was 0 meanwhile.
    """
    root = _case_root_copy(
        tmp_path, lambda doc: doc["cases"]["fixture-c-parser"].pop("build_spec")
    )
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, campaign_id = _submit(isolated_database, _raw_request())
    fired = _flaky_record_blocked(monkeypatch, family_id, 10**6)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(3):
        worker()
        if _rows(isolated_database, family_id, campaign_id)[1][0] == "BLOCKED":
            break
        time.sleep(1.1)
    child, family = _rows(isolated_database, family_id, campaign_id)
    assert child[:3] == ("BLOCKED", "POLICY_DENIED", "archived"), child
    assert family[:3] == ("BLOCKED", "POLICY_DENIED", None), family
    assert fired, "the family archive failure was never injected"
    releases = state.ReleaseStore(isolated_database.dsn)
    assert releases.active_slots() >= 1
    with pytest.raises(state.ReleaseStateError, match="rollback blocked"):
        releases.switch(
            image_id="sha256:" + "1" * 64,
            config={"policy_version": "1"},
            migration_version="009_b03_acceptance.sql",
            evidence_root=str(tmp_path / "evidence-v1"),
            action="rollback",
            candidate_digest="sha256:" + "2" * 64,
        )
    monkeypatch.undo()
    run_root, root = _env(tmp_path, monkeypatch, root)
    for _ in range(3):
        time.sleep(1.1)
        worker()
        if _rows(isolated_database, family_id, campaign_id)[1][2] == "archived":
            break
    _assert_blocked_together(
        isolated_database, family_id, campaign_id, "POLICY_DENIED", worker
    )
    assert _rows(isolated_database, family_id, campaign_id)[1][3] is True
    assert releases.active_slots() == 0
