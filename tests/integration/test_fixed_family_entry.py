"""T12 (改9 增补): a fixed family runs end to end from its own submit.

``datacon submit`` of a fixed v2 request (``exploration`` omitted or
``mode=fixed``) creates the family (``AGGREGATING``) and its ``round_no=1``
child in one transaction; the worker's v2 prepare entry (the same one the
guided campaign takes) analyses offline and freezes the round 1 plan with the
degenerate envelope (``allowed_ops=[]``, ``max_input_bytes=0``) and the
registry's ``fixed_build_spec``; a human approves the family; the worker runs
the six replays, archives the round and converges the family ``COMPLETED``.

Marker group ``postgres`` (fake sandbox, fake step clock), except the one
real-container coordinate, which is ``postgres`` + ``docker`` (D37).
Registered in docs/spec/v0.2/test-plan-delta.md (T12).
"""

from __future__ import annotations

import errno
import json
from pathlib import Path
import shutil
import sys
import threading
import time
from uuid import UUID

import psycopg
import pytest

from datacon import contracts, evidence, execution, jsonutil, state, store, workflow
from datacon.agents.analysis import RetryableAnalysisError

_CONTRACT_DIR = str(Path(__file__).resolve().parents[1] / "contract")
if _CONTRACT_DIR not in sys.path:
    sys.path.append(_CONTRACT_DIR)
_INTEGRATION_DIR = str(Path(__file__).resolve().parent)
if _INTEGRATION_DIR not in sys.path:
    sys.path.append(_INTEGRATION_DIR)

from test_build_spec_execution import (  # noqa: E402
    FIXTURE_CASES,
    _configure_isolated_roots,
)
from test_fuzz import (  # noqa: E402
    _Clock,
    _FakeCampaignSandbox,
    _tampered_bundle,
    assert_registry_binding_fails_closed,
)

pytestmark = pytest.mark.postgres

FIXTURE_SHELL_FACE = b"datacon-build-runner: warning: chmod -R u+w /work failed\n"
STEP = "v2.round.analysis"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _manifest() -> dict:
    return json.loads((FIXTURE_CASES / "manifest.json").read_text())


def _registry_case(root: Path = FIXTURE_CASES) -> dict:
    return json.loads((root / "registry.json").read_text())["cases"]["fixture-c-parser"]


def _fixed_request(*, with_exploration: bool = True, **limits) -> dict:
    manifest = _manifest()
    raw = {
        "schema_version": 2,
        "cve_id": manifest["cve_id"],
        "target": {
            "kind": "source",
            "case_id": "fixture-c-parser",
            "goal": "replay the registered candidate input",
        },
        "limits": {**manifest["limits"], **limits},
    }
    if with_exploration:
        raw["exploration"] = {"mode": "fixed"}
    return contracts.parse_request(json.dumps(raw))


def _case_root_copy(tmp_path, mutate=None) -> Path:
    root = tmp_path / "cases"
    shutil.copytree(FIXTURE_CASES, root)
    if mutate is not None:
        path = root / "registry.json"
        document = json.loads(path.read_text())
        mutate(document)
        path.write_text(json.dumps(document, indent=2) + "\n")
    return root


def _drop_fixed_build_spec(document):
    document["cases"]["fixture-c-parser"].pop("fixed_build_spec")


def _env(tmp_path, monkeypatch, case_root=None):
    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    root = case_root or FIXTURE_CASES
    monkeypatch.setenv("DATACON_CASE_ROOT", str(root))
    return run_root, root


def _submit(database, request):
    family_id = UUID(store.submit(database.dsn, request)["job_id"])
    round_id = database.connection.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s AND job_kind = 'round' "
        "AND round_no = 1",
        (family_id,),
    ).fetchone()[0]
    return family_id, round_id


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


def _rows(database, family_id, round_id):
    def one(job_id):
        return tuple(
            database.connection.execute(
                "SELECT state, reason_code, evidence_status, workflow_synced "
                "FROM jobs WHERE job_id = %s",
                (job_id,),
            ).fetchone()
        )

    return one(round_id), one(family_id)


def _count(database, sql, *params) -> int:
    return database.connection.execute(sql, params).fetchone()[0]


def _no_approval_rows(database, family_id):
    assert _count(database, "SELECT count(*) FROM reviews WHERE job_id = %s", family_id) == 0
    assert (
        _count(database, "SELECT count(*) FROM family_approvals WHERE family_id = %s", family_id)
        == 0
    )
    assert (
        _count(database, "SELECT count(*) FROM budget_ledger WHERE family_id = %s", family_id)
        == 0
    )


def _settled(database, family_id, round_id, worker):
    """Another poll changes nothing: no state, attempt or audit drift."""

    def snapshot():
        return (
            _rows(database, family_id, round_id),
            _count(
                database,
                "SELECT count(*) FROM attempts WHERE job_id IN (%s, %s)",
                round_id,
                family_id,
            ),
            _count(
                database,
                "SELECT count(*) FROM audit_events WHERE job_id IN (%s, %s)",
                round_id,
                family_id,
            ),
        )

    before = snapshot()
    worker()
    assert snapshot() == before


def _assert_blocked_together(database, family_id, round_id, reason, worker):
    child, family = _rows(database, family_id, round_id)
    assert child[:3] == ("BLOCKED", reason, "archived"), child
    assert family[:3] == ("BLOCKED", reason, "archived"), family
    _no_approval_rows(database, family_id)
    worker()
    assert _rows(database, family_id, round_id) == (child, family)


def _blocked_detail(database, job_id):
    row = database.connection.execute(
        "SELECT reason_code, detail FROM audit_events WHERE job_id = %s "
        "AND event_type = 'blocked' ORDER BY event_id DESC LIMIT 1",
        (job_id,),
    ).fetchone()
    return row[0], row[1]


def _count_analyses(monkeypatch):
    real_analyze = workflow.analyze_case
    calls = []

    def _counting(*args, **kwargs):
        calls.append(1)
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(workflow, "analyze_case", _counting)
    return calls


def _fake_sandbox(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(execution, "STEP_CLOCK", clock)
    sandboxes: list[_FakeCampaignSandbox] = []

    def _factory(**kwargs):
        sandbox = _FakeCampaignSandbox(
            clock=clock,
            image_digest=kwargs["image"].split("@", 1)[1],
            build_recipe_digest="sha256:" + "0" * 64,
            faces={"vulnerable": FIXTURE_SHELL_FACE, "fixed": FIXTURE_SHELL_FACE},
            face_name="shell-face.log",
        )
        sandboxes.append(sandbox)
        return sandbox

    monkeypatch.setattr(execution, "DockerSandbox", _factory)
    return sandboxes


def _approve(database, family_id, round_id):
    plan_row = state.get_plan(database.dsn, round_id)
    outcome = state.record_review(
        database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert outcome.status == "applied", outcome
    return plan_row


def _run_to_family_terminal(database, family_id, worker, polls=8):
    for _ in range(polls):
        worker()
        if state.load_job(database.dsn, family_id)["state"] != "AGGREGATING":
            break


def _archived_fixed_round(database, tmp_path, monkeypatch):
    """Run a fixed family through review on the fake sandbox; return the round."""
    run_root, root = _env(tmp_path, monkeypatch)
    _fake_sandbox(monkeypatch)
    family_id, round_id = _submit(database, _fixed_request())
    worker = _worker_for(database, run_root, root)
    worker()
    _approve(database, family_id, round_id)
    _run_to_family_terminal(database, family_id, worker)
    return family_id, round_id, worker


# ---------------------------------------------------------------------------
# 1. submit: one transaction, family job_id returned
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("with_exploration", [False, True], ids=["omitted", "mode-fixed"])
def test_fixed_submit_queues_round_one_with_the_family_in_one_transaction(
    isolated_database, with_exploration
):
    """The family and its QUEUED round 1 come from one INSERT transaction.

    Both rows carry the same ``xmin`` (the inserting transaction id), the
    returned id is the family's, and no plan, envelope, review, approval or
    ledger row exists yet. Before the fix: no child at all (``[]``).
    """
    database = isolated_database
    submitted = store.submit(database.dsn, _fixed_request(with_exploration=with_exploration))
    family_id = UUID(submitted["job_id"])
    assert submitted["state"] == "AGGREGATING"
    rows = database.connection.execute(
        "SELECT job_id, job_kind, round_no, state, workflow_synced, "
        "job_contract_version, family_id, parent_job_id, xmin::text "
        "FROM jobs WHERE family_id = %s ORDER BY job_kind",
        (family_id,),
    ).fetchall()
    assert [(r[1], r[2], r[3], r[4], r[5]) for r in rows] == [
        ("family", None, "AGGREGATING", True, 2),
        ("round", 1, "QUEUED", False, 2),
    ], rows
    family_row, round_row = rows
    assert family_row[0] == family_id and family_row[7] is None
    assert round_row[6] == family_id and round_row[7] == family_id
    assert family_row[8] == round_row[8], "family and round 1 were not one transaction"
    assert _count(database, "SELECT count(*) FROM plans WHERE job_id = %s", round_row[0]) == 0
    assert (
        _count(database, "SELECT count(*) FROM family_envelopes WHERE family_id = %s", family_id)
        == 0
    )
    _no_approval_rows(database, family_id)


def test_fixed_binary_submit_is_still_rejected_without_a_child(
    isolated_database, tmp_path, monkeypatch
):
    """The binary rejection path is unchanged: a BLOCKED family, no child."""
    _configure_isolated_roots(tmp_path, monkeypatch)
    request = _fixed_request()
    request["target"]["kind"] = "binary"
    submitted = store.submit(isolated_database.dsn, request)
    assert submitted["state"] == "BLOCKED"
    assert (
        _count(
            isolated_database,
            "SELECT count(*) FROM jobs WHERE parent_job_id = %s",
            UUID(submitted["job_id"]),
        )
        == 0
    )


# ---------------------------------------------------------------------------
# 2. prepare → AWAITING_REVIEW with the degenerate envelope; D36/D42 review
# ---------------------------------------------------------------------------


def test_fixed_prepare_freezes_round_one_with_the_degenerate_envelope(
    isolated_database, tmp_path, monkeypatch
):
    """The worker freezes the fixed first plan and its pending envelope.

    The plan is ``round_no=1`` with null parent approval, ``build_ref`` and
    ``experiment_digest``, the analysis inputs, and the registry's
    ``fixed_build_spec`` verbatim (``build_recipe_digest`` its digest). The
    pending envelope is the degenerate one (``allowed_ops=[]``,
    ``max_input_bytes=0``, null fuzz fields), its total budget the request's
    1200 s tightened to the registered 900 s ceiling. Nothing is reviewed,
    approved or budgeted before the human decision. Before the fix the round
    stayed QUEUED (the v2 worker scope never claimed it).
    """
    database = isolated_database
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(database, _fixed_request(with_exploration=False))
    worker = _worker_for(database, run_root, root)
    worker()
    child, family = _rows(database, family_id, round_id)
    assert child[0] == "AWAITING_REVIEW" and family[0] == "AGGREGATING", (child, family)
    plan_row = state.get_plan(database.dsn, round_id)
    plan = plan_row["plan"]
    registered = _registry_case()["fixed_build_spec"]
    assert registered["outputs"] == ["parser"]
    assert plan["schema_version"] == 2 and plan["round_no"] == 1
    assert plan["family_id"] == plan["parent_job_id"] == str(family_id)
    assert plan["parent_approval_digest"] is None
    assert plan["build_ref"] is None and plan["experiment_digest"] is None
    assert set(plan["inputs"]) == {"normal", "candidate"}
    assert plan["build_spec"] == registered
    assert plan["build_recipe_digest"] == jsonutil.digest_json(registered)
    assert plan["compile_flags"] == registered["declared_compile_flags"]
    envelope, status = database.connection.execute(
        "SELECT envelope_json, status FROM family_envelopes WHERE family_id = %s",
        (family_id,),
    ).fetchone()
    assert status == "pending"
    manifest = _manifest()
    assert envelope == contracts.fixed_envelope(
        harness_digest=manifest["materials"][manifest["harness"]],
        accepted_signature_set=[dict(manifest["asan_signature"])],
        max_total_seconds=900,
    )
    assert envelope["mutation_limits"] == {"allowed_ops": [], "max_input_bytes": 0}
    assert envelope["seed_corpus_digest"] is None and envelope["fuzz_image_digest"] is None
    assert contracts.envelope_digest(envelope) == plan["envelope_digest"]
    _no_approval_rows(database, family_id)
    # Waiting for a human: further polls change nothing.
    _settled(database, family_id, round_id, worker)


def test_fixed_review_follows_the_d36_lock_order_and_d42_idempotency(
    isolated_database, tmp_path, monkeypatch
):
    """``datacon review`` of a fixed family: §9.1 rules on round 1.

    A wrong plan digest and an explicit wrong envelope write nothing; while a
    peer holds the family row the review waits without having locked round 1
    (family → child); the approval writes ``reviews(job_id=family)``,
    ``family_approvals(supersedes=null)`` and the ledger, round 1 goes READY;
    the same five-tuple is ``idempotent``, another reviewer ``conflict``.
    """
    database = isolated_database
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(database, _fixed_request())
    _worker_for(database, run_root, root)()
    plan_row = state.get_plan(database.dsn, round_id)

    wrong_plan = state.record_review(
        database.dsn,
        family_id,
        plan_digest="sha256:" + "f" * 64,
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert wrong_plan.status == "plan_mismatch", wrong_plan
    wrong_envelope = state.record_review(
        database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        envelope_digest="sha256:" + "e" * 64,
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert wrong_envelope.reason_code == "REVIEW_ENVELOPE_MISMATCH", wrong_envelope
    _no_approval_rows(database, family_id)
    assert _rows(database, family_id, round_id)[0][0] == "AWAITING_REVIEW"

    # D36: hold the family row; the review must wait on it before round 1.
    holder = psycopg.connect(database.dsn, autocommit=False)
    holder.execute("SELECT 1 FROM jobs WHERE job_id = %s FOR UPDATE", (family_id,))
    outcome: list = []
    reviewer = threading.Thread(
        target=lambda: outcome.append(
            state.record_review(
                database.dsn,
                family_id,
                plan_digest=plan_row["plan_digest"],
                decision="approve",
                reviewer_id="reviewer-01",
            )
        )
    )
    reviewer.start()
    time.sleep(0.5)
    with psycopg.connect(database.dsn, autocommit=False) as probe:
        probe.execute(
            "SELECT 1 FROM jobs WHERE job_id = %s FOR UPDATE NOWAIT", (round_id,)
        )
        probe.rollback()
    assert not outcome, "the review finished while the family row was held"
    holder.rollback()
    holder.close()
    reviewer.join(timeout=30)
    assert outcome and outcome[0].status == "applied", outcome

    assert _rows(database, family_id, round_id)[0][0] == "READY"
    assert (
        database.connection.execute(
            "SELECT plan_digest, decision FROM reviews WHERE job_id = %s", (family_id,)
        ).fetchone()
        == (plan_row["plan_digest"], "approve")
    )
    approval = database.connection.execute(
        "SELECT first_plan_digest, envelope_digest, supersedes FROM family_approvals "
        "WHERE family_id = %s",
        (family_id,),
    ).fetchall()
    assert [tuple(row) for row in approval] == [
        (plan_row["plan_digest"], plan_row["plan"]["envelope_digest"], None)
    ]
    ledger = database.connection.execute(
        "SELECT max_total_seconds, max_fuzz_seconds, remaining_total_seconds "
        "FROM budget_ledger WHERE family_id = %s",
        (family_id,),
    ).fetchone()
    assert tuple(ledger) == (900, 0, 900)

    again = state.record_review(
        database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert again.status == "idempotent", again
    other = state.record_review(
        database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-02",
    )
    assert other.status == "conflict", other
    assert _count(database, "SELECT count(*) FROM reviews WHERE job_id = %s", family_id) == 1
    assert (
        _count(database, "SELECT count(*) FROM family_approvals WHERE family_id = %s", family_id)
        == 1
    )


def test_fixed_round_runs_six_replays_and_converges_the_family_on_the_fake_sandbox(
    isolated_database, tmp_path, monkeypatch
):
    """After approval: build once per version, six replays, family COMPLETED.

    The round needs no admission row (the first plan is human-reviewed), its
    bundle verifies offline with an envelope, null ``build_ref``/``reuse_origin``
    and the registry binding fail-closed; ``status`` shows ``campaign=null``
    and round 1 ``admission_kind="human"``.
    """
    database = isolated_database
    family_id, round_id, worker = _archived_fixed_round(database, tmp_path, monkeypatch)
    child = state.load_job(database.dsn, round_id)
    assert (child["state"], child["verdict_reason"]) == (
        "REPRODUCED",
        "ASAN_SIGNATURE_MATCHED",
    ), (child["reason_code"], child["last_error"], child["evidence_error"])
    assert _count(database, "SELECT count(*) FROM admissions WHERE parent_job_id = %s", family_id) == 0
    family = state.load_job(database.dsn, family_id)
    assert family["state"] == "COMPLETED", family
    bundle = evidence.verify_bundle(child["evidence_path"])
    assert bundle.manifest["bundle_kind"] == "execution"
    assert bundle.manifest["round_no"] == 1
    assert bundle.manifest["build_ref"] is None and bundle.manifest["reuse_origin"] is None
    assert "envelope.json" in bundle.file_data and "review.json" in bundle.file_data
    assert not any(path.endswith("/fuzzer") for path in bundle.file_data)
    replays = [path for path in bundle.file_data if path.startswith("replay/")]
    assert len(replays) == 18, replays
    view = state.status(database.dsn, family_id)
    assert view["state"] == "COMPLETED" and view["campaign"] is None
    assert [(r["round_no"], r["admission_kind"]) for r in view["rounds"]] == [(1, "human")]
    index = json.loads(Path(family["evidence_path"]).read_bytes())
    assert [item["round_no"] for item in index["rounds"]] == [1]
    assert index["campaign"] is None
    assert_registry_binding_fails_closed(
        child["evidence_path"], tmp_path / "binding", field="fixed_build_spec"
    )
    _settled(database, family_id, round_id, worker)


# ---------------------------------------------------------------------------
# 3. registry / provenance / snapshot blocks before the review
# ---------------------------------------------------------------------------


def test_fixed_prepare_without_a_registered_fixed_build_spec_is_policy_denied(
    isolated_database, tmp_path, monkeypatch
):
    """No ``fixed_build_spec`` → POLICY_DENIED; round and family blocked."""
    root = _case_root_copy(tmp_path, _drop_fixed_build_spec)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, round_id, "POLICY_DENIED", worker)
    assert _count(isolated_database, "SELECT count(*) FROM plans WHERE job_id = %s", round_id) == 0


def test_guided_prepare_does_not_need_a_fixed_build_spec(
    isolated_database, tmp_path, monkeypatch
):
    """Per-mode independence: dropping ``fixed_build_spec`` leaves guided as is."""
    root = _case_root_copy(tmp_path, _drop_fixed_build_spec)
    run_root, root = _env(tmp_path, monkeypatch, root)
    request = _fixed_request()
    request["exploration"] = {
        "mode": "guided",
        "allowed_mutation_families": ["byte_flip"],
        "max_rounds": 2,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 60,
    }
    family_id = UUID(store.submit(isolated_database.dsn, request)["job_id"])
    _worker_for(isolated_database, run_root, root)()
    campaign = isolated_database.connection.execute(
        "SELECT state FROM jobs WHERE parent_job_id = %s AND job_kind = 'campaign'",
        (family_id,),
    ).fetchone()
    assert campaign[0] == "AWAITING_REVIEW"


def test_fixed_freeze_refuses_a_build_spec_that_is_not_the_registered_one(
    isolated_database, tmp_path, monkeypatch
):
    """freeze_plan re-checks the fixed first plan against the registry.

    A draft whose build_spec is not ``fixed_build_spec`` (here: the guided
    parser + fuzzer one) is refused at freeze → POLICY_DENIED, no plan row.
    Before the fix freeze_plan only re-checked the campaign and froze it.
    """
    run_root, root = _env(tmp_path, monkeypatch)
    real_plan = workflow.fixed_round_plan_for

    def _tampered(analysis_plan, **kwargs):
        kwargs["build_spec"] = _registry_case()["build_spec"]
        return real_plan(analysis_plan, **kwargs)

    monkeypatch.setattr(workflow, "fixed_round_plan_for", _tampered)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(isolated_database, family_id, round_id, "POLICY_DENIED", worker)
    assert _count(isolated_database, "SELECT count(*) FROM plans WHERE job_id = %s", round_id) == 0
    assert "fixed_build_spec" in (state.load_job(isolated_database.dsn, round_id)["last_error"] or "")


def _guided_spec_as_fixed(document):
    entry = document["cases"]["fixture-c-parser"]
    entry["fixed_build_spec"] = json.loads(json.dumps(entry["build_spec"]))


def test_fixed_build_spec_with_a_fuzzer_output_is_build_provenance_missing(
    isolated_database, tmp_path, monkeypatch
):
    """S-2: ``fixed_build_spec.outputs`` lists the replay product alone.

    Registering the guided BuildSpec (``outputs: [parser, fuzzer]``) as
    ``fixed_build_spec`` fails the fixed freeze rule: round 1 and the family
    are ``BLOCKED/BUILD_PROVENANCE_MISSING`` and archived, no plan, no
    approval rows. The rule reads ``fixed_build_spec`` only: a guided prepare
    under the same registry still reaches ``AWAITING_REVIEW``. Before the fix
    the fixed round froze a plan and waited for review.
    """
    root = _case_root_copy(tmp_path, _guided_spec_as_fixed)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(
        isolated_database, family_id, round_id, "BUILD_PROVENANCE_MISSING", worker
    )
    assert _count(isolated_database, "SELECT count(*) FROM plans WHERE job_id = %s", round_id) == 0
    assert "fuzzer" in (state.load_job(isolated_database.dsn, round_id)["last_error"] or "")

    guided = _fixed_request()
    guided["exploration"] = {
        "mode": "guided",
        "allowed_mutation_families": ["byte_flip"],
        "max_rounds": 2,
        "max_total_seconds": 900,
        "max_fuzz_seconds": 60,
    }
    guided_family = UUID(store.submit(isolated_database.dsn, guided)["job_id"])
    worker()
    campaign = isolated_database.connection.execute(
        "SELECT state FROM jobs WHERE parent_job_id = %s AND job_kind = 'campaign'",
        (guided_family,),
    ).fetchone()
    assert campaign[0] == "AWAITING_REVIEW"


@pytest.mark.parametrize(
    "field", ["shell_face_review", "shell_face_digest", "shell_recipe_digest"]
)
def test_fixed_shell_build_spec_without_a_review_field_is_build_provenance_missing(
    isolated_database, tmp_path, monkeypatch, field
):
    """A shell ``fixed_build_spec`` missing a pre-review field never freezes."""

    def _mutate(document):
        document["cases"]["fixture-c-parser"]["fixed_build_spec"][field] = None

    root = _case_root_copy(tmp_path, _mutate)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(
        isolated_database, family_id, round_id, "BUILD_PROVENANCE_MISSING", worker
    )


@pytest.mark.parametrize("fault", ["missing", "symlink"])
def test_fixed_snapshot_fault_is_material_missing_with_its_sub_reason(
    isolated_database, tmp_path, monkeypatch, fault
):
    """Snapshot missing / symlinked → MATERIAL_MISSING, sub_reason in the audit."""
    root = _case_root_copy(tmp_path)
    advisory = root / "advisory.json"
    advisory.chmod(0o644)
    if fault == "missing":
        advisory.unlink()
        expected = "SNAPSHOT_MISSING"
    else:
        real = root / "real-advisory.json"
        real.write_bytes(advisory.read_bytes())
        advisory.unlink()
        advisory.symlink_to(real)
        expected = "SNAPSHOT_UNREADABLE"
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    _assert_blocked_together(
        isolated_database, family_id, round_id, "MATERIAL_MISSING", worker
    )
    reason, detail = _blocked_detail(isolated_database, round_id)
    assert reason == "MATERIAL_MISSING"
    assert (detail or {}).get("sub_reason") == expected, detail
    job = state.load_job(isolated_database.dsn, round_id)
    report = json.loads(evidence.verify_bundle(job["evidence_path"]).file_data["report.json"])
    assert report["reason_code"] == "MATERIAL_MISSING"


# ---------------------------------------------------------------------------
# 4. deadline, attempt cap, terminal outcome replay, EIO retry
# ---------------------------------------------------------------------------


def test_fixed_prepare_past_its_deadline_blocks_before_analysis(
    isolated_database, tmp_path, monkeypatch
):
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    calls = []

    def _expire(*_args, **_kwargs):
        calls.append(1)
        isolated_database.connection.execute(
            "UPDATE jobs SET prepare_deadline_at = clock_timestamp() - interval '1 second' "
            "WHERE job_id = %s",
            (round_id,),
        )
        raise RetryableAnalysisError("the source tool is temporarily unavailable")

    monkeypatch.setattr(workflow, "analyze_case", _expire)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert len(calls) == 1, calls
    _assert_blocked_together(
        isolated_database, family_id, round_id, "DEADLINE_EXCEEDED", worker
    )


def test_fixed_prepare_retries_exhaust_two_attempts_then_fail(
    isolated_database, tmp_path, monkeypatch
):
    """Two infra_error attempts (across generations), then FAILED/ANALYSIS_ERROR."""
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    calls = []

    def _flaky(*_args, **_kwargs):
        calls.append(1)
        raise RetryableAnalysisError("the source tool is temporarily unavailable")

    monkeypatch.setattr(workflow, "analyze_case", _flaky)
    worker = _worker_for(isolated_database, run_root, root)
    worker()
    worker()
    assert len(calls) == 2, calls
    assert (
        _count(
            isolated_database,
            "SELECT count(*) FROM attempts WHERE job_id = %s AND stage = 'prepare' "
            "AND step_key = %s AND status = 'infra_error'",
            round_id,
            STEP,
        )
        == 2
    )
    child, family = _rows(isolated_database, family_id, round_id)
    for row in (child, family):
        assert row[:2] == ("FAILED", "ANALYSIS_ERROR"), row
        assert row[2] in (None, "failed") and row[3] is True, row
    _settled(isolated_database, family_id, round_id, worker)


def test_fixed_deterministic_block_is_replayed_after_transient_db_errors(
    isolated_database, tmp_path, monkeypatch
):
    """block_job raises OperationalError twice; the outcome is replayed.

    The analysis runs once, the attempt closes as a ``terminal_outcome``, and
    the re-entries replay POLICY_DENIED without charging the attempt cap.
    """
    root = _case_root_copy(tmp_path, _drop_fixed_build_spec)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    calls = _count_analyses(monkeypatch)
    real_block = workflow.state_store.block_job
    failures = []

    def _flaky_block(dsn, job_id, **kwargs):
        if str(job_id) == str(round_id) and len(failures) < 2:
            failures.append(1)
            raise psycopg.OperationalError("connection reset")
        return real_block(dsn, job_id, **kwargs)

    monkeypatch.setattr(workflow.state_store, "block_job", _flaky_block)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(4):
        worker()
        if state.load_job(isolated_database.dsn, round_id)["state"] != "PREPARING":
            break
        time.sleep(1.1)
    worker()
    assert len(failures) == 2, failures
    _assert_blocked_together(isolated_database, family_id, round_id, "POLICY_DENIED", worker)
    assert len(calls) == 1, calls
    attempts = isolated_database.connection.execute(
        "SELECT status, result->>'kind' FROM attempts WHERE job_id = %s "
        "AND stage = 'prepare' AND step_key = %s ORDER BY generation, attempt_no",
        (round_id, STEP),
    ).fetchall()
    assert [tuple(row) for row in attempts] == [("completed", "terminal_outcome")], attempts


def test_fixed_freeze_eio_on_the_snapshot_stays_retryable(
    isolated_database, tmp_path, monkeypatch
):
    """EIO reading the snapshot inside freeze_plan keeps the round PREPARING.

    No plan or envelope row is written; once the read works the re-entry
    reuses the completed draft (one analysis) and the round awaits review.
    """
    from datacon import cases as cases_module

    root = _case_root_copy(tmp_path)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    calls = _count_analyses(monkeypatch)
    inside = []
    real_freeze = workflow.state_store.freeze_plan

    def _freeze(*args, **kwargs):
        inside.append(1)
        try:
            return real_freeze(*args, **kwargs)
        finally:
            inside.pop()

    monkeypatch.setattr(workflow.state_store, "freeze_plan", _freeze)
    real_open = cases_module._open_snapshot
    failing = [True]
    fired = []

    def _open(path):
        if Path(path).name == "advisory.json" and inside and failing[0]:
            fired.append(path)
            raise OSError(errno.EIO, "I/O error")
        return real_open(path)

    monkeypatch.setattr(cases_module, "_open_snapshot", _open)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    worker()
    assert fired, "the injected EIO never reached the freeze-time read"
    child, family = _rows(isolated_database, family_id, round_id)
    assert child[0] == "PREPARING" and family[0] == "AGGREGATING", (child, family)
    assert _count(isolated_database, "SELECT count(*) FROM plans WHERE job_id = %s", round_id) == 0
    assert (
        _count(
            isolated_database,
            "SELECT count(*) FROM family_envelopes WHERE family_id = %s",
            family_id,
        )
        == 0
    )
    failing[0] = False
    time.sleep(1.1)
    worker()
    assert state.load_job(isolated_database.dsn, round_id)["state"] == "AWAITING_REVIEW"
    assert len(calls) == 1, calls


@pytest.mark.parametrize(
    "exploration,expected",
    [
        (None, "fixed round 1"),
        ({"mode": "fixed"}, "fixed round 1"),
        ({"mode": "guided"}, None),
        ({"mode": "bogus"}, None),
    ],
    ids=["omitted", "fixed", "guided", "bogus"],
)
def test_first_plan_kind_takes_round_one_only_from_a_fixed_request(exploration, expected):
    """N-3: round 1 is a first plan only when the request's mode is fixed.

    An omitted exploration block (or mode) is fixed; any other mode raises
    StateError instead of preparing a fixed plan for it. Before the fix every
    round 1 was taken as a fixed first plan. (No database needed.)
    """
    request = {"schema_version": 2}
    if exploration is not None:
        request["exploration"] = exploration
    job = {"job_kind": "round", "round_no": 1, "request": request}
    if expected is None:
        with pytest.raises(state.StateError, match="not a fixed first plan"):
            workflow._first_plan_kind(job)
    else:
        assert workflow._first_plan_kind(job).label == expected


@pytest.mark.parametrize(
    "request_value",
    [
        None,
        "fixed",
        {"schema_version": 2, "exploration": "guided"},
        {"schema_version": 2, "exploration": ["fixed"]},
        {"schema_version": 2, "exploration": {"mode": None}},
    ],
    ids=[
        "request-none",
        "request-string",
        "exploration-string",
        "exploration-list",
        "exploration-mode-none",
    ],
)
def test_first_plan_kind_rejects_a_malformed_round_one_request(request_value):
    """PR #78 R3 S-2: a malformed round 1 request is never a fixed first plan.

    Only an omitted (or ``None``) exploration, or an exploration object whose
    mode is omitted (the Request v2 default) or ``"fixed"``, is fixed; a
    request that is not an object, or an exploration that is not an object or
    whose mode is present and not ``"fixed"``, raises StateError. Before the fix each of these was taken
    as a fixed first plan. (No database needed.)
    """
    job = {"job_kind": "round", "round_no": 1, "request": request_value}
    with pytest.raises(state.StateError):
        workflow._first_plan_kind(job)


@pytest.mark.parametrize(
    "exploration", [None, {}], ids=["exploration-null", "exploration-no-mode"]
)
def test_first_plan_kind_takes_a_null_or_modeless_exploration_as_fixed(exploration):
    """PR #78 R3 S-2 anti-false-kill: these are the fixed mode.

    ``exploration: None`` is an omitted block, and an exploration object
    without ``mode`` takes the Request v2 default ``"fixed"``.
    """
    job = {
        "job_kind": "round",
        "round_no": 1,
        "request": {"schema_version": 2, "exploration": exploration},
    }
    assert workflow._first_plan_kind(job).label == "fixed round 1"


@pytest.mark.parametrize("kind", ["campaign", "round"])
def test_first_plan_fail_closed_label_comes_from_the_claimed_row(
    isolated_database, tmp_path, monkeypatch, kind
):
    """N-3: the fail-closed label is the claimed row's kind, not a reload.

    An unexpected prepare error while the database is briefly unreadable
    still ends the child ``FAILED/ANALYSIS_ERROR`` with its own label
    (``campaign`` / ``fixed round 1``). Before the fix the fallback reloaded
    the row, fell back to ``{}`` and labelled a campaign "fixed round 1".
    """
    database = isolated_database
    run_root, root = _env(tmp_path, monkeypatch)
    request = _fixed_request()
    if kind == "campaign":
        request["exploration"] = {
            "mode": "guided",
            "allowed_mutation_families": ["byte_flip"],
            "max_rounds": 2,
            "max_total_seconds": 900,
            "max_fuzz_seconds": 60,
        }
    family_id = UUID(store.submit(database.dsn, request)["job_id"])
    child_id = database.connection.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s", (family_id,)
    ).fetchone()[0]
    real_load = workflow.state_store.load_job
    raised = []

    def _steps(*_args, **_kwargs):
        raised.append("steps")
        raise RuntimeError("unexpected prepare error (injected)")

    def _load(dsn, job_id):
        if raised == ["steps"]:
            raised.append("load")
            raise psycopg.OperationalError("database briefly unreadable (injected)")
        return real_load(dsn, job_id)

    monkeypatch.setattr(workflow, "_prepare_v2_first_plan_steps", _steps)
    monkeypatch.setattr(workflow.state_store, "load_job", _load)
    _worker_for(database, run_root, root)()
    monkeypatch.setattr(workflow.state_store, "load_job", real_load)
    child = state.load_job(database.dsn, child_id)
    label = "campaign" if kind == "campaign" else "fixed round 1"
    assert (child["state"], child["reason_code"]) == ("FAILED", "ANALYSIS_ERROR"), child
    assert child["last_error"] == f"{label} preparation failed with RuntimeError", child


# ---------------------------------------------------------------------------
# 5. record_blocked failures: claim deferral and the recovery sweep
# ---------------------------------------------------------------------------


def _flaky_record_blocked(monkeypatch, job_id, times):
    real = execution.record_blocked
    fired = []

    def _record(dsn, target, **kwargs):
        if str(target) == str(job_id) and len(fired) < times:
            fired.append(1)
            raise state.StateError("blocked bundle write failed (injected)")
        return real(dsn, target, **kwargs)

    monkeypatch.setattr(execution, "record_blocked", _record)
    return fired


def test_fixed_blocked_claim_defers_while_its_bundle_write_fails(
    isolated_database, tmp_path, monkeypatch
):
    """Three failed writes: the claim path defers, never finalizes.

    Meanwhile round 1 stays ('BLOCKED','POLICY_DENIED',None,False), the family
    AGGREGATING and round 1 in the D38 drain set (active_slots() == 1); once
    the write works both archive and another poll changes nothing.
    """
    root = _case_root_copy(tmp_path, _drop_fixed_build_spec)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    fired = _flaky_record_blocked(monkeypatch, round_id, 3)
    claim_failures = []
    real_sync = workflow._sync_v2_claim

    def _sync(dsn, claimed, *, run_root):
        before = len(fired)
        result = real_sync(dsn, claimed, run_root=run_root)
        if str(claimed["job_id"]) == str(round_id) and len(fired) > before:
            claim_failures.append(result["workflow"])
        return result

    monkeypatch.setattr(workflow, "_sync_v2_claim", _sync)
    releases = state.ReleaseStore(isolated_database.dsn)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=1)
    for _ in range(6):
        worker()
        child, family = _rows(isolated_database, family_id, round_id)
        if child[2] is not None:
            break
        if child[0] == "BLOCKED":
            assert child == ("BLOCKED", "POLICY_DENIED", None, False), child
            assert family[0] == "AGGREGATING", family
            assert releases.active_slots() == 1
        time.sleep(1.1)
    assert len(fired) == 3, fired
    assert claim_failures and set(claim_failures) == {"deferred"}, claim_failures
    for _ in range(3):
        if _rows(isolated_database, family_id, round_id)[1][2] == "archived":
            break
        time.sleep(1.1)
        worker()
    _assert_blocked_together(isolated_database, family_id, round_id, "POLICY_DENIED", worker)
    assert _rows(isolated_database, family_id, round_id)[0][3] is True
    assert releases.active_slots() == 0
    _settled(isolated_database, family_id, round_id, worker)


def test_fixed_blocked_round_sweep_alone_archives_an_expired_lease(
    isolated_database, tmp_path, monkeypatch
):
    """One failed write; the first-child sweep alone archives the plan-less round.

    While the lease is live the sweep skips it; once expired it archives it
    (``evidence_status='archived'``, ``workflow_synced`` still false, family
    AGGREGATING, still in the drain set); a second sweep is a no-op. The
    plan-bound round sweep never lists it. Before the fix the sweep returned
    0 and the round kept ``evidence_status`` NULL.
    """
    root = _case_root_copy(tmp_path, _drop_fixed_build_spec)
    run_root, root = _env(tmp_path, monkeypatch, root)
    family_id, round_id = _submit(isolated_database, _fixed_request())
    fired = _flaky_record_blocked(monkeypatch, round_id, 1)
    worker = _worker_for(isolated_database, run_root, root, lease_seconds=60)
    worker()
    assert len(fired) == 1, fired
    blocked = ("BLOCKED", "POLICY_DENIED", None, False)
    child, family = _rows(isolated_database, family_id, round_id)
    assert child == blocked and family[0] == "AGGREGATING", (child, family)
    releases = state.ReleaseStore(isolated_database.dsn)
    assert releases.active_slots() == 1

    def sweep():
        return workflow.recover_unarchived_blocked_campaigns(
            isolated_database.dsn, run_root=str(run_root)
        )

    assert sweep() == 0
    assert _rows(isolated_database, family_id, round_id)[0] == blocked
    isolated_database.connection.execute(
        "UPDATE jobs SET lease_expires_at = clock_timestamp() - interval '1 second' "
        "WHERE job_id = %s",
        (round_id,),
    )
    assert state.unarchived_blocked_round_children(isolated_database.dsn) == []
    assert sweep() == 1
    child, family = _rows(isolated_database, family_id, round_id)
    assert child == ("BLOCKED", "POLICY_DENIED", "archived", False), child
    assert family[0] == "AGGREGATING", family
    assert releases.active_slots() == 1
    assert sweep() == 0
    for _ in range(3):
        worker()
        if _rows(isolated_database, family_id, round_id)[1][2] == "archived":
            break
    _assert_blocked_together(isolated_database, family_id, round_id, "POLICY_DENIED", worker)
    assert _rows(isolated_database, family_id, round_id)[0][3] is True
    assert releases.active_slots() == 0
    _settled(isolated_database, family_id, round_id, worker)


def _v1_request() -> dict:
    manifest = _manifest()
    return contracts.parse_request(
        json.dumps(
            {
                "schema_version": 1,
                "cve_id": manifest["cve_id"],
                "target": {
                    "kind": "source",
                    "case_id": "fixture-c-parser",
                    "goal": "an independent v1 job",
                },
                "limits": manifest["limits"],
            }
        )
    )


@pytest.mark.parametrize("decision", ["reject", "expire"])
def test_fixed_review_block_defers_while_its_round_bundle_write_fails(
    isolated_database, tmp_path, monkeypatch, decision
):
    """S-1: a planned round 1 blocked by reject/expire never crashes the worker.

    Its blocked bundle write fails three times. Each ``run_worker(once=True)``
    returns normally: the plan-bound round sweep logs and defers the row, the
    round and family stay unarchived, the family does not converge, round 1
    stays in the D38 drain set, and an independent v1 job is still claimed in
    the same worker. Once the write works both archive with the review reason;
    another poll changes nothing. Before the fix ``run_worker`` raised
    ``StateError: blocked bundle write failed (injected)``.
    """
    database = isolated_database
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(database, _fixed_request())
    worker = _worker_for(database, run_root, root)
    worker()
    assert _rows(database, family_id, round_id)[0][0] == "AWAITING_REVIEW"
    fired = _flaky_record_blocked(monkeypatch, round_id, 4)
    if decision == "reject":
        reason = "REVIEW_REJECTED"
        plan_row = state.get_plan(database.dsn, round_id)
        try:
            outcome = state.record_review(
                database.dsn,
                family_id,
                plan_digest=plan_row["plan_digest"],
                decision="reject",
                reviewer_id="reviewer-01",
            )
        except state.StateError:
            # The review's own post-commit archive hit the injected failure;
            # the decision itself is committed (checked below).
            pass
        else:
            assert outcome.status == "applied", outcome
        assert _rows(database, family_id, round_id) == (
            ("BLOCKED", reason, None, False),
            ("BLOCKED", reason, None, False),
        )
    else:
        reason = "REVIEW_EXPIRED"
        database.connection.execute(
            "UPDATE jobs SET review_deadline_at = clock_timestamp() - interval '1 second' "
            "WHERE job_id IN (%s, %s) AND review_deadline_at IS NOT NULL",
            (round_id, family_id),
        )
        database.connection.execute(
            "UPDATE family_envelopes SET review_deadline_at = "
            "clock_timestamp() - interval '1 second' WHERE family_id = %s",
            (family_id,),
        )
    v1_id = UUID(store.submit(database.dsn, _v1_request())["job_id"])
    releases = state.ReleaseStore(database.dsn)
    worker = _worker_for(database, run_root, root, lease_seconds=1)
    for _ in range(10):
        if len(fired) >= 4:
            break
        worker()  # must not raise
        time.sleep(1.1)
        child, family = _rows(database, family_id, round_id)
        if len(fired) < 4 and child[0] == "BLOCKED":
            # Still failing: nothing archived, family not settled, drain set.
            assert child == ("BLOCKED", reason, None, False), child
            assert family == ("BLOCKED", reason, None, False), family
            assert releases.active_slots() >= 1
        if family[2] is not None:
            assert child[2] == "archived", (child, family)
    assert len(fired) == 4, fired
    v1_state = state.load_job(database.dsn, v1_id)["state"]
    assert v1_state != "QUEUED", "the v1 job was never claimed while the write failed"
    for _ in range(6):
        if _rows(database, family_id, round_id) == (
            ("BLOCKED", reason, "archived", True),
            ("BLOCKED", reason, "archived", True),
        ):
            break
        worker()
        time.sleep(1.1)
    child, family = _rows(database, family_id, round_id)
    assert child == ("BLOCKED", reason, "archived", True), child
    assert family == ("BLOCKED", reason, "archived", True), family
    # The v1 job waits for its own human review, which is not a drain slot.
    assert state.load_job(database.dsn, v1_id)["state"] == "AWAITING_REVIEW"
    assert releases.active_slots() == 0
    _settled(database, family_id, round_id, worker)


# ---------------------------------------------------------------------------
# 7. offline verification negatives on a real fixed bundle
# ---------------------------------------------------------------------------


def test_fixed_bundle_with_a_tampered_case_json_build_spec_is_invalid_manifest(
    isolated_database, tmp_path, monkeypatch
):
    """case.json's fixed_build_spec ≠ plan.build_spec → INVALID_MANIFEST.

    Before the fix a non-reuse execution bundle never read case.json, so the
    tampered copy verified.
    """
    _family_id, round_id, _worker = _archived_fixed_round(
        isolated_database, tmp_path, monkeypatch
    )
    bundle = state.load_job(isolated_database.dsn, round_id)["evidence_path"]
    evidence.verify_bundle(bundle)

    def _tamper(document):
        document["case_config"]["registry_entry"]["fixed_build_spec"]["env"] = {
            "CC": "gcc"
        }

    copy = _tampered_bundle(bundle, tmp_path / "tampered-spec", "metadata/case.json", _tamper)
    with pytest.raises(evidence.BundleError) as caught:
        evidence.verify_bundle(copy)
    assert caught.value.reason_code == "INVALID_MANIFEST", caught.value


def test_fixed_bundle_with_a_tampered_case_config_is_digest_mismatch(
    isolated_database, tmp_path, monkeypatch
):
    """Any other case_config edit breaks plan.case_config_digest → DIGEST_MISMATCH."""
    _family_id, round_id, _worker = _archived_fixed_round(
        isolated_database, tmp_path, monkeypatch
    )
    bundle = state.load_job(isolated_database.dsn, round_id)["evidence_path"]

    def _tamper(document):
        document["case_config"]["registry_entry"]["advisory"]["license"] = "MIT"

    copy = _tampered_bundle(bundle, tmp_path / "tampered-config", "metadata/case.json", _tamper)
    with pytest.raises(evidence.BundleError) as caught:
        evidence.verify_bundle(copy)
    assert caught.value.reason_code == "DIGEST_MISMATCH", caught.value


# ---------------------------------------------------------------------------
# 6. real containers: review → six replays → archive → family COMPLETED
# ---------------------------------------------------------------------------


@pytest.mark.docker
def test_real_fixed_family_reproduces_and_verifies_offline(
    isolated_database, tmp_path, monkeypatch
):
    """The pinned toolchain image builds the parser twice and replays six times."""
    from test_fuzz_isolation import _docker_ready

    if not _docker_ready():
        pytest.fail("the pinned toolchain image is required for this docker coordinate")
    database = isolated_database
    run_root, root = _env(tmp_path, monkeypatch)
    family_id, round_id = _submit(database, _fixed_request())
    worker = _worker_for(database, run_root, root)
    worker()
    assert state.load_job(database.dsn, round_id)["state"] == "AWAITING_REVIEW"
    _approve(database, family_id, round_id)
    _run_to_family_terminal(database, family_id, worker)
    child = state.load_job(database.dsn, round_id)
    assert (child["state"], child["verdict_reason"]) == (
        "REPRODUCED",
        "ASAN_SIGNATURE_MATCHED",
    ), (child["reason_code"], child["last_error"], child["evidence_error"])
    family = state.load_job(database.dsn, family_id)
    assert family["state"] == "COMPLETED", family
    # Offline: a copy outside the run root still verifies on its own.
    offline = tmp_path / "offline-bundle"
    shutil.copytree(child["evidence_path"], offline)
    bundle = evidence.verify_bundle(offline)
    assert bundle.manifest["reuse_origin"] is None
    assert not any(path.endswith("/fuzzer") for path in bundle.file_data)
    assert len([p for p in bundle.file_data if p.startswith("replay/")]) == 18
    charged = _count(
        database, "SELECT count(*) FROM budget_charges WHERE family_id = %s", family_id
    )
    assert charged >= 8, charged
