"""T14/T15 online transport wiring PostgreSQL integration tests.

Exercises full DB-backed v2 ``submit`` -> ``run_worker`` (prepare with
explicit ``RuntimeTransportConfig``) -> ``status`` -> ``review`` ->
``run_worker`` (execute with fake sandbox) -> ``verify_bundle``, plus
blocked prepare outcomes with ``audit_events.detail.sub_reason``.

Marker group: ``postgres`` (no ``docker`` or ``asan``).
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import sys
from uuid import UUID

import pytest

from datacon import evidence, execution, jsonutil, state, store, workflow
from datacon.tools import intel_fetch
from datacon.tools.net_adapter import OutletHttpTransport

_CONTRACT_DIR = str(Path(__file__).resolve().parents[1] / "contract")
if _CONTRACT_DIR not in sys.path:
    sys.path.append(_CONTRACT_DIR)

from test_build_spec_execution import (  # noqa: E402
    FIXTURE_CASES,
    _configure_isolated_roots,
)
from test_fuzz import _Clock, _FakeCampaignSandbox  # noqa: E402
from test_runtime_transport_wiring import (  # noqa: E402
    INTEL_HOST,
    MODEL_ALLOWLIST,
    MODEL_ENDPOINT,
    MODEL_HOST,
    PUBLIC_V4,
    _FakeResolver,
    _ScriptedSocket,
    _ScriptedSocketFactory,
    _StepClock,
    _fixture_advisory_with_summary,
    _fixed_v2_request,
    _http_response,
    _valid_model_response,
)

pytestmark = pytest.mark.postgres


def test_v2_worker_online_model_and_intel_end_to_end_with_postgres(
    isolated_database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from datacon.runtime_transport import (
        ModelOutletConfig,
        OnlineIntelConfig,
        RuntimeTransportConfig,
    )

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    monkeypatch.setenv("DATACON_CASE_ROOT", str(FIXTURE_CASES))
    snapshot_root = tmp_path / "intel-snapshots"

    fetched_body = _fixture_advisory_with_summary("Postgres end-to-end live advisory.")
    intel_resolver = _FakeResolver({INTEL_HOST: [PUBLIC_V4]})
    intel_factory = _ScriptedSocketFactory(
        [
            _ScriptedSocket(
                _http_response(
                    "HTTP/1.1 200 OK",
                    [("Content-Encoding", "gzip")],
                    gzip.compress(fetched_body),
                )
            )
        ]
    )
    model_resolver = _FakeResolver({MODEL_HOST: [PUBLIC_V4]})
    model_factory = _ScriptedSocketFactory(
        [_ScriptedSocket(_http_response("HTTP/1.1 200 OK", [], _valid_model_response()))]
    )
    cfg = RuntimeTransportConfig(
        model_outlet=ModelOutletConfig(
            endpoint=MODEL_ENDPOINT,
            endpoint_allowlist=MODEL_ALLOWLIST,
            provider="acme-model",
            model_version="acme-2026-01",
            prompt_version="prompt-v2",
            allowed_fields=("advisory_excerpt", "patch_diff", "cve_id"),
            transport=OutletHttpTransport(
                resolver=model_resolver, socket_factory=model_factory
            ),
        ),
        online_intel=OnlineIntelConfig(
            domain_allowlist=(INTEL_HOST,),
            snapshot_root=snapshot_root,
            transport=intel_fetch.GuardedTransport(
                resolver=intel_resolver,
                socket_factory=intel_factory,
                clock=_StepClock(0.2),
            ),
        ),
    )

    family_id = UUID(store.submit(isolated_database.dsn, _fixed_v2_request())["job_id"])
    round_id = isolated_database.connection.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s AND job_kind = 'round' "
        "AND round_no = 1",
        (family_id,),
    ).fetchone()[0]

    prepared = workflow.run_worker(
        isolated_database.dsn,
        once=True,
        case_root=str(FIXTURE_CASES),
        run_root=str(run_root),
        transport_config=cfg,
    )
    assert prepared["workflow"] == "awaiting_review"
    assert len(model_resolver.calls) == 1
    assert len(intel_resolver.calls) == 1

    # Public status hides internal model_audit and intel_collection summary keys.
    child_status = store.status(isolated_database.dsn, round_id)
    assert child_status is not None
    pending_plan = child_status["pending_plan"]
    assert pending_plan is not None
    public_summary = pending_plan["summary"]
    assert "model_audit" not in public_summary
    assert "intel_collection" not in public_summary

    plan_row = state.get_plan(isolated_database.dsn, round_id)
    assert plan_row is not None
    review = state.record_review(
        isolated_database.dsn,
        family_id,
        plan_digest=plan_row["plan_digest"],
        decision="approve",
        reviewer_id="reviewer-01",
    )
    assert review.status == "applied"

    clock = _Clock()
    monkeypatch.setattr(execution, "STEP_CLOCK", clock)
    shell_face = b"$ sh ./build.sh\n"

    def _sandbox_factory(**kwargs):
        return _FakeCampaignSandbox(
            clock=clock,
            image_digest=kwargs["image"].split("@", 1)[1],
            build_recipe_digest="sha256:" + "0" * 64,
            faces={"vulnerable": shell_face, "fixed": shell_face},
            face_name="shell-face.log",
        )

    monkeypatch.setattr(execution, "DockerSandbox", _sandbox_factory)
    # First poll after human approval synchronizes READY (workflow_synced=true);
    # the next poll claims READY -> RUNNING and executes the six replays.
    synchronized = workflow.run_worker(
        isolated_database.dsn,
        once=True,
        case_root=str(FIXTURE_CASES),
        run_root=str(run_root),
        transport_config=RuntimeTransportConfig.offline(),
    )
    assert synchronized["state"] == "READY"
    assert synchronized["workflow"] == "synchronized"

    executed = workflow.run_worker(
        isolated_database.dsn,
        once=True,
        case_root=str(FIXTURE_CASES),
        run_root=str(run_root),
        transport_config=RuntimeTransportConfig.offline(),
    )
    assert executed["state"] == "REPRODUCED"
    # Online config changed to offline after freeze, yet archived bundle carries
    # the exact frozen online model_audit and intel collection!
    child = state.load_job(isolated_database.dsn, round_id)
    assert child is not None and child["evidence_path"] is not None
    verified = evidence.verify_bundle(child["evidence_path"])
    audit = json.loads(verified.file_data["model/audit.json"])
    snapshot = json.loads(verified.file_data["intel/snapshot.json"])
    assert audit["provider"] == "acme-model"
    assert audit["outcome"] == "ok"
    assert snapshot["http_status"] == 200
    assert snapshot["snapshot_digest"] == jsonutil.digest_bytes(fetched_body)
    assert len(model_resolver.calls) == 1
    assert len(intel_resolver.calls) == 1


def test_v2_worker_online_intel_failure_records_blocked_audit_sub_reason_and_bundle(
    isolated_database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from datacon.runtime_transport import OnlineIntelConfig, RuntimeTransportConfig

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    monkeypatch.setenv("DATACON_CASE_ROOT", str(FIXTURE_CASES))
    snapshot_root = tmp_path / "intel-snapshots"

    bomb = gzip.compress(b"\0" * (2 * 1024 * 1024))
    intel_resolver = _FakeResolver({INTEL_HOST: [PUBLIC_V4]})
    intel_factory = _ScriptedSocketFactory(
        [
            _ScriptedSocket(
                _http_response(
                    "HTTP/1.1 200 OK",
                    [("Content-Encoding", "gzip")],
                    bomb,
                    chunk_size=128,
                )
            )
        ]
    )
    cfg = RuntimeTransportConfig(
        online_intel=OnlineIntelConfig(
            domain_allowlist=(INTEL_HOST,),
            snapshot_root=snapshot_root,
            transport=intel_fetch.GuardedTransport(
                resolver=intel_resolver,
                socket_factory=intel_factory,
                clock=_StepClock(0.1),
            ),
        )
    )

    family_id = UUID(store.submit(isolated_database.dsn, _fixed_v2_request())["job_id"])
    round_id = isolated_database.connection.execute(
        "SELECT job_id FROM jobs WHERE parent_job_id = %s AND job_kind = 'round' "
        "AND round_no = 1",
        (family_id,),
    ).fetchone()[0]

    outcome = workflow.run_worker(
        isolated_database.dsn,
        once=True,
        case_root=str(FIXTURE_CASES),
        run_root=str(run_root),
        transport_config=cfg,
    )
    assert outcome["state"] == "BLOCKED"

    child = state.load_job(isolated_database.dsn, round_id)
    assert child is not None
    assert child["state"] == "BLOCKED"
    assert child["reason_code"] == "MATERIAL_MISSING"
    assert child["evidence_path"] is not None

    # Audit event preserves detail.sub_reason == "DECOMPRESSION_BOMB".
    audit_row = isolated_database.connection.execute(
        "SELECT reason_code, detail FROM audit_events "
        "WHERE job_id = %s AND event_type = 'blocked' "
        "ORDER BY created_at DESC LIMIT 1",
        (round_id,),
    ).fetchone()
    assert audit_row is not None
    assert audit_row[0] == "MATERIAL_MISSING"
    assert audit_row[1].get("sub_reason") == "DECOMPRESSION_BOMB"

    # Blocked bundle passes verify_bundle and carries NONE of the three documents.
    verified = evidence.verify_bundle(child["evidence_path"])
    assert "model/audit.json" not in verified.file_data
    assert "intel/snapshot.json" not in verified.file_data
    assert "intel/license.json" not in verified.file_data
    report = json.loads(verified.file_data["report.json"])
    assert report.get("model_audit") is None
    assert report.get("intel") is None
