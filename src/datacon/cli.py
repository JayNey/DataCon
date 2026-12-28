"""CLI entry point for submitting, querying, reviewing and working DataCon jobs."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg

from datacon import evidence, jsonutil, release, state, store, workflow
from datacon.contracts import MAX_REQUEST_BYTES, InvalidRequest, parse_request

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _error(exit_code: int, reason_code: str, message: str) -> int:
    print(
        json.dumps({"reason_code": reason_code, "message": message}, ensure_ascii=False),
        file=sys.stderr,
    )
    return exit_code


DATABASE_ERROR_MESSAGE = "database operation failed"


def _database_error_message(error: psycopg.Error) -> str:
    """Return a generic database failure message.

    ``psycopg`` error text can embed the full connection URI, including the
    user, password, and host, so it must never reach stderr. Only the SQLSTATE
    (a non-sensitive server-side code) may be appended as extra context.
    """
    sqlstate = getattr(error, "sqlstate", None)
    if sqlstate:
        return f"{DATABASE_ERROR_MESSAGE} (sqlstate: {sqlstate})"
    return DATABASE_ERROR_MESSAGE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="datacon")
    commands = parser.add_subparsers(dest="command", required=True)

    submit = commands.add_parser("submit", help="validate and enqueue a request")
    submit_source = submit.add_mutually_exclusive_group(required=True)
    submit_source.add_argument("--request", type=Path, default=None)
    submit_source.add_argument(
        "--cve",
        default=None,
        help="shortcut for a v3 cve_auto request (e.g. CVE-2024-00001)",
    )
    submit.add_argument(
        "--mode",
        choices=("targeted_repro", "guided"),
        default=None,
        help="exploration mode for --cve shortcut (default: targeted_repro)",
    )
    submit.add_argument(
        "--max-rounds",
        type=int,
        default=None,
        help="max_rounds for --cve shortcut",
    )

    status = commands.add_parser("status", help="look up one job")
    status.add_argument("job_id")

    propose = commands.add_parser(
        "propose-envelope",
        help="propose a changed family envelope for human re-approval",
    )
    propose.add_argument("family_id")
    propose.add_argument("--request", required=True, type=Path)

    review = commands.add_parser("review", help="record an operator review decision")
    review.add_argument("job_id")
    review.add_argument("--plan-digest", required=True)
    review.add_argument(
        "--envelope-digest",
        default=None,
        help="v2 family envelope digest (sha256)",
    )
    review.add_argument("--decision", required=True, choices=("approve", "reject"))

    worker = commands.add_parser("worker", help="claim and advance queued jobs")
    worker.add_argument(
        "--once",
        action="store_true",
        help="process at most one claim and exit (used by local acceptance runs)",
    )
    worker.add_argument("--poll-seconds", type=float, default=2.0)
    worker.add_argument(
        "--prepare-only",
        action="store_true",
        help="stop after workflow/review reconciliation (keeps READY jobs unexecuted)",
    )

    export = commands.add_parser("export", help="export the archived evidence bundle")
    export.add_argument("job_id", nargs="?", default=None)
    export.add_argument(
        "--family",
        dest="family_id",
        default=None,
        help="aggregate-export one family (mutually exclusive with JOB_ID)",
    )
    export.add_argument("--out", required=True, type=Path)

    verify = commands.add_parser(
        "verify-bundle", help="verify an evidence bundle offline"
    )
    verify.add_argument("directory", type=Path)
    verify.add_argument("--expected-digest", default=None)

    release = commands.add_parser(
        "release", help="inspect the persisted release state"
    )
    release_commands = release.add_subparsers(
        dest="release_command", required=True
    )
    slots = release_commands.add_parser(
        "slots", help="show active execution slots and the active release"
    )
    slots.add_argument("--environment", default="internal-lab")
    bootstrap = release_commands.add_parser(
        "bootstrap",
        help="persist the baseline release and its audit snapshot for an environment",
    )
    bootstrap.add_argument("--environment", default="internal-lab")
    bootstrap.add_argument("--image-id", required=True)
    bootstrap.add_argument("--migration-version", required=True)
    bootstrap.add_argument("--evidence-root", required=True)
    bootstrap_config = bootstrap.add_mutually_exclusive_group()
    bootstrap_config.add_argument(
        "--config",
        default=None,
        help="release config as a JSON object (default: {})",
    )
    bootstrap_config.add_argument(
        "--config-file",
        type=Path,
        default=None,
        help="path to a JSON object file for the release config",
    )

    migrate = commands.add_parser(
        "migrate",
        help="apply SQL migrations in order and record them in schema_migrations",
    )
    migrate.add_argument("--migrations-dir", type=Path, default=Path("migrations"))
    return parser


def _database_url() -> str | None:
    return os.getenv("DATACON_DATABASE_URL")


def _operator_id() -> str:
    value = os.getenv("DATACON_OPERATOR_ID")
    if value is None:
        try:
            value = getpass.getuser()
        except Exception:  # noqa: BLE001 - local identity fallback
            value = "local-operator"
    value = value.strip()
    if not value or len(value) > 128:
        raise ValueError("operator identity must be between 1 and 128 characters")
    if any(character in value for character in "\x00\r\n"):
        raise ValueError("operator identity contains control characters")
    return value


def _parse_job_id(value: str) -> UUID | None:
    try:
        return UUID(value)
    except (AttributeError, TypeError, ValueError):
        return None


def build_cve_submit_request(
    cve_id: str,
    *,
    mode: str = "targeted_repro",
    max_rounds: int | None = None,
    goal: str | None = None,
) -> dict[str, Any]:
    """Build and validate a normalized Request v3 for ``datacon submit --cve``."""
    exploration: dict[str, Any] = {"mode": mode}
    if max_rounds is not None:
        exploration["max_rounds"] = max_rounds
    if mode == "guided":
        exploration.setdefault("allowed_mutation_families", ["boundary_value"])
        exploration.setdefault("max_rounds", 1)
        exploration.setdefault("max_total_seconds", 900)
        exploration.setdefault("max_fuzz_seconds", 300)
    raw = {
        "schema_version": 3,
        "cve_id": cve_id,
        "target": {
            "mode": "cve_auto",
            "kind": "source",
            "goal": goal or f"Reproduce {cve_id} via automated v3 workflow",
        },
        "exploration": exploration,
    }
    return parse_request(json.dumps(raw, ensure_ascii=False))


def _submit(args) -> int:
    try:
        if args.cve is not None:
            mode = args.mode if args.mode is not None else "targeted_repro"
            request = build_cve_submit_request(
                args.cve, mode=mode, max_rounds=args.max_rounds
            )
        else:
            if args.mode is not None or args.max_rounds is not None:
                raise ValueError(
                    "--mode and --max-rounds can only be used with --cve"
                )
            size = args.request.stat().st_size
            if size > MAX_REQUEST_BYTES:
                raise ValueError(
                    f"request payload exceeds {MAX_REQUEST_BYTES} bytes"
                )
            request = parse_request(args.request.read_text(encoding="utf-8"))
        operator = _operator_id()
    except (InvalidRequest, UnicodeError, OSError, ValueError) as error:
        return _error(2, "INVALID_REQUEST", f"cannot read request: {error}")
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        result = store.submit(dsn, request, operator_id=operator)
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    except RuntimeError as error:
        return _error(1, "INVALID_CONFIGURATION", str(error))
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _status(args) -> int:
    job_id = _parse_job_id(args.job_id)
    if job_id is None:
        return _error(2, "INVALID_REQUEST", "job_id must be a UUID")
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        result = store.status(dsn, job_id)
    except state.StateError as error:
        return _error(3, "STATE_ERROR", str(error))
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    if result is None:
        return _error(3, "JOB_NOT_FOUND", "job does not exist")
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _propose_envelope(args) -> int:
    family_id = _parse_job_id(args.family_id)
    if family_id is None:
        return _error(2, "INVALID_REQUEST", "family_id must be a UUID")
    try:
        size = args.request.stat().st_size
        if size > MAX_REQUEST_BYTES:
            raise ValueError(f"envelope payload exceeds {MAX_REQUEST_BYTES} bytes")
        envelope = jsonutil.loads_strict(
            args.request.read_text(encoding="utf-8")
        )
        operator = _operator_id()
    except (jsonutil.StrictJsonError, UnicodeError, OSError, ValueError) as error:
        return _error(2, "INVALID_REQUEST", f"cannot read envelope: {error}")
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        result = state.propose_envelope(
            dsn, family_id, envelope, operator_id=operator
        )
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    except state.StateError as error:
        return _error(3, "STATE_ERROR", str(error))
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _review(args) -> int:
    job_id = _parse_job_id(args.job_id)
    if job_id is None:
        return _error(2, "INVALID_REQUEST", "job_id must be a UUID")
    if not _DIGEST.fullmatch(args.plan_digest):
        return _error(2, "INVALID_REQUEST", "plan_digest must be a sha256 digest")
    if args.envelope_digest is not None and not _DIGEST.fullmatch(
        args.envelope_digest
    ):
        return _error(2, "INVALID_REQUEST", "envelope_digest must be a sha256 digest")
    try:
        operator = _operator_id()
    except ValueError as error:
        return _error(2, "INVALID_REQUEST", str(error))
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        outcome = state.record_review(
            dsn,
            job_id,
            plan_digest=args.plan_digest,
            decision=args.decision,
            reviewer_id=operator,
            envelope_digest=args.envelope_digest,
        )
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    except state.StateError as error:
        return _error(3, "REVIEW_ERROR", str(error))

    if outcome.status in ("applied", "idempotent"):
        payload = {
            "job_id": str(job_id),
            "state": outcome.state,
            "decision": outcome.review["decision"] if outcome.review else args.decision,
            "plan_digest": outcome.review["plan_digest"] if outcome.review else args.plan_digest,
            "reviewer_id": outcome.review["reviewer_id"] if outcome.review else operator,
            "idempotent": outcome.status == "idempotent",
        }
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    return _error(3, outcome.reason_code, outcome.message or "review was not recorded")


def _worker(args) -> int:
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    if not (args.poll_seconds > 0):
        return _error(2, "INVALID_REQUEST", "poll_seconds must be positive")
    try:
        result = workflow.run_worker(
            dsn,
            once=args.once,
            poll_seconds=args.poll_seconds,
            execute=not args.prepare_only,
        )
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    except RuntimeError as error:
        return _error(1, "INVALID_CONFIGURATION", str(error))
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _export_family(args) -> int:
    family_id = _parse_job_id(args.family_id)
    if family_id is None:
        return _error(2, "INVALID_REQUEST", "family_id must be a UUID")
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        job = state.load_job(dsn, family_id)
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    if job is None:
        return _error(3, "JOB_NOT_FOUND", "family does not exist")
    if job.get("job_kind") != "family":
        return _error(2, "INVALID_REQUEST", "job is not a family")
    if (
        job.get("evidence_status") != "archived"
        or not job.get("evidence_path")
        or not job.get("evidence_digest")
    ):
        return _error(
            3,
            "EVIDENCE_NOT_AVAILABLE",
            "no archived family index is available for this family",
        )
    try:
        sources = state.family_export_sources(dsn, family_id)
    except state.StateError as error:
        return _error(3, "EVIDENCE_NOT_AVAILABLE", str(error))
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    campaign = sources["campaign"]
    try:
        exported = evidence.export_family(
            sources["family_path"],
            args.out,
            campaign_source=None if campaign is None else campaign["source"],
            rounds=[
                (entry["round_no"], entry["source"])
                for entry in sources["rounds"]
            ],
            expected_family_digest=sources["family_digest"],
        )
    except evidence.BundleError as error:
        return _error(3, error.reason_code, error.message)
    except OSError as error:
        return _error(3, "EVIDENCE_NOT_AVAILABLE", str(error))
    print(
        json.dumps(
            {
                "family_id": str(family_id),
                "out": str(exported.root),
                "family_digest": exported.family_digest,
                "rounds": exported.round_digests,
                "campaign_digest": exported.campaign_digest,
            },
            ensure_ascii=False,
            default=str,
        )
    )
    return 0


def _export(args) -> int:
    if args.family_id is not None:
        if args.job_id is not None:
            return _error(
                2,
                "INVALID_REQUEST",
                "JOB_ID and --family are mutually exclusive",
            )
        return _export_family(args)
    if args.job_id is None:
        return _error(
            2, "INVALID_REQUEST", "export requires JOB_ID or --family FAMILY_ID"
        )
    job_id = _parse_job_id(args.job_id)
    if job_id is None:
        return _error(2, "INVALID_REQUEST", "job_id must be a UUID")
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        job = state.load_job(dsn, job_id)
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    if job is None:
        return _error(3, "JOB_NOT_FOUND", "job does not exist")
    if job.get("job_kind") == "family":
        return _error(
            2,
            "INVALID_REQUEST",
            "use --family FAMILY_ID to export a family",
        )
    if (
        job.get("evidence_status") != "archived"
        or not job.get("evidence_path")
        or not job.get("evidence_digest")
    ):
        return _error(
            3,
            "EVIDENCE_NOT_AVAILABLE",
            "no archived evidence bundle is available for this job",
        )
    try:
        verified = evidence.verify_bundle(job["evidence_path"])
    except evidence.BundleError as error:
        return _error(3, error.reason_code, error.message)
    except OSError as error:
        return _error(3, "EVIDENCE_NOT_AVAILABLE", str(error))
    if verified.manifest_digest != job["evidence_digest"]:
        return _error(
            3,
            "EVIDENCE_INTEGRITY_ERROR",
            "the archived bundle digest does not match the trusted task record",
        )
    try:
        exported = evidence.export_bundle(
            verified.root,
            args.out,
            expected_manifest_digest=job["evidence_digest"],
        )
    except evidence.BundleError as error:
        return _error(3, error.reason_code, error.message)
    except OSError as error:
        return _error(3, "EVIDENCE_NOT_AVAILABLE", str(error))
    print(
        json.dumps(
            {
                "job_id": str(job_id),
                "out": str(exported.root),
                "manifest_digest": exported.manifest_digest,
                "files": len(exported.manifest["files"]),
                "verdict": exported.manifest.get("verdict"),
            },
            ensure_ascii=False,
        )
    )
    return 0


def _verify_bundle(args) -> int:
    expected = args.expected_digest
    if expected is not None and not _DIGEST.fullmatch(expected):
        return _error(2, "INVALID_REQUEST", "expected digest must be a sha256 digest")
    try:
        verified = evidence.verify_bundle(args.directory)
    except evidence.BundleError as error:
        return _error(3, error.reason_code, error.message)
    except OSError as error:
        return _error(3, "EVIDENCE_NOT_AVAILABLE", str(error))
    if expected is not None and verified.manifest_digest != expected:
        return _error(
            3,
            "EVIDENCE_INTEGRITY_ERROR",
            "the bundle manifest digest does not match the expected digest",
        )
    print(
        json.dumps(
            {
                "status": "valid",
                "job_id": verified.manifest["job_id"],
                "manifest_digest": verified.manifest_digest,
                "files": len(verified.manifest["files"]),
                "verdict": verified.manifest.get("verdict"),
            },
            ensure_ascii=False,
        )
    )
    return 0


def _release_slots(args) -> int:
    if args.environment != state.RELEASE_ENVIRONMENT:
        return _error(
            2,
            "INVALID_RELEASE_STATE",
            f"unsupported release environment {args.environment!r}; "
            f"only {state.RELEASE_ENVIRONMENT!r} is supported",
        )
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        store_handle = state.ReleaseStore(dsn, environment=args.environment)
        slots = store_handle.active_slots()
        active = store_handle.active_release()
        payload = {
            "environment": args.environment,
            "active_slots": slots,
            "active_release": active,
            "drained": slots == 0,
        }
    except (state.StateError, ValueError) as error:
        return _error(2, "INVALID_RELEASE_STATE", str(error))
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    print(json.dumps(payload, ensure_ascii=False, default=str))
    return 0


def _release_bootstrap(args) -> int:
    if args.environment != state.RELEASE_ENVIRONMENT:
        return _error(
            2,
            "INVALID_RELEASE_STATE",
            f"unsupported release environment {args.environment!r}; "
            f"only {state.RELEASE_ENVIRONMENT!r} is supported",
        )
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    raw_config = args.config
    if args.config_file is not None:
        try:
            raw_config = args.config_file.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            return _error(2, "INVALID_REQUEST", f"cannot read config file: {error}")
    if raw_config is None:
        config: Any = {}
    else:
        try:
            config = jsonutil.loads_strict(raw_config)
        except jsonutil.StrictJsonError as error:
            return _error(2, "INVALID_REQUEST", f"config is not strict JSON: {error}")
    if not isinstance(config, dict):
        return _error(2, "INVALID_REQUEST", "config must be a JSON object")
    try:
        previous = release.validate_previous_release(
            {
                "image_id": args.image_id,
                "config": config,
                "migration_version": args.migration_version,
                "evidence_root": args.evidence_root,
            }
        )
    except release.ReleaseGateError as error:
        return _error(2, "INVALID_RELEASE_STATE", str(error))
    try:
        store_handle = state.ReleaseStore(dsn, environment=args.environment)
        store_handle.bootstrap_release(
            image_id=previous["image_id"],
            config=previous["config"],
            migration_version=previous["migration_version"],
            evidence_root=previous["evidence_root"],
        )
    except (state.StateError, ValueError) as error:
        return _error(2, "INVALID_RELEASE_STATE", str(error))
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    print(
        json.dumps(
            {
                "environment": args.environment,
                "image_id": previous["image_id"],
                "migration_version": previous["migration_version"],
                "evidence_root": previous["evidence_root"],
                "config": previous["config"],
                "baseline": True,
            },
            ensure_ascii=False,
            default=str,
        )
    )
    return 0


def _migrate(args) -> int:
    dsn = _database_url()
    if not dsn:
        return _error(1, "DATABASE_NOT_CONFIGURED", "set DATACON_DATABASE_URL")
    try:
        applied = state.apply_migrations_dsn(dsn, args.migrations_dir)
    except psycopg.Error as error:
        return _error(1, "DATABASE_ERROR", _database_error_message(error))
    except (state.StateError, OSError) as error:
        return _error(2, "INVALID_RELEASE_STATE", str(error))
    print(
        json.dumps(
            {"applied": sorted(applied), "count": len(applied)},
            ensure_ascii=False,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "submit":
        return _submit(args)
    if args.command == "status":
        return _status(args)
    if args.command == "propose-envelope":
        return _propose_envelope(args)
    if args.command == "review":
        return _review(args)
    if args.command == "worker":
        return _worker(args)
    if args.command == "export":
        return _export(args)
    if args.command == "verify-bundle":
        return _verify_bundle(args)
    if args.command == "migrate":
        return _migrate(args)
    if args.command == "release":
        if args.release_command == "slots":
            return _release_slots(args)
        if args.release_command == "bootstrap":
            return _release_bootstrap(args)
        return _error(2, "INVALID_REQUEST", "unknown release command")
    return _error(2, "INVALID_REQUEST", "unknown command")


if __name__ == "__main__":
    raise SystemExit(main())
