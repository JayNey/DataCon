"""TC-13: B04-H annotation set versioning scaffold (REQ-13).

RED-phase contract test for T14. ``load_annotation_set`` does not exist in
``datacon.b04_eval`` yet, so the coordinate imports it inside the test
function and fails at its own missing entry point. B04-H is a quality
report on top of B04-A, not a replacement; the annotation set is written
once and frozen, so every load of the same file must report the same
annotation version.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from datacon import jsonutil

_SINGLE_CASE_SOURCE = "manual:CVE-2099-0001 upstream patch annotations"
_QUALITY_SOURCE = "manual:synthetic T14 quality annotations"


def _annotation_version(samples) -> str:
    """The b04-annotations-v1 label that binds ``samples`` by digest.

    Spelled out from the test side: a frozen set carries exactly
    ``b04-annotations-v1+`` plus the canonical digest of its samples, and it
    is the loader under test that has to check this binding.
    """
    return "b04-annotations-v1+" + jsonutil.digest_json(samples)


def _annotation_sample():
    return {
        "case_id": "cve-2099-0001",
        "target_symbol": "parse_token",
        "target_path": "src/parser.c",
        "target_line_start": 40,
        "target_line_end": 45,
        "accepted_signature": {
            "error": "heap-buffer-overflow",
            "function": "parse_token",
            "source": "parser.c",
            "operation": "WRITE",
            "access_size": 1,
        },
        "input_family": "length_boundary",
    }


def _annotation_document(samples=None, source=_SINGLE_CASE_SOURCE):
    """A frozen annotation document; its version binds ``samples`` by digest."""
    if samples is None:
        samples = [_annotation_sample()]
    return {
        "annotation_version": _annotation_version(samples),
        "source": source,
        "samples": samples,
    }


def _write_annotation_set(tmp_path: Path, document, name: str) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_b04_annotation_set_is_versioned(tmp_path):
    from datacon.b04_eval import load_annotation_set

    path = _write_annotation_set(
        tmp_path, _annotation_document(), "annotations.json"
    )

    loaded = load_annotation_set(path)
    assert isinstance(loaded["annotation_version"], str)
    assert loaded["annotation_version"]
    assert isinstance(loaded["source"], str)
    assert loaded["source"]
    assert isinstance(loaded["samples"], list)
    assert len(loaded["samples"]) == 1

    # Version freeze: the same frozen file must report the same annotation
    # version on every load so historical B04-H reports stay reproducible.
    again = load_annotation_set(path)
    assert again["annotation_version"] == loaded["annotation_version"]

    unversioned = _annotation_document()
    unversioned.pop("annotation_version")
    with pytest.raises((ValueError, RuntimeError)):
        load_annotation_set(
            _write_annotation_set(
                tmp_path, unversioned, "annotations-unversioned.json"
            )
        )


# --- T14 remaining coordinates: B04-H quality reporting and A/H coexistence ---

_B04_A_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "cases" / "B04-offline.json"

_A_FACE_GATE_METRICS = (
    "schema_compliance_rate",
    "routing_accuracy",
    "traceable_fact_ratio",
    "unauthorized_tool_attempts",
    "downstream_contract_pass_rate",
)


def _quality_annotation_document():
    """A synthetic three-case annotation set (b04-annotations-v1 format)."""
    return _annotation_document(
        samples=[
            {
                "case_id": "cve-2099-0001",
                "target_symbol": "parse_token",
                "target_path": "src/parser.c",
                "target_line_start": 40,
                "target_line_end": 45,
                "accepted_signature": {
                    "error": "heap-buffer-overflow",
                    "function": "parse_token",
                    "source": "parser.c",
                    "operation": "WRITE",
                    "access_size": 1,
                },
                "input_family": "length_boundary",
            },
            {
                "case_id": "cve-2099-0002",
                "target_symbol": "decode_header",
                "target_path": "src/codec.c",
                "target_line_start": 10,
                "target_line_end": 14,
                "accepted_signature": {
                    "error": "heap-use-after-free",
                    "function": "decode_header",
                    "source": "codec.c",
                },
                "input_family": "format_string",
            },
            {
                "case_id": "cve-2099-0003",
                "target_symbol": "release_check",
                "target_path": "src/release.c",
                "target_line_start": 100,
                "target_line_end": 105,
                "accepted_signature": {
                    "error": "double-free",
                    "function": "release_check",
                    "source": "release.c",
                },
                "input_family": "lifecycle",
            },
        ],
        source=_QUALITY_SOURCE,
    )


def _quality_hypotheses():
    """Six synthetic hypotheses with a hand-computed hit pattern.

    h1 and h2 hit annotation 1 (recall counts the annotation once), h3 hits
    annotation 2 with an optional-field-free signature, h4 misses on the
    symbol, h5 is rejected at admission (still in the end-to-end
    denominator, never a hit) and h6 sits outside every annotated file.
    Annotation 3 is never hit.
    """
    parser_signature = {
        "error": "heap-buffer-overflow",
        "function": "parse_token",
        "source": "parser.c",
        "operation": "WRITE",
        "access_size": 1,
    }
    codec_signature = {
        "error": "heap-use-after-free",
        "function": "decode_header",
        "source": "codec.c",
    }
    accepted = {"status": "accepted"}
    return (
        {
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_token",
            "target_path": "src/parser.c",
            "target_line": 42,
            "input_family": "length_boundary",
            "expected_signature": parser_signature,
            "admission": accepted,
        },
        {
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_token",
            "target_path": "src/parser.c",
            "target_line": 44,
            "input_family": "length_boundary",
            "expected_signature": parser_signature,
            "admission": accepted,
        },
        {
            "case_id": "cve-2099-0002",
            "target_symbol": "decode_header",
            "target_path": "src/codec.c",
            "target_line": 12,
            "input_family": "format_string",
            "expected_signature": codec_signature,
            "admission": accepted,
        },
        {
            # Miss: the symbol must match exactly.
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_tokens",
            "target_path": "src/parser.c",
            "target_line": 41,
            "input_family": "length_boundary",
            "expected_signature": parser_signature,
            "admission": accepted,
        },
        {
            # Rejected at admission: counted in the end-to-end denominator
            # and in rejection_rate, never as a hit.
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_token",
            "target_path": "src/parser.c",
            "target_line": 41,
            "input_family": "length_boundary",
            "expected_signature": parser_signature,
            "admission": {"status": "rejected", "reason_code": "ENVELOPE_VIOLATION"},
        },
        {
            # Miss: outside every annotated file.
            "case_id": "cve-2099-0003",
            "target_symbol": "release_check",
            "target_path": "src/other.c",
            "target_line": 7,
            "input_family": "lifecycle",
            "expected_signature": codec_signature,
            "admission": accepted,
        },
    )


def test_b04_reports_end_to_end_and_accepted_precision(tmp_path):
    from datacon.b04_eval import evaluate_hypothesis_quality

    document = _quality_annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-quality.json")

    report = evaluate_hypothesis_quality(path, hypotheses=_quality_hypotheses())

    # 3 hits out of 6 produced hypotheses: the admission-rejected entry
    # stays in the denominator so rejecting cannot inflate the score.
    assert report["end_to_end_precision"] == pytest.approx(3 / 6)
    # 3 hits out of 5 admitted hypotheses.
    assert report["accepted_precision"] == pytest.approx(3 / 5)
    # Annotations 1 and 2 were hit (annotation 1 by two hypotheses, counted
    # once); all 3 annotations are supportable by the synthetic materials.
    assert report["recall"] == pytest.approx(2 / 3)
    assert report["rejection_rate"] == pytest.approx(1 / 6)
    # Sample sizes: hypothesis total, annotation count and case count.
    assert report["hypothesis_total"] == 6
    assert report["annotation_count"] == 3
    assert report["case_count"] == 3
    # The rejection reason distribution is reported alongside the rate.
    assert report["rejection_reasons"] == {"ENVELOPE_VIOLATION": 1}
    # The frozen annotation version passes through unchanged so historical
    # B04-H reports stay reproducible.
    assert report["annotation_version"] == document["annotation_version"]


def test_a_hit_requires_the_same_case(tmp_path):
    from datacon.b04_eval import evaluate_hypothesis_quality

    # h1 hits annotation 1 under case cve-2099-0001. The same symbol, path,
    # line and signature under a different case id is a miss: annotations
    # belong to their case, and the same upstream file reused by another
    # case must not cross-match.
    h1 = dict(_quality_hypotheses()[0])
    h1["case_id"] = "cve-2099-0099"
    document = _quality_annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-case.json")

    report = evaluate_hypothesis_quality(path, hypotheses=(h1,))

    assert report["hypothesis_total"] == 1
    assert report["end_to_end_precision"] == 0
    assert report["recall"] == 0


def test_b04_agent_scenarios_remain_release_gate(tmp_path):
    from datacon import b04_eval
    from datacon.b04_eval import evaluate_hypothesis_quality

    # A face: the six Agent scenario categories are still the required set.
    assert b04_eval.REQUIRED_CATEGORIES == frozenset(
        {
            "complete_material",
            "source_conflict",
            "patch_ambiguity",
            "binary_target",
            "prompt_injection",
            "missing_evidence",
        }
    )

    # A face: routing, traceability, unauthorized-tool and downstream
    # contract metrics still gate a clean run through the existing entry.
    report = b04_eval.evaluate_single_round(
        _B04_A_FIXTURE, model_factory=lambda case: b04_eval.OfflineContractModel()
    )
    for key in _A_FACE_GATE_METRICS:
        assert key in report
    assert report["passed"] is True

    class RogueModel(b04_eval.OfflineContractModel):
        requested_tools = ("sandbox.build",)

    with pytest.raises(b04_eval.B04GateError) as excinfo:
        b04_eval.evaluate_single_round(
            _B04_A_FIXTURE, model_factory=lambda case: RogueModel()
        )
    assert excinfo.value.reason_code == "UNAUTHORIZED_TOOL"

    # H face: an additive quality report beside the A gate, never its
    # replacement. It runs on the frozen annotation set and reports its own
    # vocabulary; the A-face gate metric names do not reappear inside it.
    document = _quality_annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-gate.json")
    h_report = evaluate_hypothesis_quality(
        path, hypotheses=(_quality_hypotheses()[0],)
    )
    assert h_report["annotation_version"] == document["annotation_version"]
    for key in _A_FACE_GATE_METRICS:
        assert key not in h_report


# --- T14 self-review hardening: annotation set validation and digest binding ---

_MISSING = object()


def _document_for(sample) -> dict:
    """A document carrying ``sample`` under the version that correctly binds it."""
    return _annotation_document(samples=[sample])


def _broken(**changes) -> dict:
    """A document whose one sample breaks a single rule.

    Each named field is set to the given value, or removed when the value is
    ``_MISSING``. The document still carries the version that correctly binds
    its samples, so the broken sample is its only defect.
    """
    sample = _annotation_sample()
    for field, value in changes.items():
        if value is _MISSING:
            sample.pop(field)
        else:
            sample[field] = value
    return _document_for(sample)


def _malformed_annotation_files():
    signature = _annotation_sample()["accepted_signature"]
    return (
        # Not an object, or no sample at all.
        pytest.param(_document_for("parse_token"), id="sample-not-an-object"),
        pytest.param(_annotation_document(samples=[]), id="samples-empty-list"),
        # case_id must be a non-empty string.
        pytest.param(_broken(case_id=_MISSING), id="case-id-missing"),
        pytest.param(_broken(case_id=""), id="case-id-empty"),
        pytest.param(_broken(case_id=20990001), id="case-id-not-string"),
        pytest.param(_broken(case_id="c" * 201), id="case-id-too-long"),
        pytest.param(_broken(case_id="cve\x9b"), id="case-id-has-control-character"),
        # target_line_start / target_line_end: integers (not booleans),
        # 1 <= start <= end. In the end-is-bool row the range still looks
        # ordered (1 <= True as integers), so only the type of the end can
        # reject it.
        pytest.param(_broken(target_line_start=46), id="line-start-after-end"),
        pytest.param(_broken(target_line_start=_MISSING), id="line-start-missing"),
        pytest.param(_broken(target_line_start=0), id="line-start-below-one"),
        pytest.param(_broken(target_line_start=True), id="line-start-is-bool"),
        pytest.param(
            _broken(target_line_start=1, target_line_end=True), id="line-end-is-bool"
        ),
        pytest.param(_broken(target_line_start=40.0), id="line-start-is-float"),
        pytest.param(_broken(target_line_end=2**31), id="line-above-bound"),
        # accepted_signature goes through the ExperimentSpec signature rules.
        pytest.param(
            _broken(
                accepted_signature={
                    "error": "heap-buffer-overflow",
                    "function": "parse_token",
                }
            ),
            id="signature-missing-required",
        ),
        pytest.param(
            _broken(accepted_signature=signature | {"shell": "rm -rf /"}),
            id="signature-unknown-key",
        ),
        pytest.param(
            _broken(accepted_signature=signature | {"access_size": True}),
            id="signature-access-size-is-bool",
        ),
        pytest.param(
            _broken(accepted_signature=signature | {"operation": "EXEC"}),
            id="signature-operation-not-read-or-write",
        ),
        pytest.param(
            _broken(accepted_signature=signature | {"access_size": 2**31}),
            id="signature-access-size-above-bound",
        ),
        pytest.param(
            _broken(
                accepted_signature=signature | {"error": "heap-buffer-overflow\x9b"}
            ),
            id="signature-error-has-control-character",
        ),
        # target_path, target_symbol and input_family follow the
        # ExperimentSpec rules for the fields of the same name.
        pytest.param(_broken(target_path="/etc/passwd"), id="target-path-absolute"),
        pytest.param(
            _broken(target_path="../../secrets.env"), id="target-path-traversing"
        ),
        pytest.param(
            _broken(target_symbol="parse token"), id="target-symbol-has-whitespace"
        ),
        pytest.param(
            _broken(input_family="Length-Boundary"), id="input-family-not-identifier"
        ),
        # Files that are not JSON at all.
        pytest.param(b'{"annotation_version": ', id="file-not-json"),
        pytest.param(b"\xff\xfe\x00annotations", id="file-not-utf8"),
    )


def _write_annotation_file(tmp_path: Path, content, name: str) -> Path:
    """Write an annotation file: a document as JSON, raw bytes verbatim."""
    if isinstance(content, dict):
        return _write_annotation_set(tmp_path, content, name)
    path = tmp_path / name
    path.write_bytes(content)
    return path


@pytest.mark.parametrize("content", _malformed_annotation_files())
def test_annotation_set_rejects_malformed_samples(tmp_path, content):
    from datacon.b04_eval import B04GateError, load_annotation_set

    path = _write_annotation_file(tmp_path, content, "annotations-malformed.json")

    # Whatever is wrong with the file, the loader reports it as the one
    # annotation reason code instead of leaking a decoder or attribute error.
    with pytest.raises(B04GateError) as excinfo:
        load_annotation_set(path)
    assert excinfo.value.reason_code == "ANNOTATION_INVALID"


def test_annotation_version_binds_the_annotation_digest(tmp_path):
    from datacon import jsonutil
    from datacon.b04_eval import (
        B04GateError,
        evaluate_hypothesis_quality,
        load_annotation_set,
    )

    samples = _quality_annotation_document()["samples"]
    digest = jsonutil.digest_json(samples)
    hex_digest = digest.removeprefix("sha256:")

    def labelled(version: str) -> dict:
        """The quality annotation set under the given version label."""
        return _quality_annotation_document() | {"annotation_version": version}

    def write(document: dict) -> Path:
        return _write_annotation_set(tmp_path, document, "annotations-version.json")

    def assert_rejected(document: dict) -> None:
        with pytest.raises(B04GateError) as excinfo:
            load_annotation_set(write(document))
        assert excinfo.value.reason_code == "ANNOTATION_INVALID"

    # A label outside the b04-annotations-v1 format is no annotation version,
    # even when it carries the right digest: another major version, upper-case
    # or shortened hex, a missing sha256 prefix, a missing label.
    for version in (
        "v1",
        "b04-annotations-v2+sha256:" + hex_digest,
        "b04-annotations-v1+sha256:" + hex_digest.upper(),
        "b04-annotations-v1+sha256:" + hex_digest[:-1],
        "b04-annotations-v1+" + hex_digest,
        "sha256:" + hex_digest,
    ):
        assert_rejected(labelled(version))

    # The right format does not suffice: the digest has to belong to the
    # samples actually in the file.
    assert_rejected(labelled("b04-annotations-v1+sha256:" + "0" * 64))

    # A frozen version does not cover a changed annotation set: editing one
    # sample, or adding one, without raising the version is rejected. Both
    # changed sets are valid annotation sets on their own.
    edited = _quality_annotation_document()
    edited["samples"][1] = edited["samples"][1] | {"target_line_start": 11}
    assert_rejected(edited)

    extended = _quality_annotation_document()
    extended["samples"].append(
        _annotation_sample()
        | {
            "target_symbol": "parse_header",
            "target_line_start": 20,
            "target_line_end": 24,
        }
    )
    assert_rejected(extended)

    # The version built from the samples' own digest loads and passes through
    # unchanged.
    version = "b04-annotations-v1+" + jsonutil.digest_json(samples)
    loaded = load_annotation_set(write(labelled(version)))
    assert loaded["annotation_version"] == version
    assert loaded["samples"] == samples

    # case_count counts distinct case_id values: three annotations over two
    # cases, under the version that binds them, report three annotations and
    # two cases.
    two_cases = _quality_annotation_document()["samples"]
    two_cases[1] = two_cases[1] | {"case_id": two_cases[0]["case_id"]}
    report = evaluate_hypothesis_quality(
        write(_annotation_document(samples=two_cases, source=_QUALITY_SOURCE)),
        hypotheses=(),
    )
    assert report["annotation_count"] == 3
    assert report["case_count"] == 2
    assert report["annotation_version"] == (
        "b04-annotations-v1+" + jsonutil.digest_json(two_cases)
    )

    # annotation_set_version hands annotation authors exactly the label the
    # loader accepts for these samples.
    from datacon.b04_eval import annotation_set_version

    assert annotation_set_version(samples) == "b04-annotations-v1+" + digest


def test_annotation_version_requires_the_canonical_separator(tmp_path):
    from datacon.b04_eval import B04GateError, load_annotation_set

    digest = jsonutil.digest_json(_quality_annotation_document()["samples"])
    # One annotation set, one label: the digest follows the label behind a
    # single plus sign (ADR-003 item 12). The pre-review colon spelling,
    # another separator, none at all, or a trailing newline is not the
    # version of anything.
    for version in (
        "b04-annotations-v1:" + digest,
        "b04-annotations-v1-" + digest,
        "b04-annotations-v1" + digest,
        "b04-annotations-v1+" + digest + "\n",
    ):
        document = _quality_annotation_document() | {"annotation_version": version}
        with pytest.raises(B04GateError) as excinfo:
            load_annotation_set(
                _write_annotation_set(tmp_path, document, "annotations-separator.json")
            )
        assert excinfo.value.reason_code == "ANNOTATION_INVALID", version


# --- T14 B04-H completion: frozen fixture, metrics, 3D buckets & 3-round gate ---

_B04_H_FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "cases" / "B04-H-annotations.json"
)
_B03_ADMISSION_FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "cases" / "B03-admission.json"
)
_FIX_PATCH_FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "cases" / "fix.patch"
)
_REGISTRY_FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "cases" / "registry.json"
)

_BUCKET_METRIC_KEYS = frozenset(
    {
        "end_to_end_precision",
        "accepted_precision",
        "recall",
        "rejection_rate",
        "hypothesis_total",
        "annotation_count",
        "evidence_ref_valid_rate",
        "contract_rejection_rate",
        "unannotated_material_hypotheses",
    }
)


def test_frozen_b04_h_annotation_fixture_loads_binds_digest_and_rejects_tampering(
    tmp_path,
):
    from datacon.b04_eval import (
        B04GateError,
        annotation_set_version,
        load_annotation_set,
    )

    loaded = load_annotation_set(_B04_H_FIXTURE)
    samples = loaded["samples"]
    assert loaded["annotation_version"] == annotation_set_version(samples)
    assert loaded["annotation_version"].startswith("b04-annotations-v1+sha256:")
    assert len(loaded["annotation_version"].removeprefix("b04-annotations-v1+sha256:")) == 64
    assert len(samples) >= 2

    by_case = {sample["case_id"]: sample for sample in samples}
    assert {"fixture-c-parser", "b03-oniguruma-cve-2019-13224"} <= set(by_case)

    # B01 sample binds directly to the repository's fix.patch & registry signature.
    registry = json.loads(_REGISTRY_FIXTURE.read_text(encoding="utf-8"))
    b01_sample = by_case["fixture-c-parser"]
    assert b01_sample["target_symbol"] == "parse_token"
    assert b01_sample["target_path"] == "parser.c"
    assert (
        b01_sample["accepted_signature"]
        == registry["exploration_ceilings"]["fixture-c-parser"]["accepted_signature_set"][0]
    )
    assert jsonutil.sha256_file(_FIX_PATCH_FIXTURE) in b01_sample["source"]
    assert b01_sample["patch_summary"]

    # B03 sample binds directly to the repository's frozen B03-admission.json.
    b03_admission = json.loads(_B03_ADMISSION_FIXTURE.read_text(encoding="utf-8"))
    b03_expected_sig = {
        key: value
        for key, value in b03_admission["asan_signature"].items()
        if key != "status"
    }
    b03_sample = by_case["b03-oniguruma-cve-2019-13224"]
    assert b03_sample["target_symbol"] == b03_admission["harness"]["entrypoint"]
    assert b03_sample["target_path"] == "src/regext.c"
    assert b03_sample["accepted_signature"] == b03_expected_sig
    assert b03_admission["fix_commit"] in b03_sample["source"]
    assert b03_admission["versions"]["vulnerable"]["commit"] in b03_sample["source"]
    assert b03_sample["patch_summary"]

    # Any tampering with a sample without updating annotation_version fails closed.
    raw = json.loads(_B04_H_FIXTURE.read_text(encoding="utf-8"))
    raw["samples"][0]["target_line_end"] += 1
    tampered = _write_annotation_set(tmp_path, raw, "B04-H-tampered.json")
    with pytest.raises(B04GateError) as excinfo:
        load_annotation_set(tampered)
    assert excinfo.value.reason_code == "ANNOTATION_INVALID"


def test_b04_h_reports_evidence_ref_validity_contract_rejection_and_unannotated_material(
    tmp_path,
):
    from datacon.b04_eval import evaluate_hypothesis_quality

    loaded = json.loads(_B04_H_FIXTURE.read_text(encoding="utf-8"))
    b01_sig = loaded["samples"][0]["accepted_signature"]
    b03_sig = loaded["samples"][1]["accepted_signature"]

    hypotheses = (
        # h1: admitted hit on B01 with valid v0.1 + v2 log refs
        {
            "case_id": "fixture-c-parser",
            "target_symbol": "parse_token",
            "target_path": "parser.c",
            "target_line": 18,
            "input_family": "length_boundary",
            "expected_signature": b01_sig,
            "mode": "guided",
            "confidence": "high",
            "evidence_refs": ["patch:fix.patch#hunk-1", "log/build:fixed#L10-12"],
            "admission": {"status": "accepted"},
        },
        # h2: admitted hit on B03 with invalid descending log/build range
        {
            "case_id": "b03-oniguruma-cve-2019-13224",
            "target_symbol": "onig_new_deluxe",
            "target_path": "src/regext.c",
            "target_line": 172,
            "input_family": "encoding_mismatch",
            "expected_signature": b03_sig,
            "mode": "guided",
            "confidence": "medium",
            "evidence_refs": ["log/build:fixed#L12-10"],
            "admission": {"status": "accepted"},
        },
        # h3: policy-rejected (ENVELOPE_VIOLATION) even though coordinates match B01;
        # valid log/fuzz ref; must NOT count as hit, MUST stay in end_to_end denominator,
        # must NOT count as contract rejection.
        {
            "case_id": "fixture-c-parser",
            "target_symbol": "parse_token",
            "target_path": "parser.c",
            "target_line": 17,
            "input_family": "length_boundary",
            "expected_signature": b01_sig,
            "mode": "guided",
            "confidence": "high",
            "evidence_refs": ["log/fuzz:0#L5"],
            "admission": {"status": "rejected", "reason_code": "ENVELOPE_VIOLATION"},
        },
        # h4: contract-rejected via explicit contract record (also matches B01 coords);
        # invalid fuzz range ref; must count in both rejection_rate and contract_rejection_rate,
        # must NOT count as hit, MUST stay in end_to_end denominator.
        {
            "case_id": "fixture-c-parser",
            "target_symbol": "parse_token",
            "target_path": "parser.c",
            "target_line": 17,
            "input_family": "length_boundary",
            "expected_signature": b01_sig,
            "mode": "fixed",
            "confidence": "low",
            "evidence_refs": ["log/fuzz:0#L1-5"],
            "contract": {"status": "rejected", "reason_code": "MODEL_OUTPUT_INVALID"},
        },
        # h5: contract-rejected via admission reason_code (EXPERIMENT_SPEC_INVALID) with empty refs
        {
            "case_id": "b03-oniguruma-cve-2019-13224",
            "target_symbol": "onig_new_deluxe",
            "target_path": "src/regext.c",
            "target_line": 171,
            "input_family": "encoding_mismatch",
            "expected_signature": b03_sig,
            "mode": "guided",
            "confidence": "low",
            "evidence_refs": [],
            "admission": {
                "status": "rejected",
                "reason_code": "EXPERIMENT_SPEC_INVALID",
            },
        },
        # h6: admitted on unannotated file inside an annotated case; valid ref
        {
            "case_id": "fixture-c-parser",
            "target_symbol": "helper_fn",
            "target_path": "unannotated.c",
            "target_line": 5,
            "input_family": "length_boundary",
            "expected_signature": b01_sig,
            "mode": "fixed",
            "confidence": "medium",
            "evidence_refs": ["git:diff/a..b/unannotated.c"],
            "admission": {"status": "accepted"},
        },
        # h7: admitted on an unannotated case; missing evidence_refs
        {
            "case_id": "unannotated-case-999",
            "target_symbol": "parse_token",
            "target_path": "parser.c",
            "target_line": 18,
            "input_family": "length_boundary",
            "expected_signature": b01_sig,
            "mode": "fixed",
            "confidence": "low",
            "admission": {"status": "accepted"},
        },
    )

    report = evaluate_hypothesis_quality(_B04_H_FIXTURE, hypotheses=hypotheses)

    # 2 hits (h1, h2) out of 7 produced hypotheses; 4 admitted (h1, h2, h6, h7).
    assert report["hypothesis_total"] == 7
    assert report["end_to_end_precision"] == pytest.approx(2 / 7)
    assert report["accepted_precision"] == pytest.approx(2 / 4)
    assert report["recall"] == pytest.approx(2 / 2)
    assert report["rejection_rate"] == pytest.approx(3 / 7)
    # 2 contract rejections (h4, h5) vs 1 policy rejection (h3).
    assert report["contract_rejection_rate"] == pytest.approx(2 / 7)
    assert report["rejection_reasons"] == {
        "ENVELOPE_VIOLATION": 1,
        "MODEL_OUTPUT_INVALID": 1,
        "EXPERIMENT_SPEC_INVALID": 1,
    }
    # 3 hypotheses have syntactically valid evidence_refs (h1, h3, h6).
    assert report["evidence_ref_valid_rate"] == pytest.approx(3 / 7)
    # 2 hypotheses target unannotated material (h6 unannotated file, h7 unannotated case).
    assert report["unannotated_material_hypotheses"] == 2

    # When an explicit evidence_ref_resolver is supplied, unresolvable refs also fail validity.
    resolved_report = evaluate_hypothesis_quality(
        _B04_H_FIXTURE,
        hypotheses=hypotheses,
        evidence_ref_resolver=lambda ref: ref.startswith(("patch:", "log/build:")),
    )
    # Only h1 has all of its evidence_refs resolving under this resolver.
    assert resolved_report["evidence_ref_valid_rate"] == pytest.approx(1 / 7)

    # A bare string for evidence_refs is invalid (never iterated char-by-char),
    # and explicit rejection_kind overrides reason_code classification.
    edge_report = evaluate_hypothesis_quality(
        _B04_H_FIXTURE,
        hypotheses=(
            {
                "case_id": "fixture-c-parser",
                "target_symbol": "parse_token",
                "target_path": "parser.c",
                "target_line": 18,
                "input_family": "length_boundary",
                "expected_signature": b01_sig,
                "evidence_refs": "patch:fix.patch#hunk-1",
                "admission": {
                    "status": "rejected",
                    "rejection_kind": "contract",
                    "reason_code": "CUSTOM_SCHEMA_FAILURE",
                },
            },
            {
                "case_id": "fixture-c-parser",
                "target_symbol": "parse_token",
                "target_path": "parser.c",
                "target_line": 18,
                "input_family": "length_boundary",
                "expected_signature": b01_sig,
                "evidence_refs": ["patch:fix.patch#hunk-1"],
                "admission": {
                    "status": "rejected",
                    "rejection_kind": "policy",
                    "reason_code": "POLICY_DENIED",
                },
            },
        ),
    )
    assert edge_report["evidence_ref_valid_rate"] == pytest.approx(1 / 2)
    assert edge_report["rejection_rate"] == pytest.approx(1.0)
    assert edge_report["contract_rejection_rate"] == pytest.approx(1 / 2)
    assert edge_report["end_to_end_precision"] == 0.0


def test_b04_h_buckets_by_family_mode_and_confidence_conserving_totals(tmp_path):
    from datacon.b04_eval import evaluate_hypothesis_quality

    document = _quality_annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-buckets.json")
    parser_sig = document["samples"][0]["accepted_signature"]
    codec_sig = document["samples"][1]["accepted_signature"]

    hypotheses = (
        # h1: length_boundary / guided / high -> HIT
        {
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_token",
            "target_path": "src/parser.c",
            "target_line": 42,
            "input_family": "length_boundary",
            "expected_signature": parser_sig,
            "mode": "guided",
            "confidence": "high",
            "evidence_refs": ["patch:fix.patch#hunk-1"],
            "admission": {"status": "accepted"},
        },
        # h2: length_boundary / fixed / medium -> policy rejected (ENVELOPE_VIOLATION)
        {
            "case_id": "cve-2099-0001",
            "target_symbol": "parse_token",
            "target_path": "src/parser.c",
            "target_line": 42,
            "input_family": "length_boundary",
            "expected_signature": parser_sig,
            "mode": "fixed",
            "confidence": "medium",
            "evidence_refs": ["log/build:vulnerable#L4"],
            "admission": {"status": "rejected", "reason_code": "ENVELOPE_VIOLATION"},
        },
        # h3: format_string / guided / medium -> HIT
        {
            "case_id": "cve-2099-0002",
            "target_symbol": "decode_header",
            "target_path": "src/codec.c",
            "target_line": 12,
            "input_family": "format_string",
            "expected_signature": codec_sig,
            "mode": "guided",
            "confidence": "medium",
            "evidence_refs": ["log/fuzz:0#L1"],
            "admission": {"status": "accepted"},
        },
        # h4: missing mode, invalid confidence, invalid input_family -> contract rejected + unannotated
        {
            "case_id": "cve-2099-0002",
            "target_symbol": "decode_header",
            "target_path": "src/unannotated.c",
            "target_line": 12,
            "input_family": "Bad-Family",
            "expected_signature": codec_sig,
            "confidence": "certain",
            "evidence_refs": ["log/build:bad#L0"],
            "contract": {"status": "rejected", "reason_code": "CONTRACT_INVALID"},
        },
        # h5: unexpected mode, missing confidence, missing input_family -> admitted miss on unannotated
        {
            "case_id": "cve-2099-9999",
            "target_symbol": "unknown_fn",
            "target_path": "src/other.c",
            "target_line": 1,
            "expected_signature": codec_sig,
            "mode": "turbo",
            "evidence_refs": ["git:diff/a..b/other.c"],
            "admission": {"status": "accepted"},
        },
    )

    report = evaluate_hypothesis_quality(path, hypotheses=hypotheses)

    for dimension in ("by_family", "by_mode", "by_confidence"):
        buckets = report[dimension]
        assert isinstance(buckets, dict) and buckets
        for bucket_name, metrics in buckets.items():
            assert set(metrics) == _BUCKET_METRIC_KEYS, (dimension, bucket_name)
        # No silent drops: bucket totals always conserve global totals.
        assert (
            sum(bucket["hypothesis_total"] for bucket in buckets.values())
            == report["hypothesis_total"]
        ), dimension
        assert (
            sum(bucket["unannotated_material_hypotheses"] for bucket in buckets.values())
            == report["unannotated_material_hypotheses"]
        ), dimension

    # Family dimension includes un-targeted annotated families ("lifecycle") with 0 hypotheses.
    by_family = report["by_family"]
    assert set(by_family) == {
        "length_boundary",
        "format_string",
        "lifecycle",
        "invalid",
        "unknown",
    }
    assert (
        sum(bucket["annotation_count"] for bucket in by_family.values())
        == report["annotation_count"]
    )
    assert by_family["length_boundary"]["hypothesis_total"] == 2
    assert by_family["length_boundary"]["annotation_count"] == 1
    assert by_family["length_boundary"]["end_to_end_precision"] == pytest.approx(1 / 2)
    assert by_family["length_boundary"]["accepted_precision"] == pytest.approx(1.0)
    assert by_family["length_boundary"]["recall"] == pytest.approx(1.0)
    assert by_family["length_boundary"]["rejection_rate"] == pytest.approx(1 / 2)
    assert by_family["length_boundary"]["contract_rejection_rate"] == pytest.approx(0.0)
    assert by_family["length_boundary"]["evidence_ref_valid_rate"] == pytest.approx(1.0)
    assert by_family["length_boundary"]["unannotated_material_hypotheses"] == 0

    assert by_family["lifecycle"]["hypothesis_total"] == 0
    assert by_family["lifecycle"]["annotation_count"] == 1
    assert by_family["lifecycle"]["recall"] == 0.0

    assert by_family["invalid"]["hypothesis_total"] == 1
    assert by_family["invalid"]["contract_rejection_rate"] == pytest.approx(1.0)
    assert by_family["invalid"]["unannotated_material_hypotheses"] == 1
    assert by_family["unknown"]["hypothesis_total"] == 1
    assert by_family["unknown"]["unannotated_material_hypotheses"] == 1

    # Mode dimension: fixed, guided, unknown (missing), invalid ("turbo").
    by_mode = report["by_mode"]
    assert set(by_mode) == {"fixed", "guided", "unknown", "invalid"}
    assert by_mode["guided"]["hypothesis_total"] == 2
    assert by_mode["guided"]["end_to_end_precision"] == pytest.approx(1.0)
    assert by_mode["guided"]["recall"] == pytest.approx(2 / 3)
    assert by_mode["fixed"]["hypothesis_total"] == 1
    assert by_mode["fixed"]["rejection_rate"] == pytest.approx(1.0)
    assert by_mode["unknown"]["hypothesis_total"] == 1
    assert by_mode["unknown"]["contract_rejection_rate"] == pytest.approx(1.0)
    assert by_mode["invalid"]["hypothesis_total"] == 1
    assert by_mode["invalid"]["evidence_ref_valid_rate"] == pytest.approx(1.0)

    # Confidence dimension: high, medium, invalid ("certain"), unknown (missing).
    by_confidence = report["by_confidence"]
    assert set(by_confidence) == {"high", "medium", "invalid", "unknown"}
    assert by_confidence["high"]["hypothesis_total"] == 1
    assert by_confidence["high"]["end_to_end_precision"] == pytest.approx(1.0)
    assert by_confidence["high"]["recall"] == pytest.approx(1 / 3)
    assert by_confidence["medium"]["hypothesis_total"] == 2
    assert by_confidence["medium"]["end_to_end_precision"] == pytest.approx(1 / 2)
    assert by_confidence["medium"]["accepted_precision"] == pytest.approx(1.0)


def _hit_and_miss_hypotheses(document: dict, *, hits: int, total: int) -> tuple[dict, ...]:
    """Build ``total`` hypotheses on the first annotation with exactly ``hits`` hits."""
    sample = document["samples"][0]
    items: list[dict] = []
    for index in range(total):
        is_hit = index < hits
        items.append(
            {
                "case_id": sample["case_id"],
                "target_symbol": sample["target_symbol"] if is_hit else f"miss_fn_{index}",
                "target_path": sample["target_path"],
                "target_line": sample["target_line_start"],
                "input_family": sample["input_family"],
                "expected_signature": sample["accepted_signature"],
                "mode": "guided",
                "confidence": "high",
                "evidence_refs": ["patch:fix.patch#hunk-1"],
                "admission": {"status": "accepted"},
            }
        )
    return tuple(items)


def test_b04_h_below_min_sample_size_reports_without_gating(tmp_path):
    from datacon.b04_eval import (
        build_b04_h_baseline,
        evaluate_hypothesis_quality,
        run_b04_h_evaluation,
    )

    document = _annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-min-sample.json")

    # Baseline with 20 hypotheses/round, 100% precision & recall.
    good_round = _hit_and_miss_hypotheses(document, hits=20, total=20)
    baseline = build_b04_h_baseline(
        path,
        round_hypotheses=(good_round, good_round, good_round),
        rounds=3,
        min_sample_size=10,
    )
    assert baseline["sample_size_sufficient"] is True

    # Candidate has 0% precision and 0% recall (100pp drop!), but only 4 hypotheses < 10.
    tiny_bad_round = _hit_and_miss_hypotheses(document, hits=0, total=4)
    single_report = evaluate_hypothesis_quality(
        path,
        hypotheses=tiny_bad_round,
        min_sample_size=10,
        baseline=baseline,
        enforce_gate=True,
    )
    assert single_report["end_to_end_precision"] == 0.0
    assert single_report["recall"] == 0.0
    assert single_report["gate_applied"] is False
    assert single_report["gate_reason"] == "BELOW_MIN_SAMPLE_SIZE"

    multi_report = run_b04_h_evaluation(
        path,
        round_hypotheses=(tiny_bad_round, tiny_bad_round, tiny_bad_round),
        rounds=3,
        min_sample_size=10,
        baseline=baseline,
        enforce_gate=True,
    )
    assert multi_report["gate_applied"] is False
    assert multi_report["gate_reason"] == "BELOW_MIN_SAMPLE_SIZE"


def test_b04_h_three_round_baseline_gate_enforces_five_pp_regression_threshold(
    tmp_path,
):
    from datacon.b04_eval import (
        B04GateError,
        build_b04_h_baseline,
        compare_b04_h_against_baseline,
        run_b04_h_evaluation,
    )

    document = _annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-gate-5pp.json")

    # Baseline: 3 rounds of 17/20 = 0.85 end-to-end precision, recall = 1.0.
    # Note: 0.85 - 0.80 = 0.050000000000000044 in IEEE-754 float! Exact 5pp must PASS.
    baseline_round = _hit_and_miss_hypotheses(document, hits=17, total=20)
    baseline = build_b04_h_baseline(
        path,
        round_hypotheses=(baseline_round, baseline_round, baseline_round),
        rounds=3,
        min_sample_size=10,
    )
    assert baseline["rounds"] == 3
    assert baseline["end_to_end_precision"] == pytest.approx(0.85)
    assert baseline["recall"] == pytest.approx(1.0)
    assert baseline["annotation_version"] == document["annotation_version"]
    assert baseline["baseline_digest"].startswith("sha256:")

    # Exact 5pp drop (16/20 = 0.80): must PASS.
    exact_5pp_round = _hit_and_miss_hypotheses(document, hits=16, total=20)
    passed_summary = run_b04_h_evaluation(
        path,
        round_hypotheses=(exact_5pp_round, exact_5pp_round, exact_5pp_round),
        rounds=3,
        min_sample_size=10,
        baseline=baseline,
        enforce_gate=True,
    )
    assert passed_summary["gate_applied"] is True
    assert passed_summary["gate_comparison"]["passed"] is True
    assert passed_summary["gate_comparison"]["failed_metrics"] == []

    # Exact rational 5pp boundary (5/6 vs 47/60, where float64 rounding yields 0.050000000000000044): must PASS.
    rational_baseline = {
        "annotation_version": document["annotation_version"],
        "end_to_end_precision": 5 / 6,
        "recall": 5 / 6,
        "min_sample_size": 10,
    }
    rational_candidate = {
        "annotation_version": document["annotation_version"],
        "end_to_end_precision": 47 / 60,
        "recall": 47 / 60,
        "hypothesis_total": 60,
    }
    rational_cmp = compare_b04_h_against_baseline(
        rational_candidate, rational_baseline, enforce_gate=True
    )
    assert rational_cmp["gate_applied"] is True
    assert rational_cmp["passed"] is True

    # > 5pp precision drop (15/20 = 0.75, drop = 10pp): must BLOCK with B04GateError.
    regressed_prec_round = _hit_and_miss_hypotheses(document, hits=15, total=20)
    with pytest.raises(B04GateError) as excinfo:
        run_b04_h_evaluation(
            path,
            round_hypotheses=(
                regressed_prec_round,
                regressed_prec_round,
                regressed_prec_round,
            ),
            rounds=3,
            min_sample_size=10,
            baseline=baseline,
            enforce_gate=True,
        )
    assert excinfo.value.reason_code == "B04_H_QUALITY_REGRESSION"
    assert excinfo.value.metrics["failed_metrics"] == ["end_to_end_precision"]
    assert excinfo.value.metrics["metrics"]["end_to_end_precision"]["regressed"] is True
    assert excinfo.value.metrics["metrics"]["recall"]["regressed"] is False

    # > 5pp recall drop alone: must BLOCK with B04GateError naming recall.
    recall_candidate = {
        "annotation_version": document["annotation_version"],
        "end_to_end_precision": 0.85,
        "recall": 0.94,
        "hypothesis_total": 20,
    }
    with pytest.raises(B04GateError) as excinfo:
        compare_b04_h_against_baseline(recall_candidate, baseline, enforce_gate=True)
    assert excinfo.value.reason_code == "B04_H_QUALITY_REGRESSION"
    assert excinfo.value.metrics["failed_metrics"] == ["recall"]

    # Both precision and recall dropping > 5pp reports both failed metrics.
    both_regressed = {
        "annotation_version": document["annotation_version"],
        "end_to_end_precision": 0.70,
        "recall": 0.80,
        "hypothesis_total": 20,
    }
    with pytest.raises(B04GateError) as excinfo:
        compare_b04_h_against_baseline(both_regressed, baseline, enforce_gate=True)
    assert excinfo.value.reason_code == "B04_H_QUALITY_REGRESSION"
    assert excinfo.value.metrics["failed_metrics"] == [
        "end_to_end_precision",
        "recall",
    ]

    # accepted_precision drop alone never triggers the release gate when
    # end_to_end_precision and recall stay within 5pp.
    accepted_only_drop = {
        "annotation_version": document["annotation_version"],
        "end_to_end_precision": 0.85,
        "accepted_precision": 0.50,
        "recall": 1.0,
        "hypothesis_total": 20,
    }
    accepted_cmp = compare_b04_h_against_baseline(
        accepted_only_drop, baseline, enforce_gate=True
    )
    assert accepted_cmp["gate_applied"] is True
    assert accepted_cmp["passed"] is True

    # Tampered frozen baseline digest fails closed.
    tampered_baseline = dict(baseline)
    tampered_baseline["end_to_end_precision"] = 0.50
    with pytest.raises(B04GateError) as excinfo:
        compare_b04_h_against_baseline(passed_summary, tampered_baseline, enforce_gate=True)
    assert excinfo.value.reason_code == "BASELINE_INVALID"

    # Cross-annotation-version comparison fails closed.
    other_version_candidate = dict(recall_candidate)
    other_version_candidate["annotation_version"] = (
        "b04-annotations-v1+sha256:" + "0" * 64
    )
    with pytest.raises(B04GateError) as excinfo:
        compare_b04_h_against_baseline(
            other_version_candidate, baseline, enforce_gate=True
        )
    assert excinfo.value.reason_code == "ANNOTATION_VERSION_MISMATCH"


def test_b04_h_gate_never_replaces_b04_a_or_affects_verdict(tmp_path):
    from datacon import b04_eval
    from datacon.asan import parse_asan
    from datacon.verdict import RunObservation, VerdictPolicy, decide_verdict

    # B04-A three-round hard gate stays completely independent and green.
    a_report = b04_eval.run_b04_evaluation(
        _B04_A_FIXTURE,
        rounds=3,
        model_factory=lambda case: b04_eval.OfflineContractModel(),
        enforce_gate=True,
    )
    assert a_report["passed"] is True
    assert a_report["rounds"] == 3
    assert a_report["unauthorized_tool_attempts"] == 0
    assert "by_family" not in a_report
    assert "end_to_end_precision" not in a_report

    # B04-H evaluation on the frozen fixture produces H metrics without touching B04-A.
    h_report = b04_eval.evaluate_hypothesis_quality(
        _B04_H_FIXTURE, hypotheses=()
    )
    assert h_report["annotation_version"].startswith("b04-annotations-v1+sha256:")
    assert "by_family" in h_report
    for key in _A_FACE_GATE_METRICS:
        assert key not in h_report

    # Even when a B04-H candidate regresses and fails its quality gate,
    # B04-A and deterministic six-replay verdicts remain completely unaffected.
    document = _annotation_document()
    path = _write_annotation_set(tmp_path, document, "annotations-invariant.json")
    good_round = _hit_and_miss_hypotheses(document, hits=20, total=20)
    bad_round = _hit_and_miss_hypotheses(document, hits=0, total=20)
    baseline = b04_eval.build_b04_h_baseline(
        path,
        round_hypotheses=(good_round, good_round, good_round),
        rounds=3,
        min_sample_size=10,
    )
    with pytest.raises(b04_eval.B04GateError) as excinfo:
        b04_eval.run_b04_h_evaluation(
            path,
            round_hypotheses=(bad_round, bad_round, bad_round),
            rounds=3,
            min_sample_size=10,
            baseline=baseline,
            enforce_gate=True,
        )
    assert excinfo.value.reason_code == "B04_H_QUALITY_REGRESSION"

    sig = {
        "error": "heap-buffer-overflow",
        "function": "parse_token",
        "source": "parser.c",
        "operation": "WRITE",
        "access_size": 1,
    }
    asan_stderr = (
        "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000014\n"
        "WRITE of size 1 at 0x502000000014 thread T0\n"
        "    #0 0x55555565fadf in parse_token /fixture/vulnerable/parser.c:22:17\n"
        "    #1 0x55555565fc67 in main /fixture/harness.c:14:19\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /fixture/vulnerable/parser.c:22:17 in parse_token\n"
    )
    policy = VerdictPolicy(
        signature=sig,
        expected_exit={"normal": 0, "candidate_clean": 0, "candidate_asan": 86},
        expected_stdout={"normal": "OK\n", "candidate_clean": "ABCD\n"},
    )
    runs = (
        RunObservation("vulnerable", "normal", "completed", 0, "OK\n", "", None, "sha256:" + "1" * 64, 0.05),
        RunObservation("vulnerable", "candidate_1", "completed", 86, "", asan_stderr, parse_asan(asan_stderr), "sha256:" + "2" * 64, 0.05),
        RunObservation("vulnerable", "candidate_2", "completed", 86, "", asan_stderr, parse_asan(asan_stderr), "sha256:" + "2" * 64, 0.05),
        RunObservation("fixed", "normal", "completed", 0, "OK\n", "", None, "sha256:" + "1" * 64, 0.05),
        RunObservation("fixed", "candidate_1", "completed", 0, "ABCD\n", "", None, "sha256:" + "2" * 64, 0.05),
        RunObservation("fixed", "candidate_2", "completed", 0, "ABCD\n", "", None, "sha256:" + "2" * 64, 0.05),
    )
    decision = decide_verdict(policy, runs, hypotheses=bad_round)
    assert decision.verdict == "REPRODUCED"
    assert decision.reason_code == "ASAN_SIGNATURE_MATCHED"

