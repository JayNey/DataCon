"""TC-07: verdict priority and comparability rules (REQ-07).

The verdict is deterministic code. These tests pin the SRS priority order so a
missing, intermittent, timed-out or non-comparable run can never be promoted to
REPRODUCED.
"""

from dataclasses import replace
import json

import pytest

from datacon.asan import ASanSignature, parse_asan, signature_matches
from datacon.verdict import (
    RunObservation,
    VerdictPolicy,
    _exit_matches,
    decide_verdict,
    reason_allowed,
    reason_allowed_v2,
)

SIGNATURE = {
    "error": "heap-buffer-overflow",
    "operation": "WRITE",
    "access_size": 1,
    "function": "parse_token",
    "source": "parser.c",
}
POLICY = VerdictPolicy(
    signature=SIGNATURE,
    expected_exit={
        "normal": 0,
        "candidate_clean": 0,
        "candidate_asan": 86,
    },
    expected_stdout={"normal": "OK\n", "candidate_clean": "ABCD\n"},
)
NOT_REPRODUCED_POLICY = VerdictPolicy(
    signature=SIGNATURE,
    expected_exit={"normal": 0, "candidate_clean": 0},
    expected_stdout={"normal": "OK\n", "candidate_clean": "ABC\n"},
)
VULNERABLE_ASAN = """\
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000014
WRITE of size 1 at 0x502000000014 thread T0
    #0 0x55555565fadf in parse_token /fixture/vulnerable/parser.c:22:17
    #1 0x55555565fc67 in main /fixture/harness.c:14:19
SUMMARY: AddressSanitizer: heap-buffer-overflow /fixture/vulnerable/parser.c:22:17 in parse_token
"""


def run(version, phase, *, exit_code, stdout, stderr=""):
    return RunObservation(
        version=version,
        phase=phase,
        status="completed",
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        signature=parse_asan(stderr),
        input_digest="sha256:" + ("1" * 64),
        duration_seconds=0.05,
    )


def six_runs(*, vulnerable_clean=False):
    runs = []
    for version in ("vulnerable", "fixed"):
        runs.append(run(version, "normal", exit_code=0, stdout="OK\n"))
    for index in (1, 2):
        if vulnerable_clean:
            runs.append(
                run("vulnerable", f"candidate_{index}", exit_code=0, stdout="ABC\n")
            )
        else:
            runs.append(
                run(
                    "vulnerable",
                    f"candidate_{index}",
                    exit_code=86,
                    stdout="",
                    stderr=VULNERABLE_ASAN,
                )
            )
        runs.append(
            run(
                "fixed",
                f"candidate_{index}",
                exit_code=0,
                stdout="ABC\n" if vulnerable_clean else "ABCD\n",
            )
        )
    return runs


def builds():
    return {
        "vulnerable": {
            "status": "completed",
            "image_digest": "sha256:" + ("a" * 64),
            "artifact_digest": "sha256:" + ("b" * 64),
            "compile_args": ["-std=c11", "-g", "-O0", "-fsanitize=address"],
        },
        "fixed": {
            "status": "completed",
            "image_digest": "sha256:" + ("a" * 64),
            "artifact_digest": "sha256:" + ("c" * 64),
            "compile_args": ["-std=c11", "-g", "-O0", "-fsanitize=address"],
        },
    }


def test_parse_asan_extracts_the_reviewed_signature_fields():
    signature = parse_asan(VULNERABLE_ASAN)
    assert signature == ASanSignature(
        error="heap-buffer-overflow",
        operation="WRITE",
        access_size=1,
        function="parse_token",
        source="/fixture/vulnerable/parser.c",
    )
    assert signature_matches(signature, SIGNATURE)
    assert signature_matches(
        signature,
        {"error": "heap-buffer-overflow", "function": "parse_token", "source": "parser.c"},
    )
    assert not signature_matches(
        signature, {**SIGNATURE, "function": "other_function"}
    )
    assert not signature_matches(
        signature, {**SIGNATURE, "operation": "READ"}
    )
    assert not signature_matches(
        signature, {**SIGNATURE, "access_size": 2}
    )
    assert parse_asan("plain crash\n") is None


def test_reproduced_requires_both_vulnerable_hits_and_both_fixed_clean():
    decision = decide_verdict(POLICY, six_runs(), builds=builds())
    assert decision.verdict == "REPRODUCED"
    assert decision.reason_code == "ASAN_SIGNATURE_MATCHED"
    assert decision.checks["vulnerable_candidates"] == ["target_signature", "target_signature"]
    assert decision.checks["fixed_candidates"] == ["clean", "clean"]


def test_both_versions_clean_is_not_reproduced():
    decision = decide_verdict(
        NOT_REPRODUCED_POLICY,
        six_runs(vulnerable_clean=True),
        builds=builds(),
    )
    assert decision.verdict == "NOT_REPRODUCED"
    assert decision.reason_code == "CANDIDATE_CLEAN"


def test_fixed_still_hits_the_target_signature_is_inconclusive():
    runs = six_runs()
    runs = [
        replace(item, exit_code=86, stdout="", stderr=VULNERABLE_ASAN, signature=parse_asan(VULNERABLE_ASAN))
        if item.version == "fixed" and item.phase == "candidate_1"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "FIXED_STILL_VULNERABLE"


def test_intermittent_trigger_is_inconclusive():
    runs = six_runs()
    runs = [
        replace(item, exit_code=0, stdout="ABCD\n", signature=None, stderr="")
        if item.version == "vulnerable" and item.phase == "candidate_2"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "INTERMITTENT"


def test_missing_required_replay_is_inconclusive():
    runs = six_runs()[:-1]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "EVIDENCE_INCOMPLETE"
    assert "run" in decision.message


def test_timeout_or_resource_limit_is_inconclusive():
    runs = six_runs()
    runs = [
        replace(item, status="timeout", exit_code=None)
        if item.version == "vulnerable" and item.phase == "candidate_1"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "TIMEOUT"

    runs = six_runs()
    runs = [
        replace(item, status="resource_limited", exit_code=137)
        if item.version == "fixed" and item.phase == "candidate_2"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "RESOURCE_LIMITED"


def test_control_failure_is_inconclusive():
    runs = six_runs()
    runs = [
        replace(item, exit_code=2, stdout="")
        if item.version == "vulnerable" and item.phase == "normal"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "CONTROL_FAILED"


def test_other_crash_is_inconclusive():
    runs = six_runs()
    other = "==7==ERROR: AddressSanitizer: stack-buffer-overflow\n"
    runs = [
        replace(item, exit_code=1, stdout="", stderr=other, signature=parse_asan(other))
        if item.version == "vulnerable" and item.phase == "candidate_1"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "OTHER_CRASH"


def test_missing_candidate_asan_exit_is_other_crash_not_reproduced():
    """The rule engine never turns a null exit code into target_signature."""
    policy = VerdictPolicy(
        signature=SIGNATURE,
        expected_exit={"normal": 0, "candidate_clean": 0},
        expected_stdout={"normal": "OK\n", "candidate_clean": "ABCD\n"},
    )
    runs = [
        replace(item, exit_code=None)
        if item.version == "vulnerable" and item.phase.startswith("candidate")
        else item
        for item in six_runs()
    ]
    decision = decide_verdict(policy, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "OTHER_CRASH"
    assert decision.checks["vulnerable_candidates"] == ["other", "other"]


def test_non_comparable_builds_are_inconclusive():
    drifted = builds()
    drifted["fixed"] = {
        **drifted["fixed"],
        "image_digest": "sha256:" + ("d" * 64),
    }
    decision = decide_verdict(POLICY, six_runs(), builds=drifted)
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "NOT_COMPARABLE"


def test_truncated_or_missing_evidence_is_inconclusive():
    runs = six_runs()
    runs[0] = replace(runs[0], log_truncated=True)
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "EVIDENCE_INCOMPLETE"


def test_decision_is_json_serializable_for_reports():
    decision = decide_verdict(POLICY, six_runs(), builds=builds())
    payload = decision.as_dict()
    assert json.loads(json.dumps(payload))["verdict"] == "REPRODUCED"
    assert payload["priority"][0].startswith("INCONCLUSIVE")


@pytest.mark.parametrize("actual", [True, False, 0.0, 1.0, None, "0", "1"])
@pytest.mark.parametrize("expected", [0, 1])
def test_exit_matches_requires_exact_integer_types(actual, expected):
    assert _exit_matches(actual, expected) is False


def test_exit_matches_accepts_integer_equality_only():
    assert _exit_matches(0, 0) is True
    assert _exit_matches(1, 1) is True
    assert _exit_matches(0, 1) is False
    assert _exit_matches(1, 0) is False


def test_boolean_exit_cannot_satisfy_an_integer_planned_exit():
    policy = VerdictPolicy(
        signature=SIGNATURE,
        expected_exit={
            "normal": 0,
            "candidate_clean": 0,
            "candidate_asan": 1,
        },
        expected_stdout={"normal": "OK\n", "candidate_clean": "ABCD\n"},
    )
    runs = [
        replace(item, exit_code=True)
        if item.version == "vulnerable" and item.phase.startswith("candidate")
        else item
        for item in six_runs()
    ]
    decision = decide_verdict(policy, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.checks["vulnerable_candidates"] == ["other", "other"]


# ---------------------------------------------------------------------------
# S5: the documented priority and the verifier share one ordering.
# ---------------------------------------------------------------------------


def test_control_timeout_is_timeout_not_control_failed():
    runs = six_runs()
    runs = [
        replace(item, status="timeout", exit_code=None)
        if item.version == "vulnerable" and item.phase == "normal"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "TIMEOUT"


def test_completed_control_failure_is_control_failed():
    runs = six_runs()
    runs = [
        replace(item, exit_code=2)
        if item.version == "vulnerable" and item.phase == "normal"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.reason_code == "CONTROL_FAILED"


def test_timeout_wins_over_a_completed_abnormal_control():
    """The S5 construction: bad control exit plus a candidate timeout."""
    runs = six_runs()
    runs = [
        replace(item, exit_code=2)
        if item.version == "vulnerable" and item.phase == "normal"
        else replace(item, status="timeout", exit_code=None)
        if item.version == "fixed" and item.phase == "candidate_1"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.verdict == "INCONCLUSIVE"
    assert decision.reason_code == "TIMEOUT"


def test_truncation_wins_over_timeout_and_control_failure():
    runs = six_runs()
    runs[0] = replace(runs[0], log_truncated=True)
    runs = [
        replace(item, status="timeout", exit_code=None)
        if item.version == "vulnerable" and item.phase == "candidate_1"
        else item
        for item in runs
    ]
    decision = decide_verdict(POLICY, runs, builds=builds())
    assert decision.reason_code == "EVIDENCE_INCOMPLETE"


def test_priority_text_matches_the_classifier_order():
    from datacon.verdict import PRIORITY

    assert "timeout" in PRIORITY[1].lower()
    assert "abnormal completed normal control" in PRIORITY[2].lower()
    assert "intermittent" in PRIORITY[3].lower()


def test_forged_asan_source_prefix_is_rejected():
    forged = ASanSignature(
        error="heap-buffer-overflow",
        operation="WRITE",
        access_size=1,
        function="parse_token",
        source="totally/elsewhere/parser.c",
    )
    assert not signature_matches(forged, SIGNATURE)
    assert not signature_matches(
        forged, {**SIGNATURE, "source": "vulnerable/parser.c"}
    )
    # The real absolute frame path and a bare basename remain acceptable.
    real = replace(forged, source="/fixture/vulnerable/parser.c")
    assert signature_matches(real, SIGNATURE)
    assert signature_matches(replace(forged, source="parser.c"), SIGNATURE)


V02_REASON_VERDICTS = {
    "BUILD_PROVENANCE_MISSING": frozenset({"BLOCKED", "FAILED"}),
    "ENVELOPE_VIOLATION": frozenset({"BLOCKED"}),
    "ADMISSION_DENIED": frozenset({"BLOCKED"}),
    "REUSE_MISMATCH": frozenset({"FAILED"}),
    "HARNESS_REJECTED": frozenset({"BLOCKED"}),
    "BUDGET_EXHAUSTED": frozenset({"INCONCLUSIVE", "FAILED"}),
}
ALL_TERMINAL_VERDICTS = (
    "REPRODUCED",
    "NOT_REPRODUCED",
    "INCONCLUSIVE",
    "BLOCKED",
    "FAILED",
)


@pytest.mark.parametrize("code,expected", sorted(V02_REASON_VERDICTS.items()))
def test_v02_reason_codes_belong_to_the_expected_closed_sets(code, expected):
    for verdict in ALL_TERMINAL_VERDICTS:
        assert reason_allowed_v2(verdict, code) is (verdict in expected), (
            f"{code} was wrongly classified for {verdict}"
        )


@pytest.mark.parametrize(
    "verdict,code",
    [
        ("BLOCKED", "ADMISSION_DENIED"),
        ("BLOCKED", "ENVELOPE_VIOLATION"),
        ("BLOCKED", "HARNESS_REJECTED"),
        ("BLOCKED", "BUILD_PROVENANCE_MISSING"),
        ("FAILED", "BUILD_PROVENANCE_MISSING"),
        ("FAILED", "REUSE_MISMATCH"),
        ("INCONCLUSIVE", "BUDGET_EXHAUSTED"),
        ("FAILED", "BUDGET_EXHAUSTED"),
    ],
)
def test_v1_default_rejects_v02_only_reason_codes(verdict, code):
    assert not reason_allowed(verdict, code)
    assert not reason_allowed(verdict, code, schema_version=1)
    assert reason_allowed_v2(verdict, code)
    assert reason_allowed(verdict, code, schema_version=2)


@pytest.mark.parametrize("verdict", ALL_TERMINAL_VERDICTS)
def test_review_envelope_mismatch_is_not_a_terminal_reason(verdict):
    assert not reason_allowed(verdict, "REVIEW_ENVELOPE_MISMATCH")
    assert not reason_allowed_v2(verdict, "REVIEW_ENVELOPE_MISMATCH")


def test_unknown_reason_schema_version_is_rejected():
    for unknown in (0, 4):
        with pytest.raises(ValueError, match="schema_version"):
            reason_allowed("BLOCKED", "ADMISSION_DENIED", schema_version=unknown)


def test_blocked_reasons_cover_non_execution_terminals():
    for code in ("UNSUPPORTED_TARGET", "REVIEW_REJECTED", "REVIEW_EXPIRED"):
        assert reason_allowed("BLOCKED", code)
    # These codes still belong to the non-execution block set; they must not
    # become a FAILED reason just because the evidence write failed.
    for code in ("MATERIAL_MISSING", "SOURCE_CONFLICT", "DEADLINE_EXCEEDED"):
        assert reason_allowed("BLOCKED", code)
    for code in ("REVIEW_REJECTED", "REVIEW_EXPIRED", "UNSUPPORTED_TARGET"):
        assert not reason_allowed("FAILED", code)


def test_reuse_round_candidate_clean_ignores_stdout():
    """改9 增补 (T12 C): a reuse validation round's candidate clean ignores stdout.

    A campaign crash seed is not the registered candidate, so its clean
    output is not registered either. Under the reuse policy a candidate is
    clean on exit code + no ASan diagnostic; the normal control still compares
    the registered normal stdout, and every other rule is unchanged.
    """
    reuse_policy = replace(POLICY, candidate_stdout_checked=False)
    seed_runs = [
        replace(item, stdout="WXYZ\n") if item.phase != "normal" and item.version == "fixed" else item
        for item in six_runs()
    ]
    # The strict policy cannot conclude on an unregistered seed's output.
    strict = decide_verdict(POLICY, seed_runs, builds=builds())
    assert (strict.verdict, strict.reason_code) == ("INCONCLUSIVE", "OTHER_CRASH")
    # The reuse policy concludes and records which policy it applied.
    decided = decide_verdict(reuse_policy, seed_runs, builds=builds())
    assert (decided.verdict, decided.reason_code) == ("REPRODUCED", "ASAN_SIGNATURE_MATCHED")
    assert decided.checks["candidate_stdout_checked"] is False
    assert decide_verdict(POLICY, six_runs(), builds=builds()).checks[
        "candidate_stdout_checked"
    ] is True
    # Both versions clean on any output is NOT_REPRODUCED under the reuse policy.
    clean_runs = [
        replace(item, stdout="ZZ\n") if item.phase != "normal" else item
        for item in six_runs(vulnerable_clean=True)
    ]
    assert decide_verdict(reuse_policy, clean_runs, builds=builds()).verdict == "NOT_REPRODUCED"
    # Exit code and ASan diagnostics still decide "clean".
    wrong_exit = [
        replace(item, exit_code=2) if item.phase == "candidate_1" and item.version == "fixed" else item
        for item in seed_runs
    ]
    assert decide_verdict(reuse_policy, wrong_exit, builds=builds()).reason_code == "OTHER_CRASH"
    asan_noise = [
        replace(item, stderr="==1==ERROR: AddressSanitizer: SEGV on unknown address")
        if item.phase == "candidate_2" and item.version == "fixed"
        else item
        for item in seed_runs
    ]
    assert decide_verdict(reuse_policy, asan_noise, builds=builds()).verdict == "INCONCLUSIVE"
    # The normal control stdout is still compared.
    bad_control = [
        replace(item, stdout="NOPE\n") if item.phase == "normal" and item.version == "fixed" else item
        for item in seed_runs
    ]
    assert decide_verdict(reuse_policy, bad_control, builds=builds()).reason_code == "CONTROL_FAILED"
