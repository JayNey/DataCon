import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from datacon.cases import CaseConfigurationError, load_registry
from datacon.contracts import parse_request

CASES = Path(__file__).resolve().parents[1] / "fixtures" / "cases"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
GIT_OID = re.compile(r"[0-9a-f]{40}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load(name):
    return json.loads((CASES / name).read_text(encoding="utf-8"))


def verify_material(path, expected_digest):
    actual = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected_digest:
        raise ValueError(f"fixture digest mismatch: {path.name}")


def test_manifest_materials_and_cases_are_consistent():
    manifest = load("manifest.json")
    assert manifest["schema_version"] == 1
    assert manifest["source_mode"] == "fixture"
    assert CVE.fullmatch(manifest["cve_id"])
    assert manifest["versions"]["fixed"] != manifest["versions"]["vulnerable"]
    assert DIGEST.fullmatch(manifest["image"].split("@", 1)[1])
    assert manifest["toolchain"]["sanitizer"] == "address"
    assert "host clang" in manifest["toolchain"]["local_smoke"]
    assert manifest["toolchain"]["pinned_image_verified_in"] == "T05"
    assert manifest["toolchain"]["image_digest_verified_local"] is False

    for name, digest in manifest["materials"].items():
        verify_material(CASES / name, digest)

    referenced = {
        *manifest["versions"].values(),
        manifest["harness"],
        manifest["build_recipe"],
        manifest["dependencies"],
        manifest["patch"],
    }
    for case in manifest["cases"].values():
        referenced.update(case["inputs"].values())
    assert set(manifest["materials"]) == referenced
    assert set(manifest["cases"]) == {"B01", "B02"}

    assert manifest["asan_signature"]["operation"] == "WRITE"
    assert manifest["asan_signature"]["access_size"] == 1
    assert manifest["cases"]["B01"]["expected_exit"]["candidate_asan"] == 86
    assert manifest["cases"]["B01"]["expected_verdict"] == "REPRODUCED"
    assert any(
        "candidate_asan" in case["expected_exit"]
        for case in manifest["cases"].values()
    )
    assert manifest["cases"]["B02"]["expected_verdict"] == "NOT_REPRODUCED"
    assert "candidate_asan" not in manifest["cases"]["B02"]["expected_exit"]


def test_case_requests_use_registered_case_ids_and_manifest_limits():
    manifest = load("manifest.json")
    for case in manifest["cases"].values():
        request = parse_request(
            json.dumps(
                {
                    "schema_version": 1,
                    "cve_id": manifest["cve_id"],
                    "target": {
                        "kind": "source",
                        "case_id": case["case_id"],
                        "goal": "fixture admission",
                    },
                }
            )
        )
        assert request["limits"] == manifest["limits"]


def test_build_lock_references_the_same_toolchain_image():
    manifest = load("manifest.json")
    lock_text = (CASES / manifest["dependencies"]).read_text(encoding="utf-8")
    lock = {}
    for line in lock_text.splitlines():
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        lock[key] = value

    assert lock["image"] == manifest["image"]
    assert lock["target"] == manifest["platform"]
    assert lock["scope"] == "T05-replay"
    assert lock["clang"] == manifest["toolchain"]["pinned_image_version"]
    assert lock["additional_dependencies"] == "none"
    image_major = manifest["toolchain"]["pinned_image_version"].split(".", 1)[0]
    assert manifest["image"].startswith(f"silkeh/clang:{image_major}-")


def test_fix_patch_applies_to_vulnerable_and_matches_fixed(tmp_path):
    manifest = load("manifest.json")
    patch_tool = shutil.which("patch")
    if patch_tool is None:
        pytest.skip("patch(1) is required to verify the fixture patch")

    target = tmp_path / "parser.c"
    target.write_bytes((CASES / manifest["versions"]["vulnerable"]).read_bytes())
    result = subprocess.run(
        [patch_tool, "-p1", "-i", str(CASES / manifest["patch"])],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert target.read_bytes() == (CASES / manifest["versions"]["fixed"]).read_bytes()


def test_missing_and_tampered_material_is_detected(tmp_path):
    manifest = load("manifest.json")
    name = manifest["versions"]["vulnerable"]
    expected = manifest["materials"][name]

    with pytest.raises(FileNotFoundError):
        verify_material(tmp_path / "parser.c", expected)

    copy = tmp_path / "parser.c"
    copy.write_bytes((CASES / name).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="fixture digest mismatch"):
        verify_material(copy, expected)


def test_b03_admission_record_is_traceable_and_pending_or_frozen():
    record = load("B03-admission.json")
    assert record["schema_version"] == 1
    assert record["benchmark_id"] == "B03"
    assert record["status"] == "conditional_admission"
    assert record["decision"] == "admit_to_planning"
    assert CVE.fullmatch(record["cve_id"])
    assert GIT_OID.fullmatch(record["fix_commit"])
    assert GIT_OID.fullmatch(record["versions"]["vulnerable"]["commit"])
    assert record["versions"]["vulnerable"]["commit"] != record["fix_commit"]
    assert record["versions"]["fixed"]["parent"] == record["versions"]["vulnerable"]["commit"]
    assert record["repository"]["license"] == "BSD-2-Clause"
    assert record["repository"]["url"].startswith("https://")
    assert record["advisory"]["nvd"].startswith("https://")
    assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", record["advisory"]["published"])

    checks = {check["id"]: check for check in record["checks"]}
    assert set(checks) == {
        "public_advisory",
        "fixed_commit",
        "offline_build",
        "license",
        "shared_harness",
        "asan_replay",
    }
    assert all(checks[name]["status"] == "pass" for name in checks if name != "asan_replay")
    asan_replay = checks["asan_replay"]
    if asan_replay["status"] == "deferred":
        # The public fixture stays pending until the authorized lab freezes it.
        assert asan_replay["owner_task"] == "T05"
        assert asan_replay["verification"] == "execution_deferred"
        assert record["asan_signature"]["status"] == "expected_pending_t05_replay"
        assert record["expected_verdict_status"] == "pending_t05_replay"
    else:
        # The same fixture must remain valid after freeze_b03_admission.py
        # replaces the pending placeholders with real lab values.
        assert asan_replay["status"] == "pass"
        assert isinstance(asan_replay.get("evidence"), str)
        assert asan_replay["evidence"].strip()
        assert record["asan_signature"]["status"] in {"frozen", "verified"}
        assert record["expected_verdict_status"] in {"frozen", "verified"}
        for field in ("error", "operation", "access_size", "function", "source"):
            assert field in record["asan_signature"], field
        assert record["asan_signature"]["operation"] in {"READ", "WRITE"}
        assert type(record["asan_signature"]["access_size"]) is int
        assert record["asan_signature"]["access_size"] > 0
        assert type(record["harness"]["candidate_clean_exit_code"]) is int
        expected_stdout = record["harness"]["expected_stdout"]
        assert isinstance(expected_stdout, dict)
        assert isinstance(expected_stdout.get("normal"), str)
        assert isinstance(expected_stdout.get("candidate_clean"), str)
    assert checks["offline_build"]["verification"] == "design"
    assert checks["public_advisory"]["verification"] == "public_metadata"
    assert record["expected_verdict"] == "REPRODUCED"
    assert "No real-case input" in record["usage_boundary"]

    markdown = (CASES / "B03-admission.md").read_text(encoding="utf-8")
    assert record["cve_id"] in markdown
    assert "T05" in markdown


FIXTURE_SOURCE_URLS = {
    # Each registered source is one the pinned advisory snapshot names.
    "fixture-c-parser": "https://nvd.invalid/vuln/detail/CVE-2099-0001",
    "fixture-c-parser-clean": "https://vendor.invalid/advisories/CVE-2099-0001",
}


def test_registry_advisory_requires_intel_license_fields(tmp_path):
    """Every advisory entry must carry the T15 intel source fields.

    cases.py only checks key presence. Value eligibility (an https source
    URL, ``reproduction`` inside ``permitted_uses``) stays with
    ``intel_fetch.public_source_url`` and ``intel_fetch.license_rejection``
    at the gate, and ``license`` may be null when a source declares no
    license. The field names mirror the intel license document
    (``intel_evidence.LICENSE_DOCUMENT_FIELDS``).
    """
    for missing in ("source_url", "license", "permitted_uses"):
        root = tmp_path / f"missing-{missing}"
        shutil.copytree(CASES, root)
        registry_path = root / "registry.json"
        document = json.loads(registry_path.read_text(encoding="utf-8"))
        # Minimal legal case entry: the fixture entry with exactly one
        # advisory intel field removed.
        entry = dict(document["cases"]["fixture-c-parser"])
        entry["advisory"] = {
            key: value
            for key, value in entry["advisory"].items()
            if key != missing
        }
        document["cases"] = {"fixture-c-parser": entry}
        registry_path.write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )

        with pytest.raises(CaseConfigurationError) as caught:
            load_registry(str(root))

        assert missing in caught.value.message, caught.value.message

    registry = load("registry.json")
    assert set(registry["cases"]) == set(FIXTURE_SOURCE_URLS)
    for case_id, entry in registry["cases"].items():
        advisory = entry["advisory"]
        assert advisory["source_url"] == FIXTURE_SOURCE_URLS[case_id]
        assert "license" in advisory
        assert advisory["license"] == "CC0-1.0"
        assert advisory["permitted_uses"] == ["reproduction"]

    loaded = load_registry(str(CASES))
    assert set(loaded.document["cases"]) == set(FIXTURE_SOURCE_URLS)
    for case_id, entry in loaded.document["cases"].items():
        advisory = entry["advisory"]
        assert advisory["path"] == "advisory.json"
        assert advisory["source_url"] == FIXTURE_SOURCE_URLS[case_id]
        assert advisory["license"] == "CC0-1.0"
        assert advisory["permitted_uses"] == ["reproduction"]


def test_registry_advisory_source_url_is_one_of_the_snapshot_sources(tmp_path):
    """T12 (改9 增补): the registered source_url is a source the snapshot names.

    Delta §8 binds ``plan.intel.sources`` (taken from the advisory snapshot)
    to the archived snapshot's registered ``source_url``. A registry whose
    ``source_url`` is not among the pinned advisory's own sources would make
    every analysed v2 bundle unarchivable, so it is refused at load.
    """
    advisory = json.loads((CASES / "advisory.json").read_text(encoding="utf-8"))
    snapshot_sources = {source["url"] for source in advisory["sources"]}
    for case_id, url in FIXTURE_SOURCE_URLS.items():
        assert url in snapshot_sources, case_id

    root = tmp_path / "foreign-source"
    shutil.copytree(CASES, root)
    registry_path = root / "registry.json"
    document = json.loads(registry_path.read_text(encoding="utf-8"))
    document["cases"]["fixture-c-parser"]["advisory"]["source_url"] = (
        "https://elsewhere.invalid/not-in-the-snapshot"
    )
    registry_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    # Per-case (P2 #73 S3 option a): the registry still loads and the other
    # case still works; only using the broken case is refused.
    registry = load_registry(str(root))
    registry.case_for_v2("fixture-c-parser-clean")
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case_for_v2("fixture-c-parser")
    assert caught.value.reason_code == "SOURCE_CONFLICT"
    assert "source_url" in caught.value.message


def test_case_checks_are_per_case_with_snapshot_sub_reasons(tmp_path, monkeypatch):
    """P2 #73 S3: build_spec and snapshot checks fail one case, not the registry."""
    from datacon.cases import TransientCaseError

    def _root(name, mutate):
        root = tmp_path / name
        shutil.copytree(CASES, root)
        path = root / "registry.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        mutate(document, root)
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return root

    # P2 #73 R5-B1: a shell build_spec missing (or nulling) any reviewed face
    # field is refused only where v2 uses it (the freeze rules, delta §5:
    # BUILD_PROVENANCE_MISSING at freeze); registry.case() (and so v1) only
    # checks the structure. ac8745f raised MATERIAL_MISSING from case().
    for field in ("shell_face_review", "shell_face_digest", "shell_recipe_digest"):
        for mode in ("drop", "null"):

            def _break(doc, _root, field=field, mode=mode):
                spec = doc["cases"]["fixture-c-parser"]["build_spec"]
                if mode == "drop":
                    spec.pop(field)
                else:
                    spec[field] = None

            registry = load_registry(str(_root(f"spec-{field}-{mode}", _break)))
            registry.case("fixture-c-parser-clean")
            case = registry.case("fixture-c-parser")
            assert case.entry["build_spec"].get(field) is None, (field, mode)
            with pytest.raises(CaseConfigurationError) as caught:
                registry.case_for_v2("fixture-c-parser")
            assert caught.value.reason_code == "BUILD_PROVENANCE_MISSING", (
                field,
                mode,
            )
            registry.case_for_v2("fixture-c-parser-clean")

    # The structural check stays in case(): a build_spec must be an object.
    registry = load_registry(
        str(
            _root(
                "spec-not-object",
                lambda doc, _root: doc["cases"]["fixture-c-parser"].update(
                    {"build_spec": "shell"}
                ),
            )
        )
    )
    registry.case("fixture-c-parser-clean")
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case("fixture-c-parser")
    assert caught.value.reason_code == "MATERIAL_MISSING"

    # A missing snapshot: MATERIAL_MISSING with sub_reason SNAPSHOT_MISSING.
    def _point_elsewhere(doc, _root):
        doc["cases"]["fixture-c-parser"]["advisory"]["path"] = "missing-advisory.json"

    registry = load_registry(str(_root("missing", _point_elsewhere)))
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case_for_v2("fixture-c-parser")
    assert caught.value.reason_code == "MATERIAL_MISSING"
    assert caught.value.sub_reason == "SNAPSHOT_MISSING"
    registry.case("fixture-c-parser-clean")

    # A genuinely transient read error (EIO) is a TransientCaseError
    # (R2-S1: no snapshot sub-reason, like read_material).
    import errno

    registry = load_registry(str(CASES))
    fired = _advisory_open_raises(
        monkeypatch, OSError(errno.EIO, "temporarily unreadable")
    )
    with pytest.raises(TransientCaseError) as caught:
        registry.case_for_v2("fixture-c-parser")
    assert fired, "the injected EIO never reached the reader"
    assert caught.value.reason_code == "MATERIAL_IO_ERROR"
    assert caught.value.sub_reason is None


def _advisory_open_raises(monkeypatch, error):
    """Make opening any ``advisory.json`` snapshot raise ``error``.

    The fault is injected at ``cases._open_snapshot``, the one place the
    fixed-snapshot reader opens its file (P2 #73 R4-S1), so other files are
    untouched. The returned list counts the injected faults: a caller asserts
    it is non-empty, so a patch that no longer reaches the reader fails
    instead of passing vacuously.
    """
    from datacon import cases as cases_module

    real_open = cases_module._open_snapshot
    fired = []

    def _open(path):
        if Path(path).name == "advisory.json":
            fired.append(path)
            raise error
        return real_open(path)

    monkeypatch.setattr(cases_module, "_open_snapshot", _open)
    return fired


def _in_thread(call, timeout=3.0):
    """Run ``call`` in a daemon thread; return (finished, result, error)."""
    import threading

    outcome = {}

    def _run():
        try:
            outcome["result"] = call()
        except BaseException as error:  # noqa: BLE001 - reported to the test
            outcome["error"] = error

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout)
    return not thread.is_alive(), outcome.get("result"), outcome.get("error")


def test_snapshot_read_errors_follow_the_section_10_classes(tmp_path, monkeypatch):
    """P2 #73 R2-S1 / R3-S2: the fixed-snapshot read classes of delta §10.

    Permission and corrupt JSON are MATERIAL_MISSING/SNAPSHOT_UNREADABLE, an
    empty snapshot EMPTY_CONTENT, one above the wire cap (MAX_WIRE_BYTES)
    SIZE_LIMIT_EXCEEDED and a digest mismatch DIGEST_MISMATCH. Only a
    genuinely transient OSError (EIO) is a TransientCaseError, and it carries
    no sub-reason.
    """
    import errno

    from datacon.cases import TransientCaseError
    from datacon.tools import intel_fetch

    import os
    import socket
    import tempfile

    from datacon import cases as cases_module

    # R4-S1: a snapshot path that is not a regular file is SNAPSHOT_UNREADABLE
    # at once: a FIFO must not block the reader (it may hold freeze_plan's row
    # locks), and a socket's ENXIO is not a transient I/O error.
    def _special_root(make):
        # A short root: AF_UNIX socket paths are limited (~104 bytes on macOS).
        root = Path(tempfile.mkdtemp(dir="/tmp", prefix="dcs"))
        shutil.rmtree(root)
        shutil.copytree(CASES, root)
        (root / "advisory.json").chmod(0o644)
        (root / "advisory.json").unlink()
        return root, make(root / "advisory.json")

    def _fifo(path):
        os.mkfifo(path)

    def _socket(path):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        return server

    for name, make in (("fifo", _fifo), ("socket", _socket)):
        root, handle = _special_root(make)
        finished = False
        try:
            finished, _, error = _in_thread(
                lambda: load_registry(str(root)).case_for_v2("fixture-c-parser")
            )
            assert finished, f"{name}: reading the snapshot blocked"
            assert isinstance(error, CaseConfigurationError), (name, error)
            assert not isinstance(error, TransientCaseError), (name, error)
            assert (error.reason_code, error.sub_reason) == (
                "MATERIAL_MISSING",
                "SNAPSHOT_UNREADABLE",
            ), name
        finally:
            if handle is not None:
                handle.close()
            if name == "fifo" and not finished:
                # Unblock the stuck reader so the daemon thread can exit.
                writer = os.open(root / "advisory.json", os.O_WRONLY | os.O_NONBLOCK)
                os.close(writer)
            shutil.rmtree(root, ignore_errors=True)

    registry = load_registry(str(CASES))

    real_open = cases_module._open_snapshot
    fired = _advisory_open_raises(monkeypatch, PermissionError(13, "denied"))
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case_for_v2("fixture-c-parser")
    assert fired, "the injected PermissionError never reached the reader"
    assert not isinstance(caught.value, TransientCaseError)
    assert (caught.value.reason_code, caught.value.sub_reason) == (
        "MATERIAL_MISSING",
        "SNAPSHOT_UNREADABLE",
    )

    fired = _advisory_open_raises(monkeypatch, OSError(errno.EIO, "I/O error"))
    with pytest.raises(TransientCaseError) as caught:
        registry.case_for_v2("fixture-c-parser")
    assert fired, "the injected EIO never reached the reader"
    assert caught.value.reason_code == "MATERIAL_IO_ERROR"
    assert caught.value.sub_reason is None
    monkeypatch.setattr(cases_module, "_open_snapshot", real_open)

    def _case_root(name, write, *, recompute=False):
        root = tmp_path / name
        shutil.copytree(CASES, root)
        (root / "advisory.json").chmod(0o644)
        write(root / "advisory.json")
        if recompute:
            _register_snapshot_digest(root)
        return root

    def _class_of(root, call=None):
        with pytest.raises(CaseConfigurationError) as caught:
            if call is None:
                load_registry(str(root)).case_for_v2("fixture-c-parser")
            else:
                call(load_registry(str(root)))
        assert not isinstance(caught.value, TransientCaseError)
        return caught.value.reason_code, caught.value.sub_reason

    # R5-B2: the digest is checked before the JSON is parsed, so corrupt bytes
    # under the old registered digest are DIGEST_MISMATCH; registered with
    # their own digest they are SNAPSHOT_UNREADABLE.
    corrupt = _case_root("corrupt", lambda path: path.write_text("{not json"))
    assert _class_of(corrupt) == ("MATERIAL_MISSING", "DIGEST_MISMATCH")
    corrupt = _case_root(
        "corrupt-registered", lambda path: path.write_text("{not json"), recompute=True
    )
    assert _class_of(corrupt) == ("MATERIAL_MISSING", "SNAPSHOT_UNREADABLE")

    empty = _case_root("empty", lambda path: path.write_bytes(b""))
    assert _class_of(empty) == ("MATERIAL_MISSING", "EMPTY_CONTENT")

    # R5-S1: a symlinked snapshot is SNAPSHOT_UNREADABLE whether it points at
    # a file inside the case directory or outside it (ac8745f: no sub-reason,
    # resolve_inside's ValueError was turned into a bare MATERIAL_MISSING).
    def _symlink_to(target_of):
        def write(path):
            target = target_of(path)
            target.write_bytes(path.read_bytes())
            path.unlink()
            path.symlink_to(target)

        return write

    inside = _case_root(
        "symlink-inside", _symlink_to(lambda path: path.with_name("real-advisory.json"))
    )
    assert _class_of(inside) == ("MATERIAL_MISSING", "SNAPSHOT_UNREADABLE")
    outside = _case_root(
        "symlink-outside",
        _symlink_to(lambda path: tmp_path / "outside-advisory.json"),
    )
    assert _class_of(outside) == ("MATERIAL_MISSING", "SNAPSHOT_UNREADABLE")
    # A path ValueError that involves no symlink keeps its class (no sub-reason).
    with pytest.raises(CaseConfigurationError) as caught:
        cases_module._read_snapshot_bytes(
            tmp_path / "symlink-inside", "fixture-c-parser", "../escape.json"
        )
    assert (caught.value.reason_code, caught.value.sub_reason) == (
        "MATERIAL_MISSING",
        None,
    )

    # The fixed snapshot's size cap is the online wire cap, not the 64 MiB
    # material cap: anything above MAX_WIRE_BYTES is SIZE_LIMIT_EXCEEDED.
    size = (CASES / "advisory.json").stat().st_size
    monkeypatch.setattr(intel_fetch, "MAX_WIRE_BYTES", size - 1)
    assert _class_of(CASES) == ("MATERIAL_MISSING", "SIZE_LIMIT_EXCEEDED")
    monkeypatch.setattr(intel_fetch, "MAX_WIRE_BYTES", size)
    load_registry(str(CASES)).case_for_v2("fixture-c-parser")

    # The pinned digest is checked when the snapshot is read for analysis.
    def _read_with_wrong_digest(registry):
        case = registry.case("fixture-c-parser")
        case.read_snapshot(case.advisory["path"], "sha256:" + "0" * 64)

    assert _class_of(CASES, _read_with_wrong_digest) == (
        "MATERIAL_MISSING",
        "DIGEST_MISMATCH",
    )
    case = load_registry(str(CASES)).case("fixture-c-parser")
    data = case.read_snapshot(case.advisory["path"], case.advisory["digest"])
    assert data == (CASES / case.advisory["path"]).read_bytes()


def _register_snapshot_digest(root):
    """Register the current ``advisory.json`` bytes' digest for every case."""
    path = root / "registry.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    digest = "sha256:" + hashlib.sha256((root / "advisory.json").read_bytes()).hexdigest()
    for entry in document["cases"].values():
        entry["advisory"]["digest"] = digest
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


_NON_OBJECT_SNAPSHOTS = {
    "array": "[]",
    "string": '"hello"',
    "number": "123",
    "sources_not_a_list": '{"sources":"x"}',
}


@pytest.mark.parametrize("recompute", [False, True], ids=["stale-digest", "registered"])
@pytest.mark.parametrize("body", sorted(_NON_OBJECT_SNAPSHOTS))
def test_v2_source_check_orders_digest_object_then_source(tmp_path, body, recompute):
    """P2 #73 R5-B2: the v2 source check is digest, then object, then source.

    Delta §10 fixed snapshots keep the v0.1 classes: bytes that are not the
    registered digest are MATERIAL_MISSING/DIGEST_MISMATCH before anything
    is parsed; valid JSON that is not an object is SNAPSHOT_UNREADABLE; only
    an object whose sources do not name the registered source_url is
    SOURCE_CONFLICT. ac8745f returned SOURCE_CONFLICT for all eight.
    """
    root = tmp_path / "cases"
    shutil.copytree(CASES, root)
    (root / "advisory.json").chmod(0o644)
    (root / "advisory.json").write_text(_NON_OBJECT_SNAPSHOTS[body], encoding="utf-8")
    if recompute:
        _register_snapshot_digest(root)
    registry = load_registry(str(root))
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case_for_v2("fixture-c-parser")
    if not recompute:
        expected = ("MATERIAL_MISSING", "DIGEST_MISMATCH")
    elif body == "sources_not_a_list":
        expected = ("SOURCE_CONFLICT", None)
    else:
        expected = ("MATERIAL_MISSING", "SNAPSHOT_UNREADABLE")
    assert (caught.value.reason_code, caught.value.sub_reason) == expected
    # The source check is v2-only: case() itself does not read the snapshot.
    registry.case("fixture-c-parser")


@pytest.mark.parametrize(
    "outputs",
    [
        ["parser", "fuzzer"],
        ["parser", "Fuzzer"],
        ["parser", "build/FUZZER"],
    ],
    ids=["lower", "title", "upper-path"],
)
def test_fixed_build_spec_fuzzer_output_is_refused_casefolded(tmp_path, outputs):
    """PR #78 R2 S-1: the fixed freeze rule casefolds the fuzzer basename.

    ``fixed_build_spec.outputs`` naming ``Fuzzer`` or ``build/FUZZER`` fails
    ``case_for_v2(..., build_spec_field="fixed_build_spec")`` as
    BUILD_PROVENANCE_MISSING, the same as ``fuzzer``; the guided
    ``build_spec`` (parser + fuzzer) of the same case still freezes.
    """
    root = tmp_path / "cases"
    shutil.copytree(CASES, root)
    path = root / "registry.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["cases"]["fixture-c-parser"]["fixed_build_spec"]["outputs"] = outputs
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    registry = load_registry(str(root))
    with pytest.raises(CaseConfigurationError) as caught:
        registry.case_for_v2("fixture-c-parser", build_spec_field="fixed_build_spec")
    assert caught.value.reason_code == "BUILD_PROVENANCE_MISSING"
    assert "replay products alone" in caught.value.message
    registry.case_for_v2("fixture-c-parser")
