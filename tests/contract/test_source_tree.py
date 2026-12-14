"""#80: build a case from its pinned repository tree, not single files.

A multi-file build target needs every source file of the version it builds.
The case already pins a Git bundle (``bundle_digest``) and both commits, and
a commit names a whole tree, so the executor exports that exact tree into
the reviewed staging copy when the frozen ``BuildSpec`` sets
``source_tree: true``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from datacon import build_provenance, jsonutil
from datacon.tools import source as source_module
from datacon.tools.source import GitRepository, SourceToolError


def _git(repository, *arguments, input_bytes=None):
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_AUTHOR_NAME": "DataCon Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "DataCon Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    return subprocess.run(
        ["git", *arguments],
        cwd=repository,
        input=input_bytes,
        capture_output=True,
        check=True,
        env=environment,
        timeout=60,
    )


def _blob(repository, data: bytes) -> bytes:
    return _git(repository, "hash-object", "-w", "--stdin", input_bytes=data).stdout.strip()


def _commit(repository, entries: bytes) -> str:
    tree = _git(repository, "mktree", input_bytes=entries).stdout.strip()
    return _git(repository, "commit-tree", tree, "-m", "c").stdout.strip().decode()


def _repository(tmp_path):
    repository = tmp_path / "repo.git"
    _git(tmp_path, "init", "--quiet", "--bare", "-b", "main", str(repository))
    return repository


def _nested_tree(repository) -> str:
    parser = _blob(repository, b"int parse(void) { return helper(); }\n")
    helper = _blob(repository, b"int helper(void) { return 1; }\n")
    script = _blob(repository, b"#!/bin/sh\necho build\n")
    src = _git(
        repository,
        "mktree",
        input_bytes=b"100644 blob " + helper + b"\thelper.c\n",
    ).stdout.strip()
    return _commit(
        repository,
        b"100644 blob " + parser + b"\tparser.c\n"
        b"100755 blob " + script + b"\tconfigure\n"
        b"040000 tree " + src + b"\tsrc\n",
    )


def test_export_tree_returns_every_file_of_the_commit_with_its_mode(tmp_path):
    repository = _repository(tmp_path)
    commit = _nested_tree(repository)
    git = GitRepository(repository, tmp_path / "hooks")
    tree = git.export_tree(commit)
    assert set(tree.files) == {"parser.c", "configure", "src/helper.c"}
    assert tree.files["src/helper.c"] == (b"int helper(void) { return 1; }\n", False)
    assert tree.files["configure"][1] is True
    assert tree.commit == commit
    assert len(tree.tree_oid) in (40, 64)
    # The summary digest is the canonical digest of path -> sha256.
    assert tree.digest == jsonutil.digest_json(
        {path: jsonutil.digest_bytes(data) for path, (data, _x) in tree.files.items()}
    )


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (b"120000 blob {blob}\tlink\n", "symlink"),
        (b"160000 commit {commit}\tvendor\n", "submodule"),
    ],
)
def test_export_tree_refuses_links_and_submodules(tmp_path, entry, message):
    repository = _repository(tmp_path)
    base = _nested_tree(repository)
    target = _blob(repository, b"parser.c")
    parser = _blob(repository, b"x\n")
    commit = _commit(
        repository,
        b"100644 blob " + parser + b"\tparser.c\n"
        + entry.replace(b"{blob}", target).replace(b"{commit}", base.encode()),
    )
    git = GitRepository(repository, tmp_path / "hooks")
    with pytest.raises(SourceToolError, match=message):
        git.export_tree(commit)


def test_export_tree_enforces_its_byte_and_file_caps(tmp_path, monkeypatch):
    repository = _repository(tmp_path)
    commit = _nested_tree(repository)
    git = GitRepository(repository, tmp_path / "hooks")
    monkeypatch.setattr(source_module, "MAX_EXPORT_TREE_BYTES", 40)
    with pytest.raises(SourceToolError, match="too large"):
        git.export_tree(commit)
    monkeypatch.setattr(source_module, "MAX_EXPORT_TREE_BYTES", 10**6)
    monkeypatch.setattr(source_module, "MAX_TREE_PATHS", 2)
    with pytest.raises(SourceToolError, match="too large"):
        git.export_tree(commit)


@pytest.mark.parametrize("value", [True, False])
def test_build_spec_accepts_a_boolean_source_tree(value):
    spec = {
        "kind": "shell",
        "build": ["sh", "./build.sh"],
        "install": [],
        "env": {"CC": "clang"},
        "outputs": ["parser"],
        "declared_compile_flags": ["-fsanitize=address"],
        "shell_recipe_digest": "sha256:" + "1" * 64,
        "shell_face_digest": "sha256:" + "2" * 64,
        "shell_face_review": {
            "reviewer_id": "r",
            "reviewed_at": "2099-01-01T00:00:00Z",
            "face_kind": "build_log",
        },
        "source_tree": value,
    }
    assert build_provenance.validate_build_spec_for_freeze(spec).ok
    spec["source_tree"] = "yes"
    decision = build_provenance.validate_build_spec_for_freeze(spec)
    assert not decision.ok and "source_tree" in decision.error_detail


# ---------------------------------------------------------------------------
# Executor: the pinned tree is staged, recorded, and anchored to the plan
# ---------------------------------------------------------------------------


def _fixture_blob(version: str) -> bytes:
    from test_build_spec_execution import FIXTURE_CASES

    return (FIXTURE_CASES / version / "parser.c").read_bytes()


def test_v2_build_stages_the_pinned_tree_and_records_it(tmp_path, monkeypatch):
    """``source_tree: true`` stages each version's commit tree for its build."""
    from test_build_spec_execution import (
        FIXTURE_CASES,
        _cmake_compile_commands_bytes,
        _cmake_spec,
        _configure_isolated_roots,
        _FakeSandbox,
        _InMemoryState,
        _setup_fixture_plan_and_job,
    )

    from datacon import evidence, execution

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    spec = {**_cmake_spec(), "source_tree": True}
    face = _cmake_compile_commands_bytes(
        flags=["-fsanitize=address", "-g", "-O1", "-I../include", "-D_GNU_SOURCE"]
    )
    job, plan, plan_digest, review = _setup_fixture_plan_and_job(
        version=2, build_spec=spec
    )
    _InMemoryState(job, plan, plan_digest, review).install(monkeypatch)
    seen: dict[str, bytes] = {}

    class TreeSandbox(_FakeSandbox):
        def build(self, version, *, materials_dir, **kwargs):
            staged = Path(materials_dir) / "source-tree" / "parser.c"
            seen[version] = staged.read_bytes()
            return super().build(version, materials_dir=materials_dir, **kwargs)

    sandbox = TreeSandbox(
        image_digest=plan["image_digest"],
        build_recipe_digest=plan["build_recipe_digest"],
        faces={"vulnerable": face, "fixed": face},
        face_name="compile_commands.json",
    )
    result = execution.run_execution(
        "dsn",
        job["job_id"],
        1,
        case_root=str(FIXTURE_CASES),
        run_root=run_root,
        sandbox=sandbox,
    )
    assert result.state == "REPRODUCED", result
    # Each build saw its own version's file, read from the pinned commit.
    assert seen == {v: _fixture_blob(v) for v in ("vulnerable", "fixed")}
    verified = evidence.verify_bundle(result.evidence_path)
    for version in ("vulnerable", "fixed"):
        record = json.loads(verified.file_data[f"build/{version}/metadata.json"])
        assert record["source_tree"] == {
            "commit": plan["revisions"][version],
            "tree": record["source_tree"]["tree"],
            "digest": jsonutil.digest_json(
                {"parser.c": jsonutil.digest_bytes(_fixture_blob(version))}
            ),
            "file_count": 1,
        }
        # Case materials keep their own staging record; the tree is not in it.
        assert not any(
            key.startswith("source-tree/") for key in record["staged_materials"]
        )


def test_v2_build_without_source_tree_stages_no_tree(tmp_path, monkeypatch):
    from test_build_spec_execution import (
        FIXTURE_CASES,
        _cmake_compile_commands_bytes,
        _cmake_spec,
        _configure_isolated_roots,
        _FakeSandbox,
        _InMemoryState,
        _setup_fixture_plan_and_job,
    )

    from datacon import execution

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    spec = _cmake_spec()
    face = _cmake_compile_commands_bytes(
        flags=["-fsanitize=address", "-g", "-O1", "-I../include", "-D_GNU_SOURCE"]
    )
    job, plan, plan_digest, review = _setup_fixture_plan_and_job(
        version=2, build_spec=spec
    )
    _InMemoryState(job, plan, plan_digest, review).install(monkeypatch)
    sandbox = _FakeSandbox(
        image_digest=plan["image_digest"],
        build_recipe_digest=plan["build_recipe_digest"],
        faces={"vulnerable": face, "fixed": face},
        face_name="compile_commands.json",
    )
    result = execution.run_execution(
        "dsn", job["job_id"], 1, case_root=str(FIXTURE_CASES), run_root=run_root,
        sandbox=sandbox,
    )
    assert result.state == "REPRODUCED", result
    for call in sandbox.build_calls:
        assert not any(p.startswith("source-tree/") for p in call["staged_files"])


def test_export_source_tree_blocks_a_revision_the_bundle_does_not_hold(
    tmp_path, monkeypatch
):
    """A plan revision the pinned ref does not resolve to blocks the build."""
    from types import SimpleNamespace

    from test_build_spec_execution import FIXTURE_CASES, _configure_isolated_roots

    from datacon import execution
    from datacon.cases import load_registry

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    case = load_registry(str(FIXTURE_CASES)).case("fixture-c-parser")
    context = SimpleNamespace(
        case=case,
        plan={
            "repository": {"bundle_digest": case.repository["bundle_digest"]},
            "revisions": {"vulnerable": "0" * 40, "fixed": "1" * 40},
        },
        run_root=Path(run_root),
        job_id=__import__("uuid").uuid4(),
        generation=1,
    )
    monkeypatch.setattr(execution, "_staging_root", lambda ctx: tmp_path)
    with pytest.raises(execution.ExecutionBlocked) as caught:
        execution._export_source_tree(context, "vulnerable")
    assert caught.value.reason_code == "MATERIAL_MISSING"
    assert "pinned commit" in caught.value.message
    # Its private clone does not outlive the attempt.
    assert not any(p.name.startswith("source-tree-") for p in tmp_path.iterdir())


# ---------------------------------------------------------------------------
# Verifier: every build-record carrier names the plan's pinned tree
# ---------------------------------------------------------------------------


def _run_tree_round(tmp_path, monkeypatch, *, source_tree: bool):
    from test_build_spec_execution import (
        FIXTURE_CASES,
        _cmake_compile_commands_bytes,
        _cmake_spec,
        _configure_isolated_roots,
        _FakeSandbox,
        _InMemoryState,
        _setup_fixture_plan_and_job,
    )

    from datacon import execution

    run_root, _ = _configure_isolated_roots(tmp_path, monkeypatch)
    spec = {**_cmake_spec(), "source_tree": source_tree}
    face = _cmake_compile_commands_bytes(
        flags=["-fsanitize=address", "-g", "-O1", "-I../include", "-D_GNU_SOURCE"]
    )
    job, plan, plan_digest, review = _setup_fixture_plan_and_job(
        version=2, build_spec=spec
    )
    _InMemoryState(job, plan, plan_digest, review).install(monkeypatch)
    sandbox = _FakeSandbox(
        image_digest=plan["image_digest"],
        build_recipe_digest=plan["build_recipe_digest"],
        faces={"vulnerable": face, "fixed": face},
        face_name="compile_commands.json",
    )
    result = execution.run_execution(
        "dsn", job["job_id"], 1, case_root=str(FIXTURE_CASES), run_root=run_root,
        sandbox=sandbox,
    )
    assert result.state == "REPRODUCED", result
    return Path(result.evidence_path), plan


def _tampered_copy(tmp_path, bundle: Path, relative: str, change) -> Path:
    import hashlib
    import shutil

    copy = tmp_path / f"tampered-{len(list(tmp_path.iterdir()))}"
    shutil.copytree(bundle, copy)
    for path in [copy, *copy.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    record = json.loads((copy / relative).read_bytes())
    change(record)
    data = json.dumps(record, sort_keys=True).encode() + b"\n"
    (copy / relative).write_bytes(data)
    manifest = json.loads((copy / "manifest.json").read_bytes())
    for entry in manifest["files"]:
        if entry["path"] == relative:
            entry["sha256"] = hashlib.sha256(data).hexdigest()
            entry["size_bytes"] = len(data)
    (copy / "manifest.json").write_text(json.dumps(manifest))
    return copy


@pytest.mark.parametrize(
    ("tamper", "match"),
    [
        (lambda r: r.pop("source_tree"), "source_tree"),
        (lambda r: r["source_tree"].update(commit="0" * 40), "commit"),
        (lambda r: r["source_tree"].update(file_count=0), "file_count"),
        (lambda r: r["source_tree"].update(digest="nope"), "digest"),
        (lambda r: r["source_tree"].update(extra=1), "source_tree"),
    ],
    ids=["missing", "other-commit", "no-files", "bad-digest", "unknown-key"],
)
def test_verifier_binds_each_build_record_to_the_plan_tree(
    tmp_path, monkeypatch, tamper, match
):
    from datacon import evidence

    bundle, _plan = _run_tree_round(tmp_path, monkeypatch, source_tree=True)
    evidence.verify_bundle(bundle)
    copy = _tampered_copy(tmp_path, bundle, "build/fixed/metadata.json", tamper)
    with pytest.raises(evidence.BundleError, match=match) as caught:
        evidence.verify_bundle(copy)
    assert caught.value.reason_code == "INVALID_MANIFEST"


def test_verifier_rejects_a_tree_the_plan_did_not_ask_for(tmp_path, monkeypatch):
    from datacon import evidence

    bundle, plan = _run_tree_round(tmp_path, monkeypatch, source_tree=False)
    evidence.verify_bundle(bundle)

    def claim(record):
        record["source_tree"] = {
            "commit": plan["revisions"]["fixed"],
            "tree": "a" * 40,
            "digest": "sha256:" + "b" * 64,
            "file_count": 1,
        }

    copy = _tampered_copy(tmp_path, bundle, "build/fixed/metadata.json", claim)
    with pytest.raises(evidence.BundleError, match="source_tree") as caught:
        evidence.verify_bundle(copy)
    assert caught.value.reason_code == "INVALID_MANIFEST"


# ---------------------------------------------------------------------------
# Real Docker: a multi-file target builds from the staged tree
# ---------------------------------------------------------------------------


_TREE_BUILD_SH = b"""#!/bin/sh
set -eu
export TMPDIR="${TMPDIR:-/work}"
case "${1:-}" in vulnerable|fixed) ;; *) exit 2 ;; esac
clang -std=c11 -g -O0 -fsanitize=address \\
    /work/source-tree/main.c /work/source-tree/lib/util.c -o /work/parser
"""


def _multi_file_tree(tmp_path) -> "source_module.ExportedTree":
    repository = _repository(tmp_path)
    util = _blob(repository, b"int util_answer(void) { return 42; }\n")
    main = _blob(
        repository,
        b"int util_answer(void);\nint main(void) { return util_answer() == 42 ? 0 : 1; }\n",
    )
    lib = _git(
        repository, "mktree", input_bytes=b"100644 blob " + util + b"\tutil.c\n"
    ).stdout.strip()
    commit = _commit(
        repository,
        b"100644 blob " + main + b"\tmain.c\n040000 tree " + lib + b"\tlib\n",
    )
    return GitRepository(repository, tmp_path / "hooks").export_tree(commit)


@pytest.mark.postgres
@pytest.mark.docker
@pytest.mark.parametrize("with_tree", [True, False], ids=["tree", "no-tree"])
def test_real_docker_multi_file_target_builds_from_the_staged_tree(
    tmp_path, with_tree
):
    """#80: ``main.c`` needs ``lib/util.c``; only the staged tree has it."""
    from test_build_spec_execution import _real_sandbox, _shell_spec

    from datacon import execution

    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "build.sh").write_bytes(_TREE_BUILD_SH)
    (staging / "build.sh").chmod(0o555)
    if with_tree:
        for path, (data, executable) in _multi_file_tree(tmp_path).files.items():
            target = staging / execution.SOURCE_TREE_DIRECTORY / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(0o555 if executable else 0o444)
    for path in [staging, *staging.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    spec = {
        **_shell_spec(
            face_digest="sha256:" + "a" * 64,
            review={
                "reviewer_id": "reviewer-01",
                "reviewed_at": "2099-01-01T00:00:00Z",
                "face_kind": "build_log",
            },
            declared_compile_flags=["-fsanitize=address", "-g", "-O0"],
        ),
        "outputs": ["parser"],
        "source_tree": True,
    }
    result = _real_sandbox(tmp_path).build(
        "vulnerable", materials_dir=staging, build_spec=spec
    )
    if with_tree:
        assert result.status == "completed", result.log
        assert result.artifact
        assert result.provenance_face == b"$ sh ./build.sh\n"
    else:
        assert result.status != "completed"
        assert b"main.c" in (result.log or b"")
