"""T17c coordinate 5 (postgres + docker): end-to-end safe_http + Git Smart HTTP v2 against local container."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import time
from uuid import UUID

import pytest

from datacon import contracts, jsonutil, release, state, store
from datacon.tools import git_smart_http, intake, net_adapter, safe_http
from datacon.tools.source import GitRepository

pytestmark = [pytest.mark.postgres, pytest.mark.docker]

_PUBLIC_TEST_IP = "93.184.216.34"
_GIT_TEST_HOST = "git.localtest.datacon"
_OSV_TEST_HOST = "osv.localtest.datacon"


def _is_ci() -> bool:
    return os.getenv("CI", "").lower() not in ("", "0", "false", "no")


def _docker_bin() -> str | None:
    found = shutil.which("docker")
    if found:
        return found
    mac_docker = "/Applications/Docker.app/Contents/Resources/bin/docker"
    if os.path.isfile(mac_docker) and os.access(mac_docker, os.X_OK):
        return mac_docker
    return None


@pytest.fixture(scope="module")
def docker_bin() -> str:
    binary = _docker_bin()
    if binary is None:
        if _is_ci():
            pytest.fail("Docker is required for T17c live sandbox integration test")
        pytest.skip("Docker is not installed")
    version = subprocess.run(
        [binary, "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if version.returncode != 0:
        if _is_ci():
            pytest.fail(f"Docker daemon is unavailable in CI: {version.stderr}")
        pytest.skip("Docker daemon is unavailable")
    return binary


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _generate_test_tls_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    cfg_path = cert_dir / "openssl.cnf"
    cfg_path.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = {_GIT_TEST_HOST}\n"
        "[v3_req]\n"
        f"subjectAltName = DNS:{_GIT_TEST_HOST},DNS:{_OSV_TEST_HOST}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-config",
            str(cfg_path),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return cert_path, key_path


_PINNED_PYTHON_BASE_IMAGE = (
    "python:3.12-slim-trixie"
    "@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
)


def _choose_container_image(docker: str) -> str:
    """Pick an already-present local image containing python3 + http.server + ssl (no pull required).

    Checks the pinned Dockerfile Python base image and ``release.TOOLCHAIN_IMAGE``
    first, then enumerates local images by digest, tag, and ID so digest-pulled
    ``<none>`` images in CI are never discarded.
    """
    candidates: list[str] = [_PINNED_PYTHON_BASE_IMAGE, release.TOOLCHAIN_IMAGE]

    def _add_unique(ref: str) -> None:
        ref = ref.strip()
        if ref and ref not in candidates:
            candidates.append(ref)

    preferred_tags = (
        "python:3.12-slim",
        "python:3.12",
        "python:3.11-slim",
        "docker.m.daocloud.io/library/python:3.11-slim-bookworm",
        "ubuntu:24.04",
        "debian:bookworm-slim",
    )
    listed = subprocess.run(
        [
            docker,
            "images",
            "--digests",
            "--format",
            "{{.Repository}}|{{.Tag}}|{{.Digest}}|{{.ID}}",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    tagged_refs: list[str] = []
    digest_and_id_refs: list[str] = []
    for line in listed.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        repo, tag, digest, img_id = parts
        if repo != "<none>" and tag != "<none>":
            tagged_refs.append(f"{repo}:{tag}")
        elif repo != "<none>" and digest.startswith("sha256:"):
            digest_and_id_refs.append(f"{repo}@{digest}")
        elif img_id:
            digest_and_id_refs.append(img_id)

    for pref in preferred_tags:
        if pref in tagged_refs:
            _add_unique(pref)
    for ref in digest_and_id_refs:
        _add_unique(ref)
    for ref in tagged_refs:
        _add_unique(ref)

    for image in candidates:
        inspect = subprocess.run(
            [docker, "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if inspect.returncode != 0:
            continue
        probe = subprocess.run(
            [
                docker,
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "sh",
                image,
                "-c",
                "python3 -c 'import http.server, ssl'",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if probe.returncode == 0:
            return image
    if _is_ci():
        pytest.fail("No local Docker image with python3 available for T17c live test")
    pytest.skip("No local Docker image with python3 is available")


_CONTAINER_SERVER_SCRIPT = r"""
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys

REPO_ROOT = sys.argv[1]
CERT_PATH = sys.argv[2]
KEY_PATH = sys.argv[3]
PORT = int(sys.argv[4])
ADVISORY_PATH = sys.argv[5]
PACK_PATH = sys.argv[6]
META_PATH = sys.argv[7]

HAS_GIT_BACKEND = False
HTTP_BACKEND = ""
if shutil.which("git"):
    try:
        git_exec = subprocess.check_output(["git", "--exec-path"], text=True).strip()
        candidate = os.path.join(git_exec, "git-http-backend")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            HAS_GIT_BACKEND = True
            HTTP_BACKEND = candidate
    except Exception:
        HAS_GIT_BACKEND = False

with open(META_PATH, "r", encoding="utf-8") as mf:
    REPO_META = json.load(mf)
with open(PACK_PATH, "rb") as pf:
    PACK_BYTES = pf.read()


def pkt(payload: bytes) -> bytes:
    return f"{len(payload) + 4:04x}".encode("ascii") + payload


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_chunked(self, status, headers, body):
        self.send_response(status)
        for k, v in headers.items():
            if k.lower() in ("content-length", "transfer-encoding"):
                continue
            self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        step = 128
        for i in range(0, len(body), step):
            part = body[i : i + step]
            self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _serve_smart_http_v2_python(self, method):
        path_only, _, query = self.path.partition("?")
        if method == "GET" and path_only.endswith("/info/refs") and "service=git-upload-pack" in query:
            body = (
                pkt(b"# service=git-upload-pack\n")
                + b"0000"
                + pkt(b"version 2\n")
                + pkt(b"agent=git/container-v2\n")
                + pkt(b"ls-refs\n")
                + pkt(b"fetch=shallow\n")
                + b"0000"
            )
            self._send_chunked(
                200,
                {"Content-Type": "application/x-git-upload-pack-advertisement"},
                body,
            )
            return
        if method == "POST" and path_only.endswith("/git-upload-pack"):
            length = int(self.headers.get("Content-Length", "0") or "0")
            req_body = self.rfile.read(length) if length > 0 else b""
            fixed_oid = REPO_META["fixed_commit"].encode("ascii")
            if b"command=ls-refs" in req_body:
                body = (
                    pkt(fixed_oid + b" HEAD symref-target:refs/heads/main\n")
                    + pkt(fixed_oid + b" refs/heads/main\n")
                    + b"0000"
                )
            elif b"command=fetch" in req_body:
                parts = [pkt(b"packfile\n"), pkt(b"\x02counting objects\n")]
                for i in range(0, len(PACK_BYTES), 1024):
                    parts.append(pkt(b"\x01" + PACK_BYTES[i : i + 1024]))
                parts.append(b"0000")
                body = b"".join(parts)
            else:
                self._send_chunked(400, {"Content-Type": "text/plain"}, b"unknown command")
                return
            self._send_chunked(
                200,
                {"Content-Type": "application/x-git-upload-pack-result"},
                body,
            )
            return
        self._send_chunked(404, {"Content-Type": "text/plain"}, b"not found")

    def _run_git_cgi(self, method):
        if not HAS_GIT_BACKEND:
            self._serve_smart_http_v2_python(method)
            return
        path_only, _, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length", "0") or "0")
        req_body = self.rfile.read(length) if length > 0 else b""
        env = os.environ.copy()
        env.update(
            {
                "GIT_PROJECT_ROOT": REPO_ROOT,
                "GIT_HTTP_EXPORT_ALL": "1",
                "PATH_INFO": path_only,
                "QUERY_STRING": query,
                "REQUEST_METHOD": method,
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": str(len(req_body)),
                "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            }
        )
        proc = subprocess.run(
            [HTTP_BACKEND],
            input=req_body,
            capture_output=True,
            env=env,
            timeout=30,
        )
        raw = proc.stdout
        head, _, body = raw.partition(b"\r\n\r\n")
        if not body and b"\n\n" in raw:
            head, _, body = raw.partition(b"\n\n")
        status = 200
        resp_headers = {}
        for line in head.decode("latin1").splitlines():
            if not line or ":" not in line:
                continue
            k, _, v = line.partition(":")
            k = k.strip()
            v = v.strip()
            if k.lower() == "status":
                status = int(v.split()[0])
            else:
                resp_headers[k] = v
        # Serve over chunked transfer encoding to exercise safe_http chunked streaming live
        self._send_chunked(status, resp_headers, body)

    def do_GET(self):
        if self.path.startswith("/v1/vulns/"):
            with open(ADVISORY_PATH, "rb") as f:
                data = f.read()
            self._send_chunked(200, {"Content-Type": "application/json"}, data)
            return
        self._run_git_cgi("GET")

    def do_POST(self):
        self._run_git_cgi("POST")


httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
"""


def test_intake_git_smart_http_and_safe_http_end_to_end_against_local_container(
    isolated_database, docker_bin, tmp_path
):
    """End-to-end safe_http (chunked TLS) + pure Python Git Smart HTTP v2 + intake_records idempotency."""
    dsn = isolated_database.dsn
    image = _choose_container_image(docker_bin)

    # 1. Create a real bare git repository with vulnerable & fixed commits + MIT LICENSE
    work_repo = tmp_path / "work"
    bare_root = tmp_path / "srv"
    bare_repo = bare_root / "example" / "demo.git"
    work_repo.mkdir()
    bare_repo.parent.mkdir(parents=True)

    git_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "author@example.com",
        "GIT_COMMITTER_NAME": "Test Committer",
        "GIT_COMMITTER_EMAIL": "committer@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }

    def run_git(cwd: Path, *args: str) -> str:
        res = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=git_env,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return res.stdout.strip()

    run_git(work_repo, "init", "-b", "main")
    (work_repo / "LICENSE").write_text(
        "MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy\n",
        encoding="utf-8",
    )
    (work_repo / "vuln.c").write_text("int parse(const char *s) { return s[0]; }\n", encoding="utf-8")
    run_git(work_repo, "add", ".")
    run_git(work_repo, "commit", "-m", "initial vulnerable version")
    vuln_commit = run_git(work_repo, "rev-parse", "HEAD")

    (work_repo / "vuln.c").write_text(
        "int parse(const char *s) { if (!s) return -1; return s[0]; }\n",
        encoding="utf-8",
    )
    run_git(work_repo, "add", "vuln.c")
    run_git(work_repo, "commit", "-m", "fix null deref")
    fixed_commit = run_git(work_repo, "rev-parse", "HEAD")

    subprocess.run(
        ["git", "clone", "--bare", str(work_repo), str(bare_repo)],
        env=git_env,
        check=True,
        capture_output=True,
        timeout=30,
    )
    # Enable uploadpack.allowAnySHA1InWant & protocol v2 inside the bare repo
    run_git(bare_repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    run_git(bare_repo, "config", "uploadpack.allowReachableSHA1InWant", "true")
    run_git(bare_repo, "config", "http.uploadpack", "true")

    # Also build a real git packfile via `git rev-list --objects --all | git pack-objects --stdout`
    # so any python3-only container serves the exact same real packfile over Smart HTTP v2.
    tls_dir = tmp_path / "tls"
    tls_dir.mkdir()
    obj_list = subprocess.run(
        ["git", "-C", str(bare_repo), "rev-list", "--objects", "--all"],
        env=git_env,
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    pack_bytes = subprocess.run(
        ["git", "-C", str(bare_repo), "pack-objects", "--stdout", "--quiet"],
        input=obj_list,
        env=git_env,
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    (tls_dir / "repo.pack").write_bytes(pack_bytes)
    (tls_dir / "repo_meta.json").write_text(
        json.dumps({"vuln_commit": vuln_commit, "fixed_commit": fixed_commit}),
        encoding="utf-8",
    )

    # 2. Generate TLS certificate and OSV advisory payload mounted read-only in container
    cert_path, key_path = _generate_test_tls_cert(tls_dir)
    port = _pick_free_port()

    repo_url = f"https://{_GIT_TEST_HOST}:{port}/example/demo.git"
    advisory_payload = {
        "id": "OSV-2024-LIVE-1",
        "aliases": ["CVE-2024-77777"],
        "affected": [
            {
                "package": {"ecosystem": "OSS-Fuzz", "name": "demo"},
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": repo_url,
                        "branch": "main",
                        "events": [{"fixed": fixed_commit}],
                    }
                ],
            }
        ],
    }
    advisory_file = tls_dir / "advisory.json"
    advisory_file.write_text(json.dumps(advisory_payload), encoding="utf-8")
    server_script = tls_dir / "server.py"
    server_script.write_text(_CONTAINER_SERVER_SCRIPT, encoding="utf-8")

    container_name = f"datacon-t17c-git-{os.getpid()}-{port}"
    proc = subprocess.Popen(
        [
            docker_bin,
            "run",
            "--rm",
            "--pull",
            "never",
            "--name",
            container_name,
            "-p",
            f"127.0.0.1:{port}:{port}",
            "-v",
            f"{bare_root}:/srv/git:ro",
            "-v",
            f"{tls_dir}:/srv/tls:ro",
            "--entrypoint",
            "python3",
            image,
            "/srv/tls/server.py",
            "/srv/git",
            "/srv/tls/server.crt",
            "/srv/tls/server.key",
            str(port),
            "/srv/tls/advisory.json",
            "/srv/tls/repo.pack",
            "/srv/tls/repo_meta.json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Wait until container TLS server actually completes a TLS handshake
        ready = False
        probe_ctx = ssl.create_default_context(cafile=str(cert_path))
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as raw:
                    with probe_ctx.wrap_socket(raw, server_hostname=_GIT_TEST_HOST):
                        ready = True
                        break
            except OSError:
                time.sleep(0.2)
        assert ready, "local git smart-http TLS container did not become ready"

        # 3. Verify safe_http STILL blocks loopback/private IPs without bypass
        with pytest.raises(safe_http.SafeHttpError) as blocked_ip:
            safe_http.resolve_validated(_GIT_TEST_HOST, resolver=lambda h: ["127.0.0.1"])
        assert blocked_ip.value.reason == "ADDRESS_DENIED"

        # 4. Real ProductionSocketFactory + real TLS trust pinned to test cert,
        # dialing the container's mapped loopback port while exercising unmodified safe_http
        def test_tls_context() -> ssl.SSLContext:
            ctx = ssl.create_default_context(cafile=str(cert_path))
            return ctx

        class ContainerRedirectSocketFactory(net_adapter.ProductionSocketFactory):
            def __call__(self, *, connect_timeout=None, read_timeout=None):
                inner = super().__call__(
                    connect_timeout=connect_timeout, read_timeout=read_timeout
                )

                class _MappedSocket:
                    def connect(self, address):
                        assert address == (_PUBLIC_TEST_IP, port)
                        inner.connect(("127.0.0.1", port))

                    def wrap_tls(self, sni=None, **options):
                        tls = inner.wrap_tls(sni=sni, **options)

                        class _MappedTls:
                            def getpeername(self):
                                return (_PUBLIC_TEST_IP, port)

                            def sendall(self, data):
                                return tls.sendall(data)

                            def recv(self, size):
                                return tls.recv(size)

                            def close(self):
                                return tls.close()

                        return _MappedTls()

                    def close(self):
                        return inner.close()

                return _MappedSocket()

        req = contracts.parse_request(
            json.dumps(
                {
                    "schema_version": 3,
                    "cve_id": "CVE-2024-77777",
                    "target": {
                        "mode": "cve_auto",
                        "kind": "source",
                        "advisory_sources": ["osv"],
                        "goal": "end-to-end live git smart http v2 materialization",
                    },
                    "exploration": {"mode": "targeted_repro", "max_rounds": 1},
                }
            )
        )
        submitted = store.submit(dsn, req)
        family_id = UUID(submitted["job_id"])
        claimed = state.claim_next(
            dsn,
            "worker-live-1",
            lease_seconds=60,
            job_contract_versions=state.FAMILY_JOB_CONTRACT_VERSIONS,
            v2_worker_scope=True,
        )
        assert claimed is not None
        child_id = claimed["job_id"]
        gen = claimed["generation"]

        bundle_path = tmp_path / "artifacts" / "source-repo.bundle"
        outcome = intake.materialize_intake(
            req,
            destination_bundle=bundle_path,
            resolver=lambda host: [_PUBLIC_TEST_IP],
            socket_factory=ContainerRedirectSocketFactory(
                context_factory=test_tls_context
            ),
            git_host_allowlist=(_GIT_TEST_HOST,),
            advisory_host_allowlist=(_OSV_TEST_HOST,),
            provider_urls={
                "osv": f"https://{_OSV_TEST_HOST}:{port}/v1/vulns/CVE-2024-77777"
            },
        )

        # Verify bundle is read-only and valid via GitRepository.from_bundle
        assert bundle_path.is_file()
        assert (bundle_path.stat().st_mode & 0o777) == 0o444
        assert outcome.manifest["ecosystem"] == "c_cpp"
        assert outcome.manifest["artifact_source"]["vulnerable_commit"] == vuln_commit
        assert outcome.manifest["artifact_source"]["fixed_commit"] == fixed_commit
        assert outcome.manifest["license_record"]["spdx_id"] == "MIT"
        assert outcome.manifest["license_record"]["detection_source"] == "repo_license_file"

        unpacked = GitRepository.from_bundle(bundle_path, tmp_path / "verify_bare")
        assert unpacked.resolve_commit("refs/heads/vulnerable", expected=vuln_commit) == vuln_commit
        assert unpacked.resolve_commit("refs/heads/fixed", expected=fixed_commit) == fixed_commit
        assert unpacked.diff(vuln_commit, fixed_commit).digest == outcome.manifest["artifact_source"]["patch_digest"]

        # 5. Persist intake_records idempotently in Postgres and verify re-entry reuse
        rec1 = state.record_intake(
            dsn,
            family_id,
            manifest=outcome.manifest,
            bundle_digest=outcome.manifest["artifact_source"]["bundle_digest"],
            job_id=child_id,
            generation=gen,
            git_host_allowlist=frozenset({_GIT_TEST_HOST}),
        )
        rec2 = state.record_intake(
            dsn,
            family_id,
            manifest=outcome.manifest,
            bundle_digest=outcome.manifest["artifact_source"]["bundle_digest"],
            job_id=child_id,
            generation=gen,
            git_host_allowlist=frozenset({_GIT_TEST_HOST}),
        )
        assert rec1["intake_digest"] == rec2["intake_digest"] == jsonutil.digest_json(outcome.manifest)
        fetched = state.get_intake_record(dsn, family_id)
        assert fetched is not None
        assert fetched["bundle_digest"] == outcome.manifest["artifact_source"]["bundle_digest"]
        assert state.load_job(dsn, family_id)["intake_digest"] == rec1["intake_digest"]
        assert git_smart_http.MAX_REPO_BYTES == 256 * 1024 * 1024
    finally:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            capture_output=True,
            timeout=15,
        )
        proc.wait(timeout=15)
