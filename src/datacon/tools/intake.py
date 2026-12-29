"""Multi-source CVE intake normalization, ecosystem routing and materialization (v0.3 T17c).

Implements interface-contract-delta §2 (``intake-v1``) and security-design-delta §2:
- Fetches NVD / OSV / GHSA advisories exclusively through ``safe_http.guarded_request``,
  skipping individual provider 404/empty responses while failing closed on security
  denials or when zero usable advisories remain.
- Pre-blocks unsupported ecosystems (outside ``{"c_cpp", "python"}``) with
  ``BLOCKED/UNSUPPORTED_ECOSYSTEM`` (carrying ``detected_ecosystem``) and
  pre-blocks ``ecosystem == "python"`` + ``exploration.mode == "guided"`` with
  ``BLOCKED/POLICY_DENIED`` (``sub_reason="GUIDED_UNSUPPORTED_FOR_ECOSYSTEM"``)
  strictly BEFORE any Git fetch, dependency fetch, ``intake_records`` write, or
  ``intake/manifest.json`` emission.
- Provides ``route_ecosystem`` for both intake gating and ``route`` defense-in-depth.
- Disambiguates multi-branch fixes (default branch wins over maintenance branch
  without false ``SOURCE_CONFLICT``), respects ``target.commit_override`` before
  multi-commit checks, flags true repo / same-branch conflicts as
  ``SOURCE_CONFLICT``, and explicitly blocks unsupported source shapes as
  ``INTAKE_FAILED`` with exact ``sub_reason`` tokens.
- Resolves repository license in priority order: ``host_api`` (built-in
  ``safe_http`` GitHub/GitLab API fetcher with injectable override) ->
  ``repo_license_file`` -> SPDX allowlist (blocking missing/disallowed licenses
  with ``POLICY_DENIED`` / ``LICENSE_REJECTED``).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlsplit

from datacon import contracts, fileio, jsonutil
from datacon.tools import git_smart_http, safe_http

INTAKE_RULES_VERSION = "intake-v1"
SUPPORTED_ECOSYSTEMS: frozenset[str] = contracts.ECOSYSTEMS
DEFAULT_ADVISORY_HOST_ALLOWLIST: tuple[str, ...] = (
    "services.nvd.nist.gov",
    "api.osv.dev",
    "api.github.com",
)
ALLOWED_SPDX_LICENSES: frozenset[str] = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "CC0-1.0",
        "EPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "OpenSSL",
        "PSF-2.0",
        "Unlicense",
        "Zlib",
        "bzip2-1.0.6",
        "curl",
        "libtiff",
    }
)

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "c": "c_cpp",
    "c++": "c_cpp",
    "cpp": "c_cpp",
    "c_cpp": "c_cpp",
    "c/c++": "c_cpp",
    "oss-fuzz": "c_cpp",
    "debian": "c_cpp",
    "ubuntu": "c_cpp",
    "alpine": "c_cpp",
    "python": "python",
    "pypi": "python",
    "pip": "python",
    "npm": "javascript",
    "javascript": "javascript",
    "js": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "typescript": "javascript",
    "go": "go",
    "golang": "go",
    "maven": "java",
    "java": "java",
    "gradle": "java",
    "crates.io": "rust",
    "rust": "rust",
    "cargo": "rust",
    "rubygems": "ruby",
    "ruby": "ruby",
    "packagist": "php",
    "php": "php",
    "nuget": "dotnet",
    "dotnet": "dotnet",
    "other": "other",
}

_CWE_RE = re.compile(r"\bCWE-[0-9]+\b")
# Supports GitHub owner/repo AND GitLab multi-segment subgroups (.../-/commit/<oid>)
# as well as uppercase hex OIDs.
_COMMIT_URL_RE = re.compile(
    r"^(https://[^/\s]+(?:/[^/\s]+){2,}?)(?:/(?:-/)?commit/([0-9a-fA-F]{40}))(?:[/?#].*)?$"
)
_OID_RE = re.compile(r"^[0-9a-f]{40}$")
_DEFAULT_BRANCH_NAMES = ("main", "master")
_FATAL_HTTP_REASONS = frozenset(
    {
        "ADDRESS_DENIED",
        "ALLOWLIST_DENIED",
        "HTTPS_REQUIRED",
        "REQUEST_CANCELLED",
        "FETCH_TIMEOUT",
    }
)


class IntakeBlocked(ValueError):
    """A deterministic intake or ecosystem routing refusal."""

    def __init__(
        self,
        reason_code: str,
        sub_reason: str | None,
        message: str,
        *,
        detected_ecosystem: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.sub_reason = sub_reason
        self.message = message
        self.detected_ecosystem = detected_ecosystem


@dataclass(frozen=True)
class NormalizedAdvisory:
    """Normalized multi-source advisory result ready for Git materialization."""

    cve_id: str
    ecosystem: str
    cwe_ids: tuple[str, ...]
    repo_url: str
    fixed_commit: str
    vulnerable_commit: str | None
    default_branch: str | None
    advisory_sources: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class IntakeOutcome:
    """Completed intake materialization output."""

    manifest: dict[str, Any]
    intake_digest: str
    materialized_repo: git_smart_http.MaterializedRepo


def _utc_rfc3339_us() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_ecosystem_name(raw: str) -> str:
    """Map an external ecosystem identifier into canonical lowercase form.

    Strips version suffixes used by OSV (e.g. ``Debian:12``, ``Ubuntu:22.04:LTS``,
    ``Alpine:v3.19``) before alias lookup.
    """
    cleaned = raw.strip().lower()
    if not cleaned:
        return "other"
    if cleaned in _ECOSYSTEM_ALIASES:
        return _ECOSYSTEM_ALIASES[cleaned]
    base = cleaned.split(":", 1)[0].strip()
    return _ECOSYSTEM_ALIASES.get(base, cleaned)


def route_ecosystem(ecosystem: str) -> str:
    """Dispatch supported ecosystems (``c_cpp``/``python``) and fail-closed on all others."""
    if not isinstance(ecosystem, str) or not ecosystem.strip():
        raise IntakeBlocked(
            "UNSUPPORTED_ECOSYSTEM",
            None,
            "ecosystem could not be determined and is unsupported",
            detected_ecosystem="other",
        )
    normalized = normalize_ecosystem_name(ecosystem)
    if normalized not in SUPPORTED_ECOSYSTEMS:
        raise IntakeBlocked(
            "UNSUPPORTED_ECOSYSTEM",
            None,
            f"ecosystem {normalized!r} is not supported in v0.3 (supported: c_cpp, python)",
            detected_ecosystem=normalized,
        )
    return normalized


def _canonical_repo_key(repo_url: str) -> tuple[str, int | None, str]:
    parsed = urlsplit(repo_url.strip())
    host = (parsed.hostname or "").lower()
    path = parsed.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return (host, parsed.port, path.lower())


def _canonical_repo_url(repo_url: str) -> str:
    parsed = urlsplit(repo_url.strip())
    host = (parsed.hostname or "").lower()
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    path = parsed.path.rstrip("/")
    return f"https://{netloc}{path}"


def _url_in_allowlist(url: str, allowlist: Sequence[str]) -> bool:
    try:
        safe_http.validate_https_host(url, allowlist=allowlist)
        return True
    except safe_http.SafeHttpError:
        return False


def _extract_cwes(payload: Mapping[str, Any], out: set[str]) -> None:
    for vuln in payload.get("vulnerabilities", []) if isinstance(payload.get("vulnerabilities"), list) else []:
        if not isinstance(vuln, Mapping):
            continue
        cve = vuln.get("cve")
        if isinstance(cve, Mapping):
            for weakness in cve.get("weaknesses", []) if isinstance(cve.get("weaknesses"), list) else []:
                if not isinstance(weakness, Mapping):
                    continue
                for desc in weakness.get("description", []) if isinstance(weakness.get("description"), list) else []:
                    if isinstance(desc, Mapping) and isinstance(desc.get("value"), str):
                        for match in _CWE_RE.findall(desc["value"]):
                            out.add(match)
    for cwe in payload.get("cwes", []) if isinstance(payload.get("cwes"), list) else []:
        if isinstance(cwe, Mapping):
            val = cwe.get("cwe_id") or cwe.get("id")
            if isinstance(val, str):
                for match in _CWE_RE.findall(val):
                    out.add(match)
        elif isinstance(cwe, str):
            for match in _CWE_RE.findall(cwe):
                out.add(match)
    db_spec = payload.get("database_specific")
    if isinstance(db_spec, Mapping) and isinstance(db_spec.get("cwe_ids"), list):
        for val in db_spec["cwe_ids"]:
            if isinstance(val, str):
                for match in _CWE_RE.findall(val):
                    out.add(match)


@dataclass(frozen=True)
class _FixCandidate:
    provider: str
    repo_key: tuple[str, int | None, str]
    repo_url: str
    branch: str | None
    commit: str


def _parse_single_advisory(
    provider: str,
    payload: Mapping[str, Any],
    *,
    git_host_allowlist: Sequence[str],
    has_commit_override: bool,
    ecosystems: list[str],
    cwes: set[str],
    candidates: list[_FixCandidate],
    default_branches: list[str],
    repo_urls_seen: dict[tuple[str, int | None, str], str],
    shape_blocks: list[IntakeBlocked],
) -> None:
    _extract_cwes(payload, cwes)

    if isinstance(payload.get("ecosystem"), str):
        ecosystems.append(normalize_ecosystem_name(payload["ecosystem"]))
    if isinstance(payload.get("default_branch"), str) and payload["default_branch"].strip():
        default_branches.append(payload["default_branch"].strip())

    if payload.get("backport_chain") or payload.get("backports"):
        shape_blocks.append(
            IntakeBlocked(
                "INTAKE_FAILED",
                "BACKPORT_CHAIN_UNSUPPORTED",
                f"advisory from {provider} requires a backport chain, which is unsupported in v0.3",
            )
        )
    if payload.get("subdir") or payload.get("monorepo_subdir") or payload.get("subpath"):
        shape_blocks.append(
            IntakeBlocked(
                "INTAKE_FAILED",
                "MONOREPO_SUBDIR_UNSUPPORTED",
                f"advisory from {provider} targets a monorepo subdirectory, which is unsupported in v0.3",
            )
        )

    provider_branch_commits: dict[tuple[tuple[str, int | None, str], str], list[str]] = {}

    def _add_candidate(repo_url_raw: str, commit: str, branch: str | None) -> None:
        norm_url = _canonical_repo_url(repo_url_raw)
        if not _url_in_allowlist(norm_url, git_host_allowlist):
            return
        rkey = _canonical_repo_key(norm_url)
        repo_urls_seen.setdefault(rkey, norm_url)
        branch_key = branch.strip() if isinstance(branch, str) and branch.strip() else ""
        b_list = provider_branch_commits.setdefault((rkey, branch_key), [])
        if commit not in b_list:
            b_list.append(commit)
        candidates.append(
            _FixCandidate(
                provider=provider,
                repo_key=rkey,
                repo_url=norm_url,
                branch=branch_key or None,
                commit=commit,
            )
        )

    # 1. OSV affected[]
    affected = payload.get("affected")
    if isinstance(affected, list):
        for item in affected:
            if not isinstance(item, Mapping):
                continue
            pkg = item.get("package")
            if isinstance(pkg, Mapping):
                eco = pkg.get("ecosystem")
                if isinstance(eco, str) and eco.strip():
                    ecosystems.append(normalize_ecosystem_name(eco))
                if pkg.get("subdir") or pkg.get("subpath") or pkg.get("monorepo_subdir") or pkg.get("directory"):
                    shape_blocks.append(
                        IntakeBlocked(
                            "INTAKE_FAILED",
                            "MONOREPO_SUBDIR_UNSUPPORTED",
                            f"OSV package entry specifies a monorepo subdirectory ({pkg.get('subdir') or pkg.get('subpath') or pkg.get('directory')})",
                        )
                    )
            ranges = item.get("ranges")
            if isinstance(ranges, list):
                for rng in ranges:
                    if not isinstance(rng, Mapping):
                        continue
                    if rng.get("backport_chain") or rng.get("backports") or rng.get("backported_from"):
                        shape_blocks.append(
                            IntakeBlocked(
                                "INTAKE_FAILED",
                                "BACKPORT_CHAIN_UNSUPPORTED",
                                "OSV range specifies a backport chain, which is unsupported in v0.3",
                            )
                        )
                    if rng.get("subdir") or rng.get("subpath") or rng.get("monorepo_subdir"):
                        shape_blocks.append(
                            IntakeBlocked(
                                "INTAKE_FAILED",
                                "MONOREPO_SUBDIR_UNSUPPORTED",
                                "OSV range specifies a monorepo subdirectory, which is unsupported in v0.3",
                            )
                        )
                    if str(rng.get("type", "")).upper() != "GIT":
                        continue
                    repo = rng.get("repo")
                    if not isinstance(repo, str) or not repo.strip():
                        continue
                    norm_repo = _canonical_repo_url(repo)
                    if _url_in_allowlist(norm_repo, git_host_allowlist):
                        repo_urls_seen.setdefault(_canonical_repo_key(norm_repo), norm_repo)
                    branch = rng.get("branch") if isinstance(rng.get("branch"), str) else None
                    events = rng.get("events")
                    if isinstance(events, list):
                        range_fixes: list[str] = []
                        for ev in events:
                            if isinstance(ev, Mapping) and isinstance(ev.get("fixed"), str):
                                fixed_val = ev["fixed"].strip().lower()
                                if _OID_RE.fullmatch(fixed_val) and fixed_val not in range_fixes:
                                    range_fixes.append(fixed_val)
                        if len(range_fixes) > 1 and not has_commit_override:
                            shape_blocks.append(
                                IntakeBlocked(
                                    "INTAKE_FAILED",
                                    "MULTI_COMMIT_FIX_UNSUPPORTED",
                                    f"OSV range lists {len(range_fixes)} fix commits on one branch; multi-commit fixes are unsupported in v0.3",
                                )
                            )
                        for oid in range_fixes:
                            _add_candidate(norm_repo, oid, branch)

    # 2. NVD 2.0 vulnerabilities[] & GHSA vulnerabilities[]
    vulns = payload.get("vulnerabilities")
    if isinstance(vulns, list):
        for v in vulns:
            if not isinstance(v, Mapping):
                continue
            pkg = v.get("package")
            if isinstance(pkg, Mapping):
                eco = pkg.get("ecosystem")
                if isinstance(eco, str) and eco.strip():
                    ecosystems.append(normalize_ecosystem_name(eco))
                if pkg.get("subdir") or pkg.get("subpath") or pkg.get("monorepo_subdir"):
                    shape_blocks.append(
                        IntakeBlocked(
                            "INTAKE_FAILED",
                            "MONOREPO_SUBDIR_UNSUPPORTED",
                            "GHSA vulnerability specifies a monorepo subdirectory",
                        )
                    )
            cve = v.get("cve")
            if isinstance(cve, Mapping):
                if isinstance(cve.get("ecosystem"), str):
                    ecosystems.append(normalize_ecosystem_name(cve["ecosystem"]))
                if isinstance(cve.get("default_branch"), str):
                    default_branches.append(cve["default_branch"].strip())
                refs = cve.get("references")
                if isinstance(refs, list):
                    for ref in refs:
                        if not isinstance(ref, Mapping):
                            continue
                        tags = [str(t).lower() for t in ref.get("tags", [])] if isinstance(ref.get("tags"), list) else []
                        if "backport_chain" in tags or "backport-chain" in tags or ref.get("backport_chain"):
                            shape_blocks.append(
                                IntakeBlocked(
                                    "INTAKE_FAILED",
                                    "BACKPORT_CHAIN_UNSUPPORTED",
                                    "NVD reference indicates a backport chain",
                                )
                            )
                        if ref.get("subdir") or ref.get("monorepo_subdir"):
                            shape_blocks.append(
                                IntakeBlocked(
                                    "INTAKE_FAILED",
                                    "MONOREPO_SUBDIR_UNSUPPORTED",
                                    "NVD reference targets a monorepo subdirectory",
                                )
                            )
                        ref_url = ref.get("url")
                        if isinstance(ref_url, str):
                            m = _COMMIT_URL_RE.match(ref_url.strip())
                            if m:
                                ref_branch = ref.get("branch") if isinstance(ref.get("branch"), str) else None
                                _add_candidate(m.group(1), m.group(2).lower(), ref_branch)

    # 3. Top-level references[] (OSV / GHSA)
    top_refs = payload.get("references")
    if isinstance(top_refs, list):
        for ref in top_refs:
            top_ref_url: str | None = None
            top_branch: str | None = None
            if isinstance(ref, str):
                top_ref_url = ref
            elif isinstance(ref, Mapping):
                if ref.get("backport_chain"):
                    shape_blocks.append(
                        IntakeBlocked(
                            "INTAKE_FAILED",
                            "BACKPORT_CHAIN_UNSUPPORTED",
                            f"{provider} reference indicates a backport chain",
                        )
                    )
                if ref.get("subdir") or ref.get("monorepo_subdir"):
                    shape_blocks.append(
                        IntakeBlocked(
                            "INTAKE_FAILED",
                            "MONOREPO_SUBDIR_UNSUPPORTED",
                            f"{provider} reference targets a monorepo subdirectory",
                        )
                    )
                if isinstance(ref.get("url"), str):
                    top_ref_url = ref["url"]
                if isinstance(ref.get("branch"), str):
                    top_branch = ref["branch"]
            if top_ref_url:
                m = _COMMIT_URL_RE.match(top_ref_url.strip())
                if m:
                    _add_candidate(m.group(1), m.group(2).lower(), top_branch)

    if not has_commit_override:
        for (_rkey, _bkey), commits_on_branch in provider_branch_commits.items():
            if len(commits_on_branch) > 1:
                shape_blocks.append(
                    IntakeBlocked(
                        "INTAKE_FAILED",
                        "MULTI_COMMIT_FIX_UNSUPPORTED",
                        f"advisory from {provider} lists {len(commits_on_branch)} distinct fix commits on one branch",
                    )
                )


def _check_python_guided_block(
    ecosystem: str, exploration: Mapping[str, Any] | None
) -> None:
    exploration_mode = (
        exploration.get("mode", "fixed")
        if isinstance(exploration, Mapping)
        else "fixed"
    )
    if ecosystem == "python" and exploration_mode == "guided":
        raise IntakeBlocked(
            "POLICY_DENIED",
            "GUIDED_UNSUPPORTED_FOR_ECOSYSTEM",
            "exploration.mode='guided' is not supported for ecosystem='python' in v0.3",
        )


def normalize_advisories(
    cve_id: str,
    raw_advisories: Sequence[Mapping[str, Any]],
    *,
    target: Mapping[str, Any],
    exploration: Mapping[str, Any] | None = None,
    git_host_allowlist: Sequence[str] | None = None,
) -> NormalizedAdvisory:
    """Normalize NVD/OSV/GHSA advisories under ``intake-v1`` rules."""
    allowed_git_hosts = (
        tuple(sorted(safe_http.configured_git_host_allowlist()))
        if git_host_allowlist is None
        else safe_http.normalize_git_host_allowlist(git_host_allowlist)
    )
    if not raw_advisories:
        raise IntakeBlocked(
            "INTAKE_FAILED",
            "FIX_COMMIT_NOT_FOUND",
            "no advisory sources were available for normalization",
        )

    has_commit_override = isinstance(target.get("commit_override"), Mapping)
    ecosystems: list[str] = []
    cwes: set[str] = set()
    candidates: list[_FixCandidate] = []
    default_branches: list[str] = []
    repo_urls_seen: dict[tuple[str, int | None, str], str] = {}
    advisory_records: list[dict[str, Any]] = []
    shape_blocks: list[IntakeBlocked] = []

    for item in raw_advisories:
        provider = str(item["provider"]).lower()
        payload = item.get("payload")
        if not isinstance(payload, Mapping):
            raise IntakeBlocked(
                "INTAKE_FAILED",
                "FIX_COMMIT_NOT_FOUND",
                f"advisory payload from {provider} must be a JSON object",
            )
        advisory_records.append(
            {
                "provider": provider,
                "url": str(item["url"]),
                "fetched_at": str(item["fetched_at"]),
                "snapshot_digest": str(item["snapshot_digest"]),
                "redirect_chain_digest": str(item["redirect_chain_digest"]),
            }
        )
        _parse_single_advisory(
            provider,
            payload,
            git_host_allowlist=allowed_git_hosts,
            has_commit_override=has_commit_override,
            ecosystems=ecosystems,
            cwes=cwes,
            candidates=candidates,
            default_branches=default_branches,
            repo_urls_seen=repo_urls_seen,
            shape_blocks=shape_blocks,
        )

    # 1. Determine normalized ecosystem and PRE-BLOCK unsupported ecosystems BEFORE Git
    ecosystem_hint = target.get("ecosystem_hint")
    unique_ecosystems = list(dict.fromkeys(ecosystems))
    if not unique_ecosystems:
        if isinstance(ecosystem_hint, str) and ecosystem_hint.strip():
            detected_eco = normalize_ecosystem_name(ecosystem_hint)
        else:
            detected_eco = "other"
    elif len(unique_ecosystems) == 1:
        detected_eco = unique_ecosystems[0]
    else:
        unsupported_found = [e for e in unique_ecosystems if e not in SUPPORTED_ECOSYSTEMS]
        if unsupported_found:
            detected_eco = unsupported_found[0]
        elif (
            isinstance(ecosystem_hint, str)
            and normalize_ecosystem_name(ecosystem_hint) in unique_ecosystems
        ):
            detected_eco = normalize_ecosystem_name(ecosystem_hint)
        else:
            detected_eco = unique_ecosystems[0]

    ecosystem = route_ecosystem(detected_eco)

    # 2. PRE-BLOCK python + guided BEFORE Git fetch
    _check_python_guided_block(ecosystem, exploration)

    # 2b. Unsupported source shapes (multi-commit, backport chain, monorepo subdir)
    if shape_blocks:
        raise shape_blocks[0]

    # 3. Repository resolution & conflict detection
    repo_override = target.get("repo_override")
    if isinstance(repo_override, str) and repo_override.strip():
        try:
            safe_http.validate_https_host(repo_override, allowlist=allowed_git_hosts)
        except safe_http.SafeHttpError as error:
            raise IntakeBlocked(
                "POLICY_DENIED",
                "ALLOWLIST_DENIED",
                f"target.repo_override rejected by Git host allowlist: {error.message}",
            ) from error
        selected_repo_url = _canonical_repo_url(repo_override)
        selected_repo_key = _canonical_repo_key(selected_repo_url)
    else:
        distinct_keys = list(repo_urls_seen.keys())
        if len(distinct_keys) > 1:
            raise IntakeBlocked(
                "SOURCE_CONFLICT",
                "REPO_CONFLICT",
                f"advisory sources point to conflicting repositories: "
                f"{sorted(repo_urls_seen.values())}",
            )
        if not distinct_keys:
            raise IntakeBlocked(
                "INTAKE_FAILED",
                "FIX_COMMIT_NOT_FOUND",
                "advisory sources did not identify an allowlisted Git repository",
            )
        selected_repo_key = distinct_keys[0]
        selected_repo_url = repo_urls_seen[selected_repo_key]

    # 4. Commit resolution & branch disambiguation
    commit_override = target.get("commit_override")
    default_branch = default_branches[0] if default_branches else None
    if isinstance(commit_override, Mapping):
        vuln_override = str(commit_override["vulnerable_commit"]).lower()
        fixed_override = str(commit_override["fixed_commit"]).lower()
        return NormalizedAdvisory(
            cve_id=cve_id,
            ecosystem=ecosystem,
            cwe_ids=tuple(sorted(cwes)),
            repo_url=selected_repo_url,
            fixed_commit=fixed_override,
            vulnerable_commit=vuln_override,
            default_branch=default_branch,
            advisory_sources=tuple(advisory_records),
        )

    repo_candidates = [c for c in candidates if c.repo_key == selected_repo_key]
    if not repo_candidates:
        raise IntakeBlocked(
            "INTAKE_FAILED",
            "FIX_COMMIT_NOT_FOUND",
            f"no fix commit found for {cve_id} in {selected_repo_url}",
        )

    named_branches = [c.branch for c in repo_candidates if c.branch is not None]
    if default_branch is None:
        for preferred in _DEFAULT_BRANCH_NAMES:
            if preferred in named_branches:
                default_branch = preferred
                break

    commits_by_branch: dict[str, set[str]] = {}
    for cand in repo_candidates:
        bname = cand.branch if cand.branch is not None else (default_branch or "<unnamed>")
        commits_by_branch.setdefault(bname, set()).add(cand.commit)

    for bname, commits_set in commits_by_branch.items():
        if len(commits_set) > 1:
            raise IntakeBlocked(
                "SOURCE_CONFLICT",
                "COMMIT_CONFLICT",
                f"advisory sources disagree on fix commit for branch {bname!r}: {sorted(commits_set)}",
            )

    if len(commits_by_branch) == 1:
        only_branch, only_commits = next(iter(commits_by_branch.items()))
        selected_commit = next(iter(only_commits))
        resolved_branch = None if only_branch == "<unnamed>" else only_branch
    else:
        if default_branch is not None and default_branch in commits_by_branch:
            selected_commit = next(iter(commits_by_branch[default_branch]))
            resolved_branch = default_branch
        else:
            all_commits = {c for s in commits_by_branch.values() for c in s}
            if len(all_commits) == 1:
                selected_commit = next(iter(all_commits))
                resolved_branch = default_branch
            else:
                raise IntakeBlocked(
                    "SOURCE_CONFLICT",
                    "COMMIT_CONFLICT",
                    f"multiple branches carry distinct fix commits without an identifiable default branch: {sorted(commits_by_branch)}",
                )

    return NormalizedAdvisory(
        cve_id=cve_id,
        ecosystem=ecosystem,
        cwe_ids=tuple(sorted(cwes)),
        repo_url=selected_repo_url,
        fixed_commit=selected_commit,
        vulnerable_commit=None,
        default_branch=resolved_branch,
        advisory_sources=tuple(advisory_records),
    )


def detect_license_from_text(text: str) -> str | None:
    """Deterministically detect an SPDX license ID from root LICENSE/COPYING text."""
    lower = " ".join(text.lower().split())
    if not lower:
        return None
    if "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted" in lower:
        if "provided that the above copyright notice" in lower:
            return "ISC"
        return "0BSD"
    if "permission is hereby granted, free of charge" in lower and (
        "without restriction" in lower or "mit license" in lower
    ):
        return "MIT"
    if "apache license" in lower and "version 2.0" in lower:
        return "Apache-2.0"
    if "redistribution and use in source and binary forms" in lower:
        if "neither the name of" in lower or "names of its contributors" in lower:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "mozilla public license version 2.0" in lower:
        return "MPL-2.0"
    if "eclipse public license - v 2.0" in lower or "eclipse public license 2.0" in lower:
        return "EPL-2.0"
    if "boost software license - version 1.0" in lower:
        return "BSL-1.0"
    if "python software foundation license version 2" in lower:
        return "PSF-2.0"
    if "cc0 1.0 universal" in lower or "creative commons zero" in lower:
        return "CC0-1.0"
    if "artistic license 2.0" in lower:
        return "Artistic-2.0"
    if "openssl license" in lower and "ssleay" in lower:
        return "OpenSSL"
    if "gnu lesser general public license" in lower:
        if "version 3" in lower:
            return "LGPL-3.0-or-later"
        if "version 2.1" in lower:
            return "LGPL-2.1-or-later"
    if "gnu general public license" in lower:
        if "version 3" in lower:
            return "GPL-3.0-or-later"
        if "version 2" in lower:
            return "GPL-2.0-or-later"
    if "zlib" in lower and "altered source versions must be plainly marked" in lower:
        return "Zlib"
    if "this is free and unencumbered software released into the public domain" in lower:
        return "Unlicense"
    if "libtiff" in lower and "silicon graphics" in lower:
        return "libtiff"
    if "curl" in lower and "daniel stenberg" in lower:
        return "curl"
    if "bzip2" in lower and "julian seward" in lower:
        return "bzip2-1.0.6"
    return None


def fetch_host_api_license(
    repo_url: str,
    *,
    resolver: safe_http.Resolver,
    socket_factory: safe_http.SocketFactory,
    clock: Callable[[], float] = time.monotonic,
    total_timeout: float = 15.0,
    cancel_event: threading.Event | None = None,
) -> tuple[str | None, str | None]:
    """Query GitHub/GitLab API via ``safe_http`` for repository SPDX license.

    Best-effort on HTTP 404/403/429 (returns ``(None, None)`` so
    ``repo_license_file`` fallback runs); propagates cancellation immediately.
    """
    parsed = urlsplit(repo_url.strip())
    host = (parsed.hostname or "").lower()
    raw_path = parsed.path.strip("/")
    if raw_path.endswith(".git"):
        raw_path = raw_path[:-4]
    segments = [seg for seg in raw_path.split("/") if seg]
    if len(segments) < 2:
        return None, None

    if host == "github.com":
        owner = quote(segments[0], safe="")
        repo = quote(segments[1], safe="")
        api_url = f"https://api.github.com/repos/{owner}/{repo}/license"
        try:
            resp = safe_http.guarded_request(
                api_url,
                method="GET",
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "datacon.intake/0.3",
                },
                allowlist=("api.github.com",),
                resolver=resolver,
                socket_factory=socket_factory,
                max_bytes=512 * 1024,
                total_timeout=total_timeout,
                clock=clock,
                cancel_event=cancel_event,
            )
        except safe_http.SafeHttpError as error:
            if error.reason == "REQUEST_CANCELLED":
                raise IntakeBlocked(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "host license API query cancelled",
                ) from error
            return None, None
        try:
            doc = jsonutil.loads_strict(resp.body)
        except ValueError:
            return None, None
        if isinstance(doc, Mapping):
            lic = doc.get("license")
            if isinstance(lic, Mapping):
                spdx = lic.get("spdx_id")
                if isinstance(spdx, str) and spdx.strip():
                    return spdx.strip(), api_url
        return None, None

    if host == "gitlab.com":
        encoded_proj = quote("/".join(segments), safe="")
        api_url = f"https://gitlab.com/api/v4/projects/{encoded_proj}?license=true"
        try:
            resp = safe_http.guarded_request(
                api_url,
                method="GET",
                headers={
                    "Accept": "application/json",
                    "User-Agent": "datacon.intake/0.3",
                },
                allowlist=("gitlab.com",),
                resolver=resolver,
                socket_factory=socket_factory,
                max_bytes=512 * 1024,
                total_timeout=total_timeout,
                clock=clock,
                cancel_event=cancel_event,
            )
        except safe_http.SafeHttpError as error:
            if error.reason == "REQUEST_CANCELLED":
                raise IntakeBlocked(
                    "INTAKE_FAILED",
                    "GIT_FETCH_FAILED",
                    "host license API query cancelled",
                ) from error
            return None, None
        try:
            doc = jsonutil.loads_strict(resp.body)
        except ValueError:
            return None, None
        if isinstance(doc, Mapping):
            lic = doc.get("license")
            if isinstance(lic, Mapping):
                spdx = lic.get("spdx_id") or lic.get("key")
                if isinstance(spdx, str) and spdx.strip():
                    return spdx.strip(), api_url
        return None, None

    return None, None


def resolve_license(
    *,
    host_api_spdx: str | None,
    host_api_url: str | None,
    repo_url: str,
    license_file_name: str | None,
    license_file_bytes: bytes | None,
    allowed_spdx: frozenset[str] = ALLOWED_SPDX_LICENSES,
) -> dict[str, Any]:
    """Resolve repository SPDX license in strict priority order: host_api -> repo_license_file."""
    spdx_id: str | None = None
    detection_source: str | None = None
    source_url: str | None = None

    if isinstance(host_api_spdx, str) and host_api_spdx.strip():
        candidate = host_api_spdx.strip()
        if candidate.upper() not in ("NOASSERTION", "NONE", "UNKNOWN"):
            spdx_id = candidate
            detection_source = "host_api"
            source_url = (
                host_api_url.strip()
                if isinstance(host_api_url, str) and host_api_url.strip().startswith("https://")
                else repo_url
            )

    if spdx_id is None and license_file_bytes is not None:
        text = license_file_bytes.decode("utf-8", "replace")
        detected = detect_license_from_text(text)
        if detected is not None:
            spdx_id = detected
            detection_source = "repo_license_file"
            fname = license_file_name or "LICENSE"
            source_url = f"{repo_url.rstrip('/')}/blob/HEAD/{fname}"

    if spdx_id is None or detection_source is None or source_url is None:
        raise IntakeBlocked(
            "POLICY_DENIED",
            "LICENSE_REJECTED",
            f"unable to determine an open-source SPDX license for {repo_url}",
        )
    if spdx_id not in allowed_spdx:
        raise IntakeBlocked(
            "POLICY_DENIED",
            "LICENSE_REJECTED",
            f"repository license {spdx_id!r} is not in the allowed SPDX list",
        )
    return {
        "spdx_id": spdx_id,
        "permitted_uses": ["reproduction"],
        "source_url": source_url,
        "detection_source": detection_source,
    }


def _default_provider_url(provider: str, cve_id: str) -> str:
    if provider == "nvd":
        return f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    if provider == "osv":
        return f"https://api.osv.dev/v1/vulns/{cve_id}"
    if provider == "ghsa":
        return f"https://api.github.com/advisories?cve_id={cve_id}"
    raise IntakeBlocked(
        "INTAKE_FAILED",
        "FIX_COMMIT_NOT_FOUND",
        f"unsupported advisory provider {provider!r}",
    )


def fetch_advisory_sources(
    cve_id: str,
    providers: Sequence[str],
    *,
    resolver: safe_http.Resolver,
    socket_factory: safe_http.SocketFactory,
    advisory_host_allowlist: Sequence[str] = DEFAULT_ADVISORY_HOST_ALLOWLIST,
    provider_urls: Mapping[str, str] | None = None,
    clock: Callable[[], float] = time.monotonic,
    total_timeout: float = safe_http.DEFAULT_TOTAL_TIMEOUT_SECONDS,
    cancel_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    """Fetch raw advisory JSON payloads over ``safe_http``.

    Skips individual providers that return HTTP 404 or empty result arrays so a
    CVE absent from one feed (e.g. GHSA returning ``[]`` for a C/C++ CVE) still
    normalizes from the other configured feeds. Security denials and timeouts
    fail closed immediately.
    """
    started = clock()
    deadline = started + total_timeout
    fetched: list[dict[str, Any]] = []
    last_error_msg: str | None = None

    for raw_provider in providers:
        provider = str(raw_provider).lower()
        remaining = deadline - clock()
        if remaining <= 0:
            raise IntakeBlocked(
                "INTAKE_FAILED",
                "FIX_COMMIT_NOT_FOUND",
                f"advisory fetch for {cve_id} exceeded timeout budget",
            )
        url = (
            provider_urls[provider]
            if provider_urls is not None and provider in provider_urls
            else _default_provider_url(provider, cve_id)
        )
        try:
            resp = safe_http.guarded_request(
                url,
                method="GET",
                headers={
                    "Accept": "application/json",
                    "User-Agent": "datacon.intake/0.3",
                },
                allowlist=advisory_host_allowlist,
                resolver=resolver,
                socket_factory=socket_factory,
                max_bytes=8 * 1024 * 1024,
                total_timeout=remaining,
                clock=clock,
                cancel_event=cancel_event,
            )
        except safe_http.SafeHttpError as error:
            if error.reason in _FATAL_HTTP_REASONS:
                raise IntakeBlocked(
                    "INTAKE_FAILED",
                    "FIX_COMMIT_NOT_FOUND",
                    f"fetching advisory from {provider} aborted ({error.reason}): {error.message}",
                ) from error
            last_error_msg = f"{provider}: {error.message}"
            continue

        try:
            parsed = jsonutil.loads_strict(resp.body)
        except ValueError as error:
            last_error_msg = f"{provider}: invalid JSON ({error})"
            continue

        if isinstance(parsed, list):
            if not parsed or not isinstance(parsed[0], Mapping):
                last_error_msg = f"{provider}: empty advisory list"
                continue
            payload_obj: Mapping[str, Any] = parsed[0]
        elif isinstance(parsed, Mapping):
            # NVD 2.0 empty response: {"vulnerabilities": []}
            if (
                provider == "nvd"
                and isinstance(parsed.get("vulnerabilities"), list)
                and not parsed["vulnerabilities"]
            ):
                last_error_msg = "nvd: no vulnerabilities matched"
                continue
            payload_obj = parsed
        else:
            last_error_msg = f"{provider}: non-object JSON payload"
            continue

        fetched.append(
            {
                "provider": provider,
                "url": resp.hops[0],
                "fetched_at": _utc_rfc3339_us(),
                "snapshot_digest": jsonutil.digest_bytes(resp.body),
                "redirect_chain_digest": resp.redirect_chain_digest,
                "payload": dict(payload_obj),
            }
        )

    if not fetched:
        raise IntakeBlocked(
            "INTAKE_FAILED",
            "FIX_COMMIT_NOT_FOUND",
            f"no usable advisory returned for {cve_id}"
            + (f" ({last_error_msg})" if last_error_msg else ""),
        )
    return fetched


def materialize_intake(
    request: Mapping[str, Any],
    *,
    destination_bundle: Path,
    bundle_root: Path | None = None,
    resolver: safe_http.Resolver,
    socket_factory: safe_http.SocketFactory,
    git_host_allowlist: Sequence[str] | None = None,
    advisory_host_allowlist: Sequence[str] = DEFAULT_ADVISORY_HOST_ALLOWLIST,
    provider_urls: Mapping[str, str] | None = None,
    host_license_fetcher: Callable[[str], tuple[str | None, str | None]] | None = None,
    clock: Callable[[], float] = time.monotonic,
    total_timeout: float | None = None,
    cancel_event: threading.Event | None = None,
    advisory_checkpoint: Mapping[str, Any] | None = None,
    git_checkpoint: Mapping[str, Any] | None = None,
    on_advisory_complete: Callable[[Mapping[str, Any]], None] | None = None,
    on_git_complete: Callable[[Mapping[str, Any]], None] | None = None,
) -> IntakeOutcome:
    """Execute end-to-end ``intake-v1`` advisory fetch, pre-blocking, Git materialization & manifest build."""
    cve_id = str(request["cve_id"])
    target = request["target"]
    exploration = request.get("exploration")
    allowed_git_hosts = (
        tuple(sorted(safe_http.configured_git_host_allowlist()))
        if git_host_allowlist is None
        else safe_http.normalize_git_host_allowlist(git_host_allowlist)
    )

    started = clock()
    overall_deadline = started + total_timeout if total_timeout is not None else None

    # Pre-check explicit ecosystem_hint == "python" + guided BEFORE any network fetch
    if target.get("ecosystem_hint") == "python":
        _check_python_guided_block("python", exploration)

    if advisory_checkpoint is not None:
        checkpoint_eco = route_ecosystem(str(advisory_checkpoint["ecosystem"]))
        _check_python_guided_block(checkpoint_eco, exploration)
        normalized = NormalizedAdvisory(
            cve_id=str(advisory_checkpoint["cve_id"]),
            ecosystem=checkpoint_eco,
            cwe_ids=tuple(advisory_checkpoint["cwe_ids"]),
            repo_url=str(advisory_checkpoint["repo_url"]),
            fixed_commit=str(advisory_checkpoint["fixed_commit"]),
            vulnerable_commit=advisory_checkpoint.get("vulnerable_commit"),
            default_branch=advisory_checkpoint.get("default_branch"),
            advisory_sources=tuple(advisory_checkpoint["advisory_sources"]),
        )
    else:
        providers = target.get("advisory_sources") or list(
            contracts.DEFAULT_ADVISORY_SOURCES
        )
        adv_budget = safe_http.DEFAULT_TOTAL_TIMEOUT_SECONDS
        if overall_deadline is not None:
            adv_budget = min(adv_budget, max(0.001, overall_deadline - clock()))
        raw_advisories = fetch_advisory_sources(
            cve_id,
            providers,
            resolver=resolver,
            socket_factory=socket_factory,
            advisory_host_allowlist=advisory_host_allowlist,
            provider_urls=provider_urls,
            clock=clock,
            total_timeout=adv_budget,
            cancel_event=cancel_event,
        )
        normalized = normalize_advisories(
            cve_id,
            raw_advisories,
            target=target,
            exploration=exploration,
            git_host_allowlist=allowed_git_hosts,
        )
        if on_advisory_complete is not None:
            on_advisory_complete(
                {
                    "cve_id": normalized.cve_id,
                    "ecosystem": normalized.ecosystem,
                    "cwe_ids": list(normalized.cwe_ids),
                    "repo_url": normalized.repo_url,
                    "fixed_commit": normalized.fixed_commit,
                    "vulnerable_commit": normalized.vulnerable_commit,
                    "default_branch": normalized.default_branch,
                    "advisory_sources": list(normalized.advisory_sources),
                }
            )

    # Step 2: Pure Python Git Smart HTTP v2 materialization (or verified checkpoint reuse)
    materialized: git_smart_http.MaterializedRepo | None = None
    if (
        git_checkpoint is not None
        and isinstance(git_checkpoint.get("bundle_digest"), str)
        and git_checkpoint.get("repo_url") == normalized.repo_url
        and git_checkpoint.get("fixed_commit") == normalized.fixed_commit
        and (
            normalized.vulnerable_commit is None
            or git_checkpoint.get("vulnerable_commit") == normalized.vulnerable_commit
        )
    ):
        existing_bytes: bytes | None = None
        try:
            if bundle_root is not None:
                import os as _os

                rel_bundle = Path(_os.path.abspath(destination_bundle)).relative_to(
                    Path(_os.path.abspath(bundle_root))
                )
                existing_bytes = fileio.read_regular_file_under_root_bounded(
                    bundle_root,
                    rel_bundle.as_posix(),
                    max_bytes=git_smart_http.MAX_REPO_BYTES,
                )
            elif destination_bundle.is_file() and not destination_bundle.is_symlink():
                existing_bytes = fileio.read_regular_file_bounded(
                    destination_bundle, max_bytes=git_smart_http.MAX_REPO_BYTES
                )
        except (fileio.UnsafeFileError, ValueError):
            existing_bytes = None
        if (
            existing_bytes is not None
            and jsonutil.digest_bytes(existing_bytes) == git_checkpoint["bundle_digest"]
        ):
            lic_text = git_checkpoint.get("license_file_text")
            materialized = git_smart_http.MaterializedRepo(
                repo_url=str(git_checkpoint["repo_url"]),
                vulnerable_commit=str(git_checkpoint["vulnerable_commit"]),
                fixed_commit=str(git_checkpoint["fixed_commit"]),
                common_ancestor=str(
                    git_checkpoint.get("common_ancestor")
                    or git_checkpoint["vulnerable_commit"]
                ),
                bundle_path=destination_bundle,
                bundle_digest=str(git_checkpoint["bundle_digest"]),
                bundle_bytes=len(existing_bytes),
                patch_digest=str(git_checkpoint["patch_digest"]),
                default_branch=git_checkpoint.get("default_branch"),
                license_file_name=git_checkpoint.get("license_file_name"),
                license_file_bytes=(
                    lic_text.encode("utf-8") if isinstance(lic_text, str) else None
                ),
                file_count=int(git_checkpoint.get("file_count", 0)),
            )

    if materialized is None:
        git_budget = git_smart_http.MAX_GIT_FETCH_SECONDS
        if overall_deadline is not None:
            git_budget = min(git_budget, max(0.001, overall_deadline - clock()))
        git_client = git_smart_http.GitSmartHttpClient(
            resolver=resolver,
            socket_factory=socket_factory,
            git_host_allowlist=allowed_git_hosts,
            total_timeout=git_budget,
            clock=clock,
            cancel_event=cancel_event,
        )
        try:
            materialized = git_client.materialize_commit_pair(
                normalized.repo_url,
                fixed_commit=normalized.fixed_commit,
                vulnerable_commit=normalized.vulnerable_commit,
                destination_bundle=destination_bundle,
                bundle_root=bundle_root,
            )
        except git_smart_http.GitMaterializeError as error:
            raise IntakeBlocked(
                error.reason_code,
                error.sub_reason,
                error.message,
            ) from error

        if on_git_complete is not None:
            git_ckpt_payload: dict[str, Any] = {
                "repo_url": materialized.repo_url,
                "vulnerable_commit": materialized.vulnerable_commit,
                "fixed_commit": materialized.fixed_commit,
                "common_ancestor": materialized.common_ancestor,
                "bundle_digest": materialized.bundle_digest,
                "patch_digest": materialized.patch_digest,
                "bundle_bytes": materialized.bundle_bytes,
                "file_count": materialized.file_count,
                "default_branch": materialized.default_branch,
                "license_file_name": materialized.license_file_name,
            }
            if materialized.license_file_bytes is not None:
                git_ckpt_payload["license_file_text"] = (
                    materialized.license_file_bytes[:65536].decode("utf-8", "replace")
                )
            on_git_complete(git_ckpt_payload)

    # Step 3: License priority resolution (host_api -> repo_license_file -> SPDX allowlist)
    if host_license_fetcher is not None:
        host_spdx, host_lic_url = host_license_fetcher(materialized.repo_url)
    else:
        lic_budget = 15.0
        if overall_deadline is not None:
            lic_budget = min(lic_budget, max(0.001, overall_deadline - clock()))
        host_spdx, host_lic_url = fetch_host_api_license(
            materialized.repo_url,
            resolver=resolver,
            socket_factory=socket_factory,
            clock=clock,
            total_timeout=lic_budget,
            cancel_event=cancel_event,
        )
    license_record = resolve_license(
        host_api_spdx=host_spdx,
        host_api_url=host_lic_url,
        repo_url=materialized.repo_url,
        license_file_name=materialized.license_file_name,
        license_file_bytes=materialized.license_file_bytes,
    )

    manifest = {
        "schema_version": contracts.SCHEMA_VERSION_V3,
        "cve_id": normalized.cve_id,
        "ecosystem": normalized.ecosystem,
        "cwe_ids": list(normalized.cwe_ids),
        "artifact_source": {
            "kind": "git_commit_pair",
            "repo_url": materialized.repo_url,
            "bundle_digest": materialized.bundle_digest,
            "vulnerable_commit": materialized.vulnerable_commit,
            "fixed_commit": materialized.fixed_commit,
            "patch_digest": materialized.patch_digest,
        },
        "advisory_sources": list(normalized.advisory_sources),
        "license_record": license_record,
        "materialized_at": _utc_rfc3339_us(),
        "intake_rules_version": INTAKE_RULES_VERSION,
    }
    validated = contracts.validate_intake_manifest(
        manifest, git_host_allowlist=frozenset(allowed_git_hosts)
    )
    intake_digest = jsonutil.digest_json(validated)
    return IntakeOutcome(
        manifest=validated,
        intake_digest=intake_digest,
        materialized_repo=materialized,
    )
