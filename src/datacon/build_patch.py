"""Pure-contract BuildPatch allowlist validator and deterministic replay (T17b, §6).

Shared by offline Evidence v3 verification (``evidence.py``) and the T21
execution-time build-diagnose loop. This module is strictly stateless: it has
no database, container or network dependencies.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from typing import Any

from datacon import contracts, jsonutil

PYTHON_ALLOWED_ENV_KEYS = frozenset(
    {"TZ", "LC_ALL", "LANG", "NO_COLOR", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"}
)
C_CPP_ALLOWED_ENV_KEYS = frozenset({"CFLAGS", "CXXFLAGS", "CPPFLAGS"})

_CMAKE_OPTION_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_AUTOTOOLS_OPTION_NAME = re.compile(
    r"^--(?:enable|disable|with|without)-[a-z0-9][a-z0-9_-]{0,62}$"
)
_FORBIDDEN_CMAKE_PREFIXES = ("CMAKE_", "FETCHCONTENT_")
_FORBIDDEN_OPTION_SUBSTRINGS = (
    "SANITIZ",
    "ASAN",
    "UBSAN",
    "FUZZ",
    "DEBUG",
    "ASSERT",
)
_OPTION_VALUE_FIXED = frozenset({"ON", "OFF", "TRUE", "FALSE", "yes", "no"})
_OPTION_VALUE_INT = re.compile(r"^[0-9]{1,32}$")
_OPTION_VALUE_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_TARGET_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_ENV_DEFINE_FLAG = re.compile(r"^-D([A-Za-z][A-Za-z0-9_]{0,63})(?:=([0-9]+))?$")
_ENV_UNDEF_FLAG = re.compile(r"^-U([A-Za-z][A-Za-z0-9_]{0,63})$")
_ENV_WARNING_FLAG = re.compile(r"^-Wno-(?:error=)?([a-z0-9-]{1,48})$")
_DECLARED_DEFINE = re.compile(r"^-D([A-Za-z_][A-Za-z0-9_]*)(?:=.*)?$")
_FORBIDDEN_DEFINE_MACROS = frozenset({"NDEBUG", "_FORTIFY_SOURCE"})
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SOURCE_EDIT_OPS = frozenset(
    {"edit_source", "patch_source", "modify_source", "run_shell", "shell", "exec"}
)
_MAKE_FLAGS_WITH_ARG = frozenset(
    {
        "-C",
        "-E",
        "-f",
        "-I",
        "-j",
        "-l",
        "-o",
        "-W",
        "--assume-new",
        "--assume-old",
        "--directory",
        "--eval",
        "--file",
        "--include-dir",
        "--jobs",
        "--load-average",
        "--makefile",
        "--new-file",
        "--old-file",
        "--what-if",
    }
)
_MAX_EXCERPT_BYTES = 4096
_MAX_ENV_VALUE_LEN = 256

_DIAGNOSE_PATCHES_DOC_FIELDS = frozenset(
    {
        "schema_version",
        "plan_digest",
        "source_plan_digest",
        "initial_build_spec_digest",
        "effective_build_spec_digest",
        "probed_options",
        "probed_options_digest",
        "patches",
    }
)
_BUILD_PATCH_FIELDS = frozenset(
    {
        "schema_version",
        "diagnose_round",
        "ecosystem",
        "base_build_spec_digest",
        "effective_build_spec_digest",
        "operations",
        "rationale",
        "failed_build_log_digest",
        "failed_build_log_excerpt",
        "evidence_refs",
        "source",
        "model_audit_digest",
    }
)


class BuildPatchError(ValueError):
    """A BuildPatch operation or document violated the closed §6 allowlist."""

    reason_code = "BUILD_PATCH_REJECTED"

    def __init__(self, message: str, *, sub_reason: str) -> None:
        super().__init__(message)
        self.message = message
        self.sub_reason = sub_reason


def _require_closed_dict(
    value: Any, required: frozenset[str], *, label: str, sub_reason: str
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise BuildPatchError(f"{label} must be a JSON object", sub_reason=sub_reason)
    actual = set(value)
    missing = sorted(required - actual)
    unknown = sorted(actual - required)
    if missing or unknown:
        parts = []
        if missing:
            parts.append(f"missing {', '.join(missing)}")
        if unknown:
            parts.append(f"unknown {', '.join(unknown)}")
        raise BuildPatchError(
            f"{label} has invalid fields: {'; '.join(parts)}",
            sub_reason=sub_reason,
        )
    return dict(value)


def _validate_declared_compile_flags(flags: Any) -> tuple[str, ...]:
    if not isinstance(flags, (list, tuple)) or not all(
        isinstance(item, str) for item in flags
    ):
        raise BuildPatchError(
            "declared_compile_flags must be a list of strings",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    return tuple(flags)


def _declared_define_macros(flags: Any) -> frozenset[str]:
    checked = _validate_declared_compile_flags(flags)
    macros: set[str] = set()
    idx = 0
    while idx < len(checked):
        token = checked[idx]
        if token == "-D" and idx + 1 < len(checked):
            match = _DECLARED_DEFINE.fullmatch("-D" + checked[idx + 1])
            if match is not None:
                macros.add(match.group(1))
            idx += 2
            continue
        match = _DECLARED_DEFINE.fullmatch(token)
        if match is not None:
            macros.add(match.group(1))
        idx += 1
    return frozenset(macros)


def _validate_option_value(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise BuildPatchError(
            f"{label} must be a non-empty string",
            sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
        )
    if (
        _CONTROL_CHARS.search(value)
        or any(ch.isspace() for ch in value)
        or "'" in value
        or '"' in value
        or ".." in value
    ):
        raise BuildPatchError(
            f"{label} contains forbidden characters: {value!r}",
            sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
        )
    if (
        value in _OPTION_VALUE_FIXED
        or _OPTION_VALUE_INT.fullmatch(value) is not None
        or _OPTION_VALUE_SAFE.fullmatch(value) is not None
    ):
        return value
    raise BuildPatchError(
        f"{label} value {value!r} is outside the allowed value grammar",
        sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
    )


def _autotools_polarity_pair(option: str) -> tuple[str, str]:
    if option.startswith("--enable-"):
        stem = option[len("--enable-") :]
        return (f"--enable-{stem}", f"--disable-{stem}")
    if option.startswith("--disable-"):
        stem = option[len("--disable-") :]
        return (f"--enable-{stem}", f"--disable-{stem}")
    if option.startswith("--with-"):
        stem = option[len("--with-") :]
        return (f"--with-{stem}", f"--without-{stem}")
    if option.startswith("--without-"):
        stem = option[len("--without-") :]
        return (f"--with-{stem}", f"--without-{stem}")
    return (option, option)


def validate_build_patch_op(
    op: Any,
    *,
    ecosystem: str,
    build_kind: str,
    probed_options: Sequence[str] | frozenset[str] | set[str] | None = None,
    declared_compile_flags: Sequence[str] = (),
    require_probed_options: bool = True,
) -> dict[str, Any]:
    """Validate one BuildPatch operation against the closed §6 allowlist."""
    if not isinstance(op, Mapping):
        raise BuildPatchError(
            "BuildPatch operation must be a JSON object",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    op_name = op.get("op")
    if not isinstance(op_name, str) or not op_name:
        raise BuildPatchError(
            "BuildPatch operation requires a string 'op'",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    if op_name in _SOURCE_EDIT_OPS:
        raise BuildPatchError(
            f"BuildPatch operation {op_name!r} is forbidden (source/shell edit)",
            sub_reason="BUILD_PATCH_SOURCE_EDIT",
        )

    if ecosystem == "python":
        if op_name != "set_env_flag":
            raise BuildPatchError(
                f"python BuildPatch forbids operation {op_name!r}",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        doc = _require_closed_dict(
            op,
            frozenset({"op", "name", "value"}),
            label="set_env_flag",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
        name = doc["name"]
        if not isinstance(name, str) or name not in PYTHON_ALLOWED_ENV_KEYS:
            raise BuildPatchError(
                f"python set_env_flag forbids environment variable {name!r}",
                sub_reason="BUILD_PATCH_FORBIDDEN_ENV",
            )
        value = doc["value"]
        if (
            not isinstance(value, str)
            or len(value) > _MAX_ENV_VALUE_LEN
            or _CONTROL_CHARS.search(value)
        ):
            raise BuildPatchError(
                f"python set_env_flag value for {name!r} is invalid",
                sub_reason="BUILD_PATCH_FORBIDDEN_ENV",
            )
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise BuildPatchError(
                f"python set_env_flag value for {name!r} is not valid UTF-8",
                sub_reason="BUILD_PATCH_FORBIDDEN_ENV",
            ) from error
        return {"op": "set_env_flag", "name": name, "value": value}

    if ecosystem != "c_cpp":
        raise BuildPatchError(
            f"unsupported ecosystem for BuildPatch: {ecosystem!r}",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )

    if op_name in ("add_configure_arg", "remove_configure_arg"):
        if build_kind not in ("cmake", "autotools"):
            raise BuildPatchError(
                f"{op_name} is forbidden for build_kind={build_kind!r}",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        doc = _require_closed_dict(
            op,
            frozenset({"op", "option", "value"}),
            label=op_name,
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
        option = doc["option"]
        value = doc["value"]
        if not isinstance(option, str) or not option:
            raise BuildPatchError(
                f"{op_name}.option must be a non-empty string",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        upper_opt = option.upper()
        if build_kind == "cmake":
            if _CMAKE_OPTION_NAME.fullmatch(option) is None:
                raise BuildPatchError(
                    f"cmake option name {option!r} is invalid",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            if any(upper_opt.startswith(prefix) for prefix in _FORBIDDEN_CMAKE_PREFIXES):
                raise BuildPatchError(
                    f"cmake option {option!r} is permanently forbidden",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            if any(sub in upper_opt for sub in _FORBIDDEN_OPTION_SUBSTRINGS):
                raise BuildPatchError(
                    f"cmake option {option!r} touches a forbidden instrumentation/debug family",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            if op_name == "add_configure_arg":
                if value is None:
                    raise BuildPatchError(
                        "cmake add_configure_arg requires a non-null value",
                        sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
                    )
                value = _validate_option_value(value, label="add_configure_arg.value")
            else:
                if value is not None:
                    raise BuildPatchError(
                        "cmake remove_configure_arg requires value=null",
                        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                    )
        else:
            if _AUTOTOOLS_OPTION_NAME.fullmatch(option) is None:
                raise BuildPatchError(
                    f"autotools option name {option!r} is invalid",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            if any(sub in upper_opt for sub in _FORBIDDEN_OPTION_SUBSTRINGS):
                raise BuildPatchError(
                    f"autotools option {option!r} touches a forbidden instrumentation/debug family",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            if op_name == "remove_configure_arg":
                if value is not None:
                    raise BuildPatchError(
                        "autotools remove_configure_arg requires value=null",
                        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                    )
            elif value is not None:
                value = _validate_option_value(value, label="add_configure_arg.value")

        if probed_options is not None:
            if option not in probed_options:
                raise BuildPatchError(
                    f"configure option {option!r} is not in the two-version probed_options intersection",
                    sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
                )
        elif require_probed_options:
            raise BuildPatchError(
                f"configure option {option!r} requires a non-null probed_options intersection",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            )
        return {"op": op_name, "option": option, "value": value}

    if op_name == "add_env_flag":
        doc = _require_closed_dict(
            op,
            frozenset({"op", "name", "value"}),
            label="add_env_flag",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
        name = doc["name"]
        if not isinstance(name, str) or name not in C_CPP_ALLOWED_ENV_KEYS:
            raise BuildPatchError(
                f"add_env_flag forbids environment variable {name!r}",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        value = doc["value"]
        if (
            not isinstance(value, str)
            or not value
            or len(value) > _MAX_ENV_VALUE_LEN
            or _CONTROL_CHARS.search(value)
            or any(ch.isspace() for ch in value)
            or "'" in value
            or '"' in value
        ):
            raise BuildPatchError(
                f"add_env_flag value {value!r} must be a single safe flag token",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        declared_macros = _declared_define_macros(declared_compile_flags)
        m_def = _ENV_DEFINE_FLAG.fullmatch(value)
        if m_def is not None:
            ident = m_def.group(1)
            if ident in _FORBIDDEN_DEFINE_MACROS:
                raise BuildPatchError(
                    f"add_env_flag forbids macro {ident!r}",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            return {"op": "add_env_flag", "name": name, "value": value}
        m_undef = _ENV_UNDEF_FLAG.fullmatch(value)
        if m_undef is not None:
            ident = m_undef.group(1)
            if ident in declared_macros:
                raise BuildPatchError(
                    f"add_env_flag forbids undefining declared macro {ident!r}",
                    sub_reason="BUILD_PATCH_SANITIZER_DROP",
                )
            return {"op": "add_env_flag", "name": name, "value": value}
        m_warn = _ENV_WARNING_FLAG.fullmatch(value)
        if m_warn is not None:
            warn_name = m_warn.group(1)
            if warn_name == "error":
                raise BuildPatchError(
                    f"add_env_flag forbids warning flag {value!r}",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            return {"op": "add_env_flag", "name": name, "value": value}

        lowered = value.lower()
        if (
            "sanitize" in lowered
            or "asan" in lowered
            or "ubsan" in lowered
            or lowered in ("-g", "-g0", "-fno-omit-frame-pointer", "-fomit-frame-pointer")
        ):
            raise BuildPatchError(
                f"add_env_flag forbids sanitizer/instrumentation flag {value!r}",
                sub_reason="BUILD_PATCH_SANITIZER_DROP",
            )
        raise BuildPatchError(
            f"add_env_flag value {value!r} is outside the closed three-class flag allowlist",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )

    if op_name == "select_build_target":
        doc = _require_closed_dict(
            op,
            frozenset({"op", "target"}),
            label="select_build_target",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
        target = doc["target"]
        if (
            not isinstance(target, str)
            or ".." in target
            or _TARGET_NAME.fullmatch(target) is None
        ):
            raise BuildPatchError(
                f"select_build_target target {target!r} is invalid",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        return {"op": "select_build_target", "target": target}

    raise BuildPatchError(
        f"c_cpp BuildPatch forbids operation {op_name!r}",
        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
    )


def apply_build_patch(
    build_spec: Mapping[str, Any],
    op: Mapping[str, Any],
    *,
    ecosystem: str | None = None,
    probed_options: Sequence[str] | frozenset[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Pure deterministic replay of one BuildPatch operation onto ``build_spec`` (§6).

    Never mutates ``build_spec`` in place and never rewrites
    ``declared_compile_flags``.
    """
    if not isinstance(build_spec, Mapping):
        raise BuildPatchError(
            "build_spec must be a JSON object",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    build_kind = build_spec.get("kind")
    if not isinstance(build_kind, str):
        raise BuildPatchError(
            "build_spec.kind must be a string",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    resolved_ecosystem = (
        ecosystem
        if ecosystem is not None
        else ("python" if build_kind == "python_wheelhouse" else "c_cpp")
    )
    raw_declared_flags = build_spec.get("declared_compile_flags", ())
    declared_flags = _validate_declared_compile_flags(raw_declared_flags)
    validated = validate_build_patch_op(
        op,
        ecosystem=resolved_ecosystem,
        build_kind=build_kind,
        probed_options=probed_options,
        declared_compile_flags=declared_flags,
        require_probed_options=True,
    )

    effective: dict[str, Any] = copy.deepcopy(dict(build_spec))
    op_name = validated["op"]

    if op_name == "add_configure_arg":
        configure = effective.get("configure")
        if not isinstance(configure, list):
            raise BuildPatchError(
                "build_spec.configure must be a list",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        option = validated["option"]
        value = validated["value"]
        if build_kind == "cmake":
            token = f"-D{option}={value}"
            prefixes = (f"-D{option}=", f"-D{option}:")
            matches = [
                idx
                for idx, arg in enumerate(configure)
                if isinstance(arg, str) and arg.startswith(prefixes)
            ]
        else:
            token = option if value is None else f"{option}={value}"
            pos, neg = _autotools_polarity_pair(option)
            matches = [
                idx
                for idx, arg in enumerate(configure)
                if isinstance(arg, str)
                and (
                    arg in (pos, neg)
                    or arg.startswith(pos + "=")
                    or arg.startswith(neg + "=")
                )
            ]
        if matches:
            first = matches[0]
            drop = set(matches[1:])
            new_configure = []
            for idx, arg in enumerate(configure):
                if idx == first:
                    new_configure.append(token)
                elif idx not in drop:
                    new_configure.append(arg)
            effective["configure"] = new_configure
        else:
            configure.append(token)
        return effective

    if op_name == "remove_configure_arg":
        configure = effective.get("configure")
        if not isinstance(configure, list):
            raise BuildPatchError(
                "build_spec.configure must be a list",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        option = validated["option"]
        if build_kind == "cmake":
            prefixes = (f"-D{option}=", f"-D{option}:")
            new_configure = [
                arg
                for arg in configure
                if not (isinstance(arg, str) and arg.startswith(prefixes))
            ]
        else:
            new_configure = [
                arg
                for arg in configure
                if not (
                    isinstance(arg, str)
                    and (arg == option or arg.startswith(option + "="))
                )
            ]
        if len(new_configure) == len(configure):
            raise BuildPatchError(
                f"remove_configure_arg did not match any existing argument for {option!r}",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            )
        effective["configure"] = new_configure
        return effective

    if op_name == "add_env_flag":
        env = effective.get("env")
        if env is None:
            env = {}
            effective["env"] = env
        if not isinstance(env, dict):
            raise BuildPatchError(
                "build_spec.env must be a JSON object",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        name = validated["name"]
        flag = validated["value"]
        existing = env.get(name)
        if existing is None or existing == "":
            env[name] = flag
        elif isinstance(existing, str):
            env[name] = f"{existing} {flag}"
        else:
            raise BuildPatchError(
                f"build_spec.env[{name!r}] must be a string",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        return effective

    if op_name == "select_build_target":
        build_args = effective.get("build")
        if not isinstance(build_args, list) or not build_args:
            raise BuildPatchError(
                "build_spec.build must be a non-empty list",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        target = validated["target"]
        if build_kind == "cmake":
            replaced = False
            new_build: list[Any] = []
            idx = 0
            while idx < len(build_args):
                arg = build_args[idx]
                if not replaced and arg == "--target" and idx + 1 < len(build_args):
                    new_build.extend(["--target", target])
                    idx += 2
                    replaced = True
                    continue
                if (
                    not replaced
                    and isinstance(arg, str)
                    and arg.startswith("--target=")
                ):
                    new_build.extend(["--target", target])
                    idx += 1
                    replaced = True
                    continue
                new_build.append(arg)
                idx += 1
            if not replaced:
                new_build.extend(["--target", target])
            effective["build"] = new_build
            return effective

        # make / autotools: replace first positional target after flags and VAR=VAL
        replaced = False
        idx = 1
        while idx < len(build_args):
            arg = build_args[idx]
            if not isinstance(arg, str):
                idx += 1
                continue
            if arg in _MAKE_FLAGS_WITH_ARG:
                idx += 2
                continue
            if arg.startswith("-"):
                idx += 1
                continue
            if "=" in arg:
                idx += 1
                continue
            build_args[idx] = target
            replaced = True
            break
        if not replaced:
            build_args.append(target)
        return effective

    if op_name == "set_env_flag":
        env = effective.get("env")
        if env is None:
            env = {}
            effective["env"] = env
        if not isinstance(env, dict):
            raise BuildPatchError(
                "build_spec.env must be a JSON object",
                sub_reason="BUILD_PATCH_FORBIDDEN_ENV",
            )
        env[validated["name"]] = validated["value"]
        return effective

    raise BuildPatchError(
        f"unsupported BuildPatch operation: {op_name!r}",
        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
    )


def validate_diagnose_patches_document(
    document: Any,
    *,
    initial_build_spec: Mapping[str, Any],
    ecosystem: str,
    expected_plan_digest: str | None = None,
    expected_source_plan_digest: str | None = None,
    is_reuse: bool = False,
    model_audit_record_digests: frozenset[str] | set[str] | None = None,
    max_rounds: int | None = None,
    extra_declared_compile_flags: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate and deterministically replay ``build/diagnose_patches.json`` (§6)."""
    doc = _require_closed_dict(
        document,
        _DIAGNOSE_PATCHES_DOC_FIELDS,
        label="diagnose_patches",
        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
    )
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 3:
        raise BuildPatchError(
            "diagnose_patches.schema_version must be integer 3",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    try:
        plan_digest = jsonutil.require_digest(
            doc["plan_digest"], "diagnose_patches.plan_digest"
        )
        source_plan_digest = jsonutil.require_digest(
            doc["source_plan_digest"], "diagnose_patches.source_plan_digest"
        )
        initial_digest = jsonutil.require_digest(
            doc["initial_build_spec_digest"],
            "diagnose_patches.initial_build_spec_digest",
        )
        final_digest = jsonutil.require_digest(
            doc["effective_build_spec_digest"],
            "diagnose_patches.effective_build_spec_digest",
        )
    except ValueError as error:
        raise BuildPatchError(str(error), sub_reason="BUILD_PATCH_FORBIDDEN_OP") from error

    if plan_digest != source_plan_digest:
        raise BuildPatchError(
            "diagnose_patches.plan_digest must equal diagnose_patches.source_plan_digest",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    if is_reuse and expected_plan_digest is not None:
        if plan_digest == expected_plan_digest:
            raise BuildPatchError(
                "reuse diagnose_patches.plan_digest must not self-reference manifest plan_digest",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
    if not is_reuse and expected_plan_digest is not None:
        if plan_digest != expected_plan_digest:
            raise BuildPatchError(
                "diagnose_patches.plan_digest does not match manifest plan_digest",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
    if expected_source_plan_digest is not None:
        if source_plan_digest != expected_source_plan_digest:
            raise BuildPatchError(
                "diagnose_patches.source_plan_digest does not match reuse source_plan_digest",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )

    if not isinstance(initial_build_spec, Mapping):
        raise BuildPatchError(
            "initial_build_spec must be a JSON object",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    try:
        computed_initial_digest = jsonutil.digest_json(dict(initial_build_spec))
    except (TypeError, ValueError) as error:
        raise BuildPatchError(
            f"initial_build_spec cannot be canonically encoded as UTF-8 JSON: {error}",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        ) from error
    if initial_digest != computed_initial_digest:
        raise BuildPatchError(
            "diagnose_patches.initial_build_spec_digest does not match plan.build_spec",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )

    build_kind = initial_build_spec.get("kind")
    if not isinstance(build_kind, str):
        raise BuildPatchError(
            "initial_build_spec.kind must be a string",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    probed_options = doc["probed_options"]
    probed_options_digest = doc["probed_options_digest"]
    if ecosystem == "c_cpp" and build_kind in ("cmake", "autotools"):
        if not isinstance(probed_options, list) or not all(
            isinstance(item, str) and bool(item) for item in probed_options
        ):
            raise BuildPatchError(
                "diagnose_patches.probed_options must be a list of strings for cmake/autotools",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            )
        for item in probed_options:
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as error:
                raise BuildPatchError(
                    "diagnose_patches.probed_options contains invalid UTF-8",
                    sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
                ) from error
        if probed_options != sorted(set(probed_options)):
            raise BuildPatchError(
                "diagnose_patches.probed_options must be sorted and unique",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            )
        try:
            expected_probed_digest = jsonutil.digest_json(probed_options)
        except (TypeError, ValueError) as error:
            raise BuildPatchError(
                f"diagnose_patches.probed_options cannot be canonically encoded as UTF-8 JSON: {error}",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            ) from error
        if probed_options_digest != expected_probed_digest:
            raise BuildPatchError(
                "diagnose_patches.probed_options_digest does not match probed_options",
                sub_reason="BUILD_PATCH_OPTION_NOT_PROBED",
            )
    else:
        if probed_options is not None or probed_options_digest is not None:
            raise BuildPatchError(
                "probed_options and probed_options_digest must be null for make/python",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )

    patches = doc["patches"]
    if not isinstance(patches, list) or not patches:
        raise BuildPatchError(
            "diagnose_patches.patches must be a non-empty list",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
    hard_cap = contracts.V3_LIMITS_MAX["max_build_diagnose_rounds"]
    effective_cap = hard_cap if (is_reuse or max_rounds is None) else min(hard_cap, max_rounds)
    if len(patches) > effective_cap:
        raise BuildPatchError(
            f"diagnose_patches.patches length {len(patches)} exceeds max_build_diagnose_rounds ({effective_cap})",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )

    current_spec: dict[str, Any] = copy.deepcopy(dict(initial_build_spec))
    current_digest = computed_initial_digest
    rule_count = 0
    model_count = 0
    probed_set = frozenset(probed_options) if probed_options is not None else None

    for idx, raw_patch in enumerate(patches, start=1):
        patch = _require_closed_dict(
            raw_patch,
            _BUILD_PATCH_FIELDS,
            label=f"diagnose_patches.patches[{idx - 1}]",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )
        if type(patch["schema_version"]) is not int or patch["schema_version"] != 3:
            raise BuildPatchError(
                f"patch[{idx - 1}].schema_version must be integer 3",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        if type(patch["diagnose_round"]) is not int or patch["diagnose_round"] != idx:
            raise BuildPatchError(
                f"patch[{idx - 1}].diagnose_round must equal {idx}",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        if patch["ecosystem"] != ecosystem:
            raise BuildPatchError(
                f"patch[{idx - 1}].ecosystem does not match bundle ecosystem",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        if patch["base_build_spec_digest"] != current_digest:
            raise BuildPatchError(
                f"patch[{idx - 1}].base_build_spec_digest does not chain from previous build spec",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        ops = patch["operations"]
        if not isinstance(ops, list) or not ops:
            raise BuildPatchError(
                f"patch[{idx - 1}].operations must be a non-empty list",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        combined_declared_flags = _validate_declared_compile_flags(
            current_spec.get("declared_compile_flags", ())
        ) + _validate_declared_compile_flags(extra_declared_compile_flags)
        for op in ops:
            validate_build_patch_op(
                op,
                ecosystem=ecosystem,
                build_kind=build_kind,
                probed_options=probed_set,
                declared_compile_flags=combined_declared_flags,
                require_probed_options=True,
            )
            current_spec = apply_build_patch(
                current_spec,
                op,
                ecosystem=ecosystem,
                probed_options=probed_set,
            )
        try:
            current_digest = jsonutil.digest_json(current_spec)
        except (TypeError, ValueError) as error:
            raise BuildPatchError(
                f"effective_build_spec cannot be canonically encoded as UTF-8 JSON: {error}",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            ) from error
        if patch["effective_build_spec_digest"] != current_digest:
            raise BuildPatchError(
                f"patch[{idx - 1}].effective_build_spec_digest does not match replayed build_spec",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        rationale = patch["rationale"]
        if not isinstance(rationale, str) or not rationale.strip():
            raise BuildPatchError(
                f"patch[{idx - 1}].rationale must be non-empty text",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        try:
            rationale.encode("utf-8")
        except UnicodeEncodeError as error:
            raise BuildPatchError(
                f"patch[{idx - 1}].rationale is not valid UTF-8",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            ) from error
        try:
            jsonutil.require_digest(
                patch["failed_build_log_digest"],
                f"patch[{idx - 1}].failed_build_log_digest",
            )
        except ValueError as error:
            raise BuildPatchError(str(error), sub_reason="BUILD_PATCH_FORBIDDEN_OP") from error
        excerpt = patch["failed_build_log_excerpt"]
        if not isinstance(excerpt, str):
            raise BuildPatchError(
                f"patch[{idx - 1}].failed_build_log_excerpt must be UTF-8 text <= 4 KiB",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        try:
            excerpt_bytes = excerpt.encode("utf-8")
        except UnicodeEncodeError as error:
            raise BuildPatchError(
                f"patch[{idx - 1}].failed_build_log_excerpt contains invalid UTF-8",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            ) from error
        if len(excerpt_bytes) > _MAX_EXCERPT_BYTES:
            raise BuildPatchError(
                f"patch[{idx - 1}].failed_build_log_excerpt must be UTF-8 text <= 4 KiB",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        refs = patch["evidence_refs"]
        if not isinstance(refs, list):
            raise BuildPatchError(
                f"patch[{idx - 1}].evidence_refs must be a list",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )
        for ref in refs:
            try:
                checked_ref = contracts.validate_evidence_ref(ref, schema_version=3)
            except ValueError as error:
                raise BuildPatchError(
                    str(error), sub_reason="BUILD_PATCH_FORBIDDEN_OP"
                ) from error
            if checked_ref.startswith("log/build:"):
                raise BuildPatchError(
                    "BuildPatch.evidence_refs must not point to overwritten log/build: lines",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
        source = patch["source"]
        model_audit_digest = patch["model_audit_digest"]
        if source == "rule":
            if model_audit_digest is not None:
                raise BuildPatchError(
                    f"patch[{idx - 1}] with source='rule' requires model_audit_digest=null",
                    sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                )
            rule_count += 1
        elif source == "model":
            try:
                checked_audit = jsonutil.require_digest(
                    model_audit_digest, f"patch[{idx - 1}].model_audit_digest"
                )
            except ValueError as error:
                raise BuildPatchError(
                    str(error), sub_reason="BUILD_PATCH_FORBIDDEN_OP"
                ) from error
            if not is_reuse and model_audit_record_digests is not None:
                if checked_audit not in model_audit_record_digests:
                    raise BuildPatchError(
                        f"patch[{idx - 1}].model_audit_digest does not match any "
                        "build_patch_suggestion call in model/audit.json",
                        sub_reason="BUILD_PATCH_FORBIDDEN_OP",
                    )
            model_count += 1
        else:
            raise BuildPatchError(
                f"patch[{idx - 1}].source must be 'rule' or 'model'",
                sub_reason="BUILD_PATCH_FORBIDDEN_OP",
            )

    if current_digest != final_digest:
        raise BuildPatchError(
            "diagnose_patches.effective_build_spec_digest does not match replayed final digest",
            sub_reason="BUILD_PATCH_FORBIDDEN_OP",
        )

    return {
        "effective_build_spec": current_spec,
        "effective_build_spec_digest": current_digest,
        "rounds_used": len(patches),
        "applied_patches_count": len(patches),
        "rule_patches_count": rule_count,
        "model_patches_count": model_count,
        "plan_digest": plan_digest,
        "source_plan_digest": source_plan_digest,
    }
