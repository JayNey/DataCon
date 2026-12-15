"""Explicit, fail-closed runtime transport configuration for T14 and T15.

By default DataCon stays 100% offline: when neither the model outlet nor
online intel fetching is explicitly configured, zero DNS lookups, zero
sockets and zero external requests occur.

When enabled (either programmatically via ``RuntimeTransportConfig`` or via
the ``DATACON_MODEL_*`` / ``DATACON_INTEL_*`` environment variables), every
required field is validated fail-closed: partial configuration, loose
wildcards, disallowed fields outside security-design-delta §2.2, or invalid
allowlist entries raise ``RuntimeTransportConfigError`` rather than silently
degrading to unaudited or relaxed behaviour.

Production transport wiring exclusively consumes the frozen adapters in
``datacon.tools.net_adapter`` (``OutletHttpTransport`` and
``production_guarded_transport``) — never raw ``urllib``/``requests``/
``http.client``. Tests may inject fake ``OutletTransport`` or ``Transport``
doubles on the config objects without bypassing any validation gate.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
from typing import Mapping

from datacon.tools.intel_fetch import Transport
from datacon.tools.model_outlet import (
    DEFAULT_REDACTION_VERSION,
    OFFLINE_PROVIDER,
    ModelOutlet,
    OutletError,
    OutletTransport,
)
from datacon.tools.net_adapter import (
    OutletHttpTransport,
    ProductionResolver,
    ProductionSocketFactory,
    production_guarded_transport,
)
from datacon.tools.snapshot_store import SnapshotStore

__all__ = [
    "INTEL_ENV_VARS",
    "MODEL_ENV_VARS",
    "PERMITTED_MODEL_OUTLET_FIELDS",
    "ModelOutletConfig",
    "OnlineIntelConfig",
    "RuntimeTransportConfig",
    "RuntimeTransportConfigError",
]

# Security design delta §2.2: the closed set of minimal analysis fields that
# may ever be sent through the model outlet. Host paths, database URIs,
# container IDs, reviewer identities, evidence paths, raw seeds, unredacted
# logs, job/family IDs, system prompts and tool credentials are forbidden.
PERMITTED_MODEL_OUTLET_FIELDS: frozenset[str] = frozenset(
    {
        "advisory_excerpt",
        "patch_diff",
        "source_excerpt",
        "cve_id",
        "versions",
        "harness_summary",
    }
)

MODEL_ENV_VARS: tuple[str, ...] = (
    "DATACON_MODEL_ENDPOINT",
    "DATACON_MODEL_ENDPOINT_ALLOWLIST",
    "DATACON_MODEL_PROVIDER",
    "DATACON_MODEL_VERSION",
    "DATACON_MODEL_PROMPT_VERSION",
    "DATACON_MODEL_ALLOWED_FIELDS",
    "DATACON_MODEL_REDACTION_VERSION",
)

INTEL_ENV_VARS: tuple[str, ...] = (
    "DATACON_INTEL_DOMAIN_ALLOWLIST",
    "DATACON_INTEL_SNAPSHOT_ROOT",
)


class RuntimeTransportConfigError(RuntimeError):
    """Online model outlet or intel transport configuration is incomplete or invalid."""


def _require_non_empty_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuntimeTransportConfigError(f"{label} must be a non-empty string")
    if value != value.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise RuntimeTransportConfigError(
            f"{label} must not contain leading/trailing whitespace or control characters"
        )
    return value


def _split_csv(raw: str | None, label: str) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw.strip():
        raise RuntimeTransportConfigError(f"{label} must be a non-empty comma-separated list")
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    if not items:
        raise RuntimeTransportConfigError(f"{label} must contain at least one entry")
    return items


@dataclass(frozen=True)
class ModelOutletConfig:
    """Validated online T14 model outlet configuration (security-design-delta §2)."""

    endpoint: str
    endpoint_allowlist: tuple[str, ...]
    provider: str
    model_version: str
    prompt_version: str
    allowed_fields: tuple[str, ...]
    redaction_version: str = DEFAULT_REDACTION_VERSION
    transport: OutletTransport | None = None

    def __post_init__(self) -> None:
        endpoint = _require_non_empty_text(self.endpoint, "model_outlet.endpoint")
        provider = _require_non_empty_text(self.provider, "model_outlet.provider")
        if provider == OFFLINE_PROVIDER:
            raise RuntimeTransportConfigError(
                'model_outlet.provider must not be "offline" when online model outlet is enabled'
            )
        model_version = _require_non_empty_text(
            self.model_version, "model_outlet.model_version"
        )
        prompt_version = _require_non_empty_text(
            self.prompt_version, "model_outlet.prompt_version"
        )
        redaction_version = _require_non_empty_text(
            self.redaction_version, "model_outlet.redaction_version"
        )
        if not isinstance(self.endpoint_allowlist, (tuple, list)) or not self.endpoint_allowlist:
            raise RuntimeTransportConfigError(
                "model_outlet.endpoint_allowlist must be a non-empty sequence of HTTPS URLs"
            )
        allowlist = tuple(
            _require_non_empty_text(entry, "model_outlet.endpoint_allowlist[]")
            for entry in self.endpoint_allowlist
        )
        # Validate every allowlist entry through ModelOutlet's frozen gate.
        try:
            ModelOutlet(endpoint_allowlist=allowlist)
        except OutletError as error:
            raise RuntimeTransportConfigError(
                f"invalid model_outlet.endpoint_allowlist: {error}"
            ) from error

        if not isinstance(self.allowed_fields, (tuple, list)) or not self.allowed_fields:
            raise RuntimeTransportConfigError(
                "model_outlet.allowed_fields must be a non-empty sequence of §2.2 fields"
            )
        normalized_fields: list[str] = []
        for field in self.allowed_fields:
            name = _require_non_empty_text(field, "model_outlet.allowed_fields[]")
            if name not in PERMITTED_MODEL_OUTLET_FIELDS:
                raise RuntimeTransportConfigError(
                    f"model_outlet.allowed_fields entry {name!r} is outside the §2.2 "
                    f"permitted field set ({', '.join(sorted(PERMITTED_MODEL_OUTLET_FIELDS))})"
                )
            if name not in normalized_fields:
                normalized_fields.append(name)

        object.__setattr__(self, "endpoint", endpoint)
        object.__setattr__(self, "endpoint_allowlist", allowlist)
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "model_version", model_version)
        object.__setattr__(self, "prompt_version", prompt_version)
        object.__setattr__(self, "allowed_fields", tuple(normalized_fields))
        object.__setattr__(self, "redaction_version", redaction_version)

    def build_outlet(self, *, job_id: str) -> ModelOutlet:
        """Instantiate a ``ModelOutlet`` bound to ``job_id``.

        Uses the injected ``transport`` when provided (for tests), or wires
        the frozen production ``OutletHttpTransport`` over
        ``ProductionResolver`` + ``ProductionSocketFactory``.
        """
        transport: OutletTransport = (
            self.transport
            if self.transport is not None
            else OutletHttpTransport(
                resolver=ProductionResolver(),
                socket_factory=ProductionSocketFactory(),
            )
        )
        return ModelOutlet(
            endpoint_allowlist=self.endpoint_allowlist,
            allowed_fields=self.allowed_fields,
            provider=self.provider,
            model_version=self.model_version,
            prompt_version=self.prompt_version,
            redaction_version=self.redaction_version,
            transport=transport,
            job_id=job_id,
        )


def _validate_domain_entry(entry: object) -> str:
    host = _require_non_empty_text(entry, "online_intel.domain_allowlist[]").lower()
    if any(ch.isspace() for ch in host):
        raise RuntimeTransportConfigError(
            "online_intel.domain_allowlist entries must not contain whitespace"
        )
    if "*" in host:
        raise RuntimeTransportConfigError(
            f"online_intel.domain_allowlist does not allow wildcards (list subdomains explicitly): {host!r}"
        )
    if any(token in host for token in ("://", "/", "@", "?", "#", ":")):
        raise RuntimeTransportConfigError(
            f"online_intel.domain_allowlist entry must be a bare hostname: {host!r}"
        )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise RuntimeTransportConfigError(
            f"online_intel.domain_allowlist must list domain names, not IP literals: {host!r}"
        )
    return host


@dataclass(frozen=True)
class OnlineIntelConfig:
    """Validated online T15 intel fetching configuration (security-design-delta §3)."""

    domain_allowlist: tuple[str, ...]
    snapshot_root: Path
    transport: Transport | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.domain_allowlist, (tuple, list)) or not self.domain_allowlist:
            raise RuntimeTransportConfigError(
                "online_intel.domain_allowlist must be a non-empty sequence of hostnames"
            )
        normalized_domains = tuple(
            dict.fromkeys(_validate_domain_entry(entry) for entry in self.domain_allowlist)
        )
        if isinstance(self.snapshot_root, str):
            raw_root = _require_non_empty_text(
                self.snapshot_root, "online_intel.snapshot_root"
            )
            root = Path(raw_root)
        elif isinstance(self.snapshot_root, Path):
            if not str(self.snapshot_root).strip():
                raise RuntimeTransportConfigError(
                    "online_intel.snapshot_root must be a non-empty path"
                )
            root = self.snapshot_root
        else:
            raise RuntimeTransportConfigError(
                "online_intel.snapshot_root must be a Path or string"
            )
        object.__setattr__(self, "domain_allowlist", normalized_domains)
        object.__setattr__(self, "snapshot_root", root)

    def build_transport(self) -> Transport:
        """Return the injected test transport or ``production_guarded_transport()``."""
        return (
            self.transport
            if self.transport is not None
            else production_guarded_transport()
        )

    def snapshot_store(self) -> SnapshotStore:
        """Return the immutable ``SnapshotStore`` rooted at ``snapshot_root``."""
        return SnapshotStore(self.snapshot_root)


@dataclass(frozen=True)
class RuntimeTransportConfig:
    """Combined runtime transport config; defaults to 100% offline."""

    model_outlet: ModelOutletConfig | None = None
    online_intel: OnlineIntelConfig | None = None

    @property
    def is_offline(self) -> bool:
        return self.model_outlet is None and self.online_intel is None

    @classmethod
    def offline(cls) -> RuntimeTransportConfig:
        return cls(model_outlet=None, online_intel=None)

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None
    ) -> RuntimeTransportConfig:
        """Parse explicit runtime transport configuration from ``environ``.

        When no ``DATACON_MODEL_*`` variable is set, ``model_outlet`` stays
        ``None`` (offline). When *any* ``DATACON_MODEL_*`` variable is set,
        all required model outlet variables must be present and valid.
        The same all-or-nothing fail-closed rule applies to ``DATACON_INTEL_*``.
        """
        env = os.environ if environ is None else environ

        model_config: ModelOutletConfig | None = None
        if any(key in env for key in MODEL_ENV_VARS):
            endpoint = _require_non_empty_text(
                env.get("DATACON_MODEL_ENDPOINT"), "DATACON_MODEL_ENDPOINT"
            )
            allowlist = _split_csv(
                env.get("DATACON_MODEL_ENDPOINT_ALLOWLIST"),
                "DATACON_MODEL_ENDPOINT_ALLOWLIST",
            )
            provider = _require_non_empty_text(
                env.get("DATACON_MODEL_PROVIDER"), "DATACON_MODEL_PROVIDER"
            )
            model_version = _require_non_empty_text(
                env.get("DATACON_MODEL_VERSION"), "DATACON_MODEL_VERSION"
            )
            prompt_version = _require_non_empty_text(
                env.get("DATACON_MODEL_PROMPT_VERSION"),
                "DATACON_MODEL_PROMPT_VERSION",
            )
            allowed_fields = _split_csv(
                env.get("DATACON_MODEL_ALLOWED_FIELDS"),
                "DATACON_MODEL_ALLOWED_FIELDS",
            )
            redaction_version = env.get(
                "DATACON_MODEL_REDACTION_VERSION", DEFAULT_REDACTION_VERSION
            )
            model_config = ModelOutletConfig(
                endpoint=endpoint,
                endpoint_allowlist=allowlist,
                provider=provider,
                model_version=model_version,
                prompt_version=prompt_version,
                allowed_fields=allowed_fields,
                redaction_version=redaction_version,
            )

        intel_config: OnlineIntelConfig | None = None
        if any(key in env for key in INTEL_ENV_VARS):
            domains = _split_csv(
                env.get("DATACON_INTEL_DOMAIN_ALLOWLIST"),
                "DATACON_INTEL_DOMAIN_ALLOWLIST",
            )
            snapshot_root = _require_non_empty_text(
                env.get("DATACON_INTEL_SNAPSHOT_ROOT"),
                "DATACON_INTEL_SNAPSHOT_ROOT",
            )
            intel_config = OnlineIntelConfig(
                domain_allowlist=domains,
                snapshot_root=Path(snapshot_root),
            )

        return cls(model_outlet=model_config, online_intel=intel_config)
