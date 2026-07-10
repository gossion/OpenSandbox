# Copyright 2026 Alibaba Group Holding Ltd.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Agent-identity sidecar helpers for Kubernetes pod specs.

This module is the vendor-neutral seam that binds a sandbox to an *agent
identity*: a first-class, independently governable cloud identity the sandbox
acts as, delivered by an identity sidecar container with no long-lived
credentials baked into the sandbox image.

The core defines only the *shape* of a binding (``IdentityBinding``) and how to
inject it into a pod (``apply_identity_to_spec``). All meaning — how the sidecar
mints a token, which cloud is involved — lives behind a named resolver that a
provider-specific adapter registers via ``register_identity_resolver``. The core
never interprets a binding's ``params`` and never learns which cloud it targets.

Public entry points: ``IdentityBinding``, ``apply_identity_to_spec``,
``resolve_identity_binding``, ``register_identity_resolver``,
``IdentityNotAuthorizedError``. Mirrors the structure of ``egress_helper``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional

from opensandbox_server.extensions.keys import IDENTITY_BINDING_KEY
from opensandbox_server.services.constants import OPENSANDBOX_IDENTITY_ENDPOINT

if TYPE_CHECKING:
    from opensandbox_server.api.schema import CreateSandboxRequest
    from opensandbox_server.config import AppConfig

logger = logging.getLogger(__name__)


@dataclass
class IdentityBinding:
    """A resolved, provider-agnostic agent-identity binding.

    The core acts only on the neutral fields below; ``params`` is opaque and
    adapter-private. None of these fields is ever caller input — a binding is
    produced server-side by a resolver from an authorized reference.
    """

    sidecar: Optional[Dict[str, Any]] = None
    """A container dict the adapter wants injected next to the sandbox. The
    adapter places its own env/image/ports directly on this dict; the core
    appends it verbatim."""

    sa_name: Optional[str] = None
    """A server-owned ServiceAccount the pod should run under. Enables cloud
    workload-identity federation for the sidecar. Never caller input."""

    endpoint: Optional[str] = None
    """The sidecar's pod-local address (e.g. ``http://localhost:5000``). The
    core surfaces this to the sandbox container as ``OPENSANDBOX_IDENTITY_ENDPOINT``
    so agent code locates the sidecar without hardcoding a resolver-specific
    port. This is an address, not a credential."""

    pod_labels: Optional[Dict[str, str]] = None
    """Pod-template labels the adapter needs (e.g. a workload-identity opt-in
    label). Opaque strings; the core merges them without interpreting them."""

    params: Dict[str, str] = field(default_factory=dict)
    """Opaque, adapter-private values. The core never reads these."""


class IdentityNotAuthorizedError(Exception):
    """Raised when a sandbox request names an identity binding that cannot be
    satisfied: either no resolver is configured to honor it, or the caller is
    not authorized for it. Callers must map this to an HTTP 403 — a requested
    binding is never silently dropped."""

    def __init__(self, binding_ref: str) -> None:
        self.binding_ref = binding_ref
        super().__init__(
            f"identity binding '{binding_ref}' is not authorized or cannot be resolved"
        )


# A resolver turns a request into a concrete IdentityBinding (or None if the
# request asks for no identity). Adapters register one keyed by the name set in
# ``[identity] resolver``. Mirrors ``provider_factory._PROVIDER_REGISTRY``.
ResolverFn = Callable[
    ["CreateSandboxRequest", "AppConfig", Optional[str]], Optional[IdentityBinding]
]

_IDENTITY_RESOLVER_REGISTRY: Dict[str, ResolverFn] = {}


def register_identity_resolver(name: str, resolver: ResolverFn) -> None:
    """Register a named identity resolver.

    Called by an out-of-core adapter at startup when it is selected via
    ``[identity] resolver = "<name>"``. The core imports no adapter itself.
    """
    name_lower = name.lower()
    if name_lower in _IDENTITY_RESOLVER_REGISTRY:
        logger.warning("Overwriting existing identity resolver registration: %s", name_lower)
    _IDENTITY_RESOLVER_REGISTRY[name_lower] = resolver
    logger.info("Registered identity resolver: %s", name_lower)


def list_identity_resolvers() -> List[str]:
    """List registered identity resolver names."""
    return sorted(_IDENTITY_RESOLVER_REGISTRY.keys())


def resolve_identity_binding(
    request: "CreateSandboxRequest",
    app_config: "AppConfig",
    caller_principal: Optional[str],
) -> Optional[IdentityBinding]:
    """Resolve the agent-identity binding for a sandbox request.

    Two non-success outcomes are kept strictly distinct:

    * **No identity requested** — the request carries no ``identity.binding``
      key. Returns ``None``; no sidecar is injected. A normal, allowed outcome.
    * **Requested but unsatisfiable** — a binding is named but no resolver is
      configured to honor it (interim deny-by-default). Raises
      ``IdentityNotAuthorizedError`` (→ HTTP 403). Never returns ``None`` here,
      so a caller can never name an identity and quietly run without it.
    """
    ref = (request.extensions or {}).get(IDENTITY_BINDING_KEY)
    if not ref:
        return None

    resolver_name = None
    if app_config.identity is not None:
        resolver_name = app_config.identity.resolver

    if not resolver_name or resolver_name.lower() not in _IDENTITY_RESOLVER_REGISTRY:
        # A binding was requested but nothing can satisfy it. Deny — do not
        # silently ignore the request.
        raise IdentityNotAuthorizedError(ref)

    return _IDENTITY_RESOLVER_REGISTRY[resolver_name.lower()](
        request, app_config, caller_principal
    )


def apply_identity_to_spec(
    containers: List[Dict[str, Any]],
    identity_binding: Optional[IdentityBinding],
    pod_spec: Dict[str, Any],
    pod_labels: Dict[str, str],
) -> None:
    """Inject an identity sidecar and its pod-level requirements.

    No-op when ``identity_binding`` is ``None``. Otherwise, from the neutral
    fields of the binding:

    * surface ``endpoint`` to the sandbox container (``containers[0]``) as the
      ``OPENSANDBOX_IDENTITY_ENDPOINT`` env — the only thing exposed to the
      untrusted sandbox, and an address rather than a credential;
    * bind the pod to the server-owned ``sa_name`` (and enable token
      automounting so the workload-identity webhook can project a token);
    * merge ``pod_labels`` into the pod-template labels;
    * append the ``sidecar`` container.

    ``containers`` is the pod's container list (``containers[0]`` is the sandbox
    container, appended before any egress sidecar). ``pod_labels`` is the
    pod-template ``metadata.labels`` mapping the provider will apply.
    """
    if identity_binding is None:
        return

    if identity_binding.endpoint and containers:
        sandbox_container = containers[0]
        env = sandbox_container.setdefault("env", [])
        env.append({"name": OPENSANDBOX_IDENTITY_ENDPOINT, "value": identity_binding.endpoint})

    if identity_binding.sa_name:
        pod_spec["serviceAccountName"] = identity_binding.sa_name
        # The sandbox itself holds no credentials; the token the webhook
        # projects is consumed by the identity sidecar, not the sandbox.
        pod_spec["automountServiceAccountToken"] = True

    if identity_binding.pod_labels:
        pod_labels.update(identity_binding.pod_labels)

    if identity_binding.sidecar:
        containers.append(identity_binding.sidecar)
