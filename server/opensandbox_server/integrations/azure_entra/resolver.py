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

"""Microsoft Entra Agent ID resolver.

Turns an authorized ``identity.binding`` reference into a neutral
``IdentityBinding`` the core injects into the pod. Registered under the name
``azure_entra`` so an operator selects it with ``[identity] resolver =
"azure_entra"``; the core imports nothing here unless selected.

What this resolver guarantees:

* **Server-pinned identity.** The AgentIdentity client-id is looked up from
  server config (``[identity.options.agent_identities]``) keyed by the binding
  ref. A caller names a ref, never a raw client-id, so a caller can never choose
  which identity the sandbox runs as.
* **No credentials in the sandbox.** The sandbox container receives only
  ``OPENSANDBOX_IDENTITY_ENDPOINT`` — a pod-local URL. Tokens are minted by the
  sidecar on demand; nothing long-lived is baked into the image.

Authorization (is *this caller* allowed *this ref*) is enforced upstream in the
create-sandbox prologue before this resolver runs. Here we only map an already
authorized ref to its pinned identity; an unknown ref is still denied, because a
named-but-unmapped binding must never silently run without an identity.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional

from opensandbox_server.extensions.keys import IDENTITY_BINDING_KEY
from opensandbox_server.integrations.azure_entra.config import (
    WORKLOAD_IDENTITY_USE_LABEL,
    AzureEntraConfig,
)
from opensandbox_server.integrations.azure_entra.sidecar import (
    build_sidecar_container,
    build_token_endpoint,
)
from opensandbox_server.services.k8s.identity_helper import (
    IdentityBinding,
    IdentityNotAuthorizedError,
)

if TYPE_CHECKING:
    from opensandbox_server.api.schema import CreateSandboxRequest
    from opensandbox_server.config import AppConfig

logger = logging.getLogger(__name__)


def resolve(
    request: "CreateSandboxRequest",
    app_config: "AppConfig",
    caller_principal: Optional[str],
) -> Optional[IdentityBinding]:
    """Resolve an Entra agent-identity binding for a sandbox request.

    Returns ``None`` when no ``identity.binding`` is requested (a no-op path the
    core treats as "no sidecar"). Raises ``IdentityNotAuthorizedError`` when a
    binding is named but this adapter cannot map it to a pinned AgentIdentity —
    the request is never silently downgraded to "no identity".
    """
    binding_ref = (request.extensions or {}).get(IDENTITY_BINDING_KEY)
    if not binding_ref:
        return None

    config = AzureEntraConfig.from_options(_identity_options(app_config))

    # Server-pin: the AgentIdentity client-id comes from server config keyed by
    # the ref, never from the caller. An unmapped ref is a denial, not a silent
    # "no identity" — see module docstring.
    agent_identity_client_id = config.resolve_agent_identity(binding_ref)
    if not agent_identity_client_id:
        logger.warning(
            "identity binding '%s' has no pinned AgentIdentity in [identity.options.agent_identities]",
            binding_ref,
        )
        raise IdentityNotAuthorizedError(binding_ref)

    sidecar = build_sidecar_container(
        tenant_id=config.tenant_id,
        blueprint_client_id=config.blueprint_client_id,
        sidecar_image=config.sidecar_image,
        downstreams=config.downstream_objects(),
    )

    logger.info(
        "resolved identity binding '%s' for caller '%s' to a pinned AgentIdentity",
        binding_ref,
        caller_principal or "<unknown>",
    )

    return IdentityBinding(
        sidecar=sidecar,
        sa_name=config.service_account,
        # Bake the server-pinned AgentIdentity into the endpoint the sandbox
        # GETs, so the sandbox never supplies (or can override) the identity.
        # The endpoint targets the default (first) configured downstream.
        endpoint=build_token_endpoint(
            agent_identity_client_id, service_key=config.default_service_key
        ),
        pod_labels={WORKLOAD_IDENTITY_USE_LABEL: "true"},
    )


def _identity_options(app_config: "AppConfig") -> dict:
    """Pull the opaque ``[identity.options]`` bag this adapter parses.

    Raises if the operator selected this resolver without an ``[identity]``
    block — a misconfiguration that should fail loudly at first use.
    """
    identity = getattr(app_config, "identity", None)
    if identity is None:
        raise IdentityNotAuthorizedError(
            "identity resolver 'azure_entra' selected but [identity] is not configured"
        )
    return dict(getattr(identity, "options", {}) or {})
