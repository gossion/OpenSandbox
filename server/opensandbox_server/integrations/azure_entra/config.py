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

"""Azure Entra adapter configuration.

Parsed from the neutral ``[identity.options]`` bag (``AppConfig.identity.options``).
The core never interprets these keys — only this adapter does. Example TOML::

    [identity]
    resolver = "azure_entra"

    [identity.options]
    tenant_id = "00000000-0000-0000-0000-000000000000"
    blueprint_client_id = "11111111-1111-1111-1111-111111111111"
    service_account = "opensandbox-agent-identity"
    sidecar_image = "mcr.microsoft.com/entra-sdk/auth-sidecar:1.0.0-azurelinux3.0-distroless"

    # Map an authorizable binding ref -> the AgentIdentity client-id it pins to.
    # The AgentIdentity is *server-pinned*: a caller names a ref, never a raw id.
    [identity.options.agent_identities]
    prod-reader = "22222222-2222-2222-2222-222222222222"
    staging-writer = "33333333-3333-3333-3333-333333333333"
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from pydantic import BaseModel, Field, field_validator

from opensandbox_server.integrations.azure_entra.sidecar import (
    DEFAULT_SIDECAR_IMAGE,
    Downstream,
    resolve_downstream,
)

# Workload-identity opt-in label the pod template must carry.
WORKLOAD_IDENTITY_USE_LABEL = "azure.workload.identity/use"
# ServiceAccount annotation binding the SA to the Blueprint app's client-id.
WORKLOAD_IDENTITY_CLIENT_ID_ANNOTATION = "azure.workload.identity/client-id"


class AzureEntraConfig(BaseModel):
    """Validated Entra adapter settings, parsed from ``identity.options``."""

    tenant_id: str = Field(..., min_length=1, description="Entra ID tenant (directory) ID.")
    blueprint_client_id: str = Field(
        ...,
        min_length=1,
        description=(
            "The Agent Identity Blueprint app's client-id. The pod's ServiceAccount "
            "is federated to this app; the sidecar authenticates as it."
        ),
    )
    service_account: str = Field(
        ...,
        min_length=1,
        description=(
            "Name of the server-owned, workload-identity-annotated ServiceAccount the "
            "sandbox pod runs under. Provisioned once by the operator (Helm/manifest), "
            "annotated azure.workload.identity/client-id=<blueprint_client_id>; the "
            "adapter only references it by name (never creates it per-sandbox)."
        ),
    )
    sidecar_image: str = Field(
        default=DEFAULT_SIDECAR_IMAGE,
        min_length=1,
        description="Entra auth-sidecar image.",
    )
    agent_identities: Dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Map of authorizable binding ref -> AgentIdentity client-id. The "
            "AgentIdentity is server-pinned here; callers name a ref, never a raw id, "
            "so a caller cannot choose which identity the sandbox runs as."
        ),
    )
    downstreams: List[str] = Field(
        default_factory=lambda: ["Graph"],
        description=(
            "Downstream APIs the sidecar can mint app tokens for. Built-in names: "
            "'Graph' (graph.microsoft.com, authorized by Graph app-permissions) and "
            "'Arm' (management.azure.com, authorized by Azure RBAC role assignments). "
            "The first entry is the default the sandbox endpoint targets."
        ),
    )

    @field_validator("downstreams")
    @classmethod
    def _validate_downstreams(cls, value: List[str]) -> List[str]:
        if not value:
            raise ValueError("downstreams must not be empty")
        for name in value:
            if resolve_downstream(name) is None:
                raise ValueError(f"unknown downstream '{name}'; supported: Graph, Arm")
        return value

    def resolve_agent_identity(self, binding_ref: str) -> Optional[str]:
        """Return the server-pinned AgentIdentity client-id for a binding ref."""
        return self.agent_identities.get(binding_ref)

    def downstream_objects(self) -> List[Downstream]:
        """Resolve configured downstream names to Downstream specs."""
        resolved = [resolve_downstream(name) for name in self.downstreams]
        return [ds for ds in resolved if ds is not None]

    @property
    def default_service_key(self) -> str:
        """Service key the sandbox token endpoint targets (first downstream)."""
        ds = resolve_downstream(self.downstreams[0])
        assert ds is not None  # guaranteed by the validator
        return ds.service_key

    @classmethod
    def from_options(cls, options: Mapping[str, Any]) -> "AzureEntraConfig":
        """Parse and validate from the neutral options bag."""
        return cls.model_validate(dict(options))
