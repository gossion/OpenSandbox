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

"""Microsoft Entra Agent ID auth-sidecar container builder.

Produces the sidecar container dict for the **autonomous app flow** on AKS
Workload Identity. The authentication chain (handled entirely by the sidecar):

  1. AKS workload-identity webhook projects a ServiceAccount token into the pod.
  2. Sidecar reads the SA token via ``SignedAssertionFilePath``.
  3. Sidecar uses that token as a **single-hop FIC** assertion for the Blueprint
     app (Blueprint has a federated credential: issuer=AKS OIDC, subject=the SA).
     A MSI intermediary would trigger AADSTS700231 (Entra blocks FIC chaining).
  4. With the ``AgentIdentity`` query param, the Blueprint issues an agent token.

Contract verified against ``entra-agentid-demo/demos/01-autonomous-app``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_SIDECAR_IMAGE = (
    "mcr.microsoft.com/entra-sdk/auth-sidecar:1.0.0-azurelinux3.0-distroless"
)
# The auth sidecar listens on this port; the app reaches it at http://localhost:5000.
SIDECAR_PORT = 5000
INSTANCE_URL = "https://login.microsoftonline.com/"

# --- Microsoft Graph (default downstream) -------------------------------------
GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_DEFAULT_SCOPE = "https://graph.microsoft.com/.default"
# Downstream-API service key. Appears both as the DownstreamApis__<key>__ env
# prefix wired below and as the path segment the sandbox GETs; the two must match.
GRAPH_SERVICE_KEY = "Graph"

# --- Azure Resource Manager (ARM) --------------------------------------------
# ARM is what "list AKS clusters", "read a resource", etc. go through. Its tokens
# are authorized by Azure RBAC (role assignments on the agent's object-id), a
# different plane from Graph application permissions.
ARM_BASE_URL = "https://management.azure.com"
ARM_DEFAULT_SCOPE = "https://management.azure.com/.default"
ARM_SERVICE_KEY = "Arm"


@dataclass(frozen=True)
class Downstream:
    """One downstream API the sidecar can mint app tokens for.

    ``service_key`` is both the ``DownstreamApis__<key>__`` env prefix and the
    path segment the sandbox GETs (``/AuthorizationHeaderUnauthenticated/<key>``);
    the two must match or the app's GET would 404.
    """

    service_key: str
    base_url: str
    scope: str


# Built-in downstreams, addressable by name from config.
GRAPH_DOWNSTREAM = Downstream(GRAPH_SERVICE_KEY, GRAPH_BASE_URL, GRAPH_DEFAULT_SCOPE)
ARM_DOWNSTREAM = Downstream(ARM_SERVICE_KEY, ARM_BASE_URL, ARM_DEFAULT_SCOPE)
DEFAULT_DOWNSTREAMS: tuple[Downstream, ...] = (GRAPH_DOWNSTREAM,)


def build_token_endpoint(
    agent_identity_client_id: str, service_key: str = GRAPH_SERVICE_KEY
) -> str:
    """Full pod-local URL the sandbox GETs to obtain a Bearer header.

    The server-pinned AgentIdentity is baked into the query string here, so the
    sandbox receives a ready-to-GET address and never chooses which identity to
    request. ``service_key`` selects which downstream (Graph, Arm, ...) the token
    is minted for; it must match one of the sidecar's configured downstreams. A
    GET returns ``{"authorizationHeader": "Bearer <jwt>"}``.
    """
    return (
        f"http://localhost:{SIDECAR_PORT}"
        f"/AuthorizationHeaderUnauthenticated/{service_key}"
        f"?AgentIdentity={agent_identity_client_id}"
    )


def build_sidecar_container(
    *,
    tenant_id: str,
    blueprint_client_id: str,
    sidecar_image: str = DEFAULT_SIDECAR_IMAGE,
    downstreams: Optional[Sequence[Downstream]] = None,
    log_level: str = "Information",
) -> Dict[str, Any]:
    """Build the Entra auth-sidecar container dict for the autonomous flow.

    All Entra-specific env wiring lives here. The container authenticates as the
    Blueprint via a projected SA token (SignedAssertionFilePath) and mints agent
    tokens on demand for the pinned AgentIdentity supplied as a query param.

    ``downstreams`` is the set of APIs the sidecar can issue app tokens for; each
    is exposed at ``/AuthorizationHeaderUnauthenticated/<service_key>``. Defaults
    to Graph only, preserving the original single-downstream behavior.
    """
    if downstreams is None:
        downstreams = DEFAULT_DOWNSTREAMS

    env: List[Dict[str, str]] = [
        {"name": "AzureAd__Instance", "value": INSTANCE_URL},
        {"name": "AzureAd__TenantId", "value": tenant_id},
        {"name": "AzureAd__ClientId", "value": blueprint_client_id},
        # Read the SA token the workload-identity webhook projects to a file and
        # use it directly as a FIC assertion for the Blueprint (single hop).
        {"name": "AzureAd__ClientCredentials__0__SourceType", "value": "SignedAssertionFilePath"},
        # AZURE_FEDERATED_TOKEN_FILE is injected by the webhook; resolved via K8s
        # env-var substitution. Default: /var/run/secrets/azure/tokens/azure-identity-token
        {
            "name": "AzureAd__ClientCredentials__0__SignedAssertionFilePath",
            "value": "$(AZURE_FEDERATED_TOKEN_FILE)",
        },
        {"name": "Logging__LogLevel__Default", "value": log_level},
        {"name": "ASPNETCORE_URLS", "value": f"http://+:{SIDECAR_PORT}"},
    ]

    # Wire each downstream. The service_key is the DownstreamApis__<key>__ prefix
    # and must match the token endpoint path segment; keep the two in sync.
    for ds in downstreams:
        env.extend(
            [
                {"name": f"DownstreamApis__{ds.service_key}__BaseUrl", "value": ds.base_url},
                {"name": f"DownstreamApis__{ds.service_key}__Scopes__0", "value": ds.scope},
                {"name": f"DownstreamApis__{ds.service_key}__RequestAppToken", "value": "true"},
            ]
        )

    health = {
        "httpGet": {
            "path": "/healthz",
            "port": SIDECAR_PORT,
            "httpHeaders": [{"name": "Host", "value": "localhost"}],
        }
    }

    return {
        "name": "identity",
        "image": sidecar_image,
        "ports": [{"containerPort": SIDECAR_PORT}],
        "env": env,
        "readinessProbe": {**health, "initialDelaySeconds": 10, "periodSeconds": 5},
        "livenessProbe": {**health, "initialDelaySeconds": 15, "periodSeconds": 10},
    }


def resolve_downstream(name: str) -> Optional[Downstream]:
    """Map a config downstream name (case-insensitive) to a built-in Downstream."""
    key = name.strip().lower()
    for ds in (GRAPH_DOWNSTREAM, ARM_DOWNSTREAM):
        if ds.service_key.lower() == key:
            return ds
    return None
