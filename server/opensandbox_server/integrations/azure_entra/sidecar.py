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

from typing import Any, Dict, List

DEFAULT_SIDECAR_IMAGE = (
    "mcr.microsoft.com/entra-sdk/auth-sidecar:1.0.0-azurelinux3.0-distroless"
)
# The auth sidecar listens on this port; the app reaches it at http://localhost:5000.
SIDECAR_PORT = 5000
INSTANCE_URL = "https://login.microsoftonline.com/"
GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_DEFAULT_SCOPE = "https://graph.microsoft.com/.default"
# Downstream-API service key. Appears both as the DownstreamApis__<key>__ env
# prefix wired below and as the path segment the sandbox GETs; the two must match.
GRAPH_SERVICE_KEY = "Graph"
# Path the sidecar serves the app token on. ``Unauthenticated`` means no caller
# auth to the sidecar (it is pod-local, reachable only from inside the pod).
TOKEN_ENDPOINT_PATH = f"/AuthorizationHeaderUnauthenticated/{GRAPH_SERVICE_KEY}"


def build_token_endpoint(agent_identity_client_id: str) -> str:
    """Full pod-local URL the sandbox GETs to obtain a Bearer header.

    The server-pinned AgentIdentity is baked into the query string here, so the
    sandbox receives a ready-to-GET address and never chooses which identity to
    request. A GET returns ``{"authorizationHeader": "Bearer <jwt>"}``.
    """
    return (
        f"http://localhost:{SIDECAR_PORT}{TOKEN_ENDPOINT_PATH}"
        f"?AgentIdentity={agent_identity_client_id}"
    )


def build_sidecar_container(
    *,
    tenant_id: str,
    blueprint_client_id: str,
    sidecar_image: str = DEFAULT_SIDECAR_IMAGE,
    graph_base_url: str = GRAPH_BASE_URL,
    graph_scope: str = GRAPH_DEFAULT_SCOPE,
    log_level: str = "Information",
) -> Dict[str, Any]:
    """Build the Entra auth-sidecar container dict for the autonomous flow.

    All Entra-specific env wiring lives here. The container authenticates as the
    Blueprint via a projected SA token (SignedAssertionFilePath) and mints agent
    tokens on demand for the pinned AgentIdentity supplied as a query param.
    """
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
        # GRAPH_SERVICE_KEY is the service key used in the token endpoint path
        # (/AuthorizationHeaderUnauthenticated/<key>); keep the two in sync.
        {"name": f"DownstreamApis__{GRAPH_SERVICE_KEY}__BaseUrl", "value": graph_base_url},
        {"name": f"DownstreamApis__{GRAPH_SERVICE_KEY}__Scopes__0", "value": graph_scope},
        {"name": f"DownstreamApis__{GRAPH_SERVICE_KEY}__RequestAppToken", "value": "true"},
        {"name": "Logging__LogLevel__Default", "value": log_level},
        {"name": "ASPNETCORE_URLS", "value": f"http://+:{SIDECAR_PORT}"},
    ]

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
