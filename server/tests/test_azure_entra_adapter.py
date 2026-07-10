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

"""Tests for the Azure Entra agent-identity adapter (isolated, vendor-specific).

Covers the sidecar container builder, the config parser, and the resolver's
server-pinning + deny-on-unknown-ref behavior. Neutrality is not asserted here:
this file lives under the adapter and is *allowed* to contain vendor strings.
"""

from __future__ import annotations

from typing import Optional

import pytest
from pydantic import ValidationError

from opensandbox_server.extensions.keys import IDENTITY_BINDING_KEY
from opensandbox_server.integrations.azure_entra import RESOLVER_NAME, register, resolve
from opensandbox_server.integrations.azure_entra.config import (
    WORKLOAD_IDENTITY_CLIENT_ID_ANNOTATION,
    WORKLOAD_IDENTITY_USE_LABEL,
    AzureEntraConfig,
)
from opensandbox_server.integrations.azure_entra.sidecar import (
    DEFAULT_SIDECAR_IMAGE,
    SIDECAR_PORT,
    build_sidecar_container,
    build_token_endpoint,
)
from opensandbox_server.services.k8s.identity_helper import (
    IdentityBinding,
    IdentityNotAuthorizedError,
    list_identity_resolvers,
)

TENANT_ID = "00000000-0000-0000-0000-000000000000"
BLUEPRINT_CLIENT_ID = "11111111-1111-1111-1111-111111111111"
SERVICE_ACCOUNT = "opensandbox-agent-identity"
PROD_AGENT_ID = "22222222-2222-2222-2222-222222222222"

OPTIONS = {
    "tenant_id": TENANT_ID,
    "blueprint_client_id": BLUEPRINT_CLIENT_ID,
    "service_account": SERVICE_ACCOUNT,
    "agent_identities": {"prod-reader": PROD_AGENT_ID},
}


def _env(container: dict) -> dict:
    return {item["name"]: item["value"] for item in container["env"]}


# --- sidecar container builder -------------------------------------------------


class TestBuildSidecarContainer:
    def test_default_image_and_port(self):
        c = build_sidecar_container(
            tenant_id=TENANT_ID, blueprint_client_id=BLUEPRINT_CLIENT_ID
        )
        assert c["name"] == "identity"
        assert c["image"] == DEFAULT_SIDECAR_IMAGE
        assert c["ports"] == [{"containerPort": SIDECAR_PORT}]

    def test_authenticates_as_blueprint_via_projected_sa_token(self):
        env = _env(
            build_sidecar_container(
                tenant_id=TENANT_ID, blueprint_client_id=BLUEPRINT_CLIENT_ID
            )
        )
        # Sidecar identifies as the Blueprint app...
        assert env["AzureAd__ClientId"] == BLUEPRINT_CLIENT_ID
        assert env["AzureAd__TenantId"] == TENANT_ID
        # ...using the webhook-projected SA token as a single-hop FIC assertion.
        assert env["AzureAd__ClientCredentials__0__SourceType"] == "SignedAssertionFilePath"
        assert (
            env["AzureAd__ClientCredentials__0__SignedAssertionFilePath"]
            == "$(AZURE_FEDERATED_TOKEN_FILE)"
        )

    def test_listens_on_sidecar_port(self):
        env = _env(
            build_sidecar_container(
                tenant_id=TENANT_ID, blueprint_client_id=BLUEPRINT_CLIENT_ID
            )
        )
        assert env["ASPNETCORE_URLS"] == f"http://+:{SIDECAR_PORT}"

    def test_graph_env_prefix_matches_token_path_service_key(self):
        # The DownstreamApis__<key>__ prefix and the token path segment must use
        # the same service key, or the app's GET would 404.
        env = _env(
            build_sidecar_container(
                tenant_id=TENANT_ID, blueprint_client_id=BLUEPRINT_CLIENT_ID
            )
        )
        assert "DownstreamApis__Graph__BaseUrl" in env
        assert "/Graph" in build_token_endpoint(PROD_AGENT_ID)

    def test_custom_image_override(self):
        c = build_sidecar_container(
            tenant_id=TENANT_ID,
            blueprint_client_id=BLUEPRINT_CLIENT_ID,
            sidecar_image="registry.example/custom:1",
        )
        assert c["image"] == "registry.example/custom:1"

    def test_health_probes_present(self):
        c = build_sidecar_container(
            tenant_id=TENANT_ID, blueprint_client_id=BLUEPRINT_CLIENT_ID
        )
        assert c["readinessProbe"]["httpGet"]["port"] == SIDECAR_PORT
        assert c["livenessProbe"]["httpGet"]["port"] == SIDECAR_PORT


class TestBuildTokenEndpoint:
    def test_pins_agent_identity_in_query(self):
        url = build_token_endpoint(PROD_AGENT_ID)
        assert url == (
            f"http://localhost:{SIDECAR_PORT}"
            f"/AuthorizationHeaderUnauthenticated/Graph?AgentIdentity={PROD_AGENT_ID}"
        )


# --- config parser -------------------------------------------------------------


class TestAzureEntraConfig:
    def test_parses_from_options(self):
        cfg = AzureEntraConfig.from_options(OPTIONS)
        assert cfg.tenant_id == TENANT_ID
        assert cfg.blueprint_client_id == BLUEPRINT_CLIENT_ID
        assert cfg.service_account == SERVICE_ACCOUNT
        assert cfg.sidecar_image == DEFAULT_SIDECAR_IMAGE

    def test_resolve_agent_identity_hit_and_miss(self):
        cfg = AzureEntraConfig.from_options(OPTIONS)
        assert cfg.resolve_agent_identity("prod-reader") == PROD_AGENT_ID
        assert cfg.resolve_agent_identity("unknown-ref") is None

    def test_missing_required_field_rejected(self):
        bad = dict(OPTIONS)
        del bad["tenant_id"]
        with pytest.raises(ValidationError):
            AzureEntraConfig.from_options(bad)

    def test_wi_constants(self):
        assert WORKLOAD_IDENTITY_USE_LABEL == "azure.workload.identity/use"
        assert WORKLOAD_IDENTITY_CLIENT_ID_ANNOTATION == "azure.workload.identity/client-id"


# --- resolver ------------------------------------------------------------------


class _Request:
    """Minimal stand-in for CreateSandboxRequest (only .extensions is read)."""

    def __init__(self, extensions: Optional[dict]) -> None:
        self.extensions = extensions


class _Identity:
    def __init__(self, options: dict) -> None:
        self.options = options


class _AppConfig:
    def __init__(self, options: Optional[dict]) -> None:
        self.identity = _Identity(options) if options is not None else None


class TestResolve:
    def test_no_binding_returns_none(self):
        result = resolve(_Request(extensions=None), _AppConfig(OPTIONS), "team-alpha")
        assert result is None

    def test_maps_ref_to_pinned_identity(self):
        req = _Request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})
        binding = resolve(req, _AppConfig(OPTIONS), "team-alpha")

        assert isinstance(binding, IdentityBinding)
        assert binding.sa_name == SERVICE_ACCOUNT
        assert binding.pod_labels == {WORKLOAD_IDENTITY_USE_LABEL: "true"}
        # Server-pinned agent-id is baked into the endpoint, not caller-supplied.
        assert binding.endpoint is not None
        assert f"AgentIdentity={PROD_AGENT_ID}" in binding.endpoint
        assert binding.sidecar is not None
        assert binding.sidecar["image"] == DEFAULT_SIDECAR_IMAGE

    def test_unknown_ref_denied_not_silent(self):
        # A named-but-unmapped ref must raise (→ 403), never resolve to "no
        # identity" — otherwise the sandbox would run unprivileged silently.
        req = _Request(extensions={IDENTITY_BINDING_KEY: "not-mapped"})
        with pytest.raises(IdentityNotAuthorizedError):
            resolve(req, _AppConfig(OPTIONS), "team-alpha")

    def test_caller_cannot_override_pinned_identity(self):
        # Even if the caller sneaks an AgentIdentity-looking hint into
        # extensions, the resolved identity is the server-pinned one.
        req = _Request(
            extensions={
                IDENTITY_BINDING_KEY: "prod-reader",
                "identity.select": "99999999-9999-9999-9999-999999999999",
                "AgentIdentity": "99999999-9999-9999-9999-999999999999",
            }
        )
        binding = resolve(req, _AppConfig(OPTIONS), "team-alpha")
        assert binding is not None and binding.endpoint is not None
        assert f"AgentIdentity={PROD_AGENT_ID}" in binding.endpoint
        assert "9999" not in binding.endpoint

    def test_missing_identity_block_raises(self):
        req = _Request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})
        with pytest.raises(IdentityNotAuthorizedError):
            resolve(req, _AppConfig(options=None), "team-alpha")


class TestRegister:
    def test_register_binds_resolver_by_name(self):
        register()
        assert RESOLVER_NAME in list_identity_resolvers()
