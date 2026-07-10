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

"""Tests for the neutral agent-identity binding seam (identity_helper).

Mirrors test_egress_helper.py in structure. Exercises the injection helper
(apply_identity_to_spec) and the resolver registry / dispatch
(resolve_identity_binding), including the interim deny-by-default behavior.
"""

import pytest

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.config import AppConfig, IdentityConfig, RuntimeConfig
from opensandbox_server.extensions.keys import IDENTITY_BINDING_KEY
from opensandbox_server.services.constants import OPENSANDBOX_IDENTITY_ENDPOINT
from opensandbox_server.services.k8s import identity_helper
from opensandbox_server.services.k8s.identity_helper import (
    IdentityBinding,
    IdentityNotAuthorizedError,
    apply_identity_to_spec,
    list_identity_resolvers,
    register_identity_resolver,
    resolve_identity_binding,
)


def _request(extensions: dict | None = None) -> CreateSandboxRequest:
    """A minimal valid sandbox request (exactly one of image/snapshotId)."""
    return CreateSandboxRequest(
        image={"uri": "app:latest"},
        entrypoint=["/bin/sh"],
        resource_limits={"cpu": "1", "memory": "1Gi"},
        extensions=extensions,
    )


def _app_config(resolver: str | None = None) -> AppConfig:
    """Minimal AppConfig with an optional [identity] resolver set."""
    identity = IdentityConfig(resolver=resolver) if resolver is not None else None
    return AppConfig(
        runtime=RuntimeConfig(type="docker", execd_image="opensandbox/execd:latest"),
        identity=identity,
    )


@pytest.fixture(autouse=True)
def _clean_registry():
    """Isolate the module-level resolver registry per test."""
    saved = dict(identity_helper._IDENTITY_RESOLVER_REGISTRY)
    identity_helper._IDENTITY_RESOLVER_REGISTRY.clear()
    try:
        yield
    finally:
        identity_helper._IDENTITY_RESOLVER_REGISTRY.clear()
        identity_helper._IDENTITY_RESOLVER_REGISTRY.update(saved)


class TestApplyIdentityToSpec:
    """Injection helper: pod-level mutations + sidecar append from neutral fields."""

    def test_no_op_when_binding_is_none(self):
        containers: list = [{"name": "sandbox", "image": "app:latest"}]
        pod_spec: dict = {"automountServiceAccountToken": False, "containers": containers}
        pod_labels: dict = {}

        apply_identity_to_spec(
            containers=containers,
            identity_binding=None,
            pod_spec=pod_spec,
            pod_labels=pod_labels,
        )

        assert containers == [{"name": "sandbox", "image": "app:latest"}]
        assert pod_spec["automountServiceAccountToken"] is False
        assert "serviceAccountName" not in pod_spec
        assert pod_labels == {}

    def test_appends_sidecar_container(self):
        containers: list = [{"name": "sandbox", "image": "app:latest"}]
        pod_spec: dict = {"containers": containers}
        binding = IdentityBinding(sidecar={"name": "identity", "image": "sidecar:1.0"})

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels={},
        )

        assert len(containers) == 2
        assert containers[1] == {"name": "identity", "image": "sidecar:1.0"}

    def test_sa_name_sets_service_account_and_automount(self):
        containers: list = [{"name": "sandbox", "image": "app:latest"}]
        pod_spec: dict = {"automountServiceAccountToken": False, "containers": containers}
        binding = IdentityBinding(sa_name="server-owned-sa")

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels={},
        )

        assert pod_spec["serviceAccountName"] == "server-owned-sa"
        assert pod_spec["automountServiceAccountToken"] is True

    def test_endpoint_injected_as_env_on_sandbox_container_only(self):
        sandbox = {"name": "sandbox", "image": "app:latest"}
        sidecar_seed = {"name": "identity", "image": "sidecar:1.0"}
        containers: list = [sandbox]
        pod_spec: dict = {"containers": containers}
        binding = IdentityBinding(
            endpoint="http://localhost:5000",
            sidecar=sidecar_seed,
        )

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels={},
        )

        # Endpoint env lands only on the sandbox container (containers[0]).
        env_by_name = {e["name"]: e["value"] for e in containers[0]["env"]}
        assert env_by_name[OPENSANDBOX_IDENTITY_ENDPOINT] == "http://localhost:5000"
        # The appended sidecar container is left as the adapter provided it.
        assert containers[1] == sidecar_seed
        assert "env" not in containers[1]

    def test_endpoint_appends_to_existing_env(self):
        containers: list = [
            {"name": "sandbox", "image": "app:latest", "env": [{"name": "EXISTING", "value": "1"}]}
        ]
        pod_spec: dict = {"containers": containers}
        binding = IdentityBinding(endpoint="http://localhost:5000")

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels={},
        )

        env_by_name = {e["name"]: e["value"] for e in containers[0]["env"]}
        assert env_by_name["EXISTING"] == "1"
        assert env_by_name[OPENSANDBOX_IDENTITY_ENDPOINT] == "http://localhost:5000"

    def test_pod_labels_merged(self):
        containers: list = [{"name": "sandbox", "image": "app:latest"}]
        pod_spec: dict = {"containers": containers}
        pod_labels: dict = {"opensandbox.io/id": "sb-123"}
        binding = IdentityBinding(pod_labels={"identity.opt-in/use": "true"})

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels=pod_labels,
        )

        assert pod_labels == {
            "opensandbox.io/id": "sb-123",
            "identity.opt-in/use": "true",
        }

    def test_full_binding_applies_all_neutral_fields(self):
        containers: list = [{"name": "sandbox", "image": "app:latest"}]
        pod_spec: dict = {"automountServiceAccountToken": False, "containers": containers}
        pod_labels: dict = {}
        binding = IdentityBinding(
            sidecar={"name": "identity", "image": "sidecar:1.0"},
            sa_name="server-owned-sa",
            endpoint="http://localhost:5000",
            pod_labels={"identity.opt-in/use": "true"},
        )

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels=pod_labels,
        )

        assert pod_spec["serviceAccountName"] == "server-owned-sa"
        assert pod_spec["automountServiceAccountToken"] is True
        assert pod_labels == {"identity.opt-in/use": "true"}
        assert containers[-1]["name"] == "identity"
        env_by_name = {e["name"]: e["value"] for e in containers[0]["env"]}
        assert env_by_name[OPENSANDBOX_IDENTITY_ENDPOINT] == "http://localhost:5000"

    def test_endpoint_no_op_when_no_containers(self):
        """Guards the containers[0] access when the list is empty."""
        containers: list = []
        pod_spec: dict = {"containers": containers}
        binding = IdentityBinding(endpoint="http://localhost:5000")

        apply_identity_to_spec(
            containers=containers,
            identity_binding=binding,
            pod_spec=pod_spec,
            pod_labels={},
        )

        assert containers == []


class TestResolverRegistry:
    """Registration + listing of named resolvers."""

    def test_register_and_list(self):
        register_identity_resolver("stub", lambda req, cfg, caller: None)
        assert "stub" in list_identity_resolvers()

    def test_registration_is_case_insensitive(self):
        register_identity_resolver("Stub", lambda req, cfg, caller: None)
        assert "stub" in list_identity_resolvers()


class TestResolveIdentityBinding:
    """Dispatch + the two distinct non-success outcomes."""

    def test_returns_none_when_no_binding_requested(self):
        """(A) Not requested -> None, no sidecar. A normal, allowed outcome."""
        request = _request(extensions={})
        result = resolve_identity_binding(request, _app_config(resolver="stub"), "caller-a")
        assert result is None

    def test_returns_none_when_extensions_absent(self):
        request = _request()
        result = resolve_identity_binding(request, _app_config(resolver="stub"), "caller-a")
        assert result is None

    def test_raises_when_requested_but_no_identity_config(self):
        """(B) Requested but unsatisfiable (no [identity] block) -> 403 signal."""
        request = _request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})
        with pytest.raises(IdentityNotAuthorizedError) as exc:
            resolve_identity_binding(request, _app_config(resolver=None), "caller-a")
        assert exc.value.binding_ref == "prod-reader"

    def test_raises_when_requested_but_resolver_unregistered(self):
        """Deny-by-default: config names a resolver that nobody registered."""
        request = _request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})
        # resolver configured as "stub" but registry is empty (autouse fixture).
        with pytest.raises(IdentityNotAuthorizedError):
            resolve_identity_binding(request, _app_config(resolver="stub"), "caller-a")

    def test_dispatches_to_registered_resolver(self):
        captured: dict = {}

        def _resolver(req, cfg, caller):
            captured["ref"] = (req.extensions or {}).get(IDENTITY_BINDING_KEY)
            captured["caller"] = caller
            return IdentityBinding(sidecar={"name": "identity", "image": "sidecar:1.0"})

        register_identity_resolver("stub", _resolver)
        request = _request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})

        result = resolve_identity_binding(request, _app_config(resolver="stub"), "caller-a")

        assert isinstance(result, IdentityBinding)
        assert result.sidecar == {"name": "identity", "image": "sidecar:1.0"}
        assert captured == {"ref": "prod-reader", "caller": "caller-a"}

    def test_resolver_lookup_is_case_insensitive(self):
        register_identity_resolver("stub", lambda req, cfg, caller: IdentityBinding())
        request = _request(extensions={IDENTITY_BINDING_KEY: "prod-reader"})
        result = resolve_identity_binding(request, _app_config(resolver="STUB"), "caller-a")
        assert isinstance(result, IdentityBinding)
