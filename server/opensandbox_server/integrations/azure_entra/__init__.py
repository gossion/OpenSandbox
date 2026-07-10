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

"""Microsoft Entra Agent ID identity-resolver adapter.

An optional, vendor-specific integration loaded only when the operator sets
``[identity] resolver = "azure_entra"``. The neutral core discovers it by name
via ``importlib`` and calls :func:`register`; nothing in the core imports this
package directly.

Public API mirrors ``integrations.renew_intent``: a ``register()`` entrypoint
plus the resolver it binds into the neutral registry.
"""

from __future__ import annotations

from opensandbox_server.integrations.azure_entra.config import AzureEntraConfig
from opensandbox_server.integrations.azure_entra.resolver import resolve
from opensandbox_server.services.k8s.identity_helper import register_identity_resolver

# Name the operator selects with ``[identity] resolver = "<RESOLVER_NAME>"``.
# Must match this package's import name so the core can load it by that name.
RESOLVER_NAME = "azure_entra"


def register() -> None:
    """Bind this adapter's resolver into the neutral identity registry.

    Called once at startup by the core when this adapter is selected. Idempotent
    enough for repeated calls: the registry simply overwrites the same name.
    """
    register_identity_resolver(RESOLVER_NAME, resolve)


__all__ = ["AzureEntraConfig", "RESOLVER_NAME", "register", "resolve"]
