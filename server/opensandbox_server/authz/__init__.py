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

"""Authorization stores for server-side access decisions.

Currently hosts the identity-grants store: a ``caller principal -> {binding
refs}`` map that gates which agent-identity bindings a caller may request.
"""

from opensandbox_server.authz.identity_grants import (
    DEFAULT_IDENTITY_GRANTS_CONFIG_PATH,
    IDENTITY_GRANTS_CONFIG_ENV_VAR,
    FileIdentityGrantStore,
    IdentityGrantStore,
    resolve_identity_grants_path,
)

__all__ = [
    "IdentityGrantStore",
    "FileIdentityGrantStore",
    "DEFAULT_IDENTITY_GRANTS_CONFIG_PATH",
    "IDENTITY_GRANTS_CONFIG_ENV_VAR",
    "resolve_identity_grants_path",
]
