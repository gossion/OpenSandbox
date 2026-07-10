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

"""Identity-grants authorization store.

Maps a caller principal (the tenant name resolved from the request's API key,
see ``tenants/context.py``) to the set of agent-identity binding refs it is
permitted to request. The store answers a single question:

    ``authorize(caller_principal, binding_ref) -> bool``

**Deny-by-default.** An unknown caller, an unknown binding ref, or a ``None``
caller all yield ``False``. This closes cross-caller impersonation: a caller may
only obtain a binding it has been explicitly granted, never one that merely
exists. The resolver (see ``services/k8s/identity_helper.py``) runs only after
this gate has passed.

File format (TOML), mirroring ``tenants.toml``::

    [[grants]]
    caller = "team-alpha"
    bindings = ["prod-reader", "staging-writer"]

    [[grants]]
    caller = "team-beta"
    bindings = ["prod-reader"]
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Dict, FrozenSet, Optional, Protocol, runtime_checkable

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[import]

logger = logging.getLogger(__name__)

IDENTITY_GRANTS_CONFIG_ENV_VAR = "SANDBOX_IDENTITY_GRANTS_CONFIG_PATH"
DEFAULT_IDENTITY_GRANTS_CONFIG_PATH = Path.home() / ".opensandbox" / "identity_grants.toml"


@runtime_checkable
class IdentityGrantStore(Protocol):
    """Abstraction for identity-binding authorization decisions.

    Callers depend only on this interface, not on any specific config source.
    Implementations may be backed by a local file, an HTTP endpoint, or any
    other grant store.
    """

    def authorize(self, caller_principal: Optional[str], binding_ref: str) -> bool:
        """Return True only if ``caller_principal`` is explicitly granted ``binding_ref``.

        Deny-by-default: a ``None``/unknown caller or an unknown ref returns False.
        """
        ...

    def ready(self) -> bool:
        """True once the store has loaded initial state and can serve decisions."""
        ...

    def start(self) -> None:
        """Start background resources (watchers). Called once at server startup."""
        ...

    def close(self) -> None:
        """Release resources (threads). Called on server shutdown."""
        ...


def resolve_identity_grants_path(path: Optional[str | Path] = None) -> Path:
    if path:
        return Path(path).expanduser()
    env = os.environ.get(IDENTITY_GRANTS_CONFIG_ENV_VAR)
    if env:
        return Path(env).expanduser()
    return DEFAULT_IDENTITY_GRANTS_CONFIG_PATH


def _parse_grants_file(path: Path) -> Dict[str, FrozenSet[str]]:
    """Parse the grants TOML into a ``caller -> frozenset(binding refs)`` map."""
    with open(path, "rb") as f:
        data = tomllib.load(f)

    grants: Dict[str, FrozenSet[str]] = {}

    for raw in data.get("grants", []):
        caller = raw["caller"]
        bindings = raw["bindings"]

        if not caller or not isinstance(caller, str):
            raise ValueError("Grant entry 'caller' must be a non-empty string.")

        if not isinstance(bindings, list):
            raise ValueError(
                f"Grant '{caller}' bindings must be a list, got {type(bindings).__name__}."
            )

        refs: set[str] = set()
        for ref in bindings:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError(f"Grant '{caller}' has a blank or non-string binding ref.")
            refs.add(ref)

        if caller in grants:
            raise ValueError(f"Duplicate caller in identity grants: '{caller}'.")

        grants[caller] = frozenset(refs)

    return grants


class FileIdentityGrantStore:
    """IdentityGrantStore backed by a local TOML file with hot-reload via polling."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self._path = resolve_identity_grants_path(path)
        self._lock = threading.Lock()
        self._grants: Dict[str, FrozenSet[str]] = {}
        self._ready = False
        self._watcher_stop = threading.Event()
        self._watcher_thread: Optional[threading.Thread] = None

    @property
    def path(self) -> Path:
        return self._path

    def authorize(self, caller_principal: Optional[str], binding_ref: str) -> bool:
        if not caller_principal:
            return False
        with self._lock:
            allowed = self._grants.get(caller_principal)
        return allowed is not None and binding_ref in allowed

    def ready(self) -> bool:
        return self._ready

    def start(self) -> None:
        self._load()
        self._watcher_thread = threading.Thread(
            target=self._watch_loop, daemon=True, name="identity-grants-file-watcher"
        )
        self._watcher_thread.start()

    def close(self) -> None:
        self._watcher_stop.set()
        if self._watcher_thread and self._watcher_thread.is_alive():
            self._watcher_thread.join(timeout=5)

    def _load(self) -> None:
        if not self._path.exists():
            raise FileNotFoundError(f"Identity grants config not found: {self._path}")

        grants = _parse_grants_file(self._path)

        with self._lock:
            self._grants = grants
            self._ready = True

        logger.info("Loaded identity grants for %d caller(s) from %s", len(grants), self._path)

    def _reload(self) -> None:
        try:
            grants = _parse_grants_file(self._path)

            with self._lock:
                self._grants = grants

            logger.info(
                "Reloaded identity grants for %d caller(s) from %s", len(grants), self._path
            )

        except FileNotFoundError:
            with self._lock:
                self._grants = {}
            logger.warning(
                "Identity grants config deleted: %s — all grants invalidated", self._path
            )

        except Exception:
            logger.exception("Failed to reload identity grants config — keeping previous state")

    def _watch_loop(self) -> None:
        last_mtime: Optional[float] = None
        try:
            last_mtime = self._path.stat().st_mtime
        except OSError:
            pass

        while not self._watcher_stop.wait(timeout=2.0):
            try:
                current_mtime = self._path.stat().st_mtime
            except OSError:
                if last_mtime is not None:
                    self._reload()
                    last_mtime = None
                continue

            if last_mtime is None or current_mtime != last_mtime:
                last_mtime = current_mtime
                self._reload()
