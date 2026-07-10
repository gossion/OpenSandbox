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

"""Tests for the identity-grants authorization store.

Mirrors test_tenants.py in structure. Exercises path resolution, TOML parsing,
the file-backed store, and — most importantly — the deny-by-default security
property that closes cross-caller impersonation.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from opensandbox_server.authz.identity_grants import (
    FileIdentityGrantStore,
    _parse_grants_file,
    resolve_identity_grants_path,
)


SAMPLE_TOML = """\
[[grants]]
caller = "team-alpha"
bindings = ["prod-reader", "staging-writer"]

[[grants]]
caller = "team-beta"
bindings = ["prod-reader"]
"""

DUPLICATE_CALLER_TOML = """\
[[grants]]
caller = "team-a"
bindings = ["ref-1"]

[[grants]]
caller = "team-a"
bindings = ["ref-2"]
"""

BLANK_BINDING_TOML = """\
[[grants]]
caller = "team-a"
bindings = [""]
"""


# --- resolve_identity_grants_path ---


def test_resolve_path_explicit():
    assert resolve_identity_grants_path("/etc/grants.toml") == Path("/etc/grants.toml")


def test_resolve_path_env(monkeypatch):
    monkeypatch.setenv("SANDBOX_IDENTITY_GRANTS_CONFIG_PATH", "/tmp/g.toml")
    assert resolve_identity_grants_path() == Path("/tmp/g.toml")


def test_resolve_path_default(monkeypatch):
    monkeypatch.delenv("SANDBOX_IDENTITY_GRANTS_CONFIG_PATH", raising=False)
    p = resolve_identity_grants_path()
    assert p == Path.home() / ".opensandbox" / "identity_grants.toml"


# --- _parse_grants_file ---


def test_parse_grants_file(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    grants = _parse_grants_file(f)
    assert grants["team-alpha"] == frozenset({"prod-reader", "staging-writer"})
    assert grants["team-beta"] == frozenset({"prod-reader"})


def test_parse_grants_file_duplicate_caller(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(DUPLICATE_CALLER_TOML)
    with pytest.raises(ValueError, match="Duplicate caller"):
        _parse_grants_file(f)


def test_parse_grants_file_blank_binding(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(BLANK_BINDING_TOML)
    with pytest.raises(ValueError, match="blank or non-string"):
        _parse_grants_file(f)


# --- FileIdentityGrantStore ---


def test_store_start_and_authorize(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        assert store.ready()
        assert store.authorize("team-alpha", "prod-reader") is True
        assert store.authorize("team-alpha", "staging-writer") is True
        assert store.authorize("team-beta", "prod-reader") is True
    finally:
        store.close()


def test_store_deny_unknown_caller(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        assert store.authorize("team-unknown", "prod-reader") is False
    finally:
        store.close()


def test_store_deny_unknown_binding(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        assert store.authorize("team-alpha", "nonexistent-ref") is False
    finally:
        store.close()


def test_store_deny_none_caller(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        assert store.authorize(None, "prod-reader") is False
    finally:
        store.close()


def test_store_cross_caller_impersonation_denied(tmp_path):
    """The key security property: caller B cannot obtain caller A's binding.

    team-beta is granted only 'prod-reader'. It must NOT be able to obtain
    'staging-writer', which is granted exclusively to team-alpha.
    """
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        # team-alpha legitimately has staging-writer ...
        assert store.authorize("team-alpha", "staging-writer") is True
        # ... but team-beta, naming the same ref, is denied.
        assert store.authorize("team-beta", "staging-writer") is False
    finally:
        store.close()


def test_store_start_file_not_found(tmp_path):
    store = FileIdentityGrantStore(tmp_path / "missing.toml")
    with pytest.raises(FileNotFoundError):
        store.start()


def test_store_hot_reload(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        assert store.authorize("team-gamma", "new-ref") is False
        time.sleep(0.05)
        f.write_text("""\
[[grants]]
caller = "team-gamma"
bindings = ["new-ref"]
""")
        store._reload()
        assert store.authorize("team-gamma", "new-ref") is True
        # Old grants are gone after reload.
        assert store.authorize("team-alpha", "prod-reader") is False
    finally:
        store.close()


def test_store_reload_bad_file_keeps_previous(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        f.write_text("invalid toml [[[")
        store._reload()
        assert store.authorize("team-alpha", "prod-reader") is True
    finally:
        store.close()


def test_store_reload_deleted_clears(tmp_path):
    f = tmp_path / "grants.toml"
    f.write_text(SAMPLE_TOML)
    store = FileIdentityGrantStore(f)
    store.start()
    try:
        f.unlink()
        store._reload()
        assert store.authorize("team-alpha", "prod-reader") is False
    finally:
        store.close()
