# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Asama Inc.

"""Failed intermediate probes must not poison objecttype_cache."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from redpool.cache import InMemoryCache
from redpool.proxy import RedfishProxy, ResourceType


def _proxy() -> RedfishProxy:
    proxy = RedfishProxy.__new__(RedfishProxy)
    proxy.logger = logging.getLogger("test.objecttype_cache")
    proxy.objecttype_cache = InMemoryCache(ttl_seconds=86400, name="objecttype")
    return proxy


class _SwitchingClient:
    """Fake Redfish client whose responses can change between requests."""

    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get_base_url(self) -> str:
        return "https://bmc.example.com"

    def get(self, path: str, args=None, headers=None):
        self.calls.append(path)
        return self.responses[path]


def _resp(status: int, body: object) -> object:
    if isinstance(body, dict):
        return SimpleNamespace(status=status, dict=body)

    class _BadJsonResp:
        def __init__(self, code: int) -> None:
            self.status = code

        @property
        def dict(self):
            raise ValueError("not JSON")

    return _BadJsonResp(status)


@pytest.mark.parametrize(
    "failure_response",
    [
        None,
        _resp(401, {"error": "Unauthorized"}),
        _resp(403, {"error": "Forbidden"}),
        _resp(500, {"error": "Internal Server Error"}),
        _resp(200, "<html>unexpected</html>"),
    ],
    ids=["none", "401", "403", "500", "non-json-200"],
)
def test_failed_probe_does_not_poison_objecttype_cache(
    failure_response: object,
) -> None:
    proxy = _proxy()
    # Chassis/LogServices is not in get_collection_mapping, so it is probed via GET.
    collection_path = "/redfish/v1/Chassis/1/LogServices"
    cache_key = f"objecttype:https://bmc.example.com:{collection_path}"

    client = _SwitchingClient(
        {
            "/redfish/v1/Chassis/1": _resp(
                200, {"@odata.type": "#Chassis.v1_20_0.Chassis"}
            ),
            collection_path: failure_response,
        }
    )

    proxy.get_normalizer_for_path(collection_path, client)
    assert proxy.objecttype_cache.get(cache_key) is None

    # Once the BMC responds cleanly, the next request probes and caches COLLECTION.
    client.responses[collection_path] = _resp(
        200, {"@odata.type": "#LogServiceCollection.LogServiceCollection"}
    )
    proxy.get_normalizer_for_path(collection_path, client)
    assert proxy.objecttype_cache.get(cache_key) == ResourceType.COLLECTION
    assert client.calls.count(collection_path) == 2


def test_valid_200_without_odata_type_still_caches_resource() -> None:
    proxy = _proxy()
    chassis_path = "/redfish/v1/Chassis/1"
    cache_key = f"objecttype:https://bmc.example.com:{chassis_path}"
    client = _SwitchingClient({chassis_path: _resp(200, {"Id": "1"})})

    proxy.get_normalizer_for_path(chassis_path, client)
    assert proxy.objecttype_cache.get(cache_key) == ResourceType.RESOURCE
    assert client.calls == [chassis_path]

    # Second call uses the cache without probing the BMC again.
    proxy.get_normalizer_for_path(chassis_path, client)
    assert client.calls == [chassis_path]
