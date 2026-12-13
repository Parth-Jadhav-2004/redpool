# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Asama Inc.

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from redfish.rest.v1 import RestRequest, RestResponse

from redpool.cache import InMemoryCache
from redpool.proxy import RedfishProxy, ServerMetadata
from redpool.redfish_client import CachedRedfishClient
from redpool.responses import RawBody

PATH = "/redfish/v1/Systems"


def _client():
    base = Mock()
    base.get_base_url.return_value = "https://bmc"
    base.get.return_value = SimpleNamespace(status=200, dict={"Members": [{"Id": "1"}]})
    return base, CachedRedfishClient(
        base, InMemoryCache(ttl_seconds=300), logging.getLogger(__name__)
    )


def test_cache_serializes_once_and_detaches_nested_data():
    base, client = _client()
    with patch.object(json, "dumps", wraps=json.dumps) as dumps:
        first = client.get(PATH)
        first.dict["Members"][0]["Id"] = "caller"
        base.get.return_value.dict["Members"].clear()
        for _ in range(2):
            hit = client.get(PATH)
            assert hit is not first
            assert hit.dict == {"Members": [{"Id": "1"}]}
        assert dumps.call_count == 1
    base.get.assert_called_once()


@pytest.mark.parametrize(
    "shared_miss", [True, False], ids=["same-response", "cache-hits"]
)
def test_concurrent_readers_have_independent_bodies(shared_miss):
    client, release = _sdk_client()
    first = client.get(PATH)
    ready = Barrier(4, timeout=5)

    def read_and_mutate(index):
        ready.wait()
        response = first if shared_miss else client.get(PATH)
        member = response.dict["Members"][0]
        member["Id"] = index
        ready.wait()
        return member["Id"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(read_and_mutate, range(4))) == list(range(4))
    assert client.get(PATH).dict == {"Members": [{"Id": "1"}]}
    client.base_client.get.assert_called_once()
    release.assert_called_once()


def _sdk_client(headers=None):
    base, client = _client()
    release = Mock()
    http = SimpleNamespace(
        content=b'{"Members":[{"Id":"1"}]}',
        status_code=200,
        headers=headers if headers is not None else {},
        raw=SimpleNamespace(release_conn=release),
    )
    base.get.return_value = RestResponse(RestRequest(PATH), http)
    return client, release


@pytest.mark.parametrize(
    "read", [lambda response: response.dict, RedfishProxy._upstream_body]
)
def test_sdk_snapshot_decodes_once_and_isolates_copies(read):
    client, release = _sdk_client()
    expected = {"Members": [{"Id": "1"}]}
    with patch.object(json, "loads", wraps=json.loads) as loads:
        first = client.get(PATH)
        duplicate = copy(first)
        assert first.read == first.text == json.dumps(expected)
        read(first)["Members"].clear()
        assert loads.call_count == 1
        assert read(duplicate) == expected
        assert read(first) == expected
        assert read(client.get(PATH)) == expected
    release.assert_called_once()


def test_changed_response_does_not_use_the_original_parse():
    client, _ = _sdk_client()
    first = client.get(PATH)
    first.text = "<xml/>"
    assert RedfishProxy._upstream_body(first) == RawBody(b"<xml/>", "application/json")
    other, _ = _sdk_client()
    changed = other.get(PATH)
    changed.read = '{"edited": true}'
    assert changed.dict == {"edited": True}
    assert client.get(PATH).dict == {"Members": [{"Id": "1"}]}


def test_expired_snapshot_is_refetched_without_extending_ttl():
    with patch("redpool.cache.time.time", return_value=0) as clock:
        base, client = _client()
        assert client.get(PATH).dict["Members"][0]["Id"] == "1"
        base.get.return_value.dict["Members"][0]["Id"] = "2"
        clock.return_value = 299
        assert client.get(PATH).dict["Members"][0]["Id"] == "1"
        clock.return_value = 301
        assert client.get(PATH).dict["Members"][0]["Id"] == "2"
    assert base.get.call_count == 2


@pytest.mark.parametrize("etag", ['W/"rev-1"', '"rev-2"', None])
def test_cacheable_get_replays_only_upstream_etag_on_miss_and_hit(etag):
    headers = {
        "retry-after": "30",
        "x-auth-token": "test-token",
        "location": "/session",
        "www-authenticate": "Basic",
    }
    if etag is not None:
        headers["etag"] = etag
    client, release = _sdk_client(headers)
    release.side_effect = headers.clear
    proxy = RedfishProxy()
    metadata = ServerMetadata(hostname="bmc", vendor="Dell", model="test")

    for _ in range(2):
        _, _, status, _, forwarded = proxy.proxy_request(
            PATH, backend_client=client, server_metadata=metadata
        )
        assert status == 200
        assert forwarded == ({"ETag": etag} if etag is not None else {})
    client.base_client.get.assert_called_once()
    release.assert_called_once()
