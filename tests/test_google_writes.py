"""Google writes use the real HTTP verbs, a reset clears every bonus, devices link to their child."""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest

from custom_components.familylink import devices
from custom_components.familylink.button import CancelTimeBonusButton
from custom_components.familylink.client.api import FamilyLinkClient


class Response:
    def __init__(self, status=200):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self):
        return "[]"


class Session:
    """Records (verb, url); anything in ``refuse`` answers 404."""

    def __init__(self):
        self.calls = []
        self.refuse = set()

    def __getattr__(self, verb):
        if verb not in ("get", "post", "put", "delete"):
            raise AttributeError(verb)

        def call(url, **kwargs):
            self.calls.append((verb, url, kwargs.get("params")))
            return Response(404 if any(part in url for part in self.refuse) else 200)

        return call


@pytest.fixture
def session():
    return Session()


@pytest.fixture
def client(session, monkeypatch):
    client = FamilyLinkClient.__new__(FamilyLinkClient)

    async def get_session():
        return session

    async def slot_id(*args, **kwargs):
        return None

    monkeypatch.setattr(client, "is_authenticated", lambda: True)
    monkeypatch.setattr(client, "_get_session", get_session)
    monkeypatch.setattr(client, "_get_cookie_header", lambda: "cookie")
    monkeypatch.setattr(client, "_async_get_weekly_bedtime_slot_id", slot_id)
    return client


def test_a_bonus_is_cancelled_with_a_real_delete(client, session):
    assert asyncio.run(client.async_cancel_time_bonus("override-1", "child1"))
    ((verb, url, params),) = session.calls
    assert verb == "delete" and url.endswith("timeLimitOverride/override-1") and params is None


def test_an_override_is_removed_with_a_real_delete(client, session):
    assert asyncio.run(client._async_delete_time_limit_override("child1", "override-1"))
    ((verb, url, params),) = session.calls
    assert verb == "delete" and "httpMethod" not in url and params is None


def test_weekly_bedtime_is_written_with_a_real_put(client, session):
    assert asyncio.run(client.async_set_bedtime("20:00", "07:00", day=1, account_id="child1", scope="weekly"))
    ((verb, url, params),) = session.calls
    assert verb == "put" and url.endswith("timeLimit:update") and params is None


def test_a_refused_write_is_reported(client, session):
    session.refuse.add("timeLimitOverride")
    assert asyncio.run(client.async_cancel_time_bonus("override-1", "child1")) is False


def overrides(now):
    return [[
        ["first", str(now), 10, "device1"],
        ["second", str(now + 1), 10, "device1"],
        ["chromebook", str(now), 6, "device1"],
        ["other-device", str(now), 10, "device2"],
        ["a-lock", str(now), 1, "device1"],
        ["last-week", str(now - 7 * 86400000), 10, "device1"],
    ]]


def press(client):
    async def refresh():
        pass

    coordinator = SimpleNamespace(
        client=client,
        async_request_refresh=refresh,
        data={"children_data": [{"child_id": "child1", "devices_time_data": {"device1": {"bonus_override_id": "second"}}}]},
    )
    button = CancelTimeBonusButton(coordinator, {"id": "device1", "name": "Tablet"}, "child1", "Child")
    asyncio.run(button.async_press())


def test_reset_cancels_every_bonus_of_the_day_and_nothing_else(client, session, monkeypatch):
    async def data(account_id):
        return overrides(int(time.time() * 1000))

    monkeypatch.setattr(client, "_async_fetch_time_limit_data", data)
    press(client)
    assert {url.rsplit("/", 1)[1] for _, url, _ in session.calls} == {"first", "second", "chromebook"}


def test_reset_falls_back_to_the_reported_bonus(client, session, monkeypatch):
    async def data(account_id):
        return None

    monkeypatch.setattr(client, "_async_fetch_time_limit_data", data)
    press(client)
    assert [url.rsplit("/", 1)[1] for _, url, _ in session.calls] == ["second"]


def test_devices_link_to_the_child_with_the_key_home_assistant_supports(monkeypatch):
    coordinator = SimpleNamespace(child_device_ids={"child1": "registry-id"})
    monkeypatch.setattr(devices, "SUPPORTS_VIA_DEVICE_ID", True)
    assert devices.via_child(coordinator, "child1") == {"via_device_id": "registry-id"}
    assert devices.via_child(coordinator, "unknown") == {}
    monkeypatch.setattr(devices, "SUPPORTS_VIA_DEVICE_ID", False)
    assert devices.via_child(coordinator, "child1") == {"via_device": ("familylink", "child1")}
