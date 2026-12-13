import asyncio
import json
import os
import uuid
from unittest.mock import AsyncMock, Mock

import pytest
from fakeredis import FakeServer
from fakeredis.aioredis import FakeRedis
from redis.asyncio import Redis

from sa_token import Event, EventData, SaTokenConfig, SaTokenManager
from sa_token.online import OnlineManager, RedisOfflineBridge
from sa_token.storage import RedisStorage


@pytest.fixture
async def workers():
    prefix = f"test:{uuid.uuid4().hex}:"
    port = os.getenv("SA_TOKEN_CI_REDIS_PORT")
    if port:
        clients = [Redis(host="127.0.0.1", port=int(port), decode_responses=True) for _ in range(2)]
    else:
        server = FakeServer()
        clients = [FakeRedis(server=server, decode_responses=True) for _ in range(2)]
    try:
        yield [
            (SaTokenManager(SaTokenConfig(storage_key_prefix=prefix), RedisStorage(client)), client)
            for client in clients
        ]
    finally:
        for client in clients:
            await client.aclose()


@pytest.mark.parametrize("action", ["logout", "kickout", "replaced"])
async def test_offline_across_workers(workers, action):
    (first, a), (second, b) = workers
    local, remote = AsyncMock(), AsyncMock()
    left = OnlineManager(first, closer=local)
    right = OnlineManager(second, closer=remote)
    admin = OnlineManager(second, closer=remote, login_type="admin")
    token = await first.stp().login("user", device="web", device_id="A")
    await second.stp().login("user", device="web", device_id="B")
    await left.register("user", "first", device="web", device_id="A")
    await right.register("user", "second", device="web", device_id="A")
    await right.register("user", "other-device", device="web", device_id="B")
    await admin.register("user", "other-type", device="web", device_id="A")
    events = asyncio.Queue()
    second.on(Event.ALL, events.put_nowait)
    a.publish = Mock(wraps=a.publish)
    b.publish = Mock(wraps=b.publish)
    async with RedisOfflineBridge(first, a) as bridge, RedisOfflineBridge(second, b):
        await bridge.start()
        await getattr(first.stp(), action)("user", device_id="A")
        received = await asyncio.wait_for(events.get(), 2)
        assert received.remote and received.event.value == action
        assert received.device_id == "A"
        assert not await second.stp().is_login(token)
        local.assert_awaited_once_with("first")
        remote.assert_awaited_once_with("second")
        assert right.local_connections("user") == ["other-device"]
        assert admin.local_connections("user") == ["other-type"]
        a.publish.assert_called_once()
        assert token not in a.publish.call_args.args[1]
        b.publish.assert_not_called()
    await bridge.aclose()
    await first.stp().logout("user")
    a.publish.assert_called_once()
    assert await a.ping()


async def test_redis_bridge_restart_and_filtering(workers):
    (first, a), (second, b) = workers
    bridge = RedisOfflineBridge(first, a, channel=f"{first.config.storage_key_prefix}custom")
    async with bridge:
        sub = bridge._sub
    assert sub.connection is None
    incoming = asyncio.Queue()
    second.on(Event.ALL, incoming.put_nowait)
    outgoing = []
    first.on(Event.ALL, outgoing.append)
    async with bridge, RedisOfflineBridge(second, b, channel=bridge.channel):
        await a.publish(bridge.channel, "broken")
        await a.publish(bridge.channel, json.dumps({
            "origin": "x", "event": "kickout", "login_id": "u", "login_type": "login",
            "timestamp": 1, "device": None,
        }))
        await first.events.emit(EventData(Event.LOGOUT, "ignored", token_fingerprint="fp"))
        await first.events.emit(EventData(Event.KICKOUT, "u", detail={"extra": "local"}))
        event = await asyncio.wait_for(incoming.get(), 2)
        assert event.event == Event.KICKOUT and event.login_id == "u" and event.detail == {}
        await second.events.emit(EventData(Event.REPLACED, "reply"))
        # 等待回程消息，确保发送方已处理之前的自身消息。
        async def wait_reply():
            while not outgoing[-1].remote:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(wait_reply(), 2)
        assert [data.login_id for data in outgoing] == ["ignored", "u", "reply"]


async def test_bridge_resubscribes_after_disconnect(workers, monkeypatch):
    (first, a), (second, b) = workers
    bridge = RedisOfflineBridge(second, b)
    received = asyncio.Queue()
    second.on(Event.KICKOUT, received.put_nowait)
    subscribed = asyncio.Event()
    subscribe = bridge._subscribe

    async def reconnect():
        sub = await subscribe()
        subscribed.set()
        return sub

    async def interrupted():
        raise ConnectionError("offline")
        yield  # pragma: no cover

    async with RedisOfflineBridge(first, a), bridge:
        monkeypatch.setattr(bridge, "_subscribe", reconnect)
        monkeypatch.setattr(bridge._sub, "listen", interrupted)
        await asyncio.wait_for(subscribed.wait(), 4)
        await first.events.emit(EventData(Event.KICKOUT, "after-reconnect"))
        event = await asyncio.wait_for(received.get(), 2)
        assert event.remote and event.login_id == "after-reconnect"
