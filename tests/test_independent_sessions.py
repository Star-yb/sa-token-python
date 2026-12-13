import asyncio

import pytest

from sa_token import SaTokenException, StpUtil
from sa_token.sync import StpUtilSync, run_sync


async def test_guest_is_not_a_login(manager):
    guest = await StpUtil.create_anonymous_session()
    assert guest.id != (await StpUtil.create_anonymous_session()).id
    assert 1790 <= await guest.get_timeout() <= 1800
    assert await StpUtil.get_anonymous_session("missing") is None
    assert not await StpUtil.is_login(guest.id)
    await guest.set("cart", ["book"])
    assert await manager.stp("admin").get_anonymous_session(guest.id) is None
    assert await StpUtil.get_custom_session(guest.id, create=False) is None
    assert await StpUtil.get_session(guest.id, create=False) is None
    assert await (await StpUtil.get_anonymous_session(guest.id)).get("cart") == ["book"]
    await StpUtil.delete_anonymous_session(guest.id)
    assert await StpUtil.get_anonymous_session(guest.id) is None
    with pytest.raises(SaTokenException):
        await guest.set("cart", [])
    assert await guest.get("cart") == ["book"]


async def test_custom_namespace_and_stale_handles(manager):
    first = await StpUtil.get_custom_session("a:b", namespace="orders", timeout=-1)
    other = await StpUtil.get_custom_session("a:b", namespace="drafts", timeout=60)
    assert await manager.stp("admin").get_custom_session(
        "a:b", namespace="orders", create=False
    ) is None
    await first.set("key", 1)
    assert not await other.has("key")
    assert await first.get_timeout() == -1
    await StpUtil.delete_custom_session("a:b", namespace="orders")
    new = await StpUtil.get_custom_session("a:b", namespace="orders")
    assert not await first.refresh()
    assert await first.get_timeout() == -2
    with pytest.raises(SaTokenException):
        await first.set("old", True)
    assert await new.refresh() and not await new.keys()
    assert await other.refresh()


@pytest.mark.parametrize("backend", ["memory", "redis"])
async def test_independent_cas_expiry_and_refresh(manager, backend):
    if backend == "redis":
        from fakeredis.aioredis import FakeRedis

        from sa_token.storage import RedisStorage

        client = FakeRedis(decode_responses=True)
        manager.storage = RedisStorage(client)
    try:
        logic = manager.stp()
        sessions = await asyncio.gather(*(
            logic.get_custom_session("task", timeout=90) for _ in range(5)
        ))
        reader = await logic.get_custom_session("task", timeout=-1)
        await asyncio.gather(*(s.set(str(i), i) for i, s in enumerate(sessions)))
        assert not await reader.keys()
        assert await reader.refresh()
        assert len(await reader.keys()) == 5
        await reader.set("value", 23)
        assert 80 <= await reader.get_timeout() <= 90
        key = manager.config.make_key("login", "custom-session:default", "task")
        await manager.storage.expire(key, 0)
        assert not await reader.refresh()
        with pytest.raises(SaTokenException):
            await reader.set("value", 24)
        assert await logic.get_custom_session("task", create=False) is None
    finally:
        if backend == "redis":
            await client.aclose()


@pytest.mark.parametrize("timeout", [0, -2, True, 0.5])
async def test_invalid_session_timeout(stp, timeout):
    with pytest.raises(SaTokenException):
        await stp.create_anonymous_session(timeout=timeout)
    with pytest.raises(SaTokenException):
        await stp.get_custom_session("id", timeout=timeout)


@pytest.mark.parametrize("namespace", [None, "", " ", "orders:a"])
async def test_invalid_namespace(stp, namespace):
    with pytest.raises(SaTokenException):
        await stp.get_custom_session("b", namespace=namespace)


def test_sync_independent_sessions(manager):
    guest = StpUtilSync.create_anonymous_session()
    run_sync(guest.set("locale", "zh"))
    assert run_sync(StpUtilSync.get_anonymous_session(guest.id).get("locale")) == "zh"
    StpUtilSync.delete_anonymous_session(guest.id)
    draft = StpUtilSync.get_custom_session("draft")
    StpUtilSync.delete_custom_session(draft.id)
    assert not run_sync(draft.refresh())
