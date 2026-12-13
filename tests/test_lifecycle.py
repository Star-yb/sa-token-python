"""登录生命周期与两个公共门面的行为契约。"""

from __future__ import annotations

import asyncio
import inspect

import pytest

from sa_token import Event, SaTokenException, SecurityException, StpUtil, sa_token_context
from sa_token.storage import MemoryStorage
from sa_token.sync import StpUtilSync


async def test_immediate_expiry_cannot_reserve_a_key() -> None:
    storage = MemoryStorage()
    for ttl in (0, -2):
        assert not await storage.set_if_absent("key", "value", ttl)
        assert await storage.ttl("key") == -2


@pytest.mark.parametrize("name", ["timeout", "refresh_token_timeout"])
def test_builder_rejects_immediately_expiring_credentials(build_manager, name):
    with pytest.raises(ValueError, match=name):
        build_manager(**{name: 0})


@pytest.mark.parametrize("timeout", [0, -2, True, 1.5])
async def test_invalid_login_timeout_does_not_replace_current_login(build_manager, timeout):
    stp = build_manager(is_concurrent=False).stp()
    original = await stp.login("u")
    with pytest.raises(SaTokenException, match="timeout"):
        await stp.login("u", timeout=timeout)
    assert await stp.is_login(original)


async def test_active_time_slides_even_for_permanent_tokens(build_manager, monkeypatch):
    stp = build_manager(timeout=-1, active_timeout=10, auto_renew=False).stp()
    clock = 10_000
    monkeypatch.setattr("sa_token.stp_logic.now_ms", lambda: clock)
    token = await stp.login("u")
    clock += 8_000
    assert await stp.check_login(token) == "u"
    clock += 8_000
    assert await stp.is_login(token)
    assert await stp.get_token_last_active_time(token) == clock
    clock += 10_001
    assert not await stp.is_login(token)


async def test_expired_terminal_does_not_evict_an_active_one(build_manager):
    stp = build_manager(max_login_count=2).stp()
    first = await stp.login("u", device="web")
    expired = await stp.login("u", device="ios")
    await stp.storage.expire(stp._token_key(expired), 0)
    assert await stp.get_token_value_list_by_login_id("u") == [first]
    last = await stp.login("u", device="android")
    assert await stp.get_token_value_list_by_login_id("u") == [first, last]


async def test_parallel_logins_respect_sharing_and_capacity(build_manager):
    shared = build_manager().stp()
    results = await asyncio.gather(*(shared.login("u") for _ in range(4)))
    assert len(set(results)) == 1
    assert await shared.search_token_value() == [results[0]]

    independent = build_manager(is_share=False, max_login_count=2).stp()
    await asyncio.gather(*(independent.login("u") for _ in range(4)))
    terminals = await independent.get_terminal_list("u")
    assert [item.index for item in terminals] == [3, 4]
    assert await independent.search_token_value() == sorted(item.token for item in terminals)


async def test_same_device_refresh_pairs_are_retired_together(stp):
    first = await stp.login_with_refresh("u", device="web")
    second = await stp.login_with_refresh("u", device="web")
    assert first.access_token == second.access_token
    await stp.kickout_by_token(first.access_token)
    for pair in (first, second):
        with pytest.raises(SecurityException):
            await StpUtil.refresh_access_token(pair.refresh_token)


async def test_failed_allocation_keeps_previous_login(build_manager):
    stp = build_manager(is_concurrent=False).stp()
    first = await stp.login("u")
    other = await stp.login("other")
    with pytest.raises(SaTokenException):
        await stp.login("u", token_value=other)
    assert await stp.is_login(first)


async def test_idle_login_is_not_reused_or_counted_by_read_only_queries(build_manager, monkeypatch):
    stp = build_manager(active_timeout=10).stp()
    clock = 10_000
    monkeypatch.setattr("sa_token.stp_logic.now_ms", lambda: clock)
    old = await stp.login("u")
    clock += 11_000
    assert await stp.get_terminal_list("u") == []
    assert await stp.search_token_value() == []
    assert await stp.get_offline_reason(old) is None
    assert await stp.login("u") != old
    assert not await stp.renew_timeout(old, 90)


async def test_renew_preserves_other_devices_and_updates_dependent_ttls(build_manager):
    manager = build_manager(timeout=60, active_timeout=30)
    stp = manager.stp()
    renewals = []
    manager.on(Event.RENEW, renewals.append)
    long = await stp.login("u", device="app", timeout=600)
    short = await stp.login("u", device="web")
    session = await stp.get_session("u")
    await session.set("name", "alice")
    assert await stp.storage.ttl(stp._session_key("u")) > 500
    await stp.get_token_session(short)
    assert await stp.renew_timeout(short, 120)
    assert await stp.storage.ttl(stp._token_session_key(short)) > 110
    assert await stp.storage.ttl(stp._last_active_key(short)) > 110
    assert await stp.storage.ttl(stp._session_key("u")) > 500
    assert len(renewals) == 1
    assert await stp.renew_timeout(long, -1)
    await session.set("name", "bob")
    assert await stp.storage.ttl(stp._session_key("u")) == -1
    assert await stp.renew_timeout(long, 90)
    assert 110 <= await stp.get_session_timeout("u") <= 120


async def test_old_token_session_handle_observes_renewal(stp):
    token = await stp.login("u", timeout=600)
    session = await stp.get_token_session(token)
    assert await stp.renew_timeout(token, 120)
    await session.set("step", 2)
    assert 110 <= await stp.get_token_session_timeout(token) <= 120


async def test_safe_window_ends_with_login(stp):
    token = await stp.login("u")
    await stp.open_safe(token, "pay", 120)
    await stp.logout("u")
    assert await stp.get_safe_time(token, "pay") == -2
    assert not await stp.is_safe(token, "pay")


async def test_renew_cannot_overwrite_concurrent_logout(stp, monkeypatch):
    token = await stp.login("u")
    original = stp.storage.get

    async def read_and_expire(key):
        raw = await original(key)
        if key == stp._token_key(token):
            await stp.storage.expire(key, 0)
        return raw

    monkeypatch.setattr(stp.storage, "get", read_and_expire)
    assert not await stp.renew_timeout(token, 90)
    assert await original(stp._token_key(token)) is None


@pytest.mark.parametrize("rotate", [True, False])
async def test_refresh_keeps_per_login_options(build_manager, rotate):
    build_manager(dynamic_active_timeout=True, refresh_token_rotate=rotate)
    pair = await StpUtil.login_with_refresh("u", timeout=120, active_timeout=45, tag="web")
    assert 115 <= pair.expires_in <= 120
    for _ in range(2):
        pair = await StpUtil.refresh_access_token(pair.refresh_token)
        assert 115 <= pair.expires_in <= 120
        info = await StpUtil.get_token_info(pair.access_token)
        assert (info.timeout, info.active_timeout, info.tag) == (120, 45, "web")


@pytest.mark.parametrize("operation", ["kickout", "logout", "replaced"])
async def test_device_offline_covers_refresh_for_that_device_only(stp, operation):
    web = await stp.login_with_refresh("u", device="web")
    app = await stp.login_with_refresh("u", device="app")
    await getattr(stp, operation)("u", device="web")
    with pytest.raises(SecurityException):
        await StpUtil.refresh_access_token(web.refresh_token)
    assert await stp.is_login(app.access_token)
    assert await StpUtil.refresh_access_token(app.refresh_token)


async def test_replacement_notifies_listeners_and_excludes_offline_from_search(build_manager):
    manager = build_manager(is_concurrent=False)
    events = []
    manager.on(Event.REPLACED, events.append)
    await StpUtil.login("u", device="web")
    new = await StpUtil.login("u", device="web")
    assert [(event.login_id, event.device) for event in events] == [("u", "web")]
    assert await StpUtil.search_token_value() == [new]


async def test_lifetime_queries_are_read_only(build_manager, monkeypatch):
    build_manager(timeout=120, dynamic_active_timeout=True)
    clock = 10_000
    monkeypatch.setattr("sa_token.stp_logic.now_ms", lambda: clock)
    token = await StpUtil.login("u", active_timeout=15)
    clock += 5_000
    with sa_token_context(token):
        assert 110 <= await StpUtil.get_token_timeout() <= 120
        assert 110 <= await StpUtil.get_session_timeout("u") <= 120
        assert await StpUtil.get_token_session_timeout() == -2
        assert await StpUtil.get_token_active_timeout() == 10
        assert await StpUtil.get_token_last_active_time() == 10_000
        assert StpUtil.get_login_id_from_context() is None
        await StpUtil.get_token_session()
        assert 110 <= await StpUtil.get_token_session_timeout() <= 120
        await StpUtil.open_safe(token, "pay", 30)
        assert 0 < await StpUtil.get_safe_time(None, "pay") <= 30
        await StpUtil.close_safe(token, "pay")
        assert await StpUtil.get_safe_time(None, "pay") == -2
    await StpUtil.kickout("u")
    assert await StpUtil.get_token_timeout(token) == -2
    assert await StpUtil.get_token_active_timeout(token) == -2
    assert await StpUtil.get_token_last_active_time(token) is None


async def test_terminal_queries_and_replaced_by_token(build_manager):
    build_manager(is_share=False, timeout=-1)
    first = await StpUtil.login("u", device="web")
    last = await StpUtil.login("u", device="web")
    assert await StpUtil.get_token_timeout(first) == -1
    assert await StpUtil.get_token_active_timeout(first) == -1
    assert await StpUtil.is_login_by_login_id("u", device="web")
    assert not await StpUtil.is_login_by_login_id("u", device="app")
    assert await StpUtil.get_token_value_by_login_id("u") == last
    assert (await StpUtil.get_terminal_info(last)).token == last
    assert await StpUtil.get_login_device_type(last) == "web"
    await StpUtil.get_token_session(last)
    assert await StpUtil.search_token_session() == [last]
    await StpUtil.replaced_by_token(last)
    assert (await StpUtil.get_offline_reason(last))["reason"] == "BE_REPLACED"
    assert await StpUtil.get_terminal_info(last) is None
    assert await StpUtil.get_token_value_by_login_id("u") == first
    assert await StpUtil.search_token_session() == []


def test_public_async_methods_have_matching_sync_parameters():
    for name, method in inspect.getmembers(StpUtil, inspect.iscoroutinefunction):
        sync = getattr(StpUtilSync, name)
        assert not inspect.iscoroutinefunction(sync)
        assert inspect.signature(sync).parameters == inspect.signature(method).parameters, name


def test_sync_facade_roundtrip(build_manager):
    build_manager(dynamic_active_timeout=True)
    pair = StpUtilSync.login_with_refresh("u", tag="cli", active_timeout=60)
    assert StpUtilSync.get_token_info(pair.access_token).tag == "cli"
    assert 0 < StpUtilSync.get_token_active_timeout(pair.access_token) <= 60
    StpUtilSync.add_role("u", "editor")
    assert StpUtilSync.has_roles_and("u", ["editor"])
    StpUtilSync.clear_roles("u")
    assert not StpUtilSync.has_roles_or("u", ["editor"])
