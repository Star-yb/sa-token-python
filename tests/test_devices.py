"""设备标识、信任、历史以及在线终端联动。"""

from __future__ import annotations

import asyncio
from dataclasses import asdict

import pytest

from sa_token import SaTokenException, SecurityException, StpUtil, TerminalInfo, TokenInfo
from sa_token.online import OnlineManager
from sa_token.sync import StpUtilSync


async def test_sharing_matches_type_and_id_and_keeps_legacy_logins(stp):
    legacy = await stp.login("u", device="web")
    a = await stp.login("u", device="web", device_id=" a ")
    b = await stp.login("u", device="web", device_id="b")
    mobile = await stp.login("u", device="app", device_id="a")
    assert len({legacy, a, b, mobile}) == 4
    assert await stp.login("u", device="web", device_id="a") == a
    assert await stp.login("u", device="web") == legacy
    assert await stp.get_token_value_list_by_login_id("u", device_id="a") == [a, mobile]
    assert await stp.get_token_value_by_login_id("u", device="web", device_id="a") == a
    assert (await stp.get_terminal_info(a)).device_id == "a"
    assert (await stp.check_login_info(mobile)).device_id == "a"
    assert await stp.get_login_device_id() == "a"
    assert TokenInfo.from_json('{"login_id":"u"}').device_id is None
    assert TerminalInfo.from_dict({"token": "old"}).device_id is None


@pytest.mark.parametrize("device_id", ["", "    ", "x" * 129, 123])
async def test_bad_device_ids_do_not_select_all_devices(stp, device_id):
    token = await stp.login("u")
    with pytest.raises(SaTokenException):
        await stp.kickout("u", device_id=device_id)
    with pytest.raises(SaTokenException):
        await stp.login("u", device_id=device_id)
    assert await stp.is_login(token)


@pytest.mark.parametrize("rotate", [True, False])
@pytest.mark.parametrize("operation", ["kickout", "replaced", "logout"])
async def test_precise_offline_after_refresh(build_manager, rotate, operation):
    manager = build_manager(refresh_token_rotate=rotate)
    stp = manager.stp()
    a = await stp.login_with_refresh("u", device="web", device_id="a")
    b = await stp.login_with_refresh("u", device="web", device_id="b")
    mobile = await stp.login("u", device="app", device_id="a")
    rotated = await manager.refresh_tokens.refresh(a.refresh_token)
    assert await stp.get_login_device_id(rotated.access_token) == "a"
    assert len(await stp.get_login_history("u", device="web", device_id="a")) == 1
    await getattr(stp, operation)("u", device="web", device_id="a")
    assert not await stp.is_login(rotated.access_token)
    with pytest.raises(SecurityException):
        await manager.refresh_tokens.refresh(rotated.refresh_token)
    assert await stp.is_login(mobile)
    assert await stp.is_login(b.access_token)
    assert await manager.refresh_tokens.refresh(b.refresh_token)


async def test_device_filter_also_works_after_access_expiry(manager):
    stp = manager.stp()
    a = await stp.login_with_refresh("u", device_id="a")
    b = await stp.login_with_refresh("u", device_id="b")
    await stp.storage.expire(stp._token_key(a.access_token), 0)
    await stp.kickout("u", device_id="a")
    with pytest.raises(SecurityException):
        await manager.refresh_tokens.refresh(a.refresh_token)
    assert await stp.is_login(b.access_token)


async def test_device_trust_is_explicit_scoped_and_expires(manager, monkeypatch):
    from types import SimpleNamespace

    clock = 100
    monkeypatch.setattr("sa_token.storage.memory.time", SimpleNamespace(monotonic=lambda: clock))
    logic = manager.stp()
    await logic.login("u", device_id="a")
    assert not await logic.is_trusted_device("u", "a")
    await logic.trust_device("u", "a", 60)
    assert await logic.is_trusted_device("u", "a")
    assert not await logic.is_trusted_device("v", "a")
    assert not await manager.stp("admin").is_trusted_device("u", "a")
    clock += 61
    assert not await logic.is_trusted_device("u", "a")
    await logic.trust_device("u", "a", -1)
    await logic.untrust_device("u", "a")
    assert not await logic.is_trusted_device("u", "a")
    assert await logic.is_login_by_login_id("u", device_id="a")


async def test_history_is_bounded_credential_free_and_survives_logout(build_manager, monkeypatch):
    manager = build_manager(login_history_limit=2, login_history_timeout=60)
    await StpUtil.login("u", device_id="a")
    token = await StpUtil.login("u", device_id="b")
    await StpUtil.login("u", device_id="b")
    await StpUtil.logout("u")
    rows = await StpUtil.get_login_history("u")
    assert [(r.device_id, r.shared) for r in rows] == [("b", True), ("b", False)]
    assert set(asdict(rows[0])) == {"device", "device_id", "login_time", "shared"}
    assert token not in repr(rows)
    assert not await manager.stp("admin").get_login_history("u")
    monkeypatch.setattr("sa_token.device.now_ms", lambda: rows[0].login_time + 60_000)
    assert await StpUtil.get_login_history("u") == []


async def test_history_can_be_disabled(build_manager):
    logic = build_manager(login_history_limit=0).stp()
    await logic.login("u", device_id="a")
    assert await logic.get_login_history("u") == []


@pytest.mark.parametrize("operation", ["logout", "kickout", "replaced"])
async def test_concurrent_devices_and_targeted_websocket_disconnect(manager, operation):
    closed = []

    async def close(connection):
        closed.append(connection)

    online = OnlineManager(manager, closer=close)
    await asyncio.gather(*(StpUtil.login("u", device="web", device_id=d) for d in "abc"))
    assert {r.device_id for r in await StpUtil.get_login_history("u")} == set("abc")
    for device_id in "abc":
        await online.register("u", device_id, device="web", device_id=device_id)
    await getattr(StpUtil, operation)("u", device_id="b")
    assert closed == ["b"]
    assert set(online.local_connections("u")) == {"a", "c"}
    await StpUtil.kickout("u", device="web")
    assert not online.local_connections("u")


def test_sync_device_api(manager):
    token = StpUtilSync.login("u", device_id="a")
    assert StpUtilSync.get_login_device_id(token) == "a"
    StpUtilSync.trust_device("u", "a")
    assert StpUtilSync.is_trusted_device("u", "a")
    StpUtilSync.untrust_device("u", "a")
    StpUtilSync.logout("u", device_id="a")
    assert not StpUtilSync.is_login(token)
    assert StpUtilSync.get_login_history("u")[0].device_id == "a"
