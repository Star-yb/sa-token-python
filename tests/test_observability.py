import asyncio
from unittest.mock import AsyncMock

import pytest

from sa_token import Event, EventData, NotPermissionException, NotRoleException
from sa_token.observability import SaTokenMetrics, check_readiness


async def test_metrics_are_bounded_and_do_not_expose_identity(manager, stp):
    metrics = SaTokenMetrics(manager)
    token = await stp.login("test-account", device_id="desk-id")
    await stp.set_permissions("test-account", ["private:read"])
    await stp.check_permission("test-account", ["private:read", "private:write"])
    with pytest.raises(NotPermissionException):
        await stp.check_permission("test-account", ["private:read", "private:write"], mode="AND")
    with pytest.raises(NotRoleException):
        await stp.check_role("test-account", "superuser")
    await manager.events.emit(EventData(Event.LOGOUT, "someone", remote=True))
    text = metrics.prometheus()
    assert 'event="permission_check",source="local",result="allowed"} 1' in text
    assert 'event="permission_check",source="local",result="denied"} 1' in text
    assert 'event="role_check",source="local",result="denied"} 1' in text
    assert 'event="logout",source="remote",result="event"} 1' in text
    for value in (token, "test-account", "desk-id", "superuser", "private:read"):
        assert value not in text
    metrics.close()
    metrics.close()
    await stp.logout("test-account")
    assert metrics.prometheus() == text


async def test_readiness_storage_failures(manager, monkeypatch):
    assert await check_readiness(manager) == {"ready": True, "storage": True}
    assert await manager.storage.scan("*") == (None, [])
    monkeypatch.setattr(manager.storage, "exists", AsyncMock(side_effect=RuntimeError("offline")))
    assert await check_readiness(manager) == {"ready": False, "storage": False}

    async def slow(key):
        await asyncio.Event().wait()

    monkeypatch.setattr(manager.storage, "exists", slow)
    assert not (await check_readiness(manager, timeout=0.01))["ready"]
    with pytest.raises(ValueError):
        await check_readiness(manager, timeout=0)


async def test_production_example(monkeypatch, pytestconfig):
    pytest.importorskip("fastapi")
    httpx = pytest.importorskip("httpx")
    from fakeredis.aioredis import FakeRedis

    monkeypatch.syspath_prepend(str(pytestconfig.rootpath))
    from examples.production.main import Redis, app

    client = FakeRedis(decode_responses=True)
    monkeypatch.setattr(Redis, "from_url", lambda *args, **kwargs: client)
    monkeypatch.setenv("SA_TOKEN_PREFIX", "orders:test")
    monkeypatch.setenv("REDIS_URL", "redis://example.invalid")
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://app.example"
        ) as web,
    ):
        assert (await web.get("/livez")).status_code == 200
        assert (await web.get("/readyz")).json() == {"ready": True}
        assert (await web.get("/internal/metrics")).status_code == 401
        logic = app.state.manager.stp()
        token = await logic.login("observer")
        headers = {"Authorization": f"Bearer {token}"}
        assert (await web.get("/me", headers=headers)).json() == {"id": "observer"}
        assert (await web.get("/internal/metrics", headers=headers)).status_code == 403
        await logic.set_permissions("observer", ["metrics:read"])
        result = await web.get("/internal/metrics", headers=headers)
        assert result.status_code == 200 and "sa_token_events_total" in result.text
        await app.state.bridge.aclose()
        assert (await web.get("/readyz")).status_code == 503
        assert (await web.get("/livez")).status_code == 200
    assert not app.state.bridge.is_ready
