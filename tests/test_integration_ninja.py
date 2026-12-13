"""通过 Django Ninja 自带的同步 / 异步客户端检查原生认证和 OpenAPI。"""

from __future__ import annotations

import asyncio

import pytest

django = pytest.importorskip("django")
from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(DEBUG=True, SECRET_KEY="test")
django.setup()
pytest.importorskip("ninja")

from ninja import NinjaAPI, Router  # noqa: E402
from ninja.testing import TestAsyncClient, TestClient  # noqa: E402

from sa_token.context import get_current_login_id, sa_token_context  # noqa: E402
from sa_token.integration.ninja import AsyncSaTokenAuth, SaTokenAuth  # noqa: E402
from sa_token.sync import StpUtilSync  # noqa: E402


def test_ninja_global_auth_public_override_and_schema(manager):
    api = NinjaAPI(auth=SaTokenAuth(), urls_namespace="sa-global")

    @api.get("/public", auth=None)
    def public(request):
        return {"ok": True}

    @api.get("/me")
    def me(request):
        return {
            "user": request.auth,
            "type": request.sa_login_type,
            "device": request.sa_device_type,
            "id": request.sa_device_id,
        }

    client = TestClient(api)
    assert client.get("/public").status_code == 200
    assert client.get("/me").status_code == 401
    token = StpUtilSync.login("u", device="web", device_id="desktop")
    response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.json() == {"user": "u", "type": "login", "device": "web", "id": "desktop"}
    StpUtilSync.kickout("u", device_id="desktop")
    assert client.get("/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    schema = api.get_openapi_schema(path_prefix="/api")
    assert schema["components"]["securitySchemes"]["SaTokenAuth"]["scheme"] == "bearer"
    assert schema["paths"]["/api/me"]["get"]["security"] == [{"SaTokenAuth": []}]


def test_ninja_router_role_permission_service_and_safe(build_manager):
    build_manager(token_name="X-Token")
    router = Router(auth=SaTokenAuth(
        permissions=["post:read", "post:write"], roles="editor", mode="AND",
        service="publish", safe="publish",
    ))

    @router.post("/publish")
    def publish(request):
        return {"user": request.auth}

    api = NinjaAPI(urls_namespace="sa-publish")
    api.add_router("/posts", router)
    client = TestClient(api)
    token = StpUtilSync.login("u")

    def access():
        return client.post("/posts/publish", headers={"X-Token": token})

    assert access().status_code == 403
    StpUtilSync.set_permissions("u", ["post:*"])
    assert access().status_code == 403
    StpUtilSync.set_roles("u", ["editor"])
    assert access().status_code == 403
    StpUtilSync.open_safe(token, "publish", 60)
    assert access().json() == {"user": "u"}
    StpUtilSync.disable("u", 60, service="publish")
    assert access().status_code == 403


async def test_ninja_async_login_type_device_and_context(manager):
    api = NinjaAPI(urls_namespace="sa-async")
    logic = manager.stp("admin")

    @api.get("/admin", auth=AsyncSaTokenAuth(login_type="admin", roles="staff"))
    async def admin(request):
        await asyncio.sleep(0)
        return {"user": request.auth, "device": request.sa_device_id}

    client = TestAsyncClient(api)
    token = await logic.login("a", device_id="a1")
    other = await logic.login("b", device_id="b2")

    async def fetch(value):
        return await client.get("/admin", headers={"Authorization": f"Bearer {value}"})

    with sa_token_context("outer", "previous"):
        assert (await fetch(token)).status_code == 403
        assert get_current_login_id() == "previous"
        await logic.set_roles("a", ["staff"])
        await logic.set_roles("b", ["staff"])
        first, second = await asyncio.gather(fetch(token), fetch(other))
        assert first.json() == {"user": "a", "device": "a1"}
        assert second.json() == {"user": "b", "device": "b2"}
        assert get_current_login_id() == "previous"
