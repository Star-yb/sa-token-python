"""Django 中间件：路径鉴权跑在后台循环里，身份必须回到请求线程。"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("django")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(DEBUG=True, SECRET_KEY="test")

import django  # noqa: E402

django.setup()

from django.http import HttpResponse, JsonResponse  # noqa: E402
from django.test import AsyncClient, RequestFactory, override_settings  # noqa: E402
from django.urls import path  # noqa: E402

from sa_token.adapter import PathAuthConfig  # noqa: E402
from sa_token.context import (  # noqa: E402
    clear_current,
    get_current_login_id,
    get_current_token,
    sa_token_context,
)
from sa_token.integration import django as django_integration  # noqa: E402
from sa_token.sync import StpUtilSync  # noqa: E402


def test_path_auth_rebinds_identity_on_the_request_thread(manager) -> None:
    token = StpUtilSync.login("10001")
    seen: dict[str, str | None] = {}

    def get_response(request):
        seen["login_id"] = get_current_login_id()
        seen["token"] = get_current_token()
        return HttpResponse("ok")

    django_integration.PATH_AUTH = PathAuthConfig().login("/**")
    try:
        middleware = django_integration.SaTokenDjangoMiddleware(get_response)
        request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
        response = middleware(request)
    finally:
        django_integration.PATH_AUTH = None
        clear_current()

    assert response.status_code == 200
    assert seen["login_id"] == "10001"
    assert seen["token"] == token
    assert get_current_login_id() is None


def test_decorator_rebinds_identity_on_the_request_thread(manager) -> None:
    token = StpUtilSync.login("10001")
    seen: dict[str, str | None] = {}

    @django_integration.check_login
    def view(request):
        seen["login_id"] = get_current_login_id()
        return HttpResponse("ok")

    request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    response = view(request)

    assert response.status_code == 200
    assert seen["login_id"] == "10001"
    assert get_current_login_id() is None


async def test_async_view_is_awaited(manager) -> None:
    token = await manager.stp().login("10001")
    seen: dict[str, str | None] = {}

    @django_integration.check_login
    async def view(request):
        seen["login_id"] = get_current_login_id()
        return HttpResponse("ok")

    request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    response = await view(request)

    assert response.status_code == 200
    assert seen["login_id"] == "10001"
    assert get_current_login_id() is None


async def test_async_permission_error_restores_outer_context(manager) -> None:
    token = await manager.stp().login("10001")

    @django_integration.check_permission("article:write")
    async def view(request):
        pytest.fail("view should not run")

    request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    with sa_token_context("outer", "other"):
        response = await view(request)
        assert response.status_code == 403
        assert get_current_login_id() == "other"
        assert get_current_token() == "outer"


async def _whoami(request):
    await asyncio.sleep(0)
    return JsonResponse({
        "id": request.sa_login_id,
        "type": request.sa_login_type,
        "device": request.sa_device_id,
        "context": get_current_login_id(),
    })


urlpatterns = [path("me", _whoami)]


async def test_asgi_middleware_with_concurrent_requests(manager, monkeypatch):
    monkeypatch.setattr(django_integration, "PATH_AUTH", PathAuthConfig().login("/**"))
    tokens = [
        await manager.stp().login(user, device_id=f"{user}-device") for user in ("alice", "bob")
    ]
    with override_settings(
        ROOT_URLCONF=__name__,
        MIDDLEWARE=["sa_token.integration.django.SaTokenDjangoMiddleware"],
        ALLOWED_HOSTS=["testserver"],
    ), sa_token_context("outer", "outer-id"):
        client = AsyncClient()
        denied = await client.get("/me")
        assert denied.status_code == 401
        assert denied.json()["type"] == "NOT_TOKEN"
        results = await asyncio.gather(*(
            client.get("/me", headers={"Authorization": f"Bearer {token}"})
            for token in tokens
        ))
        assert [response.json() for response in results] == [
            {"id": user, "type": "login", "context": user, "device": f"{user}-device"}
            for user in ("alice", "bob")
        ]
        assert get_current_login_id() == "outer-id"


async def test_async_middleware_runs_in_callers_event_loop(manager, monkeypatch):
    from asgiref.sync import iscoroutinefunction

    monkeypatch.setattr(django_integration, "PATH_AUTH", PathAuthConfig().login("/**"))
    token = await manager.stp().login("u")
    loop = asyncio.get_running_loop()

    async def response(request):
        assert asyncio.get_running_loop() is loop
        assert get_current_login_id() == "u"
        return HttpResponse("ok")

    middleware = django_integration.SaTokenDjangoMiddleware(response)
    assert iscoroutinefunction(middleware)
    request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    with sa_token_context("outer", "previous"):
        assert (await middleware(request)).status_code == 200
        assert get_current_login_id() == "previous"


async def test_admin_decorators_use_same_login_type_and_safe_check(manager):
    admin = manager.stp("admin")
    token = await admin.login("alice")
    await admin.set_roles("alice", ["editor"])

    @django_integration.check_login(login_type="admin")
    @django_integration.check_role("editor", login_type="admin")
    @django_integration.check_safe("publish", login_type="admin")
    async def publish(request):
        return HttpResponse(f"{request.sa_login_type}:{get_current_login_id()}")

    request = RequestFactory().post("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert (await publish(request)).status_code == 403
    await admin.open_safe(token, "publish", 120)
    assert (await publish(request)).content == b"admin:alice"
    assert get_current_login_id() is None


def test_sync_service_disable_decorator(manager):
    @django_integration.check_disable("comment", level=2)
    def comment(request):
        return HttpResponse("ok")

    token = StpUtilSync.login("u")
    request = RequestFactory().post("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    StpUtilSync.disable("u", 60, service="comment", level=1)
    assert comment(request).status_code == 200
    StpUtilSync.disable("u", 60, service="comment", level=2)
    assert comment(request).status_code == 403
