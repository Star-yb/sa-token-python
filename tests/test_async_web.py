"""同一组请求通过三种原生框架的路由和中间件，全程进程内执行。"""

import json

import pytest

from sa_token import (
    NotRoleException,
    SaTokenException,
    get_current_login_id,
    get_current_token,
    sa_token_context,
)
from sa_token.adapter import PathAuthConfig


def _profile(state, path):
    if path == "/error":
        raise NotRoleException("editor")
    return {
        "id": state["sa_login_id"],
        "type": state["sa_login_type"],
        "device": state["sa_device_type"],
        "device_id": state["sa_device_id"],
        "current": get_current_login_id(),
        "has_token": bool(get_current_token()),
    }


@pytest.fixture
async def aiohttp_request(rules):
    pytest.importorskip("aiohttp")
    from aiohttp import web
    from aiohttp.test_utils import make_mocked_request

    from sa_token.integration.aiohttp import sa_token_middleware

    middleware = sa_token_middleware(path_auth=rules, login_type="admin")
    app = web.Application(middlewares=[middleware])

    async def endpoint(request):
        return web.json_response(_profile(request, request.path))

    app.router.add_route("*", "/{name}", endpoint)
    app.freeze()

    async def send(method, path, headers):
        request = make_mocked_request(method, path, headers=headers, app=app)
        response = await app._handle(request)
        return response.status, json.loads(response.text)

    return send


@pytest.fixture
async def sanic_request(rules):
    pytest.importorskip("sanic")
    pytest.importorskip("sanic_testing")
    from sanic import Sanic
    from sanic.response import json as respond

    from sa_token.integration.sanic import install_sa_token

    app = Sanic("sa_token_adapter_test")
    install_sa_token(app, path_auth=rules, login_type="admin")

    @app.route("/<name>", methods=["GET", "POST"])
    async def endpoint(request, name):
        return respond(_profile(vars(request.ctx), request.path))

    async with app.asgi_client as client:
        async def send(method, path, headers):
            _, response = await client.request(method, path, headers=headers)
            return response.status_code, response.json

        yield send


@pytest.fixture
async def litestar_request(rules):
    pytest.importorskip("litestar")
    httpx = pytest.importorskip("httpx")
    from litestar import Litestar, Request, route
    from litestar.middleware import DefineMiddleware

    from sa_token.integration.litestar import SaTokenMiddleware, sa_token_exception_handler

    @route(["/me", "/public", "/error"], http_method=["GET", "POST"], status_code=200)
    async def endpoint(request: Request) -> dict:
        return _profile(request.state, request.url.path)

    app = Litestar(
        route_handlers=[endpoint],
        middleware=[DefineMiddleware(SaTokenMiddleware, path_auth=rules, login_type="admin")],
        exception_handlers={SaTokenException: sa_token_exception_handler},
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        async def send(method, path, headers):
            response = await client.request(method, path, headers=headers)
            return response.status_code, response.json()

        yield send


@pytest.fixture
def rules():
    return (
        PathAuthConfig()
        .ignore("/public")
        .permission("/me", "profile:write", methods=["POST"])
        .role("/me", "editor", methods=["POST"])
        .login("/**")
    )


async def _check_framework(manager, send):
    logic = manager.stp("admin")
    token = await logic.login("alice", device="web", device_id="desk")
    auth = {"Authorization": f"Bearer {token}"}
    with sa_token_context("outer", "outer"):
        status, data = await send("GET", "/me", {})
        assert status == 401 and data["type"] == "NOT_TOKEN"
        assert get_current_token() == "outer"
        status, data = await send("GET", "/public", auth)
        assert status == 200 and data["current"] is None and data["has_token"]
        for path, headers in [
            ("/me", auth), (f"/me?Authorization={token}", {}),
            ("/me", {"Cookie": f"Authorization={token}"}),
        ]:
            status, data = await send("GET", path, headers)
            assert status == 200 and data == {
                "id": "alice", "type": "admin", "device": "web", "device_id": "desk",
                "current": "alice", "has_token": True,
            }
            assert get_current_login_id() == "outer"
        status, data = await send("POST", "/me", auth)
        assert status == 403 and data["error"] == "NotPermissionException"
        await logic.set_permissions("alice", ["profile:write"])
        status, data = await send("POST", "/me", auth)
        assert status == 403 and data["error"] == "NotRoleException"
        await logic.set_roles("alice", ["editor"])
        assert (await send("POST", "/me", auth))[0] == 200
        status, data = await send("GET", "/error", auth)
        assert status == 403 and data["error"] == "NotRoleException"
        assert get_current_login_id() == "outer"
        await logic.kickout("alice")
        status, data = await send("GET", "/me", auth)
        assert status == 401 and data["type"] == "KICK_OUT"
        assert get_current_token() == "outer"


async def test_aiohttp(manager, aiohttp_request):
    await _check_framework(manager, aiohttp_request)


async def test_sanic(manager, sanic_request):
    await _check_framework(manager, sanic_request)


async def test_litestar(manager, litestar_request):
    await _check_framework(manager, litestar_request)
