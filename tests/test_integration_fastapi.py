"""FastAPI 集成：注解是标准写法，Depends 是 FastAPI 扩展。

框架层要验证的只有：token 读得到、异常翻译成正确的状态码。
"""

from __future__ import annotations

import asyncio
from typing import Annotated

import pytest

fastapi = pytest.importorskip("fastapi")

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response, WebSocket  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from sa_token import StpUtil  # noqa: E402
from sa_token.adapter import PathAuthConfig  # noqa: E402
from sa_token.context import get_current_login_id, get_current_token, sa_token_context  # noqa: E402
from sa_token.integration.fastapi import (  # noqa: E402
    BearerLoginId,
    DeviceId,
    LoginId,
    SaTokenFastAPI,
    SaTokenMiddleware,
    authenticate_websocket,
    check_permission,
    check_role,
    current_login_id,
    current_login_id_or_none,
    current_token,
    delete_token_cookie,
    install_exception_handlers,
    set_token_cookie,
)


def build_app(path_auth: PathAuthConfig | None = None) -> FastAPI:
    app = FastAPI()
    app.add_middleware(SaTokenMiddleware, path_auth=path_auth)
    install_exception_handlers(app)

    @app.post("/login/{user_id}")
    async def login(user_id: str) -> dict:
        return {"token": await StpUtil.login(user_id)}

    @app.get("/public")
    async def public() -> dict:
        return {"ok": True}

    @app.get("/me")
    async def me(login_id: str = Depends(current_login_id)) -> dict:
        return {"login_id": login_id}

    @app.get("/maybe")
    async def maybe(login_id: str | None = Depends(current_login_id_or_none)) -> dict:
        return {"login_id": login_id}

    @app.delete("/order/{order_id}")
    async def delete_order(
        order_id: str,
        _: str = Depends(check_permission("order:delete")),
    ) -> dict:
        return {"deleted": order_id}

    @app.get("/admin")
    async def admin(_: str = Depends(check_role("admin"))) -> dict:
        return {"ok": True}

    sa = SaTokenFastAPI()

    @app.get("/decorated/me")
    @sa.check_login
    async def decorated_me() -> dict:
        return {"login_id": sa.login_id()}

    @app.delete("/decorated/order/{order_id}")
    @sa.check_permission("order:delete")
    async def decorated_delete_order(order_id: str) -> dict:
        return {"deleted": order_id}

    return app


@pytest.fixture
def client(manager):
    with TestClient(build_app()) as test_client:
        yield test_client


def test_public_route_is_open(client) -> None:
    assert client.get("/public").status_code == 200


def test_protected_route_requires_login(client) -> None:
    response = client.get("/me")
    assert response.status_code == 401
    assert response.json()["type"] == "NOT_TOKEN"


def test_decorator_login_then_access(client) -> None:
    token = client.post("/login/10001").json()["token"]
    response = client.get("/decorated/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["login_id"] == "10001"


def test_decorator_accepts_var_keyword_endpoint(manager) -> None:
    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.get("/kwargs")
    @sa.check_login
    async def handler(**kwargs: object) -> dict:
        return {"keys": sorted(kwargs)}

    with TestClient(app) as test_client:
        response = test_client.get("/kwargs")
    assert response.status_code == 401


class _CreateSchema(BaseModel):
    name: str


def test_decorator_treats_request_body_name_as_payload(manager) -> None:
    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.post("/login/{login_id}")
    async def login(login_id: str) -> dict:
        return {"token": await StpUtil.login(login_id)}

    @app.post("/items")
    @sa.check_login
    async def create(request: _CreateSchema) -> dict:
        return {"name": request.name}

    with TestClient(app) as test_client:
        missing = test_client.post("/items", json={"name": "book"})
        assert missing.status_code == 401
        token = test_client.post("/login/10001").json()["token"]
        accepted = test_client.post(
            "/items",
            json={"name": "book"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert accepted.status_code == 200
    assert accepted.json()["name"] == "book"


def test_decorator_runs_sync_endpoint_off_the_event_loop(manager) -> None:
    import asyncio

    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.post("/login/{login_id}")
    async def login(login_id: str) -> dict:
        return {"token": await StpUtil.login(login_id)}

    @app.get("/sync")
    @sa.check_login
    def sync_view() -> dict:
        try:
            asyncio.get_running_loop()
            on_loop = True
        except RuntimeError:
            on_loop = False
        return {"on_loop": on_loop}

    with TestClient(app) as test_client:
        token = test_client.post("/login/10001").json()["token"]
        response = test_client.get("/sync", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["on_loop"] is False


def test_current_token_keeps_login_id(manager) -> None:
    app = FastAPI()
    install_exception_handlers(app)
    app.add_middleware(SaTokenMiddleware)

    @app.post("/login/{login_id}")
    async def login(login_id: str) -> dict:
        return {"token": await StpUtil.login(login_id)}

    @app.get("/both")
    async def both(request: Request, login_id: str = Depends(current_login_id)) -> dict:
        await current_token(request)
        return {"login_id": get_current_login_id(), "checked": login_id}

    with TestClient(app) as test_client:
        token = test_client.post("/login/10001").json()["token"]
        response = test_client.get("/both", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json() == {"login_id": "10001", "checked": "10001"}


def test_decorator_requires_login(client) -> None:
    response = client.get("/decorated/me")
    assert response.status_code == 401


def test_decorator_permission_granted(client, manager) -> None:
    import asyncio

    token = client.post("/login/10001").json()["token"]
    asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        manager.stp().set_permissions("10001", ["order:*"])
    )
    response = client.delete(
        "/decorated/order/1",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.json()["deleted"] == "1"


def test_token_from_query_is_accepted(client) -> None:
    token = client.post("/login/10001").json()["token"]
    response = client.get("/me", params={"Authorization": token})
    assert response.status_code == 200


def test_optional_login(client) -> None:
    assert client.get("/maybe").json()["login_id"] is None
    token = client.post("/login/10001").json()["token"]
    response = client.get("/maybe", headers={"Authorization": f"Bearer {token}"})
    assert response.json()["login_id"] == "10001"


def test_permission_denied_returns_403(client) -> None:
    token = client.post("/login/10001").json()["token"]
    response = client.delete("/order/1", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403
    assert response.json()["error"] == "NotPermissionException"


def test_permission_granted(client, manager) -> None:
    import asyncio

    token = client.post("/login/10001").json()["token"]
    asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        manager.stp().set_permissions("10001", ["order:*"])
    )
    response = client.delete("/order/1", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_role_check(client) -> None:
    token = client.post("/login/10001").json()["token"]
    assert client.get("/admin", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_kicked_token_reports_reason(client, manager) -> None:
    import asyncio

    token = client.post("/login/10001").json()["token"]
    asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        manager.stp().kickout("10001")
    )
    response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    assert response.json()["type"] == "KICK_OUT"


def test_path_auth_middleware(manager) -> None:
    path_auth = PathAuthConfig().ignore("/login/**", "/public").login("/**")
    with TestClient(build_app(path_auth)) as client:
        assert client.get("/public").status_code == 200
        assert client.get("/me").status_code == 401

        token = client.post("/login/10001").json()["token"]
        response = client.get("/me", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200


def test_cookie_helpers_write_and_delete_token(manager) -> None:
    manager.config.is_write_cookie = True
    app = FastAPI()

    @app.post("/login")
    async def login(response: Response) -> dict:
        token = await manager.stp().login("10001")
        set_token_cookie(response, token)
        return {"token": token}

    @app.post("/logout")
    async def logout(response: Response) -> dict:
        delete_token_cookie(response)
        return {"ok": True}

    with TestClient(app) as test_client:
        login_response = test_client.post("/login")
        assert manager.config.token_name in login_response.cookies
        logout_response = test_client.post("/logout")
        assert logout_response.headers["set-cookie"].startswith("Authorization=")
        assert "Max-Age=0" in logout_response.headers["set-cookie"]


def test_bearer_login_id_adds_openapi_security_scheme(manager) -> None:
    app = FastAPI()
    install_exception_handlers(app)

    @app.get("/secure")
    async def secure(login_id: BearerLoginId) -> dict:
        return {"login_id": login_id}

    schema = app.openapi()
    assert "HTTPBearer" in schema["components"]["securitySchemes"]
    token = manager.strategy.generate("10001")
    # 未落存储的 token 仍然必须被拒绝。
    with TestClient(app) as test_client:
        assert (
            test_client.get(
                "/secure", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 401
        )


def test_fastapi_websocket_authentication(manager) -> None:
    app = FastAPI()

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        try:
            login_id, _ = await authenticate_websocket(websocket)
        except Exception:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        await websocket.send_text(login_id)
        await websocket.close()

    import asyncio

    token = asyncio.run(manager.stp().login("10001"))
    with (
        TestClient(app) as test_client,
        test_client.websocket_connect(f"/ws?Authorization={token}") as websocket,
    ):
        assert websocket.receive_text() == "10001"


def test_decorators_preserve_annotated_injection_validation_and_openapi(manager):
    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.get("/items")
    @sa.check_login
    @sa.check_permission("item:read")
    async def items(
        login_id: BearerLoginId,
        page: Annotated[int, Query(alias="p", ge=1)],
        req: Request,
    ) -> dict:
        return {"user": login_id, "page": page, "type": req.state.sa_login_type}

    operation = app.openapi()["paths"]["/items"]["get"]
    assert operation["security"] == [{"HTTPBearer": []}]
    assert [p["name"] for p in operation["parameters"]] == ["p"]
    token = asyncio.run(manager.stp().login("u"))
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as http:
        assert http.get("/items?p=1").status_code == 401
        assert http.get("/items?p=1", headers=headers).status_code == 403
        asyncio.run(manager.stp().set_permissions("u", ["item:read"]))
        assert http.get("/items?p=0", headers=headers).status_code == 422
        assert http.get("/items?p=1", headers=headers).json() == {
            "user": "u", "page": 1, "type": "login"
        }


def test_sync_decorator_with_login_id_alias(manager):
    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.get("/me")
    @sa.check_login
    def profile(user: LoginId) -> dict:
        return {"user": user, "context": sa.login_id()}

    token = asyncio.run(manager.stp().login("u"))
    with TestClient(app) as http:
        result = http.get("/me", headers={"Authorization": f"Bearer {token}"})
        assert result.json() == {"user": "u", "context": "u"}


def test_device_id_injection_and_websocket_use_checked_login(manager):
    app = FastAPI()
    sa = SaTokenFastAPI(app)

    @app.get("/device")
    @sa.check_login
    async def device(request: Request, device_id: DeviceId):
        return [device_id, request.state.sa_device_type]

    @app.websocket("/ws-device")
    async def ws(websocket: WebSocket):
        await authenticate_websocket(websocket)
        await websocket.accept()
        await websocket.send_json([websocket.state.sa_device_id, websocket.state.sa_device_type])
        await websocket.close()

    token = asyncio.run(manager.stp().login("u", device="app", device_id="phone"))
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as http:
        assert http.get("/device").status_code == 401
        assert http.get("/device", headers=headers).json() == ["phone", "app"]
        with http.websocket_connect("/ws-device", headers=headers) as connection:
            assert connection.receive_json() == ["phone", "app"]


def test_bound_router_dependencies_use_configured_login_type(manager):
    app = FastAPI()
    sa = SaTokenFastAPI(app, login_type="admin")
    router = APIRouter(dependencies=[Depends(sa.require_role("editor"))])

    @router.get("/article")
    async def article(
        request: Request, user: str = Depends(sa.require_permission("article:read"))
    ):
        return {"user": user, "type": request.state.sa_login_type}

    @app.get("/maybe")
    async def maybe(user: str | None = Depends(sa.optional_login)):
        return {"user": user}

    app.include_router(router)
    admin = manager.stp("admin")
    token = asyncio.run(admin.login("a"))
    asyncio.run(admin.set_roles("a", ["editor"]))
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as http:
        assert http.get("/maybe").json() == {"user": None}
        assert http.get("/maybe", headers=headers).json() == {"user": "a"}
        assert http.get("/article").status_code == 401
        assert http.get("/article", headers=headers).status_code == 403
        asyncio.run(admin.set_permissions("a", ["article:read"]))
        assert http.get("/article", headers=headers).json() == {"user": "a", "type": "admin"}


def test_admin_bearer_and_business_dependencies(manager):
    app = FastAPI()
    sa = SaTokenFastAPI(app, login_type="admin")

    @app.post("/publish", dependencies=[
        Depends(sa.require_enabled("publish")), Depends(sa.require_safe("publish"))
    ])
    async def publish(user: str = Depends(sa.bearer_login)):
        return {"id": user}

    assert app.openapi()["paths"]["/publish"]["post"]["security"] == [{"HTTPBearer": []}]
    admin = manager.stp("admin")
    token = asyncio.run(admin.login("editor"))
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app) as http:
        assert http.post("/publish", headers=headers).json()["error"] == "NotSafeException"
        asyncio.run(admin.open_safe(token, "publish", 60))
        assert http.post("/publish", headers=headers).json() == {"id": "editor"}
        asyncio.run(admin.disable("editor", 60, service="publish"))
        assert http.post("/publish", headers=headers).json()["error"] == "DisableException"


async def test_middleware_restores_context_after_success_and_error(manager):
    token = await manager.stp().login("u")
    middleware = SaTokenMiddleware(FastAPI(), path_auth=PathAuthConfig().login("/**"))

    async def endpoint(request):
        assert get_current_login_id() == "u"
        return Response(status_code=204)

    with sa_token_context("outer", "outer-id"):
        for headers, status in [([], 401), ([(b"authorization", token.encode())], 204)]:
            request = Request({
                "type": "http", "method": "GET", "path": "/", "headers": headers,
                "query_string": b"",
            })
            response = await middleware.dispatch(request, endpoint)
            assert response.status_code == status
            assert get_current_token() == "outer"
            assert get_current_login_id() == "outer-id"
