"""OAuth2 的 FastAPI HTTP 端点适配。

协议引擎仍在 :mod:`sa_token.oauth2`；这里仅处理 HTTP 表单/JSON 和标准错误响应。
授权页的 UI 与「用户是否同意」属于业务，本模块只提供授权成功后的跳转函数。
"""

from __future__ import annotations

from collections.abc import Sequence

try:
    from fastapi import APIRouter, Request
    from fastapi.params import Depends
    from fastapi.responses import JSONResponse, RedirectResponse
except ImportError as exc:  # pragma: no cover
    raise ImportError("该模块需要 fastapi，请执行：pip install fastapi") from exc

from ..oauth2 import OAuth2Server
from ._oauth2 import authorization_location, handle_oauth2

__all__ = ["create_oauth2_router", "authorization_redirect"]


def create_oauth2_router(
    server: OAuth2Server,
    *,
    prefix: str = "/oauth2",
    dependencies: Sequence[Depends] | None = None,
) -> APIRouter:
    """创建 token / introspect / revoke 路由。

    `/token` 同时接受 JSON 与 `application/x-www-form-urlencoded`，无需额外安装
    `python-multipart`。`/introspect` 与 `/revoke` 要求客户端认证。
    """
    router = APIRouter(prefix=prefix, tags=["OAuth2"], dependencies=list(dependencies or []))

    async def respond(request: Request, endpoint: str) -> JSONResponse:
        result = await handle_oauth2(
            server,
            endpoint,
            await request.body(),
            request.headers.get("content-type", ""),
            request.headers.get("authorization", ""),
        )
        return JSONResponse(result.payload, status_code=result.status, headers=result.headers)

    @router.post("/token")
    async def token_endpoint(request: Request) -> JSONResponse:
        return await respond(request, "token")

    @router.post("/introspect")
    async def introspect_endpoint(request: Request) -> JSONResponse:
        return await respond(request, "introspect")

    @router.post("/revoke")
    async def revoke_endpoint(request: Request) -> JSONResponse:
        return await respond(request, "revoke")

    return router


async def authorization_redirect(
    server: OAuth2Server,
    *,
    login_id: str,
    client_id: str,
    redirect_uri: str,
    scope: str = "",
    state: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str = "S256",
) -> RedirectResponse:
    """用户在业务授权页点击同意后，签发授权码并跳回客户端。"""
    location = await authorization_location(
        server,
        client_id=client_id,
        login_id=login_id,
        redirect_uri=redirect_uri,
        scope=scope,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        state=state,
    )
    return RedirectResponse(location, status_code=303, headers={"Cache-Control": "no-store"})
