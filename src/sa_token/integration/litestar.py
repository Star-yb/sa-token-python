"""Litestar HTTP 中间件与原生异常处理器。"""

from __future__ import annotations

from litestar import Request, Response
from litestar.types import ASGIApp, Receive, Scope, Send

from ..adapter.path import PathAuthConfig
from ..context import sa_token_context
from ..exception import SaTokenException
from ._async_http import RequestContext, authenticate, error_payload

__all__ = ["SaTokenMiddleware", "sa_token_exception_handler"]


def sa_token_exception_handler(request: Request, exc: SaTokenException) -> Response:
    return Response(content=error_payload(exc), status_code=exc.http_status)


class SaTokenMiddleware:
    """使用 DefineMiddleware 注册。WebSocket 和 lifespan 原样交给应用。"""

    def __init__(
        self, app: ASGIApp, *, path_auth: PathAuthConfig | None = None, login_type: str = "login"
    ) -> None:
        self.app = app
        self.path_auth = path_auth
        self.login_type = login_type

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        with sa_token_context(None):
            request = Request(scope, receive, send)
            ctx = RequestContext(request, request.query_params, scope["path"])
            try:
                state = await authenticate(ctx, self.path_auth, self.login_type)
            except SaTokenException as exc:
                response = sa_token_exception_handler(request, exc)
                await response.to_asgi_response(
                    app=None, request=request, is_head_response=request.method == "HEAD"
                )(scope, receive, send)
                return
            scope.setdefault("state", {}).update(state)
            await self.app(scope, receive, send)
