"""aiohttp 原生中间件。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from aiohttp import web

from ..adapter.path import PathAuthConfig
from ..context import sa_token_context
from ..exception import SaTokenException
from ._async_http import RequestContext, authenticate, error_payload

__all__ = ["sa_token_middleware"]

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]


def sa_token_middleware(
    *, path_auth: PathAuthConfig | None = None, login_type: str = "login"
) -> Callable[[web.Request, Handler], Awaitable[web.StreamResponse]]:
    """供 web.Application(middlewares=[...]) 使用。"""

    @web.middleware
    async def middleware(request: web.Request, handler: Handler) -> web.StreamResponse:
        with sa_token_context(None):
            try:
                ctx = RequestContext(request, request.query, request.path)
                request.update(await authenticate(ctx, path_auth, login_type))
                return await handler(request)
            except SaTokenException as exc:
                return web.json_response(error_payload(exc), status=exc.http_status)

    return middleware
