"""Sanic 请求 / 响应钩子及异常处理器。"""

from __future__ import annotations

from sanic import Request, Sanic
from sanic.response import HTTPResponse, json

from ..adapter.path import PathAuthConfig
from ..context import clear_current, set_current
from ..exception import SaTokenException
from ._async_http import RequestContext, authenticate, error_payload

__all__ = ["install_sa_token"]


def install_sa_token(
    app: Sanic, *, path_auth: PathAuthConfig | None = None, login_type: str = "login"
) -> None:
    """在启动前注册一次；鉴权结果写入 request.ctx。"""

    @app.exception(SaTokenException)
    def sa_error(request: Request, exc: SaTokenException) -> HTTPResponse:
        return json(error_payload(exc), status=exc.http_status)

    def restore(request: Request) -> None:
        refs = getattr(request.ctx, "_sa_context_refs", None)
        if refs is not None:
            request.ctx._sa_context_refs = None
            clear_current(refs)

    @app.on_request
    async def sa_request(request: Request) -> None:
        request.ctx._sa_context_refs = set_current(None)
        try:
            ctx = RequestContext(request, request.args, request.path)
            for key, value in (await authenticate(ctx, path_auth, login_type)).items():
                setattr(request.ctx, key, value)
        except BaseException:
            restore(request)
            raise

    @app.on_response
    async def sa_response(request: Request, response: HTTPResponse) -> None:
        restore(request)
