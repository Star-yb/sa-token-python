"""Django 适配（同步 / 异步中间件和装饰器）。

Django 自带一套完整的 Session/User 体系，因此这里的定位是：
给**纯 API 项目**（DRF / 无模板）提供与 FastAPI、Flask 一致的 Token 鉴权，
而不是替换 ``django.contrib.auth``。
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, TypeVar, overload

try:
    import django  # noqa: F401
    from asgiref.sync import iscoroutinefunction, markcoroutinefunction
except ImportError as exc:  # pragma: no cover - 依赖缺失路径
    raise ImportError(
        "该模块需要 django，请执行：pip install django"
    ) from exc

from ..adapter.http import HttpContext
from ..adapter.path import PathAuthConfig, PathRule
from ..adapter.pipeline import AuthResult, build_rule, resolve_token, run_auth_flow, run_path_auth
from ..context import sa_token_context
from ..exception import SaTokenException
from ..permission import MatchMode
from ..stp_util import get_manager
from ..sync import run_sync

__all__ = [
    "DjangoHttpContext",
    "SaTokenDjangoMiddleware",
    "check_login",
    "check_permission",
    "check_role",
    "check_safe",
    "check_disable",
    "to_json_response",
]

_F = TypeVar("_F", bound=Callable[..., Any])

#: 由项目在 settings 里赋值，用于开启路径鉴权。
PATH_AUTH: PathAuthConfig | None = None


class DjangoHttpContext(HttpContext):
    def __init__(self, request: Any) -> None:
        self._request = request
        self.state: dict[str, Any] = {}

    def get_header(self, name: str) -> str | None:
        return self._request.headers.get(name)

    def get_cookie(self, name: str) -> str | None:
        return self._request.COOKIES.get(name)

    def get_query(self, name: str) -> str | None:
        return self._request.GET.get(name)

    def get_path(self) -> str:
        return self._request.path

    def get_method(self) -> str:
        return self._request.method


def to_json_response(exc: SaTokenException) -> Any:
    from django.http import JsonResponse

    payload: dict[str, Any] = {
        "code": exc.http_status,
        "message": exc.message,
        "error": type(exc).__name__,
    }
    detail_type = getattr(exc, "type", None)
    if detail_type is not None:
        payload["type"] = detail_type.value
    return JsonResponse(payload, status=exc.http_status)


def _bind_request(request: Any, result: AuthResult, login_type: str) -> None:
    request.sa_token = result.token
    request.sa_login_id = result.login_id
    request.sa_login_type = login_type if result.login_id is not None else None
    request.sa_device_type = result.device_type
    request.sa_device_id = result.device_id


class SaTokenDjangoMiddleware:
    """加入 ``MIDDLEWARE`` 即可。

    默认只解析 token 并挂到 ``request.sa_token`` / ``request.sa_login_id``；
    把 :data:`PATH_AUTH` 设为规则表后才执行强制鉴权。
    """

    sync_capable = True
    async_capable = True
    login_type = "login"

    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        self._get_response = get_response
        self._async = iscoroutinefunction(get_response)
        if self._async:
            markcoroutinefunction(self)

    def __call__(self, request: Any) -> Any:
        if self._async:
            return self._async_call(request)
        with sa_token_context(None):
            try:
                ctx = DjangoHttpContext(request)
                if PATH_AUTH is None:
                    result = AuthResult(token=resolve_token(ctx, get_manager()), anonymous=True)
                else:
                    result = run_sync(
                        run_path_auth(ctx, get_manager(), PATH_AUTH, login_type=self.login_type)
                    )
                _bind_request(request, result, self.login_type)
                with sa_token_context(result.token, result.login_id):
                    return self._get_response(request)
            except SaTokenException as exc:
                return to_json_response(exc)

    async def _async_call(self, request: Any) -> Any:
        with sa_token_context(None):
            try:
                ctx = DjangoHttpContext(request)
                if PATH_AUTH is None:
                    result = AuthResult(token=resolve_token(ctx, get_manager()), anonymous=True)
                else:
                    result = await run_path_auth(
                        ctx, get_manager(), PATH_AUTH, login_type=self.login_type
                    )
                _bind_request(request, result, self.login_type)
                return await self._get_response(request)
            except SaTokenException as exc:
                return to_json_response(exc)

    def process_exception(self, request: Any, exception: Exception) -> Any:
        if isinstance(exception, SaTokenException):
            return to_json_response(exception)
        return None


def _guard(
    rule: PathRule,
    login_type: str,
    *,
    business: str | None = None,
    disable: tuple[str, int] | None = None,
) -> Callable[[_F], _F]:
    async def authorize(request: Any) -> AuthResult:
        manager = get_manager()
        result = await run_auth_flow(
            DjangoHttpContext(request), manager, rule, login_type=login_type
        )
        if business is not None:
            await manager.stp(login_type).check_safe(result.token, business)
        if disable is not None:
            service, level = disable
            await manager.stp(login_type).check_disable(
                result.login_id, service=service, level=level
            )
        return result

    def decorator(view: _F) -> _F:
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
                # 管道在当前协程中绑定身份；校验失败、异常和正常返回都要还原。
                with sa_token_context(None):
                    try:
                        result = await authorize(request)
                    except SaTokenException as exc:
                        return to_json_response(exc)
                    _bind_request(request, result, login_type)
                    return await view(request, *args, **kwargs)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(view)
        def wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                result = run_sync(authorize(request))
            except SaTokenException as exc:
                return to_json_response(exc)
            _bind_request(request, result, login_type)
            with sa_token_context(result.token, result.login_id):
                return view(request, *args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


@overload
def check_login(view: _F, *, login_type: str = "login") -> _F: ...


@overload
def check_login(view: None = None, *, login_type: str = "login") -> Callable[[_F], _F]: ...


def check_login(
    view: _F | None = None, *, login_type: str = "login"
) -> _F | Callable[[_F], _F]:
    """支持 ``@check_login`` 和 ``@check_login(login_type="admin")``。"""
    guard = _guard(build_rule(), login_type)
    return guard(view) if view is not None else guard


def check_permission(
    *permissions: str, mode: MatchMode = "OR", login_type: str = "login"
) -> Callable[[_F], _F]:
    return _guard(build_rule(permissions=list(permissions), mode=mode), login_type)


def check_role(
    *roles: str, mode: MatchMode = "OR", login_type: str = "login"
) -> Callable[[_F], _F]:
    return _guard(build_rule(roles=list(roles), mode=mode), login_type)


def check_safe(business: str, *, login_type: str = "login") -> Callable[[_F], _F]:
    return _guard(build_rule(), login_type, business=business)


def check_disable(
    service: str = "login", level: int = 1, *, login_type: str = "login"
) -> Callable[[_F], _F]:
    return _guard(build_rule(), login_type, disable=(service, level))
