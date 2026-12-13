"""FastAPI 适配。

各框架的标准鉴权写法都是注解：``@sa.check_login`` / ``@sa.check_permission``。
:class:`SaTokenFastAPI` 提供这一套，与 Flask、Django 同一套 ``StpLogic``。

FastAPI 作为主要适配框架，额外提供 ``Depends`` / ``Annotated``（``LoginId``、
``BearerLoginId`` 等），方便按 FastAPI 习惯写依赖注入。
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, TypeVar, get_args, get_origin, get_type_hints

try:
    from fastapi import Depends, FastAPI, Request, Response, WebSocket
    from fastapi.security import (  # pyright: ignore[reportMissingImports]
        HTTPAuthorizationCredentials,
        HTTPBearer,
    )
    from starlette.concurrency import run_in_threadpool
except ImportError as exc:  # pragma: no cover - 依赖缺失路径
    raise ImportError(
        "该模块需要 fastapi，请执行：pip install fastapi"
    ) from exc

from ..adapter.path import PathAuthConfig
from ..context import get_current_login_id, get_current_token
from ..exception import NotLoginException, NotLoginType
from ..permission import MatchMode
from .starlette import (
    SaTokenMiddleware,
    StarletteHttpContext,
    _authorize,
    _optional_login,
    check_disable,
    check_login,
    check_permission,
    check_role,
    check_safe,
    current_device_id,
    current_login_id,
    current_login_id_or_none,
    current_token,
    install_exception_handlers,
    sa_token_exception_handler,
)

_F = TypeVar("_F", bound=Callable[..., Any])
_bearer_scheme = HTTPBearer(auto_error=False)

__all__ = [
    "SaTokenFastAPI",
    "SaTokenMiddleware",
    "StarletteHttpContext",
    "install_exception_handlers",
    "sa_token_exception_handler",
    "check_login",
    "check_permission",
    "check_role",
    "check_disable",
    "check_safe",
    "current_login_id",
    "current_login_id_or_none",
    "current_token",
    "current_device_id",
    "DeviceId",
    "LoginId",
    "OptionalLoginId",
    "TokenValue",
    "BearerLoginId",
    "set_token_cookie",
    "delete_token_cookie",
    "FastAPIWebSocketContext",
    "authenticate_websocket",
]


def _extract_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request:
    request = kwargs.get("request")
    if isinstance(request, Request):
        return request
    for value in args:
        if isinstance(value, Request):
            return value
    for value in kwargs.values():
        if isinstance(value, Request):
            return value
    raise RuntimeError("未找到 Request")


def _annotation_is_request(annotation: Any) -> bool:
    if get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation is Request or annotation in ("Request", "starlette.requests.Request")


def _resolved_hints(view: Callable[..., Any]) -> dict[str, Any]:
    try:
        # Depends、Query、Body 等信息都存储在 Annotated 元数据中。
        return get_type_hints(view, include_extras=True)
    except Exception:
        return {}


def _has_request_parameter(signature: inspect.Signature, hints: dict[str, Any]) -> bool:
    return any(
        _annotation_is_request(hints.get(param.name, param.annotation))
        for param in signature.parameters.values()
    )


def _endpoint_signature(view: Callable[..., Any]) -> tuple[inspect.Signature, str | None]:
    """返回公布给 FastAPI 的签名，以及为注入 Request 新增的参数名。"""
    signature = inspect.signature(view)
    hints = _resolved_hints(view)
    injected_name: str | None = None
    params = [
        param.replace(annotation=hints.get(param.name, param.annotation))
        for param in signature.parameters.values()
        if param.kind is not inspect.Parameter.VAR_KEYWORD
    ]
    if not _has_request_parameter(signature, hints):
        injected_name = "request"
        while any(param.name == injected_name for param in params):
            injected_name = f"sa_{injected_name}"
        request_param = inspect.Parameter(
            injected_name,
            inspect.Parameter.KEYWORD_ONLY,
            annotation=Request,
        )
        var_positional = [
            param for param in params if param.kind is inspect.Parameter.VAR_POSITIONAL
        ]
        if var_positional:
            params.insert(params.index(var_positional[0]) + 1, request_param)
        else:
            params.append(request_param)
    return signature.replace(
        parameters=params, return_annotation=hints.get("return", signature.return_annotation)
    ), injected_name


class SaTokenFastAPI:
    """FastAPI 的标准注解鉴权，与 Flask / Django 同一套语义。

    用法::

        app = FastAPI()
        sa = SaTokenFastAPI(app)

        @app.get("/user")
        @sa.check_login
        async def user_info():
            return {"id": sa.login_id()}
    """

    def __init__(
        self,
        app: FastAPI | None = None,
        *,
        path_auth: PathAuthConfig | None = None,
        login_type: str = "login",
    ) -> None:
        self.path_auth = path_auth
        self.login_type = login_type
        if app is not None:
            self.init_app(app)

    def init_app(self, app: FastAPI) -> None:
        app.add_middleware(
            SaTokenMiddleware,
            path_auth=self.path_auth,
            login_type=self.login_type,
        )
        install_exception_handlers(app)

    def login_id(self) -> str:
        login_id = get_current_login_id()
        if login_id:
            return login_id
        raise NotLoginException(NotLoginType.NOT_TOKEN, login_type=self.login_type)

    def token(self) -> str | None:
        return get_current_token()

    async def require_login(self, request: Request) -> str:
        """Depends(sa.require_login) 使用实例配置的账号体系。"""
        login_id, _ = await _authorize(request, login_type=self.login_type)
        return login_id

    async def optional_login(self, request: Request) -> str | None:
        return await _optional_login(request, self.login_type)

    async def current_device_id(self, request: Request) -> str | None:
        await self.require_login(request)
        return request.state.sa_device_id

    async def bearer_login(
        self,
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    ) -> str:
        """在 OpenAPI 声明 Bearer，实际读取仍遵循统一的 Token 配置。"""
        del credentials
        return await self.require_login(request)

    def require_permission(
        self, *permissions: str, mode: MatchMode = "OR"
    ) -> Callable[[Request], Awaitable[str]]:
        return check_permission(*permissions, mode=mode, login_type=self.login_type)

    def require_role(
        self, *roles: str, mode: MatchMode = "OR"
    ) -> Callable[[Request], Awaitable[str]]:
        return check_role(*roles, mode=mode, login_type=self.login_type)

    def require_safe(self, business: str) -> Callable[[Request], Awaitable[str]]:
        return check_safe(business, login_type=self.login_type)

    def require_enabled(
        self, service: str = "login", level: int = 1
    ) -> Callable[[Request], Awaitable[str]]:
        return check_disable(service, level, login_type=self.login_type)

    def _guard(
        self,
        authorize: Callable[[Request], Awaitable[str]],
    ) -> Callable[[_F], _F]:
        def decorator(view: _F) -> _F:
            published, injected_name = _endpoint_signature(view)

            @functools.wraps(view)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                request = _extract_request(args, kwargs)
                await authorize(request)
                call_kwargs = dict(kwargs)
                call_args = args
                if injected_name is not None:
                    call_kwargs.pop(injected_name, None)
                    call_args = tuple(item for item in args if not isinstance(item, Request))
                if inspect.iscoroutinefunction(view):
                    return await view(*call_args, **call_kwargs)
                return await run_in_threadpool(view, *call_args, **call_kwargs)

            wrapper.__signature__ = published
            return wrapper  # type: ignore[return-value]

        return decorator

    @property
    def check_login(self) -> Callable[[_F], _F]:
        """标准注解：``@sa.check_login``。"""
        return self._guard(self.require_login)

    def check_permission(self, *permissions: str, mode: MatchMode = "OR") -> Callable[[_F], _F]:
        """标准注解：``@sa.check_permission("order:delete")``。"""
        return self._guard(self.require_permission(*permissions, mode=mode))

    def check_role(self, *roles: str, mode: MatchMode = "OR") -> Callable[[_F], _F]:
        return self._guard(self.require_role(*roles, mode=mode))

    def check_safe(self, business: str) -> Callable[[_F], _F]:
        return self._guard(self.require_safe(business))

    def check_disable(self, service: str = "login", level: int = 1) -> Callable[[_F], _F]:
        return self._guard(self.require_enabled(service, level))


# FastAPI 惯用扩展：Depends / Annotated。

LoginId = Annotated[str, Depends(current_login_id)]
DeviceId = Annotated[str | None, Depends(current_device_id)]
OptionalLoginId = Annotated[str | None, Depends(current_login_id_or_none)]
TokenValue = Annotated[str | None, Depends(current_token)]

async def _bearer_login_id(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> str:
    """Depends 扩展：把 Bearer 写进 OpenAPI，读取逻辑与注解鉴权相同。"""
    del credentials
    return await current_login_id(request)


BearerLoginId = Annotated[str, Depends(_bearer_login_id)]


def set_token_cookie(
    response: Response,
    token: str,
    *,
    max_age: int | None = None,
) -> None:
    """按全局 Cookie 配置把登录 token 写入响应。

    这是显式函数而不是自动拦截 ``StpUtil.login``：核心层没有 Response，
    自动写入会破坏框架无关边界。
    """
    from ..stp_util import get_manager

    config = get_manager().config
    if not config.is_write_cookie:
        return
    resolved_max_age = config.timeout if max_age is None else max_age
    response.set_cookie(
        key=config.token_name,
        value=token,
        max_age=None if resolved_max_age < 0 else resolved_max_age,
        path=config.cookie_path,
        domain=config.cookie_domain,
        secure=config.cookie_secure,
        httponly=config.cookie_http_only,
        samesite=config.cookie_same_site,
    )


def delete_token_cookie(response: Response) -> None:
    """删除登录 Cookie，参数与写入时保持一致。"""
    from ..stp_util import get_manager

    config = get_manager().config
    response.delete_cookie(
        key=config.token_name,
        path=config.cookie_path,
        domain=config.cookie_domain,
        secure=config.cookie_secure,
        httponly=config.cookie_http_only,
        samesite=config.cookie_same_site,
    )


class FastAPIWebSocketContext:
    """把 FastAPI / Starlette WebSocket 包装成核心 HttpContext。"""

    def __init__(self, websocket: WebSocket) -> None:
        self.websocket = websocket
        self.state: dict[str, Any] = {}

    def get_header(self, name: str) -> str | None:
        return self.websocket.headers.get(name)

    def get_cookie(self, name: str) -> str | None:
        return self.websocket.cookies.get(name)

    def get_query(self, name: str) -> str | None:
        return self.websocket.query_params.get(name)

    def get_path(self) -> str:
        return self.websocket.url.path

    def get_method(self) -> str:
        return "WEBSOCKET"


async def authenticate_websocket(
    websocket: WebSocket,
    *,
    login_type: str = "login",
) -> tuple[str, str]:
    """在 ``accept`` 之前校验 WebSocket，返回 ``(login_id, token)``。"""
    from ..online import WebSocketAuthenticator
    from ..stp_util import get_manager

    context = FastAPIWebSocketContext(websocket)
    login_id = await WebSocketAuthenticator(
        get_manager(), login_type=login_type
    ).authenticate(context)
    token = context.state["stp_token"]
    websocket.state.sa_device_type = context.state["stp_device_type"]
    websocket.state.sa_device_id = context.state["stp_device_id"]
    return login_id, token
