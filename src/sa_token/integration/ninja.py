"""Django Ninja 原生 auth 回调。request.auth 为已校验的字符串账号 ID。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

try:
    from ninja.errors import HttpError
    from ninja.security.base import AuthBase
except ImportError as exc:  # pragma: no cover
    raise ImportError("该模块需要 Django Ninja，请安装 django-ninja") from exc

from ..adapter.pipeline import build_rule, run_auth_flow
from ..context import sa_token_context
from ..exception import NotLoginException, NotLoginType, SaTokenException
from ..permission import MatchMode
from ..stp_util import get_manager
from ..sync import run_sync
from .django import DjangoHttpContext, _bind_request

__all__ = ["SaTokenAuth", "AsyncSaTokenAuth"]


def _requirements(values: str | Sequence[str]) -> list[str]:
    items = [values] if isinstance(values, str) else list(values)
    if any(not item.strip() for item in items):
        raise ValueError("权限或角色不能为空字符串")
    return items


class _BaseSaTokenAuth(AuthBase):
    """共享配置与鉴权逻辑，认证回调的同步 / 异步签名由子类决定。"""

    openapi_type = "http"
    openapi_scheme = "bearer"

    def __init__(
        self,
        *,
        login_type: str = "login",
        permissions: str | Sequence[str] = (),
        roles: str | Sequence[str] = (),
        mode: MatchMode = "OR",
        safe: str | None = None,
        service: str | None = None,
        level: int = 1,
    ) -> None:
        super().__init__()
        if mode not in ("AND", "OR"):
            raise ValueError("mode 必须为 AND 或 OR")
        self.login_type = login_type
        self.rule = build_rule(
            permissions=_requirements(permissions), roles=_requirements(roles), mode=mode
        )
        self.safe = safe
        self.service = service
        self.level = level

    async def _authorize(self, request: Any) -> str | None:
        manager = get_manager()
        logic = manager.stp(self.login_type)
        # Ninja 执行回调后才调用视图；身份经 request 传递，不污染调用者上下文。
        with sa_token_context(None):
            try:
                result = await run_auth_flow(
                    DjangoHttpContext(request), manager, self.rule, login_type=self.login_type
                )
                if self.service is not None:
                    await logic.check_disable(
                        result.login_id, service=self.service, level=self.level
                    )
                if self.safe is not None:
                    await logic.check_safe(result.token, self.safe)
            except SaTokenException as exc:
                if isinstance(exc, NotLoginException) and exc.type is NotLoginType.NOT_TOKEN:
                    return None  # 交还 Ninja 继续认证链，全部失败时由 Ninja 返回 401。
                if exc.http_status >= 500:
                    raise
                raise HttpError(exc.http_status, exc.message) from exc
        _bind_request(request, result, self.login_type)
        return result.login_id


class SaTokenAuth(_BaseSaTokenAuth):
    """用于 NinjaAPI、Router 或单个路由的 auth 参数，同步视图使用。"""

    def __call__(self, request: Any) -> str | None:
        return run_sync(self._authorize(request))


class AsyncSaTokenAuth(_BaseSaTokenAuth):
    """异步视图直接复用当前 ASGI 事件循环。"""

    async def __call__(self, request: Any) -> str | None:
        return await self._authorize(request)
