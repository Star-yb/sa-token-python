"""Django REST Framework 原生认证及权限类，不要求使用 Django User 模型。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

try:
    from rest_framework.authentication import BaseAuthentication
    from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
    from rest_framework.permissions import BasePermission
except ImportError as exc:  # pragma: no cover
    raise ImportError("该模块需要 Django REST Framework，请安装 djangorestframework") from exc

from ..adapter.pipeline import build_rule, run_auth_flow
from ..exception import (
    DisableException,
    NotLoginException,
    NotLoginType,
    NotPermissionException,
    NotRoleException,
)
from ..permission import MatchMode
from ..stp_util import get_manager
from ..sync import run_sync
from .django import DjangoHttpContext, _bind_request

__all__ = ["SaTokenAuthentication", "SaTokenUser", "require_permission", "require_role"]


@dataclass(frozen=True)
class SaTokenUser:
    """仅包含账号标识，适配 DRF IsAuthenticated 和按用户限流。"""

    login_id: str
    login_type: str

    is_authenticated = True
    is_anonymous = False

    @property
    def pk(self) -> str:
        return self.login_id


class SaTokenAuthentication(BaseAuthentication):
    """无凭证时继续 DRF 认证链；提供凭证时由核心校验。"""

    login_type = "login"

    def authenticate(self, request: Any) -> tuple[SaTokenUser, str] | None:
        try:
            result = run_sync(
                run_auth_flow(
                    DjangoHttpContext(request), get_manager(), build_rule(),
                    login_type=self.login_type,
                )
            )
        except NotLoginException as exc:
            if exc.type is NotLoginType.NOT_TOKEN:
                return None
            raise AuthenticationFailed(
                {"detail": exc.message, "type": exc.type.value}
            ) from exc
        except DisableException as exc:
            raise PermissionDenied(exc.message) from exc
        assert result.login_id is not None and result.token is not None
        _bind_request(request, result, self.login_type)
        return SaTokenUser(result.login_id, self.login_type), result.token

    def authenticate_header(self, request: Any) -> str:
        return get_manager().config.token_prefix.strip() or "Bearer"


def _require(
    kind: Literal["permission", "role"], values: tuple[str, ...], mode: MatchMode
) -> type[BasePermission]:
    if not values or any(not value.strip() for value in values):
        raise ValueError("权限或角色不能为空")
    if mode not in ("AND", "OR"):
        raise ValueError("mode 必须为 AND 或 OR")

    class Required(BasePermission):
        def has_permission(self, request: Any, view: Any) -> bool:
            user = request.user
            if not isinstance(user, SaTokenUser):
                return False
            logic = get_manager().stp(user.login_type)
            check = logic.check_permission if kind == "permission" else logic.check_role
            try:
                run_sync(check(user.login_id, list(values), mode=mode))
            except (NotPermissionException, NotRoleException) as exc:
                # DRF 的 | / & / ~ 组合权限需要布尔结果，最终拒绝时再由视图返回 403。
                self.message = exc.message
                return False
            return True

    return Required


def require_permission(*permissions: str, mode: MatchMode = "OR") -> type[BasePermission]:
    """返回可直接用于 permission_classes 的权限类。"""
    return _require("permission", permissions, mode)


def require_role(*roles: str, mode: MatchMode = "OR") -> type[BasePermission]:
    """返回可直接用于 permission_classes 的角色类。"""
    return _require("role", roles, mode)
