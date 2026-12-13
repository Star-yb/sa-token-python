"""异步框架共用的请求映射。保留原生多值字典的 get 语义。"""

from __future__ import annotations

from typing import Any

from ..adapter.path import PathAuthConfig
from ..adapter.pipeline import AuthResult, resolve_token, run_path_auth
from ..exception import SaTokenException
from ..stp_util import get_manager


class RequestContext:
    def __init__(self, request: Any, query: Any, path: str) -> None:
        self.request = request
        self.query = query
        self.path = path
        self.state: dict[str, Any] = {}

    def get_header(self, name: str) -> str | None:
        return self.request.headers.get(name)

    def get_cookie(self, name: str) -> str | None:
        return self.request.cookies.get(name)

    def get_query(self, name: str) -> str | None:
        return self.query.get(name)

    def get_method(self) -> str:
        return self.request.method

    def get_path(self) -> str:
        return self.path


async def authenticate(
    ctx: RequestContext, path_auth: PathAuthConfig | None, login_type: str
) -> dict[str, str | None]:
    manager = get_manager()
    if path_auth is None:
        result = AuthResult(token=resolve_token(ctx, manager), anonymous=True)
    else:
        result = await run_path_auth(ctx, manager, path_auth, login_type=login_type)
    return {
        "sa_token": result.token,
        "sa_login_id": result.login_id,
        "sa_login_type": login_type if result.login_id is not None else None,
        "sa_device_type": result.device_type,
        "sa_device_id": result.device_id,
    }


def error_payload(exc: SaTokenException) -> dict[str, Any]:
    payload = {"code": exc.http_status, "message": exc.message, "error": type(exc).__name__}
    detail_type = getattr(exc, "type", None)
    if detail_type is not None:
        payload["type"] = detail_type.value
    return payload
