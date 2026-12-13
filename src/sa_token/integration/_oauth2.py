"""FastAPI 和 Django 共用 OAuth2 请求与响应语义。"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode

from ..oauth2 import OAuth2Error, OAuth2Server


@dataclass
class OAuthResponse:
    payload: dict[str, Any]
    status: int = 200
    headers: dict[str, str] = field(
        default_factory=lambda: {"Cache-Control": "no-store", "Pragma": "no-cache"}
    )


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise OAuth2Error("invalid_request", "参数不能重复")
    return result


def _parameters(body: bytes, content_type: str) -> dict[str, str]:
    media_type = content_type.partition(";")[0].lower().strip()
    try:
        text = body.decode()
        if media_type == "application/json":
            params = json.loads(text, object_pairs_hook=_unique)
        elif media_type in ("application/x-www-form-urlencoded", ""):
            params = _unique(parse_qsl(text, keep_blank_values=True, errors="strict"))
        else:
            raise OAuth2Error("invalid_request", "仅接受表单或 JSON")
    except ValueError as exc:
        raise OAuth2Error("invalid_request", "请求体格式无效") from exc
    if not isinstance(params, dict):
        raise OAuth2Error("invalid_request", "需要参数对象")
    scopes = params.get("scope")
    if isinstance(scopes, list) and all(isinstance(s, str) for s in scopes):
        params["scope"] = " ".join(scopes)
    if any(not isinstance(value, str) for value in params.values()):
        raise OAuth2Error("invalid_request", "参数值必须是字符串")
    return params


def _credentials(authorization: str, params: dict[str, str]) -> tuple[str, str | None]:
    if authorization:
        scheme, _, content = authorization.partition(" ")
        if scheme.lower() != "basic":
            raise OAuth2Error("invalid_client", "客户端认证格式无效")
        if "client_secret" in params or "client_id" in params:
            raise OAuth2Error("invalid_request", "不能同时使用 Basic 和请求体客户端认证")
        try:
            raw = base64.b64decode(content.strip(), validate=True).decode()
            name, password = raw.split(":", 1)
            client_id = unquote_plus(name, errors="strict")
            secret = unquote_plus(password, errors="strict")
        except ValueError as exc:
            raise OAuth2Error("invalid_client", "客户端认证格式无效") from exc
    else:
        client_id = params.get("client_id", "")
        secret = params.get("client_secret")
    if not client_id:
        raise OAuth2Error("invalid_client", "缺少客户端认证")
    return client_id, secret


async def _dispatch(
    server: OAuth2Server, endpoint: str, params: dict[str, str], authorization: str
) -> dict[str, Any]:
    grant = params.get("grant_type", "")
    if endpoint == "token" and grant not in {
        "authorization_code",
        "client_credentials",
        "refresh_token",
    }:
        raise OAuth2Error("unsupported_grant_type", f"不支持的 grant_type: {grant}")
    client_id, secret = _credentials(authorization, params)
    if endpoint in ("introspect", "revoke"):
        client = await server.authenticate_client(client_id, secret)
        if endpoint == "introspect" and client.is_public:
            raise OAuth2Error("invalid_client", "内省要求机密客户端")
        token = params.get("token")
        if not token:
            raise OAuth2Error("invalid_request", "缺少 token")
        if endpoint == "introspect":
            return await server.introspect(token, client_id=client_id)
        await server.revoke_token(token, client_id=client_id)
        return {}
    scopes = params["scope"].split() if params.get("scope") else None
    if grant == "authorization_code":
        result = await server.exchange_code_for_token(
            code=params.get("code", ""),
            client_id=client_id,
            client_secret=secret,
            redirect_uri=params.get("redirect_uri"),
            code_verifier=params.get("code_verifier"),
        )
    elif grant == "refresh_token":
        result = await server.refresh_access_token(
            refresh_token=params.get("refresh_token", ""),
            client_id=client_id,
            client_secret=secret,
            scopes=scopes,
        )
    else:
        result = await server.client_credentials_token(
            client_id=client_id, client_secret=secret or "", scopes=scopes
        )
    return result.to_dict()


async def handle_oauth2(
    server: OAuth2Server, endpoint: str, body: bytes, content_type: str, authorization: str
) -> OAuthResponse:
    try:
        params = _parameters(body, content_type)
        return OAuthResponse(await _dispatch(server, endpoint, params, authorization))
    except OAuth2Error as error:
        response = OAuthResponse(
            {"error": error.error, "error_description": error.description}, error.http_status
        )
        if response.status == 401:
            response.headers["WWW-Authenticate"] = 'Basic realm="oauth2"'
        return response


async def authorization_location(
    server: OAuth2Server,
    *,
    login_id: str,
    client_id: str,
    redirect_uri: str,
    scope: str = "",
    state: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str = "S256",
) -> str:
    """仅在应用已完成用户认证和授权确认后调用。"""
    code = await server.create_authorization_code(
        client_id=client_id,
        login_id=login_id,
        redirect_uri=redirect_uri,
        scopes=scope.split(),
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        state=state,
    )
    params = {"code": code.code}
    if state:
        params["state"] = state
    separator = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{separator}{urlencode(params)}"
