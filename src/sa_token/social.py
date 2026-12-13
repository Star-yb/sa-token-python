"""第三方 OAuth2 登录。业务系统按提供方和稳定 subject 显式关联本地账号。"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlencode, urlsplit

from .exception import SaTokenException
from .oauth2 import generate_pkce_pair

if TYPE_CHECKING:
    from httpx import AsyncClient

    from .manager import SaTokenManager

__all__ = ["OAuthProvider", "SocialIdentity", "SocialRedirect", "SocialLogin", "SocialLoginError"]


class SocialLoginError(SaTokenException):
    http_status = 400

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = status


@dataclass(frozen=True)
class OAuthProvider:
    """仅使用部署方配置的 HTTPS 端点。适用于 S256 + JSON 用户资料的 OAuth2 服务。"""

    name: str
    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str
    authorize_url: str
    token_url: str
    profile_url: str
    scopes: tuple[str, ...] = ()
    subject_field: str = "sub"

    def __post_init__(self) -> None:
        if not all(
            v.strip() for v in (self.name, self.client_id, self.client_secret, self.subject_field)
        ):
            raise ValueError("提供方、客户端配置和 subject 字段不能为空")
        for url in (self.redirect_uri, self.authorize_url, self.token_url, self.profile_url):
            parts = urlsplit(url)
            if (
                parts.scheme != "https"
                or not parts.hostname
                or parts.username is not None
                or "#" in url
            ):
                raise ValueError("第三方登录必须配置固定的 HTTPS 地址，不能包含用户信息或片段")

    @classmethod
    def github(cls, *, client_id: str, client_secret: str, redirect_uri: str) -> OAuthProvider:
        return cls(
            name="github",
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            authorize_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
            profile_url="https://api.github.com/user",
            subject_field="id",
        )


@dataclass(frozen=True)
class SocialRedirect:
    url: str = field(repr=False)
    browser_key: str = field(repr=False)
    max_age: int


@dataclass(frozen=True)
class SocialIdentity:
    provider: str
    subject: str


class SocialLogin:
    """应用拥有 HTTP 客户端；本类只保留一次性流程状态，不保存上游 Token。"""

    def __init__(
        self,
        manager: SaTokenManager,
        provider: OAuthProvider,
        *,
        login_type: str = "login",
        state_timeout: int = 300,
    ) -> None:
        if type(state_timeout) is not int or state_timeout <= 0:
            raise ValueError("state_timeout 必须为正整数")
        self.manager = manager
        self.provider = provider
        self.login_type = login_type
        self.state_timeout = state_timeout

    def _key(self, state: str, browser_key: str) -> str:
        p = self.provider
        binding = json.dumps(
            [
                p.name,
                p.client_id,
                p.redirect_uri,
                p.authorize_url,
                p.token_url,
                p.profile_url,
                self.login_type,
                state,
                browser_key,
            ]
        )
        digest = hashlib.sha256(binding.encode()).hexdigest()
        return self.manager.config.make_key("social", "state", digest)

    async def begin(self) -> SocialRedirect:
        """返回授权地址和独立的浏览器绑定值，后者只能写入受保护的 Cookie。"""
        state = secrets.token_urlsafe(32)
        browser_key = secrets.token_urlsafe(32)
        verifier, challenge = generate_pkce_pair()
        created = await self.manager.storage.set_if_absent(
            self._key(state, browser_key), verifier, self.state_timeout
        )
        if not created:
            raise SocialLoginError("state_unavailable", "暂时无法发起授权", 503)
        p = self.provider
        params = {
            "response_type": "code",
            "client_id": p.client_id,
            "redirect_uri": p.redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if p.scopes:
            params["scope"] = " ".join(p.scopes)
        separator = "&" if "?" in p.authorize_url else "?"
        return SocialRedirect(
            f"{p.authorize_url}{separator}{urlencode(params)}", browser_key, self.state_timeout
        )

    async def identify(
        self, client: AsyncClient, *, code: str, state: str, browser_key: str
    ) -> SocialIdentity:
        """原子消费与浏览器、提供方和账号体系绑定的状态，并取得稳定标识。"""
        if not state or not browser_key:
            raise SocialLoginError("invalid_state", "缺少登录状态")
        key = self._key(state, browser_key)
        storage = self.manager.storage
        verifier = await storage.get(key)
        if not verifier or not await storage.compare_and_delete(key, verifier):
            raise SocialLoginError("invalid_state", "登录状态无效或已过期")
        if not code:
            raise SocialLoginError("access_denied", "未完成第三方授权")

        from httpx import HTTPError

        p = self.provider
        try:
            response = await client.post(
                p.token_url,
                headers={"Accept": "application/json"},
                follow_redirects=False,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": verifier,
                    "client_id": p.client_id,
                    "client_secret": p.client_secret,
                    "redirect_uri": p.redirect_uri,
                },
            )
            if response.status_code in (400, 401, 403):
                raise SocialLoginError("access_denied", "第三方未批准授权")
            payload = response.raise_for_status().json()
            if not isinstance(payload, dict):
                raise ValueError
            if "error" in payload:
                raise SocialLoginError("access_denied", "第三方未批准授权")
            token = payload.get("access_token")
            if (
                not isinstance(token, str)
                or not token.strip()
                or not (token.isascii() and token.isprintable())
            ):
                raise ValueError
            profile = await client.get(
                p.profile_url,
                follow_redirects=False,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            data = profile.raise_for_status().json()
            subject = data.get(p.subject_field) if isinstance(data, dict) else None
            if type(subject) not in (int, str) or not str(subject).strip():
                raise ValueError
        except (HTTPError, ValueError):
            raise SocialLoginError("provider_error", "第三方服务不可用或响应无效", 502) from None
        return SocialIdentity(p.name, str(subject))

    async def login(
        self,
        client: AsyncClient,
        *,
        code: str,
        state: str,
        browser_key: str,
        resolve: Callable[[SocialIdentity], Awaitable[str | int | None]],
        device: str | None = None,
        device_id: str | None = None,
    ) -> str:
        """仅对业务已映射的本地账号签发 sa-token，不按邮箱或昵称自动绑定。"""
        identity = await self.identify(client, code=code, state=state, browser_key=browser_key)
        login_id = await resolve(identity)
        if login_id is None:
            raise SocialLoginError("unlinked_account", "尚未关联本地账号", 403)
        return await self.manager.stp(self.login_type).login(
            login_id, device=device, device_id=device_id
        )
