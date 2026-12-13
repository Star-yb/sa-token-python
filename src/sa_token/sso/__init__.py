"""SSO 单点登录：ticket 换登录态 + 统一登出。

Server 与 Client 都只依赖核心存储与 ``StpLogic``，HTTP 跳转由使用方实现，
因此整条流程可以在单测里不起服务地跑通。
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import random
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from ..exception import SaTokenException

if TYPE_CHECKING:  # pragma: no cover - 仅供类型检查
    from ..manager import SaTokenManager

__all__ = ["SsoConfig", "SsoError", "SsoTicket", "SsoServer", "SsoClient", "SsoLogoutResult"]


class SsoError(SaTokenException):
    http_status = 400


@dataclass
class SsoConfig:
    server_url: str = ""
    """认证中心的登录页地址。"""

    ticket_timeout: int = 300
    """ticket 有效期，应当很短：它只用于一次跳转。"""

    allowed_services: list[str] = field(default_factory=list)
    """允许接入的 service 白名单，空列表表示不限制（仅建议内网使用）。"""

    secret_key: str | None = field(default=None, repr=False)
    """跨进程 ticket 校验的 HMAC 密钥；生产环境建议配置至少 32 字节。"""

    def __post_init__(self) -> None:
        if type(self.ticket_timeout) is not int or self.ticket_timeout <= 0:
            raise ValueError("ticket_timeout 必须是正整数秒")

    def is_allowed_service(self, service: str) -> bool:
        return (
            bool(service.strip()) and not any(c in service for c in "\0\n\r")
            and (not self.allowed_services or service in self.allowed_services)
        )


@dataclass(frozen=True)
class SsoTicket:
    ticket: str = field(repr=False)
    service: str
    signature: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class SsoLogoutResult:
    """统一登出的派发结果。缺少处理器、超时和异常均归入 failed。"""

    succeeded: tuple[str, ...]
    failed: tuple[str, ...]


class SsoServer:
    """认证中心。"""

    def __init__(self, manager: SaTokenManager, config: SsoConfig | None = None) -> None:
        self._manager = manager
        self.config = config or SsoConfig()

    def _key(self, suffix: str, identifier: str) -> str:
        return self._manager.config.make_key("sso", suffix, identifier)

    @property
    def _storage(self):
        return self._manager.storage

    async def create_ticket(self, login_id: str, service: str) -> str:
        """用户在认证中心登录后，为目标应用签发一次性 ticket。"""
        if not self.config.is_allowed_service(service):
            raise SsoError(f"service 未在白名单中：{service}")
        login_id = self._manager.stp().normalize_login_id(login_id)
        if "\n" in login_id or "\r" in login_id:
            raise SsoError("login_id 不能包含换行")
        generation = await self._register_service(login_id, service)
        ticket = secrets.token_urlsafe(24)
        # ticket 绑定 service，避免 A 应用拿到的 ticket 被拿去登录 B 应用。
        await self._storage.set(
            self._key("ticket", ticket),
            f"{login_id}\n{service}\n{generation}",
            self.config.ticket_timeout,
        )
        return ticket

    async def create_signed_ticket(self, login_id: str, service: str) -> SsoTicket:
        """签发 ticket，并在配置密钥时附带 HMAC 签名。"""
        ticket = await self.create_ticket(login_id, service)
        return SsoTicket(
            ticket=ticket,
            service=service,
            signature=self.sign_ticket(ticket, service),
        )

    def sign_ticket(self, ticket: str, service: str) -> str | None:
        if not self.config.secret_key:
            return None
        payload = f"{ticket}\n{service}".encode()
        return hmac.new(
            self.config.secret_key.encode(),
            payload,
            hashlib.sha256,
        ).hexdigest()

    def verify_ticket_signature(
        self, ticket: str, service: str, signature: str | None
    ) -> None:
        expected = self.sign_ticket(ticket, service)
        if expected is None:
            return
        if not isinstance(signature, str) or not hmac.compare_digest(
            expected.encode(), signature.encode()
        ):
            raise SsoError("ticket 签名无效")

    async def validate_ticket(
        self,
        ticket: str,
        service: str,
        *,
        signature: str | None = None,
    ) -> str:
        """校验并消费 ticket，返回 ``login_id``。

        读取即删除：ticket 必须一次性，否则中间人可以重放它换取会话。
        """
        if not self.config.is_allowed_service(service):
            raise SsoError("service 未在白名单中")
        self.verify_ticket_signature(ticket, service, signature)
        key = self._key("ticket", ticket)
        raw = await self._storage.get(key)
        if raw is None:
            raise SsoError("ticket 无效或已过期")
        login_id, _, rest = raw.partition("\n")
        bound_service, _, generation = rest.partition("\n")
        if not login_id or bound_service != service:
            raise SsoError("ticket 与 service 不匹配")
        if not await self._storage.compare_and_delete(key, raw):
            raise SsoError("ticket 已被使用")
        current, services = self._services(await self._storage.get(self._key("services", login_id)))
        if service not in services or generation != current:
            raise SsoError("ticket 所属登录已结束")
        return login_id

    @staticmethod
    def _services(raw: str | None) -> tuple[str, list[str]]:
        # 旧格式只有逐行 service。新格式首行以空字符标记，避免与 URL 混淆。
        if not raw:
            return "", []
        if raw.startswith("\0"):
            generation, _, values = raw[1:].partition("\n")
            return generation, values.split("\n") if values else []
        return "", raw.split("\n")

    async def _register_service(self, login_id: str, service: str) -> str:
        """把登录批次和服务清单存为同一条 CAS 记录，登出后旧票据不能再用。"""
        key = self._key("services", login_id)
        for attempt in range(12):
            raw = await self._storage.get(key)
            generation, services = self._services(raw)
            if service in services:
                return generation
            if raw is None:
                generation = secrets.token_hex(16)
            services.append(service)
            new_raw = "\0" + generation + "\n" + "\n".join(services)
            if raw is None:
                if await self._storage.set_if_absent(key, new_raw):
                    return generation
            elif await self._storage.compare_and_set(key, raw, new_raw):
                return generation
            await asyncio.sleep(min(0.05, random.uniform(0.005, 0.02) * (2**attempt)))
        raise SsoError("并发登记 SSO service 失败，请稍后重试")

    async def get_registered_services(self, login_id: str) -> list[str]:
        login_id = self._manager.stp().normalize_login_id(login_id)
        raw = await self._storage.get(self._key("services", login_id))
        return self._services(raw)[1]

    async def logout(self, login_id: str) -> list[str]:
        """统一登出：清掉认证中心会话，返回需要通知的客户端列表。

        实际的 HTTP 回调由使用方发起——通知方式（同步 HTTP、消息队列）
        取决于部署形态，不应该由库来替用户决定。
        """
        login_id = self._manager.stp().normalize_login_id(login_id)
        await self._manager.stp().logout(login_id)
        key = self._key("services", login_id)
        for _ in range(12):
            raw = await self._storage.get(key)
            if raw is None:
                return []
            if await self._storage.compare_and_delete(key, raw):
                return self._services(raw)[1]
        raise SsoError("并发更新 SSO service 清单，请重试")

    async def logout_and_notify(
        self,
        login_id: str,
        handlers: Mapping[str, Callable[[str], Awaitable[None]]],
        *,
        timeout: float = 5.0,
    ) -> SsoLogoutResult:
        """只调用应用显式注册的处理器，不把 service 用作网络请求目标。"""
        if timeout <= 0:
            raise ValueError("timeout 必须为正数")
        login_id = self._manager.stp().normalize_login_id(login_id)
        services = await self.logout(login_id)

        async def notify(service: str) -> bool:
            handler = handlers.get(service)
            if handler is None or not self.config.is_allowed_service(service):
                return False
            try:
                await asyncio.wait_for(handler(login_id), timeout)
            except Exception:
                return False
            return True

        outcomes = await asyncio.gather(*(notify(service) for service in services))
        return SsoLogoutResult(
            succeeded=tuple(s for s, ok in zip(services, outcomes, strict=True) if ok),
            failed=tuple(s for s, ok in zip(services, outcomes, strict=True) if not ok),
        )

    def build_login_url(self, service: str, *, redirect: str | None = None) -> str:
        if not self.config.is_allowed_service(service):
            raise SsoError("service 未在白名单中")
        params = {"service": service}
        if redirect:
            params["redirect"] = redirect
        separator = "&" if "?" in self.config.server_url else "?"
        return f"{self.config.server_url}{separator}{urlencode(params)}"


class SsoClient:
    """接入方应用。"""

    def __init__(
        self,
        manager: SaTokenManager,
        *,
        server_url: str,
        service: str,
        login_type: str = "login",
    ) -> None:
        self._manager = manager
        self.server_url = server_url
        self.service = service
        self.login_type = login_type

    def get_login_url(self, redirect: str | None = None) -> str:
        params = {"service": self.service}
        if redirect:
            params["redirect"] = redirect
        separator = "&" if "?" in self.server_url else "?"
        return f"{self.server_url}{separator}{urlencode(params)}"

    async def login_by_ticket(
        self,
        server: SsoServer,
        ticket: str,
        *,
        device: str | None = None,
        device_id: str | None = None,
        signature: str | None = None,
    ) -> str:
        """同进程部署时直接校验 ticket 并建立本地登录态。"""
        login_id = await server.validate_ticket(
            ticket,
            self.service,
            signature=signature,
        )
        return await self.login_by_login_id(login_id, device=device, device_id=device_id)

    async def login_by_login_id(
        self, login_id: str, *, device: str | None = None, device_id: str | None = None
    ) -> str:
        """跨进程部署时，ticket 已由 HTTP 调用认证中心换成 login_id。"""
        return await self._manager.stp(self.login_type).login(
            login_id, device=device, device_id=device_id
        )

    async def handle_logout(self, login_id: str) -> None:
        """收到认证中心的登出通知后，清掉本地会话。"""
        await self._manager.stp(self.login_type).logout(login_id)
