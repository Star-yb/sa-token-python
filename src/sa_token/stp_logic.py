"""StpLogic：认证鉴权的唯一实现。

这是整个项目的核心。框架适配层、OAuth2、SSO、在线用户全部复用这里的方法，
禁止在上层重新实现登录校验或权限匹配，否则语义一定会分叉。

所有方法都不感知 HTTP：参数要么是 ``login_id``，要么是 ``token`` 字符串。
因此脚本、定时任务、RPC 与 Web 接口用的是同一套逻辑。
"""

from __future__ import annotations

import asyncio
import json
import random
import secrets
from typing import TYPE_CHECKING, Any

from .context import get_current_token, set_current
from .device import DeviceRegistry, normalize_device_id
from .exception import (
    DisableException,
    NotLoginException,
    NotLoginType,
    NotPermissionException,
    NotRoleException,
    NotSafeException,
    SaTokenException,
)
from .listener import Event, EventData, fingerprint
from .model import (
    DEFAULT_DEVICE,
    LoginRecord,
    SessionData,
    TerminalInfo,
    TokenInfo,
    now_ms,
)
from .permission import MatchMode, has_element, match_all, match_any
from .session import SaSession

if TYPE_CHECKING:  # pragma: no cover - 仅供类型检查
    from .config import SaTokenConfig
    from .manager import SaTokenManager
    from .security import LoginTokenPair
    from .storage.base import SaStorage

__all__ = ["StpLogic"]

#: 默认的封禁服务名，对应「整个账号被封」。
DEFAULT_DISABLE_SERVICE = "login"


def _escape_glob(keyword: str) -> str:
    """把 glob 元字符包进字符类，避免管理端搜索变成通配。"""
    escaped: list[str] = []
    for char in keyword:
        if char in "*?[]\\":
            escaped.append(f"[{char}]")
        else:
            escaped.append(char)
    return "".join(escaped)


class StpLogic:
    """单个账号体系（``login_type``）的认证逻辑。

    同一个 Manager 下可以有多个 ``StpLogic``（如 ``user`` 与 ``admin``），
    它们的存储键互相隔离，同一个 ``login_id`` 在两套体系里是两个独立身份。
    """

    def __init__(self, manager: SaTokenManager, login_type: str = "login") -> None:
        self._manager = manager
        self.login_type = login_type
        self._devices = DeviceRegistry(manager, login_type)

    # ------------------------------------------------------------------ 基础设施

    @property
    def config(self) -> SaTokenConfig:
        return self._manager.config

    @property
    def storage(self) -> SaStorage:
        return self._manager.storage

    def _token_key(self, token: str) -> str:
        return self.config.make_key(self.login_type, "token", token)

    def _session_key(self, login_id: str) -> str:
        return self.config.make_key(self.login_type, "session", login_id)

    def _token_session_key(self, token: str) -> str:
        return self.config.make_key(self.login_type, "token-session", token)

    def _last_active_key(self, token: str) -> str:
        return self.config.make_key(self.login_type, "last-active", token)

    def _permission_key(self, login_id: str) -> str:
        return self.config.make_key(self.login_type, "permission", login_id)

    def _role_key(self, login_id: str) -> str:
        return self.config.make_key(self.login_type, "role", login_id)

    def _permission_cache_key(self, login_id: str, kind: str) -> str:
        return self.config.make_key(self.login_type, f"{kind}-cache", login_id)

    def _disable_key(self, login_id: str, service: str) -> str:
        return self.config.make_key(self.login_type, "disable", f"{login_id}:{service}")

    def _safe_key(self, token: str, business: str) -> str:
        return self.config.make_key(self.login_type, "safe", f"{token}:{business}")

    def _session_ttl(self) -> int | None:
        return None if self.config.timeout < 0 else self.config.timeout

    async def _account_ttl(self, data: SessionData) -> int | None:
        """账号索引至少保留到最后一个终端过期，永久终端退出后恢复普通 TTL。"""
        default = self._session_ttl()
        if default is None or not data.terminal_list:
            return default
        remaining = await asyncio.gather(
            *(self.storage.ttl(self._token_key(t.token)) for t in data.terminal_list)
        )
        return None if -1 in remaining else max(default, *remaining)

    async def _token_session_ttl(self, data: SessionData) -> int:
        return await self.storage.ttl(self._token_key(data.id))

    @staticmethod
    def _validate_timeout(timeout: int, name: str = "timeout") -> None:
        if type(timeout) is not int or timeout < -1 or (name == "timeout" and timeout == 0):
            raise SaTokenException(f"{name} 非法：{timeout!r}")

    @staticmethod
    def normalize_login_id(login_id: Any) -> str:
        """统一成字符串并拒绝会破坏存储键的取值。"""
        if login_id is None:
            raise SaTokenException("login_id 不能为空")
        normalized = str(login_id).strip()
        if not normalized:
            raise SaTokenException("login_id 不能为空")
        if ":" in normalized:
            raise SaTokenException("login_id 不能包含冒号，它与存储键分隔符冲突")
        return normalized

    async def _emit(
        self,
        event: Event,
        *,
        login_id: str | None = None,
        device: str | None = None,
        device_id: str | None = None,
        token: str | None = None,
        **detail: Any,
    ) -> None:
        await self._manager.events.emit(
            EventData(
                event=event,
                login_id=login_id,
                login_type=self.login_type,
                device=device,
                device_id=device_id,
                token_fingerprint=fingerprint(token),
                detail=detail,
            )
        )

    # ------------------------------------------------------------------ 登录

    async def login(
        self,
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
        timeout: int | None = None,
        active_timeout: int | None = None,
        tag: str | None = None,
        extra: dict[str, Any] | None = None,
        token_value: str | None = None,
        _from_refresh: bool = False,
    ) -> str:
        """登录并返回 token。

        业务侧负责校验账号密码，本方法只负责签发与记录登录态。
        """
        normalized_id = self.normalize_login_id(login_id)
        device_name = device or DEFAULT_DEVICE
        if device_id is not None:
            device_id = normalize_device_id(device_id)
        await self.check_disable(normalized_id)

        effective_timeout = self.config.timeout if timeout is None else timeout
        self._validate_timeout(effective_timeout)
        if active_timeout is not None:
            self._validate_timeout(active_timeout, "active_timeout")
        for attempt in range(12):
            session = await self.get_session(normalized_id, create=True)
            if session is None:
                raise SaTokenException("无法创建账号会话，请检查 timeout 配置")
            if self.config.is_concurrent and self.config.is_share:
                shared = await self._shared_token(session, device_name, device_id)
                if shared is not None:
                    if not _from_refresh:
                        await self._devices.record(
                            normalized_id, LoginRecord(device_name, device_id, shared=True)
                        )
                    return shared

            session.raw.terminal_list = await self._live_terminals(session)
            token, info = await self._allocate_token(
                normalized_id, device_name, device_id, effective_timeout, active_timeout,
                tag, extra, token_value,
            )
            committed = False
            try:
                await self._touch_active(token, effective_timeout, info)
                replaced, overflow = self._plan_login(session, token, device_name, device_id)
                committed = await session._try_save()
            finally:
                if not committed:
                    await self._destroy_token(token)
            if committed:
                break
            # 避免同一批请求在下一轮再次同时争抢快照。
            await asyncio.sleep(random.uniform(0.001, 0.005) * (attempt + 1))
        else:
            raise SaTokenException("登录并发冲突，请稍后重试")

        # 仅提交成功的请求能让旧终端下线，冲突重试不能重复发送事件。
        if replaced:
            await self._retire_terminals(session.id, replaced, NotLoginType.BE_REPLACED)
            scope = None if self.config.replaced_range == "all_device" else device_name
            await self._emit(Event.REPLACED, login_id=normalized_id, device=scope)
        if overflow:
            await self._retire_overflow(normalized_id, overflow)
        if not _from_refresh:
            await self._devices.record(normalized_id, LoginRecord(device_name, device_id))
        await self._emit(
            Event.LOGIN, login_id=normalized_id, device=device_name,
            device_id=device_id, token=token,
        )
        return token

    async def login_with_refresh(
        self,
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
        timeout: int | None = None,
        active_timeout: int | None = None,
        tag: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> LoginTokenPair:
        """登录并签发 access/refresh token 对。"""
        normalized_id = self.normalize_login_id(login_id)
        device_name = device or DEFAULT_DEVICE
        access_token = await self.login(
            normalized_id,
            device=device_name,
            device_id=device_id,
            timeout=timeout,
            active_timeout=active_timeout,
            tag=tag,
            extra=extra,
        )
        return await self._manager.refresh_tokens.issue(
            access_token,
            normalized_id,
            login_type=self.login_type,
            device=device_name,
        )

    async def _allocate_token(
        self,
        login_id: str,
        device: str,
        device_id: str | None,
        timeout: int | None,
        active_timeout: int | None,
        tag: str | None,
        extra: dict[str, Any] | None,
        token_value: str | None,
    ) -> tuple[str, TokenInfo]:
        """原子占用 token；自定义值冲突时报错，随机值冲突则重试。"""
        if token_value is not None and not token_value.strip():
            raise SaTokenException("指定的 token_value 不能为空")
        attempts = 1 if token_value is not None else 12
        for _ in range(attempts):
            token = token_value or self._manager.strategy.generate(login_id, extra)
            info = TokenInfo(
                login_id=login_id,
                device=device,
                device_id=device_id,
                login_type=self.login_type,
                timeout=timeout,
                active_timeout=active_timeout,
                tag=tag,
            )
            if await self.storage.set_if_absent(self._token_key(token), info.to_json(), timeout):
                return token, info
        if token_value is not None:
            raise SaTokenException("指定的 token_value 已被占用")
        raise SaTokenException("无法分配唯一 token，请检查自定义 TokenStrategy")

    async def _shared_token(
        self, session: SaSession, device: str, device_id: str | None
    ) -> str | None:
        for terminal in reversed(session.raw.terminal_list):
            # 登录共享必须精确匹配；未传 ID 只复用同样未传 ID 的旧终端。
            if terminal.device != device or terminal.device_id != device_id:
                continue
            info = await self._live_info(terminal.token)
            if (
                info is not None and info.login_id == session.id
                and info.device == device and info.device_id == device_id
            ):
                await self._renew(terminal.token, info)
                return terminal.token
        return None

    async def _live_terminals(
        self, session: SaSession, device: str | None = None, device_id: str | None = None
    ) -> list[TerminalInfo]:
        terminals = [
            item for item in session.raw.terminal_list if item.matches(device, device_id)
        ]
        infos = await asyncio.gather(*(self._live_info(item.token) for item in terminals))
        return [
            item for item, info in zip(terminals, infos, strict=True)
            if info is not None and info.login_id == session.id and info.device == item.device
            and info.device_id == item.device_id
        ]

    def _plan_login(
        self, session: SaSession, token: str, device: str, device_id: str | None
    ) -> tuple[list[TerminalInfo], list[TerminalInfo]]:
        """基于同一个会话快照计算顶号、终端序号及超限淘汰，不写存储。"""
        data = session.raw
        replaced = []
        if not self.config.is_concurrent:
            all_devices = self.config.replaced_range == "all_device"
            replaced = [t for t in data.terminal_list if all_devices or t.device == device]
            data.terminal_list = [
                t for t in data.terminal_list if not all_devices and t.device != device
            ]
        data.history_terminal_count += 1
        data.terminal_list.append(
            TerminalInfo(
                token=token, device=device, device_id=device_id, index=data.history_terminal_count
            )
        )
        limit = self.config.max_login_count
        if limit is None or limit <= 0 or len(data.terminal_list) <= limit:
            return replaced, []
        overflow, data.terminal_list = data.terminal_list[:-limit], data.terminal_list[-limit:]
        return replaced, overflow

    async def _retire_overflow(self, login_id: str, terminals: list[TerminalInfo]) -> None:
        mode = self.config.overflow_logout_mode
        state = {
            "kickout": NotLoginType.KICK_OUT,
            "replaced": NotLoginType.BE_REPLACED,
        }.get(mode)
        await self._retire_terminals(login_id, terminals, state)
        for terminal in terminals:
            await self._emit(
                Event(mode), login_id=login_id, device=terminal.device,
                device_id=terminal.device_id, token=terminal.token,
            )

    # ------------------------------------------------------------------ 登出 / 踢人

    async def logout(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> None:
        """主动登出：token 记录直接删除，不留下线原因。"""
        await self._offline_by_login_id(login_id, device, device_id, None, Event.LOGOUT)

    async def logout_by_token(
        self, token: str | None = None, *, revoke_refresh: bool = True
    ) -> None:
        """登出单个 token，常用于「只退出当前设备」。"""
        token = token or get_current_token()
        if not token:
            return
        info = await self._read_token_info(token)
        if revoke_refresh:
            await self._manager.refresh_tokens.revoke_for_access(token, login_type=self.login_type)
        await self._destroy_token(token)
        if info is None:
            return
        session = await self.get_session(info.login_id, create=False)
        if session is not None:
            session.raw.terminal_list = [
                terminal for terminal in session.raw.terminal_list if terminal.token != token
            ]
            await self._save_or_drop_session(session)
        await self._emit(
            Event.LOGOUT, login_id=info.login_id, device=info.device,
            device_id=info.device_id, token=token,
        )

    async def kickout(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> None:
        """踢人下线：保留下线原因，用户下次请求会收到 ``KICK_OUT``。"""
        await self._offline_by_login_id(
            login_id, device, device_id, NotLoginType.KICK_OUT, Event.KICKOUT
        )

    async def kickout_by_token(self, token: str | None = None) -> None:
        """按 token 踢人，保留 ``KICK_OUT`` 原因并移除对应终端。"""
        await self._offline_by_token(token, NotLoginType.KICK_OUT, Event.KICKOUT)

    async def replaced_by_token(self, token: str | None = None) -> None:
        """仅将指定终端标记为被顶下线。"""
        await self._offline_by_token(token, NotLoginType.BE_REPLACED, Event.REPLACED)

    async def _offline_by_token(
        self, token: str | None, state: NotLoginType, event: Event
    ) -> None:
        token = token or get_current_token()
        if not token:
            return
        info = await self._read_token_info(token)
        await self._manager.refresh_tokens.revoke_for_access(token, login_type=self.login_type)
        if info is None or info.is_offline:
            return
        await self._mark_token_offline(token, state)
        session = await self.get_session(info.login_id, create=False)
        if session is not None:
            session.raw.terminal_list = [
                terminal for terminal in session.raw.terminal_list if terminal.token != token
            ]
            await self._save_or_drop_session(session)
        await self._emit(
            event,
            login_id=info.login_id,
            device=info.device,
            device_id=info.device_id,
            token=token,
        )

    async def replaced(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> None:
        """顶号下线：语义上「被新登录挤掉」，与踢人区分开便于前端提示。"""
        await self._offline_by_login_id(
            login_id, device, device_id, NotLoginType.BE_REPLACED, Event.REPLACED
        )

    async def _offline_by_login_id(
        self,
        login_id: Any,
        device: str | None,
        device_id: str | None,
        state: NotLoginType | None,
        event: Event,
    ) -> None:
        normalized_id = self.normalize_login_id(login_id)
        if device_id is not None:
            device_id = normalize_device_id(device_id)
        session = await self.get_session(normalized_id, create=False)
        await self._manager.refresh_tokens.revoke_all_for_login(
            self.login_type, normalized_id, device=device, device_id=device_id,
            logout_access=session is None and state is None,
        )
        if session is None:
            return
        matched = [
            t for t in session.raw.terminal_list if t.matches(device, device_id)
        ]
        await self._retire_terminals(normalized_id, matched, state, revoke_refresh=False)
        session.raw.terminal_list = [
            t for t in session.raw.terminal_list if not t.matches(device, device_id)
        ]
        await self._save_or_drop_session(session)
        if matched:
            await self._emit(event, login_id=normalized_id, device=device, device_id=device_id)

    async def _retire_terminals(
        self,
        login_id: str,
        terminals: list[TerminalInfo],
        state: NotLoginType | None,
        *,
        revoke_refresh: bool = True,
    ) -> None:
        for terminal in terminals:
            info = await self._read_token_info(terminal.token)
            if (
                info is None or info.login_id != login_id or info.is_offline
                or info.device != terminal.device or info.device_id != terminal.device_id
            ):
                continue
            if revoke_refresh:
                await self._manager.refresh_tokens.revoke_for_access(
                    terminal.token, login_type=self.login_type
                )
            if state is None:
                await self._destroy_token(terminal.token)
            else:
                await self._mark_token_offline(terminal.token, state)

    async def _save_or_drop_session(self, session: SaSession) -> None:
        """没有终端在线且未配置保留时，顺手清掉 Account-Session。"""
        await session.save(drop_if_empty=not self.config.is_logout_keep_session)

    async def _destroy_token(self, token: str) -> None:
        await self.storage.delete(self._token_key(token))
        await self.storage.delete(self._token_session_key(token))
        await self.storage.delete(self._last_active_key(token))

    async def _mark_token_offline(self, token: str, state: NotLoginType) -> None:
        if not self.config.offline_record_enabled:
            await self._destroy_token(token)
            return
        info = await self._read_token_info(token)
        if info is None:
            return
        info.state = state.value
        info.offline_time = now_ms()
        await self.storage.set(
            self._token_key(token), info.to_json(), self.config.offline_record_timeout
        )
        await self.storage.delete(self._token_session_key(token))
        await self.storage.delete(self._last_active_key(token))

    # ------------------------------------------------------------------ 校验

    async def check_login(self, token: str | None = None) -> str:
        """校验登录态，返回 ``login_id``；失败抛 :class:`NotLoginException`。"""
        return (await self.check_login_info(token)).login_id

    async def check_login_info(self, token: str | None = None) -> TokenInfo:
        """返回已校验的身份及设备，避免请求适配层二次查询。"""
        token = token or get_current_token()
        if not token:
            raise NotLoginException(NotLoginType.NOT_TOKEN, login_type=self.login_type)

        info = await self._read_token_info(token)
        if info is None:
            raise NotLoginException(
                NotLoginType.INVALID_TOKEN, login_type=self.login_type, token=token
            )
        if info.is_offline:
            offline_type = info.offline_type
            assert offline_type is not None
            raise NotLoginException(offline_type, login_type=self.login_type, token=token)

        await self._check_active_timeout(token, info)
        await self.check_disable(info.login_id)
        await self._renew(token, info)

        set_current(token, info.login_id)
        return info

    async def is_login(self, token: str | None = None) -> bool:
        """:meth:`check_login` 的布尔包装，不抛异常。"""
        try:
            await self.check_login(token)
            return True
        except (NotLoginException, DisableException):
            return False

    async def get_login_id(self, token: str | None = None) -> str:
        return await self.check_login(token)

    async def get_login_id_or_none(self, token: str | None = None) -> str | None:
        try:
            return await self.check_login(token)
        except (NotLoginException, DisableException):
            return None

    async def get_token_info(self, token: str | None = None) -> TokenInfo | None:
        token = token or get_current_token()
        if not token:
            return None
        return await self._read_token_info(token)

    async def get_offline_reason(self, token: str) -> dict[str, Any] | None:
        """查询被踢 / 被顶的下线原因与时间。"""
        info = await self._read_token_info(token)
        if info is None or not info.is_offline:
            return None
        return {"reason": info.state, "time": info.offline_time}

    async def _read_token_info(self, token: str) -> TokenInfo | None:
        raw = await self.storage.get(self._token_key(token))
        if raw is None:
            return None
        return TokenInfo.from_json(raw)

    def _active_limit(self, info: TokenInfo) -> int:
        return (
            info.active_timeout
            if self.config.dynamic_active_timeout and info.active_timeout is not None
            else self.config.active_timeout
        )

    async def _last_active(self, token: str, info: TokenInfo) -> int:
        raw = await self.storage.get(self._last_active_key(token))
        return int(raw) if raw and raw.isdigit() else info.active_time

    async def _active_remaining_ms(self, token: str, info: TokenInfo) -> int | None:
        limit = self._active_limit(info)
        if limit < 0:
            return None
        return limit * 1000 - (now_ms() - await self._last_active(token, info))

    async def _live_info(self, token: str) -> TokenInfo | None:
        """只读查询，不能让后台列表刷新活跃时间或改写当前请求身份。"""
        info = await self._read_token_info(token)
        if info is None or info.is_offline:
            return None
        remaining = await self._active_remaining_ms(token, info)
        return None if remaining is not None and remaining < 0 else info

    async def _check_active_timeout(self, token: str, info: TokenInfo) -> None:
        remaining = await self._active_remaining_ms(token, info)
        if remaining is not None and remaining < 0:
            await self._mark_token_offline(token, NotLoginType.TOKEN_FREEZE)
            raise NotLoginException(
                NotLoginType.TOKEN_FREEZE, login_type=self.login_type, token=token
            )

    async def _touch_active(
        self,
        token: str,
        timeout: int | None,
        info: TokenInfo,
    ) -> None:
        if self._active_limit(info) >= 0:
            await self.storage.set(self._last_active_key(token), str(now_ms()), timeout)

    async def _renew(self, token: str, info: TokenInfo) -> None:
        """续期在校验通过后同步执行。

        这里刻意不用后台任务：``asyncio.create_task`` 产生的孤儿任务在请求
        结束、事件循环关闭时可能被丢弃，导致续期静默失败，排查成本远高于
        它省下的那点延迟。
        """
        timeout = info.timeout if info.timeout is not None else self.config.timeout
        await self._touch_active(token, timeout, info)
        if not self.config.auto_renew or timeout < 0:
            return
        remaining = await self.storage.ttl(self._token_key(token))
        if remaining < 0 or remaining > timeout // 2:
            return
        await self.renew_timeout(token, timeout)

    async def renew_timeout(self, token: str, timeout: int) -> bool:
        """手动续签指定 token，不重置最后活跃时间，也不缩短其它终端的索引。"""
        self._validate_timeout(timeout)
        key = self._token_key(token)
        raw = await self.storage.get(key)
        info = TokenInfo.from_json(raw) if raw else None
        if not raw or info is None or info.is_offline:
            return False
        remaining = await self._active_remaining_ms(token, info)
        if remaining is not None and remaining < 0:
            return False
        previous_timeout = info.timeout
        info.timeout = timeout
        if not await self.storage.compare_and_set(key, raw, info.to_json(), timeout):
            return False
        session_key = self._session_key(info.login_id)
        session_ttl = await self.storage.ttl(session_key)
        if session_ttl >= 0 and (timeout == -1 or session_ttl < timeout):
            await self.storage.expire(session_key, timeout)
        elif session_ttl == -1 and previous_timeout == -1 and timeout > 0:
            # 最后一个永久登录改回限时后，按所有剩余终端重算，不留下永久索引。
            session = await self.get_session(info.login_id, create=False)
            if session is not None:
                await session.save()
        await self.storage.expire(self._token_session_key(token), timeout)
        await self.storage.expire(self._last_active_key(token), timeout)
        await self._emit(Event.RENEW, login_id=info.login_id, token=token, timeout=timeout)
        return True

    async def get_token_timeout(self, token: str | None = None) -> int:
        """剩余有效秒数；-1 永久，-2 不存在或已下线。"""
        token = token or get_current_token()
        if not token or await self._live_info(token) is None:
            return -2
        return await self.storage.ttl(self._token_key(token))

    async def get_token_active_timeout(self, token: str | None = None) -> int:
        """距冻结的剩余秒数；-1 未启用，-2 无效或已冻结。"""
        token = token or get_current_token()
        info = await self._read_token_info(token) if token else None
        if not token or info is None or info.is_offline:
            return -2
        remaining = await self._active_remaining_ms(token, info)
        if remaining is None:
            return -1
        return -2 if remaining < 0 else (remaining + 999) // 1000

    async def get_token_last_active_time(self, token: str | None = None) -> int | None:
        """最后记录的活跃时间（毫秒时间戳）；未启用活跃跟踪时返回 None。"""
        token = token or get_current_token()
        info = await self._live_info(token) if token else None
        if not token or info is None or self._active_limit(info) < 0:
            return None
        return await self._last_active(token, info)

    async def get_session_timeout(self, login_id: Any) -> int:
        return await self.storage.ttl(self._session_key(self.normalize_login_id(login_id)))

    async def get_token_session_timeout(self, token: str | None = None) -> int:
        token = token or get_current_token()
        if not token or await self._live_info(token) is None:
            return -2
        return await self.storage.ttl(self._token_session_key(token))

    # ------------------------------------------------------------------ Session

    async def _load_session(
        self, key: str, identifier: str, *, create: bool, token_session: bool = False
    ) -> SaSession | None:
        resolve_ttl = self._token_session_ttl if token_session else self._account_ttl
        for _ in range(12):
            raw = await self.storage.get(key)
            data = SessionData.from_json(raw) if raw else None
            if data is not None:
                break
            if not create:
                return None
            data = SessionData(id=identifier)
            ttl = await resolve_ttl(data)
            if ttl in (-2, 0):
                return None
            payload = data.to_json()
            if raw is None:
                created = await self.storage.set_if_absent(key, payload, ttl)
            else:
                created = await self.storage.compare_and_set(key, raw, payload, ttl)
            if created:
                raw = payload
                break
        else:
            raise SaTokenException("会话并发创建失败")
        return SaSession(self.storage, key, data, None, loaded_raw=raw, resolve_ttl=resolve_ttl)

    async def get_session(self, login_id: Any, *, create: bool = True) -> SaSession | None:
        normalized_id = self.normalize_login_id(login_id)
        return await self._load_session(
            self._session_key(normalized_id), normalized_id, create=create
        )

    async def get_token_session(self, token: str | None = None) -> SaSession | None:
        token = token or get_current_token()
        if not token or await self._live_info(token) is None:
            return None
        return await self._load_session(
            self._token_session_key(token), token, create=True, token_session=True
        )

    async def delete_session(self, login_id: Any) -> None:
        normalized_id = self.normalize_login_id(login_id)
        await self.storage.delete(self._session_key(normalized_id))

    def _independent_key(
        self, session_id: str, *, namespace: str = "default", anonymous: bool = False
    ) -> str:
        if not isinstance(session_id, str) or not session_id.strip():
            raise SaTokenException("session_id 不能为空")
        if anonymous:
            return self.config.make_key(self.login_type, "anon-session", session_id)
        if not isinstance(namespace, str) or not namespace.strip() or ":" in namespace:
            raise SaTokenException("namespace 不能为空或包含冒号")
        suffix = f"custom-session:{namespace.strip()}"
        return self.config.make_key(self.login_type, suffix, session_id)

    async def _load_independent(
        self, key: str, session_id: str, *, timeout: int | None = None, exclusive: bool = False
    ) -> SaSession | None:
        for _ in range(12):
            raw = None if exclusive else await self.storage.get(key)
            if raw is not None:
                data = SessionData.from_json(raw)
                if data is None or data.id != session_id or not data.generation:
                    raise SaTokenException("独立会话数据无效")
                self._validate_timeout(data.write_timeout)
                return SaSession(self.storage, key, data, data.write_timeout, loaded_raw=raw)
            if timeout is None:
                return None
            data = SessionData(
                id=session_id, generation=secrets.token_hex(16), write_timeout=timeout
            )
            payload = data.to_json()
            if await self.storage.set_if_absent(key, payload, timeout):
                return SaSession(self.storage, key, data, timeout, loaded_raw=payload)
            if exclusive:
                return None
        raise SaTokenException("独立会话并发创建失败")

    async def create_anonymous_session(self, *, timeout: int = 1800) -> SaSession:
        """服务端生成随机访客 ID，独立于登录 Token 和账号会话。"""
        self._validate_timeout(timeout)
        for _ in range(12):
            session_id = secrets.token_urlsafe(32)
            session = await self._load_independent(
                self._independent_key(session_id, anonymous=True), session_id,
                timeout=timeout, exclusive=True,
            )
            if session is not None:
                return session
        raise SaTokenException("无法分配匿名会话 ID")

    async def get_anonymous_session(self, session_id: str) -> SaSession | None:
        """按已有 ID 查找，未知 ID 不创建会话。"""
        return await self._load_independent(
            self._independent_key(session_id, anonymous=True), session_id
        )

    async def delete_anonymous_session(self, session_id: str) -> None:
        await self.storage.delete(self._independent_key(session_id, anonymous=True))

    async def get_custom_session(
        self, session_id: str, *, namespace: str = "default",
        create: bool = True, timeout: int | None = None,
    ) -> SaSession | None:
        """按业务命名空间和 ID 获取独立会话，timeout 只在创建时生效。"""
        key = self._independent_key(session_id, namespace=namespace)
        ttl = self.config.timeout if timeout is None else timeout
        self._validate_timeout(ttl)
        return await self._load_independent(key, session_id, timeout=ttl if create else None)

    async def delete_custom_session(self, session_id: str, *, namespace: str = "default") -> None:
        key = self._independent_key(session_id, namespace=namespace)
        await self.storage.delete(key)

    # ------------------------------------------------------------------ 权限 / 角色

    async def get_permissions(self, login_id: Any) -> list[str]:
        return await self._load_auth_list(login_id, "permission")

    async def get_roles(self, login_id: Any) -> list[str]:
        return await self._load_auth_list(login_id, "role")

    async def _load_auth_list(self, login_id: Any, kind: str) -> list[str]:
        normalized_id = self.normalize_login_id(login_id)
        interface = self._manager.stp_interface
        if interface is None:
            key = self._permission_key(normalized_id) if kind == "permission" else self._role_key(
                normalized_id
            )
            return self._decode_list(await self.storage.get(key))

        cache_timeout = self.config.perm_cache_timeout
        cache_key = self._permission_cache_key(normalized_id, kind)
        if cache_timeout > 0:
            cached = await self.storage.get(cache_key)
            if cached is not None:
                return self._decode_list(cached)

        if kind == "permission":
            values = await interface.get_permission_list(normalized_id, self.login_type)
        else:
            values = await interface.get_role_list(normalized_id, self.login_type)
        values = [str(item) for item in values]
        if cache_timeout > 0:
            await self.storage.set(cache_key, json.dumps(values), cache_timeout)
        return values

    @staticmethod
    def _decode_list(raw: str | None) -> list[str]:
        if not raw:
            return []
        try:
            values = json.loads(raw)
        except ValueError:
            return []
        return [str(item) for item in values] if isinstance(values, list) else []

    async def set_permissions(self, login_id: Any, permissions: list[str]) -> None:
        await self._store_auth_list(login_id, "permission", permissions)

    async def set_roles(self, login_id: Any, roles: list[str]) -> None:
        await self._store_auth_list(login_id, "role", roles)

    async def _store_auth_list(self, login_id: Any, kind: str, values: list[str]) -> None:
        normalized_id = self.normalize_login_id(login_id)
        key = (
            self._permission_key(normalized_id)
            if kind == "permission"
            else self._role_key(normalized_id)
        )
        await self.storage.set(key, json.dumps([str(item) for item in values]))
        # 配置了 StpInterface 时，写入必须让缓存立刻失效，否则改权限不会即时生效。
        await self.storage.delete(self._permission_cache_key(normalized_id, kind))

    async def add_permission(self, login_id: Any, permission: str) -> None:
        current = await self.get_permissions(login_id)
        if permission not in current:
            await self.set_permissions(login_id, [*current, permission])

    async def remove_permission(self, login_id: Any, permission: str) -> None:
        current = await self.get_permissions(login_id)
        await self.set_permissions(login_id, [item for item in current if item != permission])

    async def clear_permissions(self, login_id: Any) -> None:
        await self.set_permissions(login_id, [])

    async def add_role(self, login_id: Any, role: str) -> None:
        current = await self.get_roles(login_id)
        if role not in current:
            await self.set_roles(login_id, [*current, role])

    async def remove_role(self, login_id: Any, role: str) -> None:
        current = await self.get_roles(login_id)
        await self.set_roles(login_id, [item for item in current if item != role])

    async def clear_roles(self, login_id: Any) -> None:
        await self.set_roles(login_id, [])

    async def has_permission(self, login_id: Any, permission: str) -> bool:
        return has_element(await self.get_permissions(login_id), permission)

    async def has_permissions_and(self, login_id: Any, permissions: list[str]) -> bool:
        return match_all(await self.get_permissions(login_id), permissions) is None

    async def has_permissions_or(self, login_id: Any, permissions: list[str]) -> bool:
        return match_any(await self.get_permissions(login_id), permissions)

    async def has_role(self, login_id: Any, role: str) -> bool:
        return has_element(await self.get_roles(login_id), role)

    async def has_roles_and(self, login_id: Any, roles: list[str]) -> bool:
        return match_all(await self.get_roles(login_id), roles) is None

    async def has_roles_or(self, login_id: Any, roles: list[str]) -> bool:
        return match_any(await self.get_roles(login_id), roles)

    @staticmethod
    def _missing_requirement(
        granted: list[str], required: list[str], mode: MatchMode
    ) -> str | None:
        if mode == "AND":
            return match_all(granted, required)
        return None if match_any(granted, required) else " | ".join(required)

    async def check_permission(
        self,
        login_id: Any,
        permissions: str | list[str],
        *,
        mode: MatchMode = "OR",
    ) -> None:
        required = [permissions] if isinstance(permissions, str) else list(permissions)
        if not required:
            return
        granted = await self.get_permissions(login_id)
        missing = self._missing_requirement(granted, required, mode)
        await self._emit(
            Event.PERMISSION_CHECK,
            login_id=str(login_id),
            required=required,
            mode=mode,
            allowed=missing is None,
        )
        if missing is not None:
            raise NotPermissionException(missing, login_type=self.login_type)

    async def check_role(
        self,
        login_id: Any,
        roles: str | list[str],
        *,
        mode: MatchMode = "OR",
    ) -> None:
        required = [roles] if isinstance(roles, str) else list(roles)
        if not required:
            return
        granted = await self.get_roles(login_id)
        missing = self._missing_requirement(granted, required, mode)
        await self._emit(
            Event.ROLE_CHECK, login_id=str(login_id), required=required, mode=mode,
            allowed=missing is None,
        )
        if missing is not None:
            raise NotRoleException(missing, login_type=self.login_type)

    # ------------------------------------------------------------------ 封禁

    async def disable(
        self,
        login_id: Any,
        seconds: int,
        *,
        service: str = DEFAULT_DISABLE_SERVICE,
        level: int = 1,
    ) -> None:
        """封禁账号的某项服务，``seconds=-1`` 表示永久封禁。"""
        if level < 1:
            raise SaTokenException("封禁等级必须大于等于 1")
        normalized_id = self.normalize_login_id(login_id)
        await self.storage.set(
            self._disable_key(normalized_id, service),
            str(level),
            None if seconds < 0 else seconds,
        )
        await self._emit(
            Event.DISABLE, login_id=normalized_id, service=service, level=level, seconds=seconds
        )

    async def untie(self, login_id: Any, *, service: str = DEFAULT_DISABLE_SERVICE) -> None:
        normalized_id = self.normalize_login_id(login_id)
        await self.storage.delete(self._disable_key(normalized_id, service))
        await self._emit(Event.UNTIE, login_id=normalized_id, service=service)

    async def get_disable_level(
        self,
        login_id: Any,
        *,
        service: str = DEFAULT_DISABLE_SERVICE,
    ) -> int:
        """返回封禁等级，未封禁时返回 0。"""
        normalized_id = self.normalize_login_id(login_id)
        raw = await self.storage.get(self._disable_key(normalized_id, service))
        if raw is None:
            return 0
        try:
            return int(raw)
        except ValueError:
            return 0

    async def is_disable(
        self,
        login_id: Any,
        *,
        service: str = DEFAULT_DISABLE_SERVICE,
        level: int = 1,
    ) -> bool:
        return await self.get_disable_level(login_id, service=service) >= level

    async def get_disable_time(
        self,
        login_id: Any,
        *,
        service: str = DEFAULT_DISABLE_SERVICE,
    ) -> int:
        """剩余封禁秒数；-1 永久，-2 未封禁。"""
        normalized_id = self.normalize_login_id(login_id)
        return await self.storage.ttl(self._disable_key(normalized_id, service))

    async def check_disable(
        self,
        login_id: Any,
        *,
        service: str = DEFAULT_DISABLE_SERVICE,
        level: int = 1,
    ) -> None:
        normalized_id = self.normalize_login_id(login_id)
        current_level = await self.get_disable_level(normalized_id, service=service)
        if current_level >= level:
            remaining = await self.get_disable_time(normalized_id, service=service)
            raise DisableException(
                normalized_id, service, current_level, remaining, login_type=self.login_type
            )

    # ------------------------------------------------------------------ 二级认证

    async def open_safe(self, token: str, business: str, seconds: int) -> None:
        """打开二级认证窗口，用于支付、改密等敏感操作。"""
        await self.storage.set(self._safe_key(token, business), str(now_ms()), seconds)

    async def is_safe(self, token: str | None, business: str) -> bool:
        return await self.get_safe_time(token, business) != -2

    async def check_safe(self, token: str | None, business: str) -> None:
        if not await self.is_safe(token, business):
            raise NotSafeException(business, login_type=self.login_type)

    async def close_safe(self, token: str, business: str) -> None:
        await self.storage.delete(self._safe_key(token, business))

    async def get_safe_time(self, token: str | None, business: str) -> int:
        token = token or get_current_token()
        if not token or await self._live_info(token) is None:
            return -2
        return await self.storage.ttl(self._safe_key(token, business))

    # ------------------------------------------------------------------ 设备

    async def trust_device(self, login_id: Any, device_id: str, seconds: int = 2592000) -> None:
        """仅供业务完成额外确认后调用。设备 ID 本身不构成身份证明。"""
        self._validate_timeout(seconds)
        key = self._devices.trust_key(self.normalize_login_id(login_id), device_id)
        await self.storage.set(key, "1", seconds)

    async def is_trusted_device(self, login_id: Any, device_id: str) -> bool:
        key = self._devices.trust_key(self.normalize_login_id(login_id), device_id)
        return await self.storage.get(key) == "1"

    async def untrust_device(self, login_id: Any, device_id: str) -> None:
        key = self._devices.trust_key(self.normalize_login_id(login_id), device_id)
        await self.storage.delete(key)

    async def get_login_history(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> list[LoginRecord]:
        if device_id is not None:
            device_id = normalize_device_id(device_id)
        rows = await self._devices.history(self.normalize_login_id(login_id))
        return [
            row for row in rows
            if (device is None or row.device == device)
            and (device_id is None or row.device_id == device_id)
        ]

    # ------------------------------------------------------------------ 查询

    async def get_terminal_list(
        self,
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
    ) -> list[TerminalInfo]:
        if device_id is not None:
            device_id = normalize_device_id(device_id)
        session = await self.get_session(login_id, create=False)
        if session is None:
            return []
        return await self._live_terminals(session, device, device_id)

    async def is_login_by_login_id(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> bool:
        """查询账号是否有可用的登录终端，不触发续期。"""
        if await self.is_disable(login_id):
            return False
        return bool(await self.get_terminal_list(login_id, device=device, device_id=device_id))

    async def get_token_value_by_login_id(
        self, login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> str | None:
        """与 Sa-Token 一致，多端并存时返回最后登录的有效终端。"""
        terminals = await self.get_terminal_list(login_id, device=device, device_id=device_id)
        return terminals[-1].token if terminals else None

    async def get_terminal_info(self, token: str | None = None) -> TerminalInfo | None:
        token = token or get_current_token()
        info = await self._live_info(token) if token else None
        if info is None:
            return None
        session = await self.get_session(info.login_id, create=False)
        if session is None:
            return None
        return next((t for t in session.raw.terminal_list if t.token == token), None)

    async def get_login_device_type(self, token: str | None = None) -> str | None:
        token = token or get_current_token()
        info = await self._live_info(token) if token else None
        return info.device if info else None

    async def get_login_device_id(self, token: str | None = None) -> str | None:
        token = token or get_current_token()
        info = await self._live_info(token) if token else None
        return info.device_id if info else None

    async def get_token_value_list_by_login_id(
        self,
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
    ) -> list[str]:
        terminals = await self.get_terminal_list(login_id, device=device, device_id=device_id)
        return [terminal.token for terminal in terminals]

    async def search_token_value(
        self,
        keyword: str = "",
        *,
        start: int = 0,
        size: int = 100,
    ) -> list[str]:
        """管理端用：按关键字扫描在线 token。

        依赖存储的 ``scan``，在大规模 Redis 上属于重操作，不要放进请求热路径。
        """
        return await self._search("token", keyword, start, size)

    async def search_session(
        self,
        keyword: str = "",
        *,
        start: int = 0,
        size: int = 100,
    ) -> list[str]:
        """管理端用：扫描 Account-Session ID。"""
        return await self._search("session", keyword, start, size)

    async def search_token_session(
        self, keyword: str = "", *, start: int = 0, size: int = 100
    ) -> list[str]:
        """仅列出已创建且仍有效的 Token-Session，不创建新会话。"""
        return await self._search("token-session", keyword, start, size)

    async def _search(self, kind: str, keyword: str, start: int, size: int) -> list[str]:
        prefix = f"{self.config.key_prefix(self.login_type)}{kind}:"
        pattern = f"{prefix}*{_escape_glob(keyword)}*" if keyword else f"{prefix}*"
        found: set[str] = set()
        cursor: str | None = None
        while True:
            cursor, keys = await self.storage.scan(pattern, cursor, 200)
            ids = [key[len(prefix) :] for key in keys if key.startswith(prefix)]
            if kind == "session":
                found.update(ids)
            else:
                # SCAN 的 count 只是提示，不能按整页大小同时占用 Redis 连接。
                for offset in range(0, len(ids), 8):
                    batch = ids[offset : offset + 8]
                    infos = await asyncio.gather(*(self._live_info(token) for token in batch))
                    found.update(
                        t for t, info in zip(batch, infos, strict=True) if info is not None
                    )
            if cursor is None:
                break
        ordered = sorted(found)
        return ordered[start : start + size] if size > 0 else ordered[start:]
