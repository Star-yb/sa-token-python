"""同步门面。

本项目内核默认是异步：``await StpUtil.login()``。
WSGI 框架（Flask、Django 同步视图）和普通脚本没有事件循环，
用这里的 ``StpUtilSync`` 把同一套 :class:`~sa_token.stp_logic.StpLogic`
放到后台 loop 里跑，语义与异步版完全一致。

``Sync`` = English *synchronous*（同步），不是 asyncio / 异步。
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Coroutine
from concurrent.futures import CancelledError as FuturesCancelledError
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import Any, TypeVar

from .model import LoginRecord, TerminalInfo, TokenInfo
from .permission import MatchMode
from .security import LoginTokenPair
from .session import SaSession
from .stp_util import StpUtil

__all__ = ["run_sync", "StpUtilSync", "shutdown_sync_loop"]

_T = TypeVar("_T")

_loop: asyncio.AbstractEventLoop | None = None
_loop_thread: threading.Thread | None = None
_loop_lock = threading.Lock()


def _ensure_background_loop() -> asyncio.AbstractEventLoop:
    """在已持有 ``_loop_lock`` 时确保后台循环存在。"""
    global _loop, _loop_thread
    if _loop is not None and not _loop.is_closed():
        return _loop
    loop = asyncio.new_event_loop()
    thread = threading.Thread(
        target=loop.run_forever,
        name="sa-token-sync-loop",
        daemon=True,
    )
    thread.start()
    _loop, _loop_thread = loop, thread
    return loop


def _get_background_loop() -> asyncio.AbstractEventLoop:
    """懒启动一个后台事件循环，供同步代码复用。

    每次调用都新建 loop 的话，``MemoryStorage`` 里的 ``asyncio.Lock`` 会绑定到
    已关闭的 loop 上并报错；共用一个常驻 loop 可以规避这个问题。
    """
    with _loop_lock:
        return _ensure_background_loop()


def shutdown_sync_loop() -> None:
    """关闭后台事件循环。只适合测试或进程退出，不要在请求处理中调用。"""
    global _loop, _loop_thread
    with _loop_lock:
        if _loop is None:
            return
        loop = _loop

        async def _cancel_pending() -> None:
            current = asyncio.current_task()
            pending = [task for task in asyncio.all_tasks(loop) if task is not current]
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        if loop.is_running():
            asyncio.run_coroutine_threadsafe(_cancel_pending(), loop).result(timeout=5)
        loop.call_soon_threadsafe(loop.stop)
        if _loop_thread is not None:
            _loop_thread.join(timeout=5)
        loop.close()
        _loop, _loop_thread = None, None


def run_sync(coro: Coroutine[Any, Any, _T], *, timeout: float = 30) -> _T:
    """在同步代码里执行协程。

    已经处于事件循环中时直接调用会死锁，因此这里明确报错而不是悄悄挂起——
    异步环境请直接 ``await`` 异步版 API。调用会阻塞当前线程，最多等待
    ``timeout`` 秒，超时后取消后台协程并抛出 ``RuntimeError``。
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        with _loop_lock:
            future = asyncio.run_coroutine_threadsafe(coro, _ensure_background_loop())
        try:
            return future.result(timeout=timeout)
        except FuturesTimeoutError as exc:
            # 3.10 上 concurrent.futures.TimeoutError 还不是内置 TimeoutError。
            future.cancel()
            raise RuntimeError(f"同步调用超时：后台事件循环在 {timeout} 秒内没有返回") from exc
        except (asyncio.CancelledError, FuturesCancelledError) as exc:
            raise RuntimeError("同步调用被取消：后台事件循环已停止") from exc
    coro.close()
    raise RuntimeError(
        "run_sync 不能在事件循环中调用，异步环境请直接 await StpUtil 的异步方法"
    )


class StpUtilSync:
    """``StpUtil`` 的同步版本，方法名与参数完全一致。"""

    @staticmethod
    def login(
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
        timeout: int | None = None,
        active_timeout: int | None = None,
        tag: str | None = None,
        extra: dict[str, Any] | None = None,
        token_value: str | None = None,
    ) -> str:
        return run_sync(
            StpUtil.login(
                login_id,
                device=device,
                device_id=device_id,
                timeout=timeout,
                active_timeout=active_timeout,
                tag=tag,
                extra=extra,
                token_value=token_value,
            )
        )

    @staticmethod
    def login_with_refresh(
        login_id: Any,
        *,
        device: str | None = None,
        device_id: str | None = None,
        timeout: int | None = None,
        active_timeout: int | None = None,
        tag: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> LoginTokenPair:
        return run_sync(
            StpUtil.login_with_refresh(
                login_id, device=device, device_id=device_id,
                timeout=timeout, active_timeout=active_timeout,
                tag=tag, extra=extra,
            )
        )

    @staticmethod
    def refresh_access_token(refresh_token: str) -> LoginTokenPair:
        return run_sync(StpUtil.refresh_access_token(refresh_token))

    @staticmethod
    def logout(login_id: Any, *, device: str | None = None, device_id: str | None = None) -> None:
        run_sync(StpUtil.logout(login_id, device=device, device_id=device_id))

    @staticmethod
    def logout_by_token(token: str | None = None) -> None:
        run_sync(StpUtil.logout_by_token(token))

    @staticmethod
    def kickout(login_id: Any, *, device: str | None = None, device_id: str | None = None) -> None:
        run_sync(StpUtil.kickout(login_id, device=device, device_id=device_id))

    @staticmethod
    def kickout_by_token(token: str | None = None) -> None:
        run_sync(StpUtil.kickout_by_token(token))

    @staticmethod
    def replaced(login_id: Any, *, device: str | None = None, device_id: str | None = None) -> None:
        run_sync(StpUtil.replaced(login_id, device=device, device_id=device_id))

    @staticmethod
    def replaced_by_token(token: str | None = None) -> None:
        run_sync(StpUtil.replaced_by_token(token))

    @staticmethod
    def is_login_by_login_id(
        login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> bool:
        return run_sync(StpUtil.is_login_by_login_id(login_id, device=device, device_id=device_id))

    @staticmethod
    def is_login(token: str | None = None) -> bool:
        return run_sync(StpUtil.is_login(token))

    @staticmethod
    def check_login(token: str | None = None) -> str:
        return run_sync(StpUtil.check_login(token))

    @staticmethod
    def check_login_info(token: str | None = None) -> TokenInfo:
        return run_sync(StpUtil.check_login_info(token))

    @staticmethod
    def get_login_id(token: str | None = None) -> str:
        return run_sync(StpUtil.get_login_id(token))

    @staticmethod
    def get_login_id_or_none(token: str | None = None) -> str | None:
        return run_sync(StpUtil.get_login_id_or_none(token))

    @staticmethod
    def get_token_value() -> str | None:
        return StpUtil.get_token_value()

    @staticmethod
    def get_login_id_from_context() -> str | None:
        return StpUtil.get_login_id_from_context()

    @staticmethod
    def get_token_info(token: str | None = None) -> TokenInfo | None:
        return run_sync(StpUtil.get_token_info(token))

    @staticmethod
    def get_offline_reason(token: str) -> dict[str, Any] | None:
        return run_sync(StpUtil.get_offline_reason(token))

    @staticmethod
    def renew_timeout(token: str, timeout: int) -> bool:
        return run_sync(StpUtil.renew_timeout(token, timeout))

    @staticmethod
    def get_token_timeout(token: str | None = None) -> int:
        return run_sync(StpUtil.get_token_timeout(token))

    @staticmethod
    def get_token_active_timeout(token: str | None = None) -> int:
        return run_sync(StpUtil.get_token_active_timeout(token))

    @staticmethod
    def get_token_last_active_time(token: str | None = None) -> int | None:
        return run_sync(StpUtil.get_token_last_active_time(token))

    @staticmethod
    def get_session_timeout(login_id: Any) -> int:
        return run_sync(StpUtil.get_session_timeout(login_id))

    @staticmethod
    def get_token_session_timeout(token: str | None = None) -> int:
        return run_sync(StpUtil.get_token_session_timeout(token))

    @staticmethod
    def get_permissions(login_id: Any) -> list[str]:
        return run_sync(StpUtil.get_permissions(login_id))

    @staticmethod
    def set_permissions(login_id: Any, permissions: list[str]) -> None:
        run_sync(StpUtil.set_permissions(login_id, permissions))

    @staticmethod
    def add_permission(login_id: Any, permission: str) -> None:
        run_sync(StpUtil.add_permission(login_id, permission))

    @staticmethod
    def remove_permission(login_id: Any, permission: str) -> None:
        run_sync(StpUtil.remove_permission(login_id, permission))

    @staticmethod
    def clear_permissions(login_id: Any) -> None:
        run_sync(StpUtil.clear_permissions(login_id))

    @staticmethod
    def has_permissions_and(login_id: Any, permissions: list[str]) -> bool:
        return run_sync(StpUtil.has_permissions_and(login_id, permissions))

    @staticmethod
    def has_permissions_or(login_id: Any, permissions: list[str]) -> bool:
        return run_sync(StpUtil.has_permissions_or(login_id, permissions))

    @staticmethod
    def has_permission(login_id: Any, permission: str) -> bool:
        return run_sync(StpUtil.has_permission(login_id, permission))

    @staticmethod
    def check_permission(
        login_id: Any,
        permissions: str | list[str],
        *,
        mode: MatchMode = "OR",
    ) -> None:
        run_sync(StpUtil.check_permission(login_id, permissions, mode=mode))

    @staticmethod
    def get_roles(login_id: Any) -> list[str]:
        return run_sync(StpUtil.get_roles(login_id))

    @staticmethod
    def set_roles(login_id: Any, roles: list[str]) -> None:
        run_sync(StpUtil.set_roles(login_id, roles))

    @staticmethod
    def add_role(login_id: Any, role: str) -> None:
        run_sync(StpUtil.add_role(login_id, role))

    @staticmethod
    def remove_role(login_id: Any, role: str) -> None:
        run_sync(StpUtil.remove_role(login_id, role))

    @staticmethod
    def clear_roles(login_id: Any) -> None:
        run_sync(StpUtil.clear_roles(login_id))

    @staticmethod
    def has_roles_and(login_id: Any, roles: list[str]) -> bool:
        return run_sync(StpUtil.has_roles_and(login_id, roles))

    @staticmethod
    def has_roles_or(login_id: Any, roles: list[str]) -> bool:
        return run_sync(StpUtil.has_roles_or(login_id, roles))

    @staticmethod
    def has_role(login_id: Any, role: str) -> bool:
        return run_sync(StpUtil.has_role(login_id, role))

    @staticmethod
    def check_role(login_id: Any, roles: str | list[str], *, mode: MatchMode = "OR") -> None:
        run_sync(StpUtil.check_role(login_id, roles, mode=mode))

    @staticmethod
    def get_session(login_id: Any, *, create: bool = True) -> SaSession | None:
        return run_sync(StpUtil.get_session(login_id, create=create))

    @staticmethod
    def get_token_session(token: str | None = None) -> SaSession | None:
        return run_sync(StpUtil.get_token_session(token))

    @staticmethod
    def delete_session(login_id: Any) -> None:
        run_sync(StpUtil.delete_session(login_id))

    @staticmethod
    def create_anonymous_session(*, timeout: int = 1800) -> SaSession:
        return run_sync(StpUtil.create_anonymous_session(timeout=timeout))

    @staticmethod
    def get_anonymous_session(session_id: str) -> SaSession | None:
        return run_sync(StpUtil.get_anonymous_session(session_id))

    @staticmethod
    def delete_anonymous_session(session_id: str) -> None:
        run_sync(StpUtil.delete_anonymous_session(session_id))

    @staticmethod
    def get_custom_session(
        session_id: str, *, namespace: str = "default",
        create: bool = True, timeout: int | None = None,
    ) -> SaSession | None:
        return run_sync(StpUtil.get_custom_session(
            session_id, namespace=namespace, create=create, timeout=timeout
        ))

    @staticmethod
    def delete_custom_session(session_id: str, *, namespace: str = "default") -> None:
        run_sync(StpUtil.delete_custom_session(session_id, namespace=namespace))

    @staticmethod
    def disable(login_id: Any, seconds: int, *, service: str = "login", level: int = 1) -> None:
        run_sync(StpUtil.disable(login_id, seconds, service=service, level=level))

    @staticmethod
    def untie(login_id: Any, *, service: str = "login") -> None:
        run_sync(StpUtil.untie(login_id, service=service))

    @staticmethod
    def is_disable(login_id: Any, *, service: str = "login", level: int = 1) -> bool:
        return run_sync(StpUtil.is_disable(login_id, service=service, level=level))

    @staticmethod
    def get_disable_time(login_id: Any, *, service: str = "login") -> int:
        return run_sync(StpUtil.get_disable_time(login_id, service=service))

    @staticmethod
    def get_disable_level(login_id: Any, *, service: str = "login") -> int:
        return run_sync(StpUtil.get_disable_level(login_id, service=service))

    @staticmethod
    def check_disable(login_id: Any, *, service: str = "login", level: int = 1) -> None:
        run_sync(StpUtil.check_disable(login_id, service=service, level=level))

    @staticmethod
    def open_safe(token: str, business: str, seconds: int) -> None:
        run_sync(StpUtil.open_safe(token, business, seconds))

    @staticmethod
    def check_safe(token: str | None, business: str) -> None:
        run_sync(StpUtil.check_safe(token, business))

    @staticmethod
    def is_safe(token: str | None, business: str) -> bool:
        return run_sync(StpUtil.is_safe(token, business))

    @staticmethod
    def close_safe(token: str, business: str) -> None:
        run_sync(StpUtil.close_safe(token, business))

    @staticmethod
    def get_safe_time(token: str | None, business: str) -> int:
        return run_sync(StpUtil.get_safe_time(token, business))

    @staticmethod
    def get_terminal_list(
        login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> list[TerminalInfo]:
        return run_sync(StpUtil.get_terminal_list(login_id, device=device, device_id=device_id))

    @staticmethod
    def get_login_history(
        login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> list[LoginRecord]:
        return run_sync(StpUtil.get_login_history(login_id, device=device, device_id=device_id))

    @staticmethod
    def trust_device(login_id: Any, device_id: str, seconds: int = 2592000) -> None:
        run_sync(StpUtil.trust_device(login_id, device_id, seconds))

    @staticmethod
    def is_trusted_device(login_id: Any, device_id: str) -> bool:
        return run_sync(StpUtil.is_trusted_device(login_id, device_id))

    @staticmethod
    def untrust_device(login_id: Any, device_id: str) -> None:
        run_sync(StpUtil.untrust_device(login_id, device_id))

    @staticmethod
    def get_terminal_info(token: str | None = None) -> TerminalInfo | None:
        return run_sync(StpUtil.get_terminal_info(token))

    @staticmethod
    def get_login_device_type(token: str | None = None) -> str | None:
        return run_sync(StpUtil.get_login_device_type(token))

    @staticmethod
    def get_login_device_id(token: str | None = None) -> str | None:
        return run_sync(StpUtil.get_login_device_id(token))

    @staticmethod
    def get_token_value_by_login_id(
        login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> str | None:
        return run_sync(
            StpUtil.get_token_value_by_login_id(login_id, device=device, device_id=device_id)
        )

    @staticmethod
    def get_token_value_list_by_login_id(
        login_id: Any, *, device: str | None = None, device_id: str | None = None
    ) -> list[str]:
        return run_sync(
            StpUtil.get_token_value_list_by_login_id(login_id, device=device, device_id=device_id)
        )

    @staticmethod
    def search_token_value(keyword: str = "", *, start: int = 0, size: int = 100) -> list[str]:
        return run_sync(StpUtil.search_token_value(keyword, start=start, size=size))

    @staticmethod
    def search_session(keyword: str = "", *, start: int = 0, size: int = 100) -> list[str]:
        return run_sync(StpUtil.search_session(keyword, start=start, size=size))

    @staticmethod
    def search_token_session(keyword: str = "", *, start: int = 0, size: int = 100) -> list[str]:
        return run_sync(StpUtil.search_token_session(keyword, start=start, size=size))

    @staticmethod
    def issue_nonce(subject: Any, *, purpose: str = "default") -> str:
        return run_sync(StpUtil.issue_nonce(subject, purpose=purpose))

    @staticmethod
    def consume_nonce(nonce: str, subject: Any, *, purpose: str = "default") -> None:
        run_sync(StpUtil.consume_nonce(nonce, subject, purpose=purpose))

    @staticmethod
    def create_temp_token(
        value: Any,
        timeout: int,
        *,
        namespace: str = "default",
        record_index: bool = False,
    ) -> str:
        return run_sync(
            StpUtil.create_temp_token(
                value, timeout, namespace=namespace, record_index=record_index
            )
        )

    @staticmethod
    def parse_temp_token(token: str, *, namespace: str = "default") -> Any | None:
        return run_sync(StpUtil.parse_temp_token(token, namespace=namespace))

    @staticmethod
    def consume_temp_token(token: str, *, namespace: str = "default") -> Any | None:
        return run_sync(StpUtil.consume_temp_token(token, namespace=namespace))

    @staticmethod
    def delete_temp_token(token: str, *, namespace: str = "default") -> bool:
        return run_sync(StpUtil.delete_temp_token(token, namespace=namespace))
