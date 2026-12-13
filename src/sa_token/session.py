"""账号、Token、匿名和自定义 KV 会话。

读操作使用取得对象时的快照；每次写入通过存储 CAS 合并并发变更。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, TypeVar

from .exception import SaTokenException
from .model import SessionData, TerminalInfo

if TYPE_CHECKING:  # pragma: no cover - 仅供类型检查
    from .storage.base import SaStorage

__all__ = ["SaSession"]

_T = TypeVar("_T")
_MISSING = object()


class SaSession:
    """会话对象。

    Account-Session（``get_session``）同时承担在线终端索引；
    Token-Session（``get_token_session``）只放本次登录相关的数据。
    """

    def __init__(
        self,
        storage: SaStorage,
        key: str,
        data: SessionData,
        timeout: int | None,
        *,
        loaded_raw: str | None = None,
        resolve_ttl: Callable[[SessionData], Awaitable[int | None]] | None = None,
    ) -> None:
        self._storage = storage
        self._key = key
        self._data = data
        self._timeout = timeout
        self._resolve_ttl = resolve_ttl
        self._loaded_raw = loaded_raw
        self._base = SessionData.from_json(loaded_raw) if loaded_raw else None

    @property
    def id(self) -> str:
        return self._data.id

    @property
    def create_time(self) -> int:
        return self._data.create_time

    @property
    def raw(self) -> SessionData:
        """底层数据，供核心内部（如终端列表）使用。"""
        return self._data

    async def get(self, name: str, default: Any = None) -> Any:
        return self._data.data.get(name, default)

    async def get_timeout(self) -> int:
        """剩余秒数；-1 永久，-2 不存在或已被同名新会话替代。"""
        if self._data.generation is not None:
            raw = await self._storage.get(self._key)
            current = SessionData.from_json(raw) if raw else None
            if current is None or current.generation != self._data.generation:
                return -2
        return await self._storage.ttl(self._key)

    async def refresh(self) -> bool:
        """用远端快照刷新当前把手，不续期；原会话不存在时返回 False。"""
        raw = await self._storage.get(self._key)
        current = SessionData.from_json(raw) if raw else None
        if current is None or current.generation != self._data.generation:
            return False
        self._data = current
        self._loaded_raw = raw
        self._base = self._snapshot()
        return True

    async def get_typed(
        self,
        name: str,
        expected: type[_T],
        default: _T | None = None,
    ) -> _T | None:
        """按类型取值，类型不符时回落到 ``default``，避免把脏数据带进业务。"""
        value = self._data.data.get(name, _MISSING)
        if value is _MISSING or not isinstance(value, expected):
            return default
        return value

    def _snapshot(self) -> SessionData | None:
        return SessionData.from_json(self._data.to_json())

    async def _write(self, snapshot: SessionData | None) -> None:
        try:
            await self.save()
        except Exception:
            if snapshot is not None:
                self._data = snapshot
            raise

    async def set(self, name: str, value: Any) -> None:
        snapshot = self._snapshot()
        self._data.data[name] = value
        await self._write(snapshot)

    async def update(self, values: dict[str, Any]) -> None:
        snapshot = self._snapshot()
        self._data.data.update(values)
        await self._write(snapshot)

    async def delete(self, name: str) -> None:
        if name not in self._data.data:
            return
        snapshot = self._snapshot()
        self._data.data.pop(name, None)
        await self._write(snapshot)

    async def has(self, name: str) -> bool:
        return name in self._data.data

    async def keys(self) -> list[str]:
        return list(self._data.data.keys())

    async def clear(self) -> None:
        snapshot = self._snapshot()
        self._data.data.clear()
        await self._write(snapshot)

    @property
    def terminal_list(self) -> list[TerminalInfo]:
        """当前在线终端的副本。修改这份列表不会写入存储。"""
        return list(self._data.terminal_list)

    async def _try_save(self, *, drop_if_empty: bool = False) -> bool:
        """仅提交一次。登录策略遇到冲突须重新决策，不能直接合并终端列表。"""
        if drop_if_empty and not self._data.terminal_list and self._loaded_raw is not None:
            return await self._storage.compare_and_delete(self._key, self._loaded_raw)
        ttl = await self._resolve_ttl(self._data) if self._resolve_ttl else self._timeout
        payload = self._data.to_json()
        if self._loaded_raw is None:
            updated = await self._storage.set_if_absent(self._key, payload, ttl)
        else:
            updated = await self._storage.compare_and_set(
                self._key, self._loaded_raw, payload, ttl
            )
        if updated:
            self._loaded_raw = payload
            self._base = SessionData.from_json(payload)
        return updated

    async def save(self, *, drop_if_empty: bool = False) -> None:
        for _ in range(12):
            if await self._try_save(drop_if_empty=drop_if_empty):
                return
            current = await self._storage.get(self._key)
            if current is None:
                if self._data.generation is not None:
                    raise SaTokenException("会话已过期或不存在")
                return
            merged = self._merge(current)
            if merged is None:
                return
            self._data = merged
            self._loaded_raw = current
            self._base = SessionData.from_json(current)
        raise SaTokenException("会话并发更新失败")

    def _merge(self, current_raw: str) -> SessionData | None:
        remote = SessionData.from_json(current_raw)
        if self._data.generation is not None and (
            remote is None or remote.generation != self._data.generation
        ):
            raise SaTokenException("会话已被替换，无法写入旧快照")
        if remote is None:
            return None
        data = dict(remote.data)
        base = self._base
        if base is None:
            data.update(self._data.data)
        else:
            for key, value in self._data.data.items():
                if base.data.get(key, _MISSING) != value:
                    data[key] = value
            for key in base.data:
                if key not in self._data.data:
                    data.pop(key, None)
        by_token = {item.token: item for item in remote.terminal_list}
        local_by_token = {item.token: item for item in self._data.terminal_list}
        if base is None:
            for item in self._data.terminal_list:
                by_token[item.token] = item
        else:
            base_by_token = {item.token: item for item in base.terminal_list}
            for token in base_by_token.keys() - local_by_token.keys():
                by_token.pop(token, None)
            # 只合入相对 base 新增或改过的终端。未改动的本地副本不能把
            # 并发登出已经摘掉的终端写回去。
            for token, item in local_by_token.items():
                previous = base_by_token.get(token)
                if previous is None or previous != item:
                    by_token[token] = item
        return SessionData(
            id=self._data.id or remote.id,
            create_time=remote.create_time or self._data.create_time,
            generation=remote.generation,
            write_timeout=remote.write_timeout,
            data=data,
            terminal_list=list(by_token.values()),
            history_terminal_count=max(
                remote.history_terminal_count,
                self._data.history_terminal_count,
            ),
        )
