"""独立于在线 Session 的设备信任记录与近期登录历史。"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import TYPE_CHECKING

from .exception import SaTokenException
from .model import LoginRecord, now_ms

if TYPE_CHECKING:
    from .manager import SaTokenManager

logger = logging.getLogger(__name__)


def normalize_device_id(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 128:
        raise SaTokenException("device_id 必须为 1 到 128 个字符的非空字符串")
    return value.strip()


class DeviceRegistry:
    def __init__(self, manager: SaTokenManager, login_type: str) -> None:
        self.config = manager.config
        self.storage = manager.storage
        self.login_type = login_type

    def trust_key(self, login_id: str, device_id: str) -> str:
        key = f"{login_id}:{normalize_device_id(device_id)}"
        return self.config.make_key(self.login_type, "device-trust", key)

    def _history_key(self, login_id: str) -> str:
        return self.config.make_key(self.login_type, "login-history", login_id)

    def _decode(self, raw: str | None) -> list[LoginRecord]:
        if not raw:
            return []
        try:
            rows = json.loads(raw)
        except ValueError:
            return []
        if not isinstance(rows, list):
            return []
        cutoff = now_ms() - self.config.login_history_timeout * 1000
        records = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("login_time"), int):
                continue
            if row["login_time"] <= cutoff:
                continue
            try:
                records.append(LoginRecord(**row))
            except TypeError:
                continue
        return records[: self.config.login_history_limit]

    async def history(self, login_id: str) -> list[LoginRecord]:
        if not self.config.login_history_limit:
            return []
        return self._decode(await self.storage.get(self._history_key(login_id)))

    async def record(self, login_id: str, record: LoginRecord) -> None:
        """按账号 CAS 追加。历史写入失败不影响已经完成的登录。"""
        limit = self.config.login_history_limit
        if not limit:
            return
        key = self._history_key(login_id)
        ttl = self.config.login_history_timeout
        try:
            for _ in range(12):
                raw = await self.storage.get(key)
                rows = [record, *self._decode(raw)]
                rows.sort(key=lambda item: item.login_time, reverse=True)
                payload = json.dumps([asdict(item) for item in rows[:limit]], separators=(",", ":"))
                if raw is None:
                    saved = await self.storage.set_if_absent(key, payload, ttl)
                else:
                    saved = await self.storage.compare_and_set(key, raw, payload, ttl)
                if saved:
                    return
        except Exception:
            logger.warning("登录历史写入失败", exc_info=True)
            return
        logger.warning("登录历史并发写入重试次数已达上限")
