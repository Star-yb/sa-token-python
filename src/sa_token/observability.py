"""进程内认证事件计数和只读就绪检查，无监控 SDK 依赖。"""

from __future__ import annotations

import asyncio
from collections import Counter
from threading import Lock
from typing import TYPE_CHECKING

from .listener import Event, EventData

if TYPE_CHECKING:
    from .manager import SaTokenManager
    from .online import RedisOfflineBridge

__all__ = ["SaTokenMetrics", "check_readiness"]


class SaTokenMetrics:
    """每个 Manager 绑定一次；仅记录固定枚举，避免把业务值带入指标标签。"""

    def __init__(self, manager: SaTokenManager) -> None:
        self._events = manager.events
        self._lock = Lock()
        self._counts: Counter[tuple[str, str, str]] = Counter()
        self._events.on(Event.ALL, self)

    def close(self) -> None:
        self._events.off(Event.ALL, self)

    def __call__(self, data: EventData) -> None:
        source = "remote" if data.remote else "local"
        result = "event"
        if data.event in (Event.PERMISSION_CHECK, Event.ROLE_CHECK):
            allowed = data.detail.get("allowed")
            if isinstance(allowed, bool):
                result = "allowed" if allowed else "denied"
        with self._lock:
            self._counts[data.event.value, source, result] += 1

    def prometheus(self) -> str:
        """Prometheus 0.0.4 文本格式。进程重启后计数归零。"""
        with self._lock:
            snapshot = self._counts.copy()
        lines = [
            "# HELP sa_token_events_total Authentication events observed by this process.",
            "# TYPE sa_token_events_total counter",
        ]
        for (event, source, result), value in sorted(snapshot.items()):
            labels = f'event="{event}",source="{source}",result="{result}"'
            lines.append(f"sa_token_events_total{{{labels}}} {value}")
        return "\n".join(lines) + "\n"


async def check_readiness(
    manager: SaTokenManager, *, bridge: RedisOfflineBridge | None = None, timeout: float = 1.0
) -> dict[str, bool]:
    """测试存储读路径和可选的下线桥，不创建用户、会话或探测键。"""
    if timeout <= 0:
        raise ValueError("timeout 必须为正数")
    key = manager.config.make_key("health", "probe", "readiness")
    try:
        # 键不存在也说明后端可以响应。
        await asyncio.wait_for(manager.storage.exists(key), timeout=timeout)
        storage_ready = True
    except Exception:
        storage_ready = False
    checks = {"storage": storage_ready}
    if bridge is not None:
        checks["offline_bridge"] = bridge.is_ready
    return {"ready": all(checks.values()), **checks}
