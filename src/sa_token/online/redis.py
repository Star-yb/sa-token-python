"""Redis Pub/Sub 下线通知。订阅连接由桥管理，Redis 客户端由应用管理。"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from contextlib import suppress
from typing import TYPE_CHECKING

from ..context import sa_token_context
from ..listener import Event, EventData

if TYPE_CHECKING:
    from redis.asyncio import Redis
    from redis.asyncio.client import PubSub

    from ..manager import SaTokenManager

__all__ = ["RedisOfflineBridge"]

logger = logging.getLogger(__name__)
_EVENTS = (Event.LOGOUT, Event.KICKOUT, Event.REPLACED)


class RedisOfflineBridge:
    """每个 worker 启动一个实例；只传递下线事件，不传输凭证或连接对象。"""

    def __init__(
        self, manager: SaTokenManager, client: Redis, *, channel: str | None = None
    ) -> None:
        self.channel = channel or f"{manager.config.storage_key_prefix}offline:v1"
        self._events = manager.events
        self._client = client
        self._origin = ""
        self._listener = self._publish
        self._sub: PubSub | None = None
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

    @property
    def is_ready(self) -> bool:
        """订阅已确认且监听任务仍在运行；不代表每条消息均已送达。"""
        return (
            self._task is not None and not self._task.done()
            and self._sub is not None and bool(self._sub.subscribed)
        )

    async def __aenter__(self) -> RedisOfflineBridge:
        await self.start()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _subscribe(self) -> PubSub:
        sub = self._client.pubsub()
        try:
            await sub.subscribe(self.channel)
            ack = await asyncio.wait_for(sub.get_message(timeout=None), timeout=5)
            if not ack or ack["type"] != "subscribe":
                raise RuntimeError("Redis 未确认下线频道订阅")
        except BaseException:
            await sub.aclose()
            raise
        return sub

    async def start(self) -> None:
        """等待 Redis 确认订阅后再接收业务流量。"""
        async with self._lock:
            if self._task is not None:
                return
            self._sub = await self._subscribe()
            self._origin = uuid.uuid4().hex
            for event in _EVENTS:
                self._events.on(event, self._listener)
            with sa_token_context(None):
                self._task = asyncio.create_task(self._listen(), name="sa-token-offline")

    async def aclose(self) -> None:
        async with self._lock:
            if self._task is None:
                return
            for event in _EVENTS:
                self._events.off(event, self._listener)
            self._task.cancel()
            try:
                with suppress(asyncio.CancelledError):
                    await self._task
            finally:
                self._task = None
                # start() 后立即关闭时，后台任务可能尚未进入协程体。
                if self._sub is not None:
                    await self._sub.aclose()
                    self._sub = None

    async def _publish(self, data: EventData) -> None:
        if data.remote or not data.login_id:
            return
        # 单 Token 登出也用于刷新轮转，不应让整个设备掉线。
        if data.event is Event.LOGOUT and data.token_fingerprint is not None:
            return
        payload = {
            "origin": self._origin,
            "event": data.event.value,
            "login_id": data.login_id,
            "login_type": data.login_type,
            "device": data.device,
            "device_id": data.device_id,
            "timestamp": data.timestamp,
        }
        await self._client.publish(self.channel, json.dumps(payload, separators=(",", ":")))

    async def _receive(self, raw: bytes | str) -> None:
        try:
            msg = json.loads(raw)
            if not isinstance(msg, dict) or msg["origin"] == self._origin:
                return
            event = Event(msg["event"])
            if event not in _EVENTS or type(msg["timestamp"]) is not int:
                return
            for name in ("origin", "login_id", "login_type"):
                if not isinstance(msg[name], str) or not msg[name].strip():
                    return
            # 缺失的设备字段不是通配符，避免残缺消息扩大下线范围。
            for name in ("device", "device_id"):
                if msg[name] is not None and (
                    not isinstance(msg[name], str) or not msg[name].strip()
                ):
                    return
        except (ValueError, TypeError, KeyError):
            return
        with sa_token_context(None):
            await self._events.emit(EventData(
                event=event, login_id=msg["login_id"], login_type=msg["login_type"],
                device=msg["device"], device_id=msg["device_id"],
                timestamp=msg["timestamp"], remote=True,
            ))

    async def _listen(self) -> None:
        while True:
            try:
                if self._sub is None:
                    self._sub = await self._subscribe()
                async for message in self._sub.listen():
                    if message["type"] == "message":
                        await self._receive(message["data"])
            except Exception:
                logger.exception("Redis 下线频道中断，将重新订阅")
            if self._sub is not None:
                old, self._sub = self._sub, None
                try:
                    await old.aclose()
                except Exception:
                    logger.exception("Redis 旧订阅关闭失败")
            await asyncio.sleep(1)
