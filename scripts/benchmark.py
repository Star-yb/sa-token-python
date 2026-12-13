"""单进程顺序基准：实际调用核心 API，不启动 Web 服务。"""

from __future__ import annotations

import argparse
import asyncio
import math
import platform
import uuid
from collections.abc import Awaitable, Callable
from time import perf_counter_ns

from sa_token import SaToken
from sa_token.storage import MemoryStorage, RedisStorage


async def measure(name: str, operation: Callable[[], Awaitable[object]], count: int) -> None:
    for _ in range(min(100, count)):
        await operation()
    samples = []
    started = perf_counter_ns()
    for _ in range(count):
        before = perf_counter_ns()
        await operation()
        samples.append(perf_counter_ns() - before)
    elapsed = perf_counter_ns() - started
    samples.sort()
    p50, p95 = (samples[math.ceil(count * p) - 1] / 1000 for p in (0.50, 0.95))
    print(f"{name:20} {count * 1e9 / elapsed:10.0f} ops/s  p50={p50:.1f} us  p95={p95:.1f} us")


async def main(count: int, port: int | None) -> None:
    storage = (
        RedisStorage.from_url(f"redis://127.0.0.1:{port}/0") if port else MemoryStorage()
    )
    manager = (
        SaToken.builder().storage(storage).as_global(False).print_banner(False)
        .set_option(storage_key_prefix=f"bench:{uuid.uuid4().hex}:", timeout=300)
        .build()
    )
    logic = manager.stp()
    print(f"Python {platform.python_version()} / {type(storage).__name__} / n={count}")
    try:
        token = await logic.login("user")
        await logic.set_permissions("user", ["article:*"])
        session = await logic.create_anonymous_session(timeout=300)

        async def login_logout() -> None:
            await logic.login("round-trip")
            await logic.logout("round-trip")

        await measure("login + logout", login_logout, count)
        await measure("check_login", lambda: logic.check_login(token), count)
        await measure(
            "check_permission", lambda: logic.check_permission("user", "article:read"), count
        )
        await measure("session.set", lambda: session.set("value", perf_counter_ns()), count)
    finally:
        await storage.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--redis-port", type=int, help="Use an isolated local Redis test instance")
    args = parser.parse_args()
    if args.count < 1 or (args.redis_port is not None and not 1 <= args.redis_port <= 65535):
        parser.error("count must be positive and port must be in 1..65535")
    asyncio.run(main(args.count, args.redis_port))
