"""FastAPI 生产接入骨架：每个 worker 独立创建和关闭 Redis 客户端。"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from redis.asyncio import Redis

from sa_token import SaToken
from sa_token.integration.fastapi import LoginId, SaTokenFastAPI
from sa_token.observability import SaTokenMetrics, check_readiness
from sa_token.online import OnlineManager, RedisOfflineBridge
from sa_token.storage import RedisStorage


async def close_socket(socket):
    await socket.close(code=1008)


@asynccontextmanager
async def lifespan(app: FastAPI):
    prefix = os.environ["SA_TOKEN_PREFIX"].strip()
    if not prefix:
        raise ValueError("SA_TOKEN_PREFIX 不能为空")
    client = Redis.from_url(
        os.environ["REDIS_URL"],
        decode_responses=True,
        socket_connect_timeout=3,
        health_check_interval=30,
    )
    storage = RedisStorage(client)
    try:
        manager = (
            SaToken.builder()
            .storage(storage)
            .print_banner(False)
            .set_option(storage_key_prefix=prefix, is_read_query=False, is_read_cookie=False)
            .build()
        )
        app.state.manager = manager
        app.state.metrics = SaTokenMetrics(manager)
        app.state.online = OnlineManager(manager, closer=close_socket)
        try:
            async with RedisOfflineBridge(manager, client) as bridge:
                app.state.bridge = bridge
                yield
        finally:
            app.state.metrics.close()
    finally:
        await storage.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
sa = SaTokenFastAPI(app)


@app.get("/livez")
async def live():
    return {"live": True}


@app.get("/readyz")
async def ready(request: Request):
    state = request.app.state
    checks = await check_readiness(state.manager, bridge=state.bridge)
    return JSONResponse(
        {"ready": checks["ready"]},
        status_code=200 if checks["ready"] else 503,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/internal/metrics", dependencies=[Depends(sa.require_permission("metrics:read"))])
async def metrics(request: Request):
    return Response(
        request.app.state.metrics.prometheus(),
        media_type="text/plain; version=0.0.4",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/me")
async def me(login_id: LoginId):
    return {"id": login_id}
