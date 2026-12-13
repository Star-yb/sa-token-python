# 分布式部署

多个进程首先需要共享 `RedisStorage`。这样在 A 上踢人后，B 的下一次登录校验就能读到失效状态。如果还要主动关闭其他进程上的 WebSocket，再给每个 worker 加一个 `RedisOfflineBridge`。

## FastAPI 生命周期

安装 `uv add fastapi "sa-token-python[redis]"`，由部署环境提供 `REDIS_URL`。在每个 worker 的事件循环内创建客户端，连接池至少需要同时容纳专用订阅连接和业务命令。下面的片段可组合在同一个模块中。

```python
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from sa_token import SaToken, SaTokenException, StpUtil
from sa_token.integration.fastapi import SaTokenFastAPI, authenticate_websocket
from sa_token.online import OnlineManager, RedisOfflineBridge
from sa_token.storage import RedisStorage
from redis.asyncio import Redis


async def close_socket(ws):
    await ws.close(code=1008)


@asynccontextmanager
async def lifespan(app):
    client = Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    storage = RedisStorage(client)
    try:
        manager = (
            SaToken.builder().storage(storage)
            .set_option(storage_key_prefix="orders:prod:")
            .build()
        )
        app.state.online = OnlineManager(manager, closer=close_socket)
        async with RedisOfflineBridge(manager, client):
            yield
    finally:
        await storage.close()


app = FastAPI(lifespan=lifespan)
sa = SaTokenFastAPI(app)
```

## 把连接登记在本地

```python
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    try:
        user_id, token = await authenticate_websocket(ws)
    except SaTokenException:
        await ws.close(code=1008)
        return
    await ws.accept()
    online = ws.app.state.online
    record = await online.register(
        user_id, ws, device=ws.state.sa_device_type, device_id=ws.state.sa_device_id
    )
    try:
        async for message in ws.iter_text():
            if not await StpUtil.is_login(token):
                await ws.close(code=1008)
                return
            if not await online.heartbeat(user_id, record.connection_id):
                await ws.close(code=1008)
                return
            if message == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        pass
    finally:
        await online.unregister(user_id, record.connection_id)
```

此例把每条消息当心跳。客户端应在 `heartbeat_timeout`（默认 300 秒）以内发送心跳；应用可定期调用 `await online.cleanup_stale_connections()` 回收过期连接。不同 worker 的连接 ID 必须唯一，默认自动生成。

## 事件边界

- 所有节点使用同一 Redis、存储前缀和频道。默认频道为 `<storage_key_prefix>offline:v1`。Redis 的数据库编号不隔离 Pub/Sub，按应用和环境区分前缀。
- `LOGOUT`、`KICKOUT`、`REPLACED` 由本地事件总线发出。单 Token 登出也用于刷新轮转，不广播该类登出。连接按账号体系、账号和设备匹配，不能在同一设备内区分各个 Token。
- 远端事件标记为 `remote=True`，不重复发布。审计监听器如果只记录操作发起方，应跳过远端事件。消息包含账号和设备标识，不包含原始 Token、指纹或自定义 `detail`。只允许受信任的应用访问对应频道。
- Pub/Sub 不持久化、不补发。网络中断后会尝试恢复订阅，漏收期间仍需依据共享存储复核登录状态。发送业务消息、可靠投递和离线重放不在此桥的职责内。
- 使用同步视图或多个事件循环时，不要跨循环共用异步客户端。桥需要常驻事件循环；普通 WSGI 请求结束时销毁的临时循环不适合托管它。

## 健康检查与指标

仓库的 `examples/production/main.py` 是可导入的 FastAPI ASGI 应用。部署环境安装 FastAPI、Redis extra 和 ASGI 服务器，以 `examples.production.main:app` 为应用入口，开启 lifespan。通过部署平台提供 `REDIS_URL` 和 `SA_TOKEN_PREFIX`，例如前缀 `orders:prod:`。该示例只读取 Header，不提供公开登录接口；将业务认证放在应用自己的登录流程中。

- `/livez` 检查进程是否响应，不查询 Redis。短暂后端故障不应导致所有副本同时重启。
- `/readyz` 检查存储能否在限定时间内响应只读命令、下线桥是否已订阅且监听任务仍在运行。任一失败返回 503。该检查不测试写权限、Lua 脚本和端到端消息投递。
- `/internal/metrics` 要求已登录且拥有 `metrics:read` 权限。仅允许内部采集器访问。采集器本身也会产生权限检查事件。
- `/me` 仅返回经校验的账号 ID，用于确认认证接入。

在现有 Django ASGI 项目中，可组合相同的组件。进程初始化时创建一次 `metrics = SaTokenMetrics(manager)`，关闭时调用 `metrics.close()`。下面使用普通 Django 异步视图，假设已安装鉴权中间件及配置 Manager：

```python
from django.http import HttpResponse, JsonResponse
from sa_token.integration.django import check_permission
from sa_token.observability import SaTokenMetrics, check_readiness

metrics = SaTokenMetrics(manager)

async def ready(request):
    checks = await check_readiness(manager, timeout=1.0)
    return JsonResponse({"ready": checks["ready"]}, status=200 if checks["ready"] else 503)

@check_permission("metrics:read")
async def export_metrics(request):
    return HttpResponse(metrics.prometheus(), content_type="text/plain; version=0.0.4")
```

同步视图使用 `run_sync(check_readiness(manager))`。如启用全局登录路径规则，请单独为存活和就绪探针配置可访问的路由，指标路由仍需限制访问。

`sa_token_events_total` 按 `event`、`source`、`result` 计数，不包含账号、设备 ID、权限名称或令牌。它记录事件而非请求数，例如共享已有 Token 时不会再次签发登录事件。`source="remote"` 表示接收其他 worker 的通知，不应与操作发起方重复计数。查看最近五分钟本地权限拒绝速率：

```promql
sum(rate(sa_token_events_total{event="permission_check",source="local",result="denied"}[5m]))
```

计数器按进程保存。可采用每个容器单 worker 并分别抓取的方式，再由监控系统聚合。不要从随机转发到不同 worker 的负载均衡地址抓取同一条计数序列。
