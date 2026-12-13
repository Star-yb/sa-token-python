# Web 框架

## 先确定哪些路由需要认证

核心包不安装 Web 框架。安装所选框架并在启动时初始化 Manager。客户端推荐使用 `Authorization: Bearer <token>`。只解析 Token 不代表已通过认证，公开接口上的 `sa_login_id` 可以是 `None`。

```python
from sa_token import SaToken
from sa_token.adapter import PathAuthConfig
from sa_token.storage import MemoryStorage

manager = SaToken.builder().storage(MemoryStorage()).build()
rules = (
    PathAuthConfig()
    .ignore("/health", "/login")
    .permission("/reports/**", "report:write", methods=["POST"])
    .role("/admin/**", "admin")
    .login("/**")
)
```

`ignore` 优先于其他规则。其余命中规则同时生效；没有规则命中的请求默认公开。`/reports/42` 的 GET 只检查登录，POST 还要有 `report:write`。

## FastAPI 与 Starlette

```python
from fastapi import FastAPI, Request
from sa_token.integration.fastapi import SaTokenFastAPI

app = FastAPI()
sa = SaTokenFastAPI(app)

@app.get("/me")
@sa.check_login
async def me(request: Request):
    return {"id": sa.login_id(), "device": request.state.sa_device_id}
```

上例使用路由装饰器，不自动应用前面的 `rules`。按路径统一保护时，FastAPI 可直接用 `sa = SaTokenFastAPI(app, path_auth=rules)`，也可以在路由上使用 `Depends(sa.require_login)`。纯 Starlette 项目从 `sa_token.integration.starlette` 导入 `SaTokenMiddleware`，调用 `app.add_middleware(SaTokenMiddleware, path_auth=rules)`。不要重复安装。

## Django、DRF、Ninja 和 Flask

- Django：在 `AppConfig.ready()` 初始化 Manager；把 `sa_token.integration.django.SaTokenDjangoMiddleware` 加入 `MIDDLEWARE`。用 `@check_login` 保护视图，读取 `request.sa_login_id`。
- DRF：使用 `sa_token.integration.drf.SaTokenAuthentication` 并配置 `IsAuthenticated` 或 `require_permission("report:read")`。认证后 `request.user.login_id` 是账号 ID，`request.auth` 是原始 Token。
- Django Ninja：`NinjaAPI(auth=SaTokenAuth())`，异步路由使用 `AsyncSaTokenAuth()`。这里 `request.auth` 是账号 ID。
- Flask：`sa = SaTokenFlask(app)`，路由下使用 `@sa.check_login`，在同步视图中调用 `StpUtilSync`。

## 其他异步框架

以下片段各自独立，均使用本页开头的 `rules`。换用管理端时，注册中间件时传入 `login_type="admin"`，签发登录也使用 `manager.stp("admin")`。

```python
from aiohttp import web
from sa_token.integration.aiohttp import sa_token_middleware

app = web.Application(middlewares=[sa_token_middleware(path_auth=rules)])

async def me(request):
    return web.json_response({"id": request["sa_login_id"]})

app.router.add_get("/me", me)
```

```python
from sanic import Sanic, json
from sa_token.integration.sanic import install_sa_token

app = Sanic("example")
install_sa_token(app, path_auth=rules)

@app.get("/me")
async def me(request):
    return json({"id": request.ctx.sa_login_id})
```

```python
from litestar import Litestar, Request, get
from litestar.middleware import DefineMiddleware
from sa_token import SaTokenException
from sa_token.integration.litestar import SaTokenMiddleware, sa_token_exception_handler

@get("/me")
async def me(request: Request) -> dict:
    return {"id": request.state.sa_login_id}

app = Litestar(
    route_handlers=[me],
    middleware=[DefineMiddleware(SaTokenMiddleware, path_auth=rules)],
    exception_handlers={SaTokenException: sa_token_exception_handler},
)
```

## 接入自检

请求 `/me` 不带 Token 应返回 401，携带有效 Token 应返回对应账号。配置权限的接口缺少权限时应返回 403。收到 `NOT_TOKEN` 时检查请求头名称，收到 `KICK_OUT` 时让客户端重新登录。WebSocket 连接管理见[分布式部署](deployment.md)。
