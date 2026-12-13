# OAuth2、第三方登录与 SSO

先确定应用扮演的角色：

- 允许其他应用访问自己的 API：使用 `OAuth2Server`。
- 通过 GitHub 等第三方确认用户身份：使用 `SocialLogin`，再关联本地账号。
- 让自有应用共享一个认证中心：使用 `SsoServer` 和 `SsoClient`。

这三类流程签发的凭证用途不同。第三方 Access Token、OAuth2 访问令牌和本地 `StpUtil.login()` 的 Token 不可互换。下文的 `manager` 指应用启动时构建的 `SaTokenManager`。

## OAuth2 服务端

在受控的初始化流程中注册客户端。以下示例允许读取报表，不授予写权限。客户端配置存入当前 `SaStorage`，多个 worker 必须共享存储。请限制对该存储的访问。

```python
import os
from sa_token.oauth2 import OAuth2Client, OAuth2Server

server = OAuth2Server(manager)
await server.register_client(OAuth2Client(
    client_id="reports",
    client_secret=os.environ["REPORTS_CLIENT_SECRET"],
    redirect_uris=["https://reports.example/callback"],
    scopes=["report:read"],
    grant_types=["authorization_code", "client_credentials"],
))
```

在 FastAPI 中挂载：

```python
from sa_token.integration.fastapi_oauth2 import create_oauth2_router

app.include_router(create_oauth2_router(server))
```

在 Django 的 `urls.py` 中挂载，DRF 和 Ninja 可保留原有路由：

```python
from django.urls import include, path
from sa_token.integration.django_oauth2 import create_oauth2_urlpatterns

urlpatterns = [
    path("oauth2/", include(create_oauth2_urlpatterns(server, asynchronous=True))),
]
```

`asynchronous=True` 直接在 ASGI 事件循环内运行。同步 WSGI 项目省略此参数，并用 `run_sync` 在同一后台循环执行初始化调用。不要跨循环共享异步 Redis 连接。

三个接口只接受 POST，支持 URL 编码表单或 JSON。机密客户端使用 HTTP Basic 或请求体中的 `client_id` 和 `client_secret`，二选一。公开客户端不持有密钥，授权码模式必须使用 S256 PKCE。

- `/oauth2/token`：`authorization_code` 需要 `code`、原样回传的 `redirect_uri` 和对应的 `code_verifier`（启用 PKCE 时）。`refresh_token` 可传 `scope` 缩小授权，后续刷新也受新范围限制。`client_credentials` 用于已启用该授权的机密客户端，不签发刷新令牌。
- `/oauth2/introspect`：机密客户端查询自己的访问令牌。有效时返回 `active`、`client_id`、`sub`、`scope`、`iat` 等字段；`exp` 为有限有效期的 Unix 秒时间戳。不存在或不属于该客户端时返回 `{"active": false}`。
- `/oauth2/revoke`：吊销当前客户端的令牌及配对令牌，未知令牌也返回 200。上述两个端点均在请求体传 `token`。

不要对这些协议端点再叠加要求本地登录的通配规则。Django 仅这三个端点不依赖 Cookie 和 CSRF 校验；使用 Cookie 的业务授权确认页仍须验证 CSRF、当前账号、客户端和用户同意范围。FastAPI 在确认后调用 `authorization_redirect`，Django 使用 `await authorization_location(...)` 后返回 `HttpResponseRedirect`。不要根据请求中的账号 ID 直接签发授权码。

## GitHub 登录

安装 `uv add "sa-token-python[social]"`。在提供方注册固定 HTTPS 回调地址，确保与应用路由完全一致。以下两个框架示例共用这段初始化代码，`accounts` 代表应用提供的账号关联仓库。

```python
import os
from httpx import AsyncClient
from sa_token.social import OAuthProvider, SocialLogin

flow = SocialLogin(manager, OAuthProvider.github(
    client_id=os.environ["GITHUB_CLIENT_ID"],
    client_secret=os.environ["GITHUB_CLIENT_SECRET"],
    redirect_uri="https://app.example/auth/github/callback",
))
COOKIE = "__Host-sa-github"

async def resolve(identity):
    # 未绑定时返回 None；数据库对 (provider, subject) 设置唯一约束。
    return await accounts.find_login_id(identity.provider, identity.subject)

async def complete(query, cookies):
    async with AsyncClient(timeout=5.0) as client:
        return await flow.login(
            client,
            code=query.get("code", ""),
            state=query.get("state", ""),
            browser_key=cookies.get(COOKIE, ""),
            resolve=resolve,
            device="web",
        )
```

### FastAPI

```python
from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse
from sa_token import SaTokenException

@app.get("/auth/github")
async def begin():
    start = await flow.begin()
    response = RedirectResponse(start.url, status_code=302)
    response.set_cookie(COOKIE, start.browser_key, max_age=start.max_age,
                        secure=True, httponly=True, samesite="lax", path="/")
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/auth/github/callback")
async def callback(request: Request):
    try:
        token = await complete(request.query_params, request.cookies)
        response = JSONResponse({"token": token})
    except SaTokenException as exc:
        response = JSONResponse({"error": "login_failed"}, status_code=exc.http_status)
    response.delete_cookie(COOKIE, secure=True, httponly=True, path="/")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
```

### Django ASGI

```python
from django.http import HttpResponseRedirect, JsonResponse
from django.urls import path
from sa_token import SaTokenException

async def begin(request):
    start = await flow.begin()
    response = HttpResponseRedirect(start.url)
    response.set_cookie(COOKIE, start.browser_key, max_age=start.max_age,
                        secure=True, httponly=True, samesite="Lax", path="/")
    response["Cache-Control"] = "no-store"
    return response

async def callback(request):
    try:
        token = await complete(request.GET, request.COOKIES)
        response = JsonResponse({"token": token})
    except SaTokenException as exc:
        response = JsonResponse({"error": "login_failed"}, status=exc.http_status)
    response.delete_cookie(COOKIE, path="/")
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response

urlpatterns = [
    path("auth/github", begin),
    path("auth/github/callback", callback),
]
```

示例返回本地 Token，实际业务可改为设置应用自己的登录 Cookie 并跳转到固定站内页面。不要在 URL 中拼接本地 Token。`browser_key` 与 `state` 分开传输，默认有效期 300 秒；同一浏览器使用同名 Cookie 再次发起登录，会替换前一次绑定值。失败后重新发起授权。

仅需获取第三方标识时使用 `flow.identify()`。GitHub 取数字 `id` 并转换为字符串，不使用可变昵称或邮箱。`resolve` 返回 `None` 时抛出 `SocialLoginError(code="unlinked_account")`，由业务另行处理账号关联。其他提供方可自定义 `OAuthProvider`，需支持 S256、表单换令牌、Bearer 访问 JSON 资料和稳定的顶层标识字段。本模块不解析 OIDC ID Token。

## SSO 票据与通知

```python
import os
from sa_token.sso import SsoClient, SsoConfig, SsoServer

center = SsoServer(manager, SsoConfig(
    server_url="https://sso.example/login",
    allowed_services=["orders"],
    secret_key=os.environ["SSO_SIGNING_KEY"],
))
orders = SsoClient(manager, server_url=center.config.server_url,
                   service="orders", login_type="orders")

# 中心已验证用户身份，接入方使用独立账号体系。
ticket = await center.create_signed_ticket("42", "orders")
local_token = await orders.login_by_ticket(
    center, ticket.ticket, signature=ticket.signature, device="web", device_id="desktop"
)
result = await center.logout_and_notify("42", {"orders": orders.handle_logout}, timeout=3)
assert result.succeeded == ("orders",)
```

上例同进程演示。跨服务时，处理器可将通知提交给业务已有的消息队列。只调用已配置的回调，不根据请求里的 `service` 发起网络访问。`failed` 包括未配置处理器、处理超时和抛出异常的服务。中心登出已完成，不会因通知失败回滚。需要可靠交付的系统应自行持久化待办并实现幂等消费。

统一登出会清理服务清单，使本批次未消费的票据失效。新版能读取旧格式票据和服务清单，旧版不能理解新版批次信息；升级认证中心时应协调节点切换，避免混用新旧写入端。生产环境显式配置 `allowed_services`，不要使用默认的无限制模式。
