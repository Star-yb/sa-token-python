# sa-token-python

把业务系统已经确认的账号 ID 换成一个可撤销的 Token。库负责登录状态、设备、权限、会话和下线原因；账号注册、密码校验和权限来源由应用负责。

## 五分钟跑通

要求 Python 3.10+。在项目虚拟环境中安装 `uv add sa-token-python`。体验仓库主分支的新功能时，在仓库根目录执行 `uv sync`，将下面的代码存为 `demo.py` 后运行 `uv run python demo.py`。

```python
import asyncio

from sa_token import NotLoginException, NotLoginType, SaToken, StpUtil
from sa_token.storage import MemoryStorage


async def main():
    SaToken.builder().storage(MemoryStorage()).timeout(3600).build()
    token = await StpUtil.login("42", device="web", device_id="desktop")
    await StpUtil.set_permissions("42", ["order:read"])
    user_id = await StpUtil.check_login(token)
    await StpUtil.check_permission(user_id, "order:read")
    await StpUtil.kickout(user_id, device_id="desktop")
    try:
        await StpUtil.check_login(token)
    except NotLoginException as exc:
        assert exc.type is NotLoginType.KICK_OUT
        print(exc.type.value)


asyncio.run(main())
```

这里得到的 `KICK_OUT` 来自存储中的下线状态。`logout` 则主动结束登录，不保留踢人原因。`MemoryStorage` 仅在当前进程有效，重启会丢失数据。

## 选择接入方式

- [会话与设备](sessions.md)：区分账号偏好、单次登录、访客购物车和业务草稿。
- [Web 框架](frameworks.md)：选择中间件、依赖或装饰器，获取已经校验的用户信息。
- [OAuth2、第三方登录与 SSO](identity.md)：挂载授权端点、通过 GitHub 关联本地账号、处理统一登出。
- [分布式部署](deployment.md)：多个 worker 共享 Redis，定向关闭 WebSocket。
- [测试与性能](development.md)：运行回归、复测核心路径、构建本站。

`StpUtil` 使用最近一次默认 `build()` 设置的全局 Manager。通常每个进程只初始化一次。需要多个独立实例时，使用 `.as_global(False).build()` 并通过 `manager.stp()` 调用。同步代码从 `sa_token.sync` 导入 `StpUtilSync`，不要在正在运行的事件循环里调用同步入口。
