# 会话与设备

## 数据应该放在哪里

- 同一账号多端共享：`await StpUtil.get_session(user_id)`。账号会话还保存终端索引，最后一个终端下线时可能被移除，不适合存放永久资料。
- 仅本次登录：`await StpUtil.get_token_session(token)`。Token 不可用时返回 `None`，不要用它长期保存跨登录数据。
- 访客购物车：`await StpUtil.create_anonymous_session()`。随机 ID 由服务端签发，不产生已登录用户。
- 业务草稿：`await StpUtil.get_custom_session("42:report", namespace="draft")`。ID 由应用决定，命名空间不能包含冒号。先验证访问权，再根据已校验账号拼接业务键。

同一个 `login_type` 下这四种会话的键彼此独立。管理端需要独立数据时使用 `StpUtil.logic("admin")` 调用相同方法。

## 访客登录后如何处理购物车

应用通过单独的 Cookie 传递访客 ID。不要把访客 ID 放进登录凭证，也不要将访客数据直接当作账号资料。以下代码运行在已经完成业务登录、确认归属后；商品价格与库存仍由业务系统重新计算。

```python
from sa_token import StpUtil


async def import_cart(token: str, guest_id: str) -> bool:
    user_id = await StpUtil.check_login(token)
    guest = await StpUtil.get_anonymous_session(guest_id)
    if guest is None:
        return False
    items = await guest.get_typed("items", list, [])
    account = await StpUtil.get_session(user_id)
    await account.set("pending_cart", items)
    await StpUtil.delete_anonymous_session(guest_id)
    return True
```

上例将商品列表写入暂存字段，未执行跨键事务。并发结算或资金操作需由业务数据库保证幂等性。完成后由应用过期对应的访客 Cookie。

## 有效期与并发

匿名会话默认 1800 秒，自定义会话默认采用配置中的 `timeout`。两者在创建时确定写入续期时长，支持正整数秒或 `-1`（永久）。读取不续期，再次获取已存在的自定义会话不会更改其时长。`create=False` 仅查找。

会话对象是快照。`await session.refresh()` 成功才表示已读取最新值；失败返回 `False`，不要再使用旧快照。`await session.get_timeout()` 返回剩余秒数，`-2` 表示已失效。对已过期、已删除或被同名新会话替换的独立会话执行写入会抛出 `SaTokenException`。

不同请求应各自获取会话对象。保存通过 CAS 合并不同字段的更新，同一字段不提供原子自增。`clear()` 清空业务字段，`delete_custom_session()` 才移除整个业务会话。

## 指定设备下线

`device` 表示类型，`device_id` 区分同类型设备。`await StpUtil.kickout("42", device="web", device_id="desktop")` 仅匹配该终端。设备 ID 是业务标识，不等于身份认证或可信设备证明。跨 worker 的实时断连见[分布式部署](deployment.md)。
