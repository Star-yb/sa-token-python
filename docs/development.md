# 测试与性能

在仓库根目录使用 uv 虚拟环境。以下命令不启动 HTTP 服务。

```bash
uv sync --extra dev --extra jwt --extra redis --extra social
uv run --no-sync ruff check .
uv run --no-sync --with fastapi --with flask --with django --with djangorestframework --with django-ninja --with sanic --with sanic-testing --with "litestar>=2.10,<3" --with aiohttp python -m pytest -q -rs
```

不安装可选框架时，对应测试会跳过，`-rs` 会列出原因。Web 测试使用 ASGI 客户端或框架的进程内请求对象。默认 Redis 回归使用 `fakeredis`；CI 另用独立的 Redis 7 服务运行 `tests/test_redis_offline.py`。本地如需复现，先提供专用测试实例，通过 `SA_TOKEN_CI_REDIS_PORT` 指定本机端口，测试会写入独立随机前缀的数据。

第三方登录测试使用 HTTPX `MockTransport`，不访问真实提供方。发布前请在预发布环境验证实际 OAuth 应用注册、HTTPS 回调地址、浏览器 Cookie 和本地账号关联。内置测试不需要个人账号或线上密钥。

## 复测核心调用

```bash
uv run --no-sync python scripts/benchmark.py --count 1000
```

有独立的本机 Redis 测试实例时，可追加 `--redis-port 6379`。脚本连接该端口的数据库 0，使用随机前缀并写入测试登录、权限和会话记录，不清空数据库。不要对生产实例运行。

每条路径先预热至多 100 次，再顺序运行指定次数。`login + logout` 的一次操作包括完整的登录和登出；`check_login` 校验有效 Token；`check_permission` 命中通配符；`session.set` 对已创建的匿名会话进行一次写入。统计包含 Python 调用和存储耗时，不包含 HTTP、TLS、业务查询或多客户端排队。

输出的 `ops/s` 是单进程顺序吞吐量，`p50` 和 `p95` 是单次延迟的中位数和第 95 百分位，单位为微秒。对比版本时固定 Python、机器、存储配置与样本数，多次重复。不要把这里的数值当作线上接口 QPS。

## 构建文档

```bash
uv run --no-sync --with "mkdocs>=1.6,<2" mkdocs build --dirty
```

站点源码位于 `docs/`，导航由 `mkdocs.yml` 定义。静态文件输出至 `build/docs/`。`--dirty` 用于本地增量构建，会产生增量构建提示；验证发布版本时用 `mkdocs build --strict --site-dir <新的输出目录>`。CI 在独立工作目录中执行严格构建。构建不会对外发布。
