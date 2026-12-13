"""可选依赖：JWT 策略与 Redis 存储。

这两项都通过同一套核心语义验证——换了 token 外观或换了存储，
踢人、顶号、封禁的行为都不能变。
"""

from __future__ import annotations

import asyncio

import pytest

from sa_token import NotLoginException, NotLoginType, SaToken, SecurityException
from sa_token.storage import MemoryStorage

# ------------------------------------------------------------------ JWT

pyjwt = pytest.importorskip("jwt")

#: HS256 要求至少 32 字节密钥，短密钥会被 PyJWT 警告。
JWT_SECRET = "test-secret-key-that-is-long-enough-for-hs256"


@pytest.fixture
def jwt_manager():
    from sa_token.stp_util import clear_manager

    manager = (
        SaToken.builder()
        .storage(MemoryStorage())
        .print_banner(False)
        .token_style("jwt")
        .jwt_secret_key(JWT_SECRET)
        .build()
    )
    yield manager
    clear_manager()


async def test_jwt_token_carries_claims(jwt_manager) -> None:
    stp = jwt_manager.stp()
    token = await stp.login(10001)

    payload = pyjwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    assert payload["loginId"] == "10001"


async def test_jwt_is_stateful_so_kickout_still_works(jwt_manager) -> None:
    """JWT 只是 token 的外观，身份仍以存储为准。"""
    stp = jwt_manager.stp()
    token = await stp.login(10001)
    assert await stp.is_login(token) is True

    await stp.kickout(10001)

    # token 本身签名依然有效，但服务端已经作废它。
    assert pyjwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    with pytest.raises(NotLoginException) as excinfo:
        await stp.check_login(token)
    assert excinfo.value.type is NotLoginType.KICK_OUT


async def test_jwt_multi_login_gets_distinct_tokens(jwt_manager) -> None:
    stp = jwt_manager.stp()
    first = await stp.login(10001, device="web")
    second = await stp.login(10001, device="app")
    assert first != second


def test_jwt_extra_cannot_overwrite_reserved_claims() -> None:
    from sa_token.strategy.jwt import JwtStrategy

    strategy = JwtStrategy(JWT_SECRET, issuer="sa-token", audience="api")
    token = strategy.generate(
        "10001",
        extra={
            "loginId": "evil",
            "jti": "fixed",
            "iss": "other",
            "aud": "other",
            "iat": 1,
            "role": "admin",
        },
    )

    payload = pyjwt.decode(
        token,
        JWT_SECRET,
        algorithms=["HS256"],
        audience="api",
        issuer="sa-token",
    )
    assert payload["loginId"] == "10001"
    assert payload["iss"] == "sa-token"
    assert payload["aud"] == "api"
    assert payload["jti"] != "fixed"
    assert payload["iat"] != 1
    assert payload["role"] == "admin"


def test_jwt_parse_only_swallows_decode_errors() -> None:
    from sa_token.strategy.jwt import JwtStrategy

    strategy = JwtStrategy(JWT_SECRET)
    assert strategy.parse("not-a-jwt") is None

    original_decode = strategy._jwt.decode

    def raise_config_error(*args, **kwargs):
        raise RuntimeError("bad config")

    strategy._jwt.decode = raise_config_error
    try:
        with pytest.raises(RuntimeError, match="bad config"):
            strategy.parse("token")
    finally:
        strategy._jwt.decode = original_decode


def test_jwt_requires_secret_key() -> None:
    from sa_token.config import SaTokenConfig
    from sa_token.strategy import create_strategy

    with pytest.raises(ValueError):
        create_strategy(SaTokenConfig(token_style="jwt"))


# ---------------------------------------------------------------- Redis


@pytest.fixture
def redis_storage():
    fakeredis = pytest.importorskip("fakeredis")
    from sa_token.storage.redis import RedisStorage

    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    return RedisStorage(client)


async def test_redis_storage_satisfies_contract(redis_storage) -> None:
    await redis_storage.set("a", "1")
    assert await redis_storage.get("a") == "1"
    assert await redis_storage.exists("a") is True

    assert await redis_storage.set_if_absent("a", "2") is False
    assert await redis_storage.set_if_absent("ephemeral", "v", 0) is False
    assert await redis_storage.get("ephemeral") is None
    assert await redis_storage.compare_and_set("a", "1", "3") is True
    assert await redis_storage.get("a") == "3"
    assert await redis_storage.compare_and_delete("a", "3") is True
    assert await redis_storage.get("a") is None


async def test_redis_storage_ttl(redis_storage) -> None:
    await redis_storage.set("a", "1", 60)
    assert 0 < await redis_storage.ttl("a") <= 60

    await redis_storage.set("b", "1", -1)
    assert await redis_storage.ttl("b") == -1
    assert await redis_storage.ttl("missing") == -2


async def test_redis_storage_scan(redis_storage) -> None:
    for index in range(5):
        await redis_storage.set(f"sa:token:{index}", "x")

    found: list[str] = []
    cursor: str | None = None
    while True:
        cursor, keys = await redis_storage.scan("sa:token:*", cursor, 10)
        found.extend(keys)
        if cursor is None:
            break
    assert len(found) == 5


async def test_full_auth_flow_on_redis(redis_storage) -> None:
    from sa_token.stp_util import clear_manager

    manager = SaToken.builder().storage(redis_storage).print_banner(False).build()
    try:
        stp = manager.stp()
        token = await stp.login(10001, device="web")
        await stp.set_permissions(10001, ["order:*"])

        assert await stp.check_login(token) == "10001"
        assert await stp.has_permission(10001, "order:delete") is True

        await stp.kickout(10001)
        with pytest.raises(NotLoginException) as excinfo:
            await stp.check_login(token)
        assert excinfo.value.type is NotLoginType.KICK_OUT
    finally:
        clear_manager()


async def test_two_managers_share_one_terminal_on_redis(redis_storage) -> None:
    builder = SaToken.builder().storage(redis_storage).print_banner(False).timeout(60)
    first, second = builder.build(), builder.build()
    web, other = await asyncio.gather(
        first.stp().login("u", device="web", timeout=600),
        second.stp().login("u", device="web", timeout=600),
    )
    assert web == other
    app = await second.stp().login_with_refresh("u", device="app", timeout=120)
    assert 115 <= app.expires_in <= 120
    assert await first.stp().get_session_timeout("u") > 500
    await first.stp().kickout("u", device="app")
    with pytest.raises(SecurityException):
        await second.refresh_tokens.refresh(app.refresh_token)
    assert await second.stp().search_token_value() == [web]


async def test_device_registry_is_shared_across_managers(redis_storage):
    builder = SaToken.builder().storage(redis_storage).print_banner(False)
    first, second = builder.build().stp(), builder.build().stp()
    tokens = await asyncio.gather(
        first.login("u", device="web", device_id="a"),
        second.login("u", device="web", device_id="b"),
    )
    await first.trust_device("u", "a", 60)
    assert await second.is_trusted_device("u", "a")
    assert not await second.is_trusted_device("u", "b")
    await second.kickout("u", device_id="a")
    assert not await first.is_login(tokens[0])
    assert await first.is_login(tokens[1])
    assert {row.device_id for row in await second.get_login_history("u")} == {"a", "b"}
