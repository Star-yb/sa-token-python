import asyncio

import pytest

from sa_token.sso import SsoClient, SsoConfig, SsoError, SsoServer


async def test_sso_propagates_device_and_reports_notifications(manager):
    server = SsoServer(
        manager,
        SsoConfig(
            allowed_services=["orders", "reports", "missing", "slow"], secret_key="test-only"
        ),
    )
    orders = SsoClient(
        manager, server_url="https://center.example", service="orders", login_type="orders"
    )
    signed = await server.create_signed_ticket("42", "orders")
    token = await orders.login_by_ticket(
        server, signed.ticket, signature=signed.signature, device="web", device_id="desk"
    )
    assert (await manager.stp("orders").check_login_info(token)).device_id == "desk"
    for service in ["reports", "missing", "slow"]:
        await server.create_ticket("42", service)

    async def failed(login_id):
        raise RuntimeError("queue unavailable")

    async def slow(login_id):
        await asyncio.Event().wait()

    result = await server.logout_and_notify(
        "42", {"orders": orders.handle_logout, "reports": failed, "slow": slow}, timeout=0.1
    )
    assert result.succeeded == ("orders",)
    assert result.failed == ("reports", "missing", "slow")
    assert not await manager.stp("orders").is_login(token)
    assert await server.get_registered_services("42") == []


async def test_sso_logout_invalidates_outstanding_tickets(manager):
    server = SsoServer(manager)
    old = await server.create_ticket("42", "orders")
    assert await server.logout("42") == ["orders"]
    new = await server.create_ticket("42", "orders")
    with pytest.raises(SsoError):
        await server.validate_ticket(old, "orders")
    assert await server.validate_ticket(new, "orders") == "42"


async def test_sso_service_registration_during_logout(manager, monkeypatch):
    server = SsoServer(manager)
    await server.create_ticket("42", "orders")
    delete = manager.storage.compare_and_delete

    async def register_before_delete(key, raw):
        if key.endswith("services:42"):
            await server.create_ticket("42", "reports")
        return await delete(key, raw)

    monkeypatch.setattr(manager.storage, "compare_and_delete", register_before_delete)
    assert await server.logout("42") == ["orders", "reports"]


async def test_sso_legacy_data_and_allow_list(manager):
    server = SsoServer(manager, SsoConfig(allowed_services=["app"]))
    await manager.storage.set(manager.config.make_key("sso", "ticket", "old"), "42\napp")
    await manager.storage.set(manager.config.make_key("sso", "services", "42"), "app")
    assert await server.validate_ticket("old", "app") == "42"
    with pytest.raises(SsoError):
        server.build_login_url("other")
    with pytest.raises(ValueError):
        SsoConfig(ticket_timeout=-1)
