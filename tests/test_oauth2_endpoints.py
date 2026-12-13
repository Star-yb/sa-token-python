import base64
from urllib.parse import parse_qs, urlsplit

import pytest

from sa_token.integration._oauth2 import authorization_location, handle_oauth2
from sa_token.oauth2 import OAuth2Client, OAuth2Error, OAuth2Server
from sa_token.sync import run_sync

CALLBACK = "https://app.example/callback?from=portal"
BASIC = "Basic " + base64.b64encode(b"orders:demo%2Bsecret").decode()


@pytest.fixture
def server(manager):
    server = OAuth2Server(manager, access_token_timeout=600)
    for client_id in ("orders", "reports"):
        run_sync(
            server.register_client(
                OAuth2Client(
                    client_id,
                    "demo+secret",
                    [CALLBACK],
                    grant_types=["authorization_code", "client_credentials"],
                    scopes=["read", "write"],
                )
            )
        )
    return server


async def test_consent_and_narrowed_refresh(server):
    location = await authorization_location(
        server, login_id="42", client_id="orders", redirect_uri=CALLBACK, state="a&b"
    )
    params = parse_qs(urlsplit(location).query)
    assert params["state"] == ["a&b"] and params["from"] == ["portal"]
    pair = await server.exchange_code_for_token(
        client_id="orders",
        client_secret="demo+secret",
        redirect_uri=CALLBACK,
        code=params["code"][0],
    )
    refresh = f"grant_type=refresh_token&refresh_token={pair.refresh_token}"
    result = await handle_oauth2(server, "token", (refresh + "&scope=admin").encode(), "", BASIC)
    assert result.payload["error"] == "invalid_scope"
    result = await handle_oauth2(server, "token", (refresh + "&scope=read").encode(), "", BASIC)
    assert result.status == 200 and result.payload["scope"] == "read"
    with pytest.raises(OAuth2Error, match="invalid_scope"):
        await server.refresh_access_token(
            client_id="orders",
            client_secret="demo+secret",
            refresh_token=result.payload["refresh_token"],
            scopes=["write"],
        )


async def test_refresh_storage_failure_keeps_original_lifetime(server, manager, monkeypatch):
    code = await server.create_authorization_code(
        client_id="orders", login_id="42", redirect_uri=CALLBACK
    )
    pair = await server.exchange_code_for_token(
        client_id="orders", client_secret="demo+secret", redirect_uri=CALLBACK, code=code.code
    )
    storage = manager.storage
    old_key = manager.config.make_key("oauth2", "refresh", pair.refresh_token)
    await storage.expire(old_key, 60)
    write = storage.set

    async def fail_refresh_write(key, value, ttl=None):
        if ":refresh:" in key:
            raise ConnectionError("write interrupted")
        await write(key, value, ttl)

    monkeypatch.setattr(storage, "set", fail_refresh_write)
    with pytest.raises(ConnectionError):
        await server.refresh_access_token(
            client_id="orders", client_secret="demo+secret", refresh_token=pair.refresh_token
        )
    assert 0 < await storage.ttl(old_key) <= 60
    _, access_keys = await storage.scan(manager.config.make_key("oauth2", "access", "*"))
    assert access_keys == [manager.config.make_key("oauth2", "access", pair.access_token)]


@pytest.mark.parametrize(
    ("body", "content", "auth", "status"),
    [
        (b"grant_type=client_credentials&client_id=orders", "", BASIC, 400),
        (b"grant_type=client_credentials&scope=read&scope=write", "", BASIC, 400),
        (b"grant_type=client_credentials", "", "Basic !", 401),
        (b'{"grant_type":"client_credentials","scope":[2]}', "application/json", BASIC, 400),
        (b'{"grant_type":"client_credentials","client_secret":1}', "application/json", "", 400),
    ],
)
async def test_oauth_protocol_errors(server, body, content, auth, status):
    result = await handle_oauth2(server, "token", body, content, auth)
    assert result.status == status
    assert result.headers["Cache-Control"] == "no-store"
    if status == 401:
        assert result.headers["WWW-Authenticate"].startswith("Basic")


def test_fastapi_basic_and_client_scope(server):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from sa_token.integration.fastapi_oauth2 import create_oauth2_router

    app = FastAPI()
    app.include_router(create_oauth2_router(server))
    auth = {"Authorization": BASIC}
    with TestClient(app) as client:
        result = client.post(
            "/oauth2/token", headers=auth, json={"grant_type": "client_credentials"}
        )
        token = {"token": result.json()["access_token"]}
        other = dict(token, client_id="reports", client_secret="demo+secret")
        assert client.post("/oauth2/introspect", data=other).json() == {"active": False}
        assert client.post("/oauth2/revoke", data=other).status_code == 200
        data = client.post("/oauth2/introspect", headers=auth, data=token).json()
        assert data["active"] and data["exp"] - data["iat"] == 600
        assert client.post("/oauth2/revoke", headers=auth, data=token).status_code == 200
        assert client.post("/oauth2/introspect", headers=auth, data=token).json() == {
            "active": False
        }


@pytest.mark.parametrize("asynchronous", [False, True])
def test_django_oauth2_routes(server, asynchronous):
    django = pytest.importorskip("django")
    from django.conf import settings
    from django.test import Client, override_settings
    from django.urls import include, path

    from sa_token.integration.django_oauth2 import create_oauth2_urlpatterns

    if not settings.configured:
        settings.configure(SECRET_KEY="test")
        django.setup()
    routes = create_oauth2_urlpatterns(server, asynchronous=asynchronous)
    urls = (path("auth/", include(routes)),)
    with override_settings(
        ROOT_URLCONF=urls,
        ALLOWED_HOSTS=["testserver"],
        MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
    ):
        client = Client(enforce_csrf_checks=True, HTTP_AUTHORIZATION=BASIC)
        assert client.get("/auth/token").status_code == 405
        result = client.post(
            "/auth/token",
            "grant_type=client_credentials&scope=read",
            content_type="application/x-www-form-urlencoded",
        )
        assert result.status_code == 200
        assert result.headers["Cache-Control"] == "no-store"
        body = {"token": result.json()["access_token"]}
        assert (
            client.post("/auth/introspect", body, content_type="application/json").json()["scope"]
            == "read"
        )
        assert client.post("/auth/revoke", body, content_type="application/json").json() == {}
        assert client.post("/auth/introspect", body, content_type="application/json").json() == {
            "active": False
        }
