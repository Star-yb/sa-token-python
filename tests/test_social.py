import asyncio
import base64
import hashlib
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest

from sa_token.social import OAuthProvider, SocialIdentity, SocialLogin, SocialLoginError

httpx = pytest.importorskip("httpx")


@pytest.fixture
def flow(manager):
    provider = OAuthProvider.github(
        client_id="example",
        client_secret="demo-secret",
        redirect_uri="https://app.example/github/callback",
    )
    return SocialLogin(manager, provider)


async def test_github_login_uses_pkce_and_local_mapping(flow, manager):
    redirect = await flow.begin()
    query = parse_qs(urlsplit(redirect.url).query)
    assert query["code_challenge_method"] == ["S256"]
    assert redirect.browser_key not in redirect.url and redirect.max_age == 300
    assert "demo-secret" not in redirect.url + repr(flow.provider)
    assert redirect.browser_key not in repr(redirect)

    def provider(request):
        if str(request.url) == flow.provider.token_url:
            form = parse_qs(request.content.decode())
            verifier = form["code_verifier"][0]
            digest = hashlib.sha256(verifier.encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            assert query["code_challenge"] == [challenge]
            assert form["redirect_uri"] == query["redirect_uri"]
            return httpx.Response(200, json={"access_token": "upstream"})
        assert str(request.url) == flow.provider.profile_url
        assert request.headers["Authorization"] == "Bearer upstream"
        return httpx.Response(200, json={"id": 123, "login": "display-name"})

    async def resolve(identity):
        assert identity == SocialIdentity("github", "123")
        return 42

    args = dict(state=query["state"][0], code="approved", browser_key=redirect.browser_key)
    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as client:
        results = await asyncio.gather(
            *(
                flow.login(client, resolve=resolve, device="web", device_id="desk", **args)
                for _ in range(4)
            ),
            return_exceptions=True,
        )
    assert sum(isinstance(r, SocialLoginError) for r in results) == 3
    token = next(r for r in results if isinstance(r, str))
    assert token != "upstream"
    info = await manager.stp().check_login_info(token)
    assert info.login_id == "42" and info.device_id == "desk"


async def test_state_bound_to_provider_browser_and_login_type(flow, manager):
    redirect = await flow.begin()
    state = parse_qs(urlsplit(redirect.url).query)["state"][0]
    other = SocialLogin(manager, replace(flow.provider, name="other"))
    admin = SocialLogin(manager, flow.provider, login_type="admin")
    for login, browser in [
        (other, redirect.browser_key),
        (admin, redirect.browser_key),
        (flow, "other"),
    ]:
        with pytest.raises(SocialLoginError) as exc:
            await login.identify(None, code="approved", state=state, browser_key=browser)
        assert exc.value.code == "invalid_state"
    with pytest.raises(SocialLoginError) as exc:
        await flow.identify(None, code="", state=state, browser_key=redirect.browser_key)
    assert exc.value.code == "access_denied"
    with pytest.raises(SocialLoginError) as exc:
        await flow.identify(None, code="", state=state, browser_key=redirect.browser_key)
    assert exc.value.code == "invalid_state"


@pytest.mark.parametrize(
    ("status", "profile", "expected"),
    [
        (200, {"sub": "abc"}, "unlinked_account"),
        (200, {"sub": True}, "provider_error"),
        (200, {"email": "test@example.org"}, "provider_error"),
        (302, {}, "provider_error"),
        (503, {}, "provider_error"),
    ],
)
async def test_provider_error_or_unlinked_account(flow, manager, status, profile, expected):
    login = SocialLogin(manager, replace(flow.provider, name="custom", subject_field="sub"))
    redirect = await login.begin()

    def provider(request):
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "upstream"})
        return httpx.Response(status, json=profile)

    async def resolve(identity):
        assert identity == SocialIdentity("custom", "abc")
        return None

    async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as client:
        with pytest.raises(SocialLoginError) as exc:
            await login.login(
                client,
                code="ok",
                state=parse_qs(urlsplit(redirect.url).query)["state"][0],
                browser_key=redirect.browser_key,
                resolve=resolve,
            )
    assert exc.value.code == expected
    assert "upstream" not in str(exc.value)


def test_provider_configuration(flow, manager):
    with pytest.raises(ValueError):
        replace(flow.provider, token_url="http://auth.example/token")
    with pytest.raises(ValueError):
        SocialLogin(manager, flow.provider, state_timeout=-1)
