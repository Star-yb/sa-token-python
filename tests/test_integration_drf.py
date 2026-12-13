"""以真实 APIView 和 DRF 权限链验证适配，无需数据库或 Django User。"""

from __future__ import annotations

import pytest

django = pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(DEBUG=True, SECRET_KEY="test")
django.setup()

from django.test import override_settings  # noqa: E402
from rest_framework.permissions import AllowAny, IsAuthenticated  # noqa: E402
from rest_framework.response import Response  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402
from rest_framework.views import APIView  # noqa: E402

from sa_token.context import get_current_login_id  # noqa: E402
from sa_token.integration.drf import (  # noqa: E402
    SaTokenAuthentication,
    require_permission,
    require_role,
)
from sa_token.sync import StpUtilSync, run_sync  # noqa: E402


@pytest.fixture(autouse=True)
def _without_django_user():
    with override_settings(REST_FRAMEWORK={"UNAUTHENTICATED_USER": None}):
        yield


class Profile(APIView):
    authentication_classes = [SaTokenAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not request.user:
            return Response({"id": None})
        assert request.auth == request.sa_token
        assert request.sa_login_id == request.user.pk
        return Response({"id": request.user.login_id, "type": request.user.login_type})


def test_drf_optional_and_required_login(manager):
    factory = APIRequestFactory()
    anonymous = Profile.as_view(permission_classes=[AllowAny])
    assert anonymous(factory.get("/")).data == {"id": None}
    required = Profile.as_view()
    missing = required(factory.get("/"))
    assert missing.status_code == 401
    assert missing["WWW-Authenticate"] == "Bearer"
    token = StpUtilSync.login("u")
    response = required(factory.get("/", HTTP_AUTHORIZATION=f"Bearer {token}"))
    assert response.data == {"id": "u", "type": "login"}
    assert get_current_login_id() is None
    StpUtilSync.kickout("u")
    denied = anonymous(factory.get("/", HTTP_AUTHORIZATION=f"Bearer {token}"))
    assert denied.status_code == 401
    assert denied.data["type"] == "KICK_OUT"


def test_drf_permission_classes_and_disabled_user(manager):
    factory = APIRequestFactory()
    view = Profile.as_view(permission_classes=[
        require_role("editor", "writer"),
        require_permission("post:write", "post:read", mode="AND"),
    ])
    token = StpUtilSync.login("u")

    def access():
        return view(factory.get("/", HTTP_AUTHORIZATION=f"Bearer {token}"))

    assert access().status_code == 403
    StpUtilSync.set_roles("u", ["editor"])
    StpUtilSync.set_permissions("u", ["post:read"])
    assert access().status_code == 403
    StpUtilSync.set_permissions("u", ["post:*"])
    assert access().status_code == 200
    StpUtilSync.disable("u", 60)
    assert access().status_code == 403


def test_drf_exposes_checked_device(manager):
    class DeviceView(Profile):
        def get(self, request):
            return Response([request.sa_device_type, request.sa_device_id])

    token = StpUtilSync.login("u", device="web", device_id="work")
    response = DeviceView.as_view()(APIRequestFactory().get("/", HTTP_AUTHORIZATION=token))
    assert response.data == ["web", "work"]


def test_drf_custom_account_type(manager):
    class AdminAuthentication(SaTokenAuthentication):
        login_type = "admin"

    admin = manager.stp("admin")
    token = run_sync(admin.login("a"))
    run_sync(admin.set_roles("a", ["editor"]))
    view = Profile.as_view(
        authentication_classes=[AdminAuthentication], permission_classes=[require_role("editor")]
    )
    result = view(APIRequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}"))
    assert result.data == {"id": "a", "type": "admin"}


def test_drf_permissions_support_native_or_composition(manager):
    token = StpUtilSync.login("u")
    StpUtilSync.set_roles("u", ["editor"])
    view = Profile.as_view(
        permission_classes=[require_permission("post:publish") | require_role("editor")]
    )
    response = view(APIRequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}"))
    assert response.status_code == 200
