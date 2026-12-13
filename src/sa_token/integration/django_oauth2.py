"""Django 原生 OAuth2 URL 配置，可与 DRF / Ninja 项目共存。"""

from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseNotAllowed, JsonResponse
from django.urls import URLPattern, path

from ..oauth2 import OAuth2Server
from ..sync import run_sync
from ._oauth2 import OAuthResponse, authorization_location, handle_oauth2

__all__ = ["create_oauth2_urlpatterns", "authorization_location"]


def create_oauth2_urlpatterns(
    server: OAuth2Server, *, asynchronous: bool = False
) -> list[URLPattern]:
    """通过 path('oauth2/', include(...)) 挂载。ASGI 原生异步模式需显式启用。"""

    def response(result: OAuthResponse) -> JsonResponse:
        return JsonResponse(result.payload, status=result.status, headers=result.headers)

    def route(endpoint: str) -> URLPattern:
        def execute(request: HttpRequest):
            return handle_oauth2(
                server,
                endpoint,
                request.body,
                request.content_type or "",
                request.headers.get("Authorization", ""),
            )

        def sync_view(request: HttpRequest) -> HttpResponse:
            if request.method != "POST":
                return HttpResponseNotAllowed(["POST"])
            return response(run_sync(execute(request)))

        async def async_view(request: HttpRequest) -> HttpResponse:
            if request.method != "POST":
                return HttpResponseNotAllowed(["POST"])
            return response(await execute(request))

        view = async_view if asynchronous else sync_view
        # 仅这三个协议端点不使用 Cookie 身份；保留 Django 4.2 对异步视图的识别。
        view.csrf_exempt = True
        return path(endpoint, view, name=f"oauth2-{endpoint}")

    return [route(endpoint) for endpoint in ("token", "introspect", "revoke")]
