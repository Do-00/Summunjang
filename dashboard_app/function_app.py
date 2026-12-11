"""수문장 공개 대시보드 (읽기 전용).

가드(복구) Function App과 분리된 별도 앱이다. 가드 앱에는 HTTP 진입점이 없다는 원칙을 지키기 위해서다.
주소: https://<이 앱의 기본 호스트 이름>/dashboard   (host.json에서 routePrefix를 비웠다)
GET만 받는다. 설정을 바꾸는 코드 경로는 없다.
"""
from datetime import datetime, timezone

import azure.functions as func

import data
import render

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

SECURITY_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
                                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "public, max-age=30",
}


@app.route(route="dashboard", methods=["GET"])
def dashboard(req: func.HttpRequest) -> func.HttpResponse:
    sections = data.collect()
    body = render.page(sections, datetime.now(timezone.utc), data.window_minutes(), data.history_days())
    return func.HttpResponse(body, status_code=200, headers=SECURITY_HEADERS)
