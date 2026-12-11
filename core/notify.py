"""Discord 웹훅 알림. 나가는 요청만 한다. 실패해도 처리 흐름을 막지 않는다."""
import json
import logging
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import config
from .evaluate import ITEM_LABEL

KST = timezone(timedelta(hours=9))
PATH_LABEL = {"event": "이벤트 경로", "timer": "타이머 경로"}


def kst_time(dt: Optional[datetime]) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(KST).strftime("%H:%M:%S")


def build_message(kind: str, resource_name: str, item: str, path: str,
                  when: Optional[datetime], extra: str = "") -> str:
    """개발서 10-8 문구. 리소스 '이름'만 넣는다(구독 ID·전체 리소스 ID·IP 금지)."""
    parts = [f"[{kind}] {resource_name}", ITEM_LABEL.get(item, item)]
    if extra:
        parts.append(extra)
    if path in PATH_LABEL:
        parts.append(PATH_LABEL[path])
    parts.append(kst_time(when))
    return " · ".join(parts)


def send(content: str) -> bool:
    """웹훅으로 한 줄을 보낸다. 성공하면 True. 어떤 오류도 밖으로 던지지 않는다."""
    url = config.get("WEBHOOK_URL")
    if not url:
        return False  # 알림을 꺼 둔 상태(부하 실험 등)
    try:
        body = json.dumps({"content": content[:1900]}).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     # 기본 User-Agent(Python-urllib)는 Discord가 거부할 수 있다.
                     "User-Agent": "config-guard/1.0"})
        with urllib.request.urlopen(request, timeout=5) as response:
            return 200 <= response.status < 300
    except Exception as exc:  # 알림 실패가 복구를 막으면 안 된다
        logging.warning("알림 전송 실패: %s", type(exc).__name__)
        return False


def notify(kind: str, resource_name: str, item: str, path: str,
           when: Optional[datetime] = None, extra: str = "") -> bool:
    return send(build_message(kind, resource_name, item, path, when, extra))
