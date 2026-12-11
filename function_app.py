"""Function 2개: 큐 트리거(이벤트 경로), 타이머 트리거(안전망).

얇게 유지한다. 판단은 전부 core/ 모듈에 있다.
core는 함수 안에서 import한다. 그래야 core에 오류가 있어도 함수 목록에는 보이고,
오류 내용이 실행 로그에 찍혀 원인을 찾기 쉽다.
"""
import json
import logging
import os
import time
from datetime import datetime, timezone

import azure.functions as func

app = func.FunctionApp()


def _events_from_body(raw: str) -> list:
    """메시지 본문에서 이벤트 목록을 꺼낸다. 단건·배열·이중 인코딩을 모두 받는다."""
    body = json.loads(raw)
    if isinstance(body, str):  # JSON 문자열 안에 JSON이 한 번 더 들어 있는 경우
        body = json.loads(body)
    if isinstance(body, dict):
        return [body]
    if isinstance(body, list):
        return [e for e in body if isinstance(e, dict)]
    return []


@app.service_bus_queue_trigger(
    arg_name="msg",
    queue_name="%QUEUE_NAME%",          # 앱 설정 QUEUE_NAME의 값(config-events)
    connection="ServiceBusConnection",  # 앱 설정 ServiceBusConnection__fullyQualifiedNamespace
)
def on_config_event(msg: func.ServiceBusMessage) -> None:
    from core import pipeline

    raw = msg.get_body().decode("utf-8")
    if os.environ.get("LOG_RAW_EVENT", "").lower() == "true":
        # 2-7 이벤트 모양 채집용. 원문에는 이름·IP가 있으니 끝나면 반드시 끈다.
        logging.info("RAW_EVENT %s", raw)

    # 큐에서 기다린 시간(큐 진입 → 처리 시작). 부하 실험의 대기 시간 지표로 쓴다.
    wait_ms = -1
    if msg.enqueued_time_utc is not None:
        enqueued = msg.enqueued_time_utc
        if enqueued.tzinfo is None:
            enqueued = enqueued.replace(tzinfo=timezone.utc)
        wait_ms = int((datetime.now(timezone.utc) - enqueued).total_seconds() * 1000)

    for event in _events_from_body(raw):
        started = time.monotonic()
        result = pipeline.process_event(event, path="event")
        logging.info(
            "EVENT result=%s wait_ms=%d work_ms=%d delivery=%s type=%s subject=%s",
            result, wait_ms, int((time.monotonic() - started) * 1000),
            msg.delivery_count, event.get("eventType"), event.get("subject"))


@app.timer_trigger(schedule="0 */5 * * * *", arg_name="timer", run_on_startup=False)
def on_timer(timer: func.TimerRequest) -> None:
    from core import pipeline

    pipeline.run_timer_scan()
