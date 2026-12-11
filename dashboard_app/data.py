"""공개 대시보드가 읽는 데이터 (전부 읽기 전용).

신원: 이 Function App의 시스템 할당 관리 ID (DefaultAzureCredential).
필요한 역할 (쓰기 역할은 없다):
- Storage Table Data Reader   : 가드 스토리지의 history 테이블 하나
                                (범위 …/storageAccounts/stguard…/tableServices/default/tables/history)
                                → baseline·state 등 다른 테이블은 읽지 못한다
- Monitoring Reader           : Service Bus 네임스페이스  → 큐 수치
- Monitoring Reader           : 가드 앱의 Application Insights → 실행·인스턴스 수
- Monitoring Reader           : VM                      → 전원 상태·CPU

앱 설정: GUARD_TABLE_ENDPOINT, SB_ID, AI_ID, VM_ID (필수), WINDOW_MINUTES(기본 60), HISTORY_DAYS(기본 3)
구역 하나가 실패해도 다른 구역에 영향이 없도록, 구역마다 따로 잡아서 {"ok": False, "error": ...}로 돌려준다.
"""
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Tuple

CACHE_SECONDS = 60
_cache: Dict[str, Tuple[float, dict]] = {}
_lock = threading.Lock()
_credential = None


def setting(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def window_minutes() -> int:
    try:
        return max(10, min(int(setting("WINDOW_MINUTES", "60")), 1440))
    except ValueError:
        return 60


def history_days() -> int:
    try:
        return max(1, min(int(setting("HISTORY_DAYS", "3")), 14))
    except ValueError:
        return 3


def credential():
    global _credential
    if _credential is None:
        from azure.identity import DefaultAzureCredential
        _credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
    return _credential


def cached(key: str, loader: Callable[[], object]) -> dict:
    """60초 캐시. 실패도 짧게 캐시해 Azure를 두드리지 않는다."""
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    try:
        result = {"ok": True, "data": loader()}
    except Exception as exc:  # 구역 하나의 실패가 화면 전체를 죽이지 않게
        logging.exception("dashboard section %s failed", key)
        result = {"ok": False, "error": short_error(exc)}
    with _lock:
        _cache[key] = (now, result)
    return result


def short_error(exc: Exception) -> str:
    """화면에 낼 오류 문구. 원문 메시지(리소스 ID가 들어 있을 수 있음) 대신 종류만."""
    name = type(exc).__name__
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if status in (401, 403):
        return f"권한 없음({status})"
    if status == 404:
        return "대상을 찾지 못함(404)"
    if isinstance(exc, KeyError):
        return "앱 설정 누락"
    return name if status is None else f"{name}({status})"


def require(name: str) -> str:
    value = setting(name)
    if not value:
        raise KeyError(name)
    return value


def parse_resource_id(resource_id: str) -> Dict[str, str]:
    """/subscriptions/{s}/resourceGroups/{g}/providers/{ns}/{type}/{name} → 부분들 (대소문자 무시)."""
    parts = [p for p in resource_id.strip("/").split("/") if p]
    lower = [p.lower() for p in parts]
    out = {}
    for key, label in (("subscriptions", "subscription"), ("resourcegroups", "group")):
        if key in lower and lower.index(key) + 1 < len(parts):
            out[label] = parts[lower.index(key) + 1]
    if parts:
        out["name"] = parts[-1]
    return out


# ------------------------------------------------------------------ 이력

def load_history() -> List[dict]:
    from azure.data.tables import TableClient
    client = TableClient(endpoint=require("GUARD_TABLE_ENDPOINT"), table_name="history",
                         credential=credential())
    now = datetime.now(timezone.utc)
    rows: List[dict] = []
    keep = ("recordedAt", "resourceName", "item", "result", "path", "ruleName", "reason",
            "detectedAt", "remediatedAt", "before", "after", "loadTest")
    for back in range(history_days()):
        day = (now - timedelta(days=back)).strftime("%Y%m%d")
        for entity in client.query_entities("PartitionKey eq @pk", parameters={"pk": day},
                                            select=list(keep)):
            # 필요한 열만 남긴다 (리소스 ID·호출자 ID 열은 애초에 읽지 않는다)
            rows.append({k: entity.get(k) for k in keep if entity.get(k) is not None})
    return rows


# ------------------------------------------------------------------ 큐 (Service Bus 메트릭)

def metric_points(result, aggregation: str) -> List[Tuple[datetime, float]]:
    """MetricsQueryResult → [(시각, 값)]. 측정값이 없는 분은 0."""
    points: List[Tuple[datetime, float]] = []
    for metric in getattr(result, "metrics", []) or []:
        for series in getattr(metric, "timeseries", []) or []:
            for value in getattr(series, "data", []) or []:
                points.append((value.timestamp, getattr(value, aggregation, None) or 0))
        break  # 메트릭 하나만 요청한다
    return points


def load_queue() -> dict:
    from azure.monitor.query import MetricAggregationType, MetricsQueryClient
    client = MetricsQueryClient(credential())
    sb_id = require("SB_ID")
    span = timedelta(minutes=window_minutes())
    # 메트릭마다 지원하는 집계가 달라 따로 요청한다 (검토결과 v1 코드 9번과 같은 이유)
    incoming = client.query_resource(sb_id, ["IncomingMessages"], timespan=span,
                                     granularity=timedelta(minutes=1),
                                     aggregations=[MetricAggregationType.TOTAL])
    active = client.query_resource(sb_id, ["ActiveMessages"], timespan=span,
                                   granularity=timedelta(minutes=1),
                                   aggregations=[MetricAggregationType.MAXIMUM])
    return {"incoming": metric_points(incoming, "total"),
            "active": metric_points(active, "maximum")}


# ------------------------------------------------------------------ 함수 (Application Insights)

FUNC_KQL = """
requests
| where name has "on_config_event"
| summarize executions = count(), instances = dcount(cloud_RoleInstance) by minute = bin(timestamp, 1m)
| order by minute asc
"""


def fill_minutes(found: Dict[datetime, float], minutes: int, now: datetime) -> List[Tuple[datetime, float]]:
    """빈 분을 0으로 채워 '0으로 줄어든 시간'도 그래프에 보이게 한다."""
    end = now.replace(second=0, microsecond=0)
    start = end - timedelta(minutes=minutes - 1)
    out = []
    t = start
    while t <= end:
        out.append((t, found.get(t, 0)))
        t += timedelta(minutes=1)
    return out


def load_functions() -> dict:
    from azure.monitor.query import LogsQueryClient, LogsQueryStatus
    client = LogsQueryClient(credential())
    minutes = window_minutes()
    response = client.query_resource(require("AI_ID"), FUNC_KQL, timespan=timedelta(minutes=minutes))
    if response.status != LogsQueryStatus.SUCCESS:
        raise RuntimeError("부분 결과")
    executions: Dict[datetime, float] = {}
    instances: Dict[datetime, float] = {}
    for table in response.tables:
        cols = [c if isinstance(c, str) else getattr(c, "name", str(c)) for c in table.columns]
        for row in table.rows:
            rec = dict(zip(cols, row))
            minute = rec.get("minute")
            if isinstance(minute, str):
                minute = datetime.fromisoformat(minute.replace("Z", "+00:00"))
            if minute is None:
                continue
            minute = minute.astimezone(timezone.utc).replace(second=0, microsecond=0)
            executions[minute] = rec.get("executions") or 0
            instances[minute] = rec.get("instances") or 0
    now = datetime.now(timezone.utc)
    return {"executions": fill_minutes(executions, minutes, now),
            "instances": fill_minutes(instances, minutes, now)}


# ------------------------------------------------------------------ VM

POWER_LABEL = {"running": "실행 중", "deallocated": "중지됨(할당 취소)", "stopped": "중지됨",
               "starting": "시작 중", "stopping": "중지 중", "deallocating": "할당 취소 중"}


def load_vm() -> dict:
    from azure.mgmt.compute import ComputeManagementClient
    from azure.monitor.query import MetricAggregationType, MetricsQueryClient
    vm_id = require("VM_ID")
    parts = parse_resource_id(vm_id)
    compute = ComputeManagementClient(credential(), parts["subscription"])
    view = compute.virtual_machines.instance_view(parts["group"], parts["name"])
    power = "알 수 없음"
    for status in view.statuses or []:
        code = (status.code or "").lower()
        if code.startswith("powerstate/"):
            raw = code.split("/", 1)[1]
            power = POWER_LABEL.get(raw, raw)
    cpu: List[Tuple[datetime, float]] = []
    if power == POWER_LABEL["running"]:
        metrics = MetricsQueryClient(credential()).query_resource(
            vm_id, ["Percentage CPU"], timespan=timedelta(minutes=window_minutes()),
            granularity=timedelta(minutes=5), aggregations=[MetricAggregationType.AVERAGE])
        cpu = [(t, round(v, 1)) for t, v in metric_points(metrics, "average")]
    return {"name": parts.get("name", ""), "power": power, "cpu": cpu}


def collect() -> dict:
    return {
        "history": cached("history", load_history),
        "queue": cached("queue", load_queue),
        "functions": cached("functions", load_functions),
        "vm": cached("vm", load_vm),
    }
