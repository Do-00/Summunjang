"""rg-guard 스토리지의 Table(baseline · history · state) 읽기·쓰기."""
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from typing import Optional, Set

from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import TableClient, TableServiceClient

from . import azure_io, config

BASELINE = "baseline"
HISTORY = "history"
STATE = "state"

PK_NSGRULE = "nsgrule"
PK_EXCEPTION = "exception"


def encode_key(resource_id: str) -> str:
    """Table 키에는 "/"를 못 쓴다. 소문자로 바꾸고 "/"를 "|"로 치환한다."""
    return resource_id.strip().lower().replace("/", "|")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: Optional[datetime]) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds") if dt else ""


@lru_cache(maxsize=1)
def _service() -> TableServiceClient:
    endpoint = config.get("GUARD_TABLE_ENDPOINT")
    if not endpoint:
        raise RuntimeError("GUARD_TABLE_ENDPOINT 앱 설정이 비어 있다")
    return TableServiceClient(endpoint=endpoint, credential=azure_io.credential())


def table(name: str) -> TableClient:
    return _service().get_table_client(name)


# ------------------------------------------------------------------ history

def write_history(row: dict) -> None:
    """history에 한 행을 쓴다. 최신 행이 위로 오도록 RowKey는 역순 시각이다."""
    now = utc_now()
    reverse_ms = 9_999_999_999_999 - int(now.timestamp() * 1000)
    entity = {
        "PartitionKey": now.strftime("%Y%m%d"),
        "RowKey": f"{reverse_ms:013d}-{uuid.uuid4().hex[:8]}",
        "recordedAt": iso(now),
    }
    for key, value in row.items():
        if value is None:
            continue  # 빈 값은 열을 만들지 않는다
        entity[key] = value
    table(HISTORY).create_entity(entity)


# ----------------------------------------------------------------- baseline

def baseline_rule_key(nsg_id: str, rule_name: str) -> str:
    return f"{encode_key(nsg_id)}|{rule_name.lower()}"


def read_baseline_rules(nsg_id: str) -> Set[str]:
    """이 NSG의 정상 규칙 이름(소문자) 집합. 조회가 실패하면 예외를 그대로 던진다."""
    prefix = f"{encode_key(nsg_id)}|"
    # 규칙 이름에 쓸 수 있는 문자는 모두 "~"보다 앞이므로 prefix 범위 조회가 된다.
    query = "PartitionKey eq @pk and RowKey ge @lo and RowKey lt @hi"
    params = {"pk": PK_NSGRULE, "lo": prefix, "hi": prefix + "~"}
    names: Set[str] = set()
    for entity in table(BASELINE).query_entities(query, parameters=params):
        names.add(entity["RowKey"][len(prefix):])
    return names


def replace_baseline_rules(rows: list) -> int:
    """nsgrule 파티션을 비우고 rows로 다시 채운다. rows 항목: (nsg_id, rule_name)"""
    client = table(BASELINE)
    for entity in list(client.query_entities("PartitionKey eq @pk",
                                             parameters={"pk": PK_NSGRULE})):
        try:
            client.delete_entity(entity["PartitionKey"], entity["RowKey"])
        except ResourceNotFoundError:
            pass
    saved_at = iso(utc_now())
    for nsg_id, rule_name in rows:
        client.upsert_entity({
            "PartitionKey": PK_NSGRULE,
            "RowKey": baseline_rule_key(nsg_id, rule_name),
            "nsgId": nsg_id.lower(),
            "ruleName": rule_name,
            "savedAt": saved_at,
        })
    return len(rows)


# ------------------------------------------------------------- 공통 도우미

def parse_iso(value) -> Optional[datetime]:
    """ISO 문자열을 UTC datetime으로. 비었거나 형식이 틀리면 None."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _safe_key(text: str) -> str:
    """Table 키에 넣어도 안전한 문자만 남긴다(영숫자 . _ - | 외에는 -로)."""
    return "".join(c if (c.isalnum() or c in "._-|") else "-" for c in text)


def item_key(resource_id: str, key: str) -> str:
    """(리소스, 항목 코드 또는 규칙 이름)을 가리키는 키. 예외·상태에서 같이 쓴다."""
    return f"{encode_key(resource_id)}|{key.lower()}"


# ---------------------------------------------------------------- 예외 목록

def read_exception(resource_id: str, key: str) -> Optional[dict]:
    """예외 한 건을 읽는다. 없으면 None. 조회 자체가 실패하면 예외를 던진다
    (부르는 쪽이 "예외 없음"으로 보고 닫는다. fail-closed)."""
    try:
        return dict(table(BASELINE).get_entity(PK_EXCEPTION, item_key(resource_id, key)))
    except ResourceNotFoundError:
        return None


def write_exception(resource_id: str, resource_name: str, key: str,
                    expires_at: datetime, reason: str, registered_by: str) -> str:
    row_key = item_key(resource_id, key)
    table(BASELINE).upsert_entity({
        "PartitionKey": PK_EXCEPTION,
        "RowKey": row_key,
        "resourceId": resource_id.lower(),
        "resourceName": resource_name,
        "itemKey": key,
        "expiresAt": iso(expires_at),
        "reason": reason,
        "registeredBy": registered_by,
        "registeredAt": iso(utc_now()),
    })
    return row_key


def list_exceptions() -> list:
    return [dict(e) for e in table(BASELINE).query_entities(
        "PartitionKey eq @pk", parameters={"pk": PK_EXCEPTION})]


def delete_exception(row_key: str) -> bool:
    try:
        table(BASELINE).get_entity(PK_EXCEPTION, row_key)
    except ResourceNotFoundError:
        return False
    table(BASELINE).delete_entity(PK_EXCEPTION, row_key)
    return True


# ------------------------------------------------------- 상태: 한 번만 표시

def once(kind: str, key: str) -> bool:
    """(kind, key)에 대해 처음이면 True, 이미 표시돼 있으면 False.

    같은 알림·기록이 타이머 주기마다 반복되는 것을 막는다.
    상태 Table을 못 쓰면 True를 돌려준다(알림을 빠뜨리는 것보다 중복이 낫다).
    """
    from azure.core.exceptions import ResourceExistsError
    try:
        table(STATE).create_entity({
            "PartitionKey": "alert",
            "RowKey": _safe_key(f"{kind}|{key}")[:900],
            "markedAt": iso(utc_now()),
        })
        return True
    except ResourceExistsError:
        return False
    except Exception:
        return True


def hour_bucket(now: Optional[datetime] = None) -> str:
    return (now or utc_now()).strftime("%Y%m%d%H")


# --------------------------------------------------------- 상태: 플래핑 카운터

def flap_next_allowed(key: str) -> Optional[datetime]:
    """이 (리소스, 항목)의 다음 복구 가능 시각. 없으면 None."""
    try:
        entity = table(STATE).get_entity("flap", _safe_key(key)[:900])
    except ResourceNotFoundError:
        return None
    return parse_iso(entity.get("nextAllowedAt"))


def flap_record(key: str, now: datetime, window_min: int, limit: int,
                enforce: bool):
    """복구 1회를 기록한다. 반환: (창 안의 복구 횟수, 다음 복구 가능 시각 또는 None)

    창(window_min) 안의 복구가 limit를 넘으면 다음 복구를 1→2→4분(최대 5분) 미룬다.
    enforce가 False면 횟수만 세고 미루지 않는다.
    여러 인스턴스가 동시에 쓰면 횟수가 부정확할 수 있다(한계로 기록).
    """
    import json
    from datetime import timedelta
    row_key = _safe_key(key)[:900]
    try:
        entity = table(STATE).get_entity("flap", row_key)
        recent = [parse_iso(t) for t in json.loads(entity.get("recent") or "[]")]
    except ResourceNotFoundError:
        recent = []
    cutoff = now - timedelta(minutes=window_min)
    recent = [t for t in recent if t and t > cutoff] + [now]
    count = len(recent)

    next_allowed = None
    if enforce and count > limit:
        delay_min = min(5, 2 ** (count - limit - 1))
        next_allowed = now + timedelta(minutes=delay_min)

    table(STATE).upsert_entity({
        "PartitionKey": "flap",
        "RowKey": row_key,
        "recent": json.dumps([iso(t) for t in recent]),
        "nextAllowedAt": iso(next_allowed),
        "count": count,
    })
    return count, next_allowed
