"""Event Grid 이벤트 한 건을 읽어 "무엇이, 누구에 의해 바뀌었나"로 정리한다.

순수 함수만 있다(Azure 호출 없음). 그래서 노트북에서 바로 테스트할 수 있다.
"""
import re
from dataclasses import dataclass
from typing import Optional

# 호출자 객체 ID의 키. "oid"가 아니다(개발서 9절 파싱 함정 ①).
OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier"

WRITE_SUCCESS = "Microsoft.Resources.ResourceWriteSuccess"
DELETE_SUCCESS = "Microsoft.Resources.ResourceDeleteSuccess"

_STORAGE_RE = re.compile(
    r"^/subscriptions/([^/]+)/resourcegroups/([^/]+)"
    r"/providers/microsoft\.storage/storageaccounts/([^/]+)(/.*)?$"
)
_NSG_RE = re.compile(
    r"^/subscriptions/([^/]+)/resourcegroups/([^/]+)"
    r"/providers/microsoft\.network/networksecuritygroups/([^/]+)(/.*)?$"
)
_RULE_RE = re.compile(r"^/securityrules/([^/]+)$")
_CONTAINER_RE = re.compile(r"^/blobservices/default/containers/([^/]+)$")


@dataclass(frozen=True)
class Target:
    kind: str                 # "storage" 또는 "nsg"
    resource_group: str       # 소문자
    name: str                 # 리소스 이름(소문자)
    resource_id: str          # 계정 또는 NSG까지의 리소스 ID(소문자)
    rule: Optional[str] = None  # NSG 규칙 단위 이벤트일 때 규칙 이름(소문자)
    container: Optional[str] = None  # 컨테이너 단위 이벤트일 때 컨테이너 이름(소문자)


@dataclass(frozen=True)
class ParsedEvent:
    event_type: str
    subject: str
    event_time: str
    operation: str
    caller_oid: str
    caller_type: str          # user / app / ""
    load_test: bool
    target: Optional[Target]  # None이면 우리가 다루지 않는 이벤트


def parse_subject(subject: str, target_rg: str) -> Optional[Target]:
    """subject(리소스 ID)를 대상으로 분류한다. 대상이 아니면 None."""
    sid = (subject or "").strip().lower().rstrip("/")
    rg = target_rg.lower()

    m = _STORAGE_RE.match(sid)
    if m:
        sub, group, account, rest = m.groups()
        if group != rg:
            return None
        rid = (f"/subscriptions/{sub}/resourcegroups/{group}"
               f"/providers/microsoft.storage/storageaccounts/{account}")
        if not rest:
            return Target("storage", group, account, rid)
        cm = _CONTAINER_RE.match(rest)
        if cm:
            # 컨테이너의 변경은 상위 계정으로 올려 다시 평가한다.
            return Target("storage", group, account, rid, container=cm.group(1))
        return None  # 계정 아래의 다른 하위 리소스(잠금, 진단 설정, 파일 공유 등)는 다루지 않는다

    m = _NSG_RE.match(sid)
    if m:
        sub, group, nsg, rest = m.groups()
        if group != rg:
            return None
        rid = (f"/subscriptions/{sub}/resourcegroups/{group}"
               f"/providers/microsoft.network/networksecuritygroups/{nsg}")
        if not rest:
            return Target("nsg", group, nsg, rid)
        rm = _RULE_RE.match(rest)
        if rm:
            return Target("nsg", group, nsg, rid, rule=rm.group(1))
        return None  # NSG 아래의 다른 하위 리소스(진단 설정 등)는 다루지 않는다

    return None


def parse_event(event: dict, target_rg: str) -> ParsedEvent:
    """Event Grid 스키마(eventType/eventTime)와 CloudEvents(type/time)를 모두 받는다."""
    data = event.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    claims = data.get("claims") or {}
    if not isinstance(claims, dict):
        claims = {}

    subject = str(event.get("subject") or data.get("resourceUri") or "")
    return ParsedEvent(
        event_type=str(event.get("eventType") or event.get("type") or ""),
        subject=subject,
        event_time=str(event.get("eventTime") or event.get("time") or ""),
        operation=str(data.get("operationName") or ""),
        caller_oid=str(claims.get(OID_CLAIM) or "").lower(),
        caller_type=str(claims.get("idtyp") or "").lower(),
        load_test=data.get("loadTest") is True,
        target=parse_subject(subject, target_rg),
    )
