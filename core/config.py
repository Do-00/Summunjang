"""앱 설정(환경변수)을 읽는 곳. 다른 모듈은 os.environ을 직접 읽지 않는다."""
import os


def get(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def get_int(name: str, default: int) -> int:
    try:
        return int(get(name, str(default)))
    except ValueError:
        return default


def get_bool(name: str, default: bool) -> bool:
    value = get(name, "true" if default else "false").lower()
    return value in ("1", "true", "yes", "on")


def mode() -> str:
    """audit(기록·알림만) 또는 remediate(자동 복구). 모르는 값은 audit로 본다."""
    value = get("MODE", "audit").lower()
    return value if value in ("audit", "remediate") else "audit"


def target_rg() -> str:
    return get("TARGET_RG", "rg-target")


def subscription_id() -> str:
    return get("SUBSCRIPTION_ID")


ALL_ITEMS = ("PUBLIC_BLOB", "HTTPS_OFF", "FW_ALLOW_ALL", "NSG_MGMT_OPEN")


def remediate_items() -> set:
    """자동 복구를 켤 항목. 비어 있거나 all이면 4개 전부.

    예: REMEDIATE_ITEMS=PUBLIC_BLOB  → 공개 Blob만 복구하고 나머지는 발견만 한다.
    """
    raw = get("REMEDIATE_ITEMS", "all").upper()
    if raw in ("", "ALL"):
        return set(ALL_ITEMS)
    return {v.strip() for v in raw.split(",") if v.strip() in ALL_ITEMS}


def flap_enabled() -> bool:
    """플래핑 감속(9-0)을 적용할지. 꺼져 있어도 카운터는 기록한다."""
    return get_bool("FLAP_ENABLED", False)


def flap_window_min() -> int:
    return get_int("FLAP_WINDOW_MIN", 5)


def flap_limit() -> int:
    return get_int("FLAP_LIMIT", 3)


def exception_max_hours() -> int:
    return get_int("EXCEPTION_MAX_HOURS", 168)
