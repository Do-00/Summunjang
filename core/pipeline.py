"""처리 순서 한 벌(개발서 10-3, 10-7). 이벤트 경로와 타이머 경로가 같은 함수를 부른다.

상태는 전부 Table에 있다. 인스턴스가 몇 개든, 같은 메시지가 두 번 오든 결과가 같다.
"""
import logging
import time
from dataclasses import dataclass
from typing import List, Optional

from . import azure_io, config, notify, remediate, store
from .evaluate import Finding, evaluate_nsg, evaluate_storage
from .parse import DELETE_SUCCESS, ParsedEvent, Target, parse_event

log = logging.getLogger("guard")

VERIFY_TRIES = 3            # 복구 확인 조회 횟수
VERIFY_INTERVAL_SEC = 2

CLOSE_KIND = {
    None: "닫음",
    "exception_expired": "닫음·예외 만료",
    "exception_lookup_failed": "닫음·예외 조회 실패",
}


@dataclass
class Inspection:
    name: str              # 리소스 이름(알림·이력 표시용)
    resource_id: str       # 소문자 리소스 ID
    findings: List[Finding]
    summary: str           # 조회 시점의 관련 설정값 요약


def inspect(target: Target) -> Optional[Inspection]:
    """대상을 다시 조회해 판정한다. 리소스가 없으면 None."""
    if target.kind == "storage":
        state = azure_io.read_storage_state(target.resource_group, target.name)
        if state is None:
            return None
        summary = (f"allowBlobPublicAccess={state['allow_blob_public_access']}, "
                   f"httpsOnly={state['https_only']}, "
                   f"publicNetworkAccess={state['public_network_access']}, "
                   f"defaultAction={state['default_action']}")
        return Inspection(state["name"], state["resource_id"] or target.resource_id,
                          evaluate_storage(state), summary)

    nsg = azure_io.read_nsg(target.resource_group, target.name)
    if nsg is None:
        return None
    nsg_id, nsg_name, rules = nsg
    return Inspection(nsg_name, nsg_id or target.resource_id,
                      evaluate_nsg(rules), f"userRules={len(rules)}")


def _base_row(parsed: Optional[ParsedEvent], path: str, name: str, resource_id: str) -> dict:
    """history 행의 공통 부분. 호출자는 객체 ID와 유형만 남긴다(원문 claims 금지)."""
    row = {"resourceName": name, "resourceId": resource_id, "path": path}
    if parsed is not None:
        row.update({
            "eventTime": parsed.event_time or None,
            "callerObjectId": parsed.caller_oid or None,
            "callerType": parsed.caller_type or None,
            "loadTest": True if parsed.load_test else None,
        })
    return row


def _still_risky(after: Optional[Inspection], finding: Finding) -> bool:
    if after is None:
        return False
    for f in after.findings:
        if f.item == finding.item and f.rule_name == finding.rule_name:
            return True
    return False


def handle_finding(target: Target, insp: Inspection, finding: Finding, path: str,
                   base: dict, rechecks: int = 0) -> str:
    """위험 항목 하나를 처리한다(개발서 10-3의 8번). 결과 코드를 돌려준다."""
    detected_at = store.utc_now()
    name, rid = insp.name, insp.resource_id
    rule_extra = f"규칙 {finding.rule_name}" if finding.rule_name else ""
    key = finding.rule_name if target.kind == "nsg" and finding.rule_name else finding.item
    state_key = store.item_key(rid, key)

    row = dict(base)
    row.update({
        "item": finding.item,
        "ruleName": finding.rule_name,
        "nsgReason": finding.reason,
        "before": finding.detail,
        "detectedAt": store.iso(detected_at),
        "rechecks": rechecks,
    })

    def alert(kind: str, when=None, extra: str = "") -> None:
        text = " · ".join(x for x in (rule_extra, extra) if x)
        notify.notify(kind, name, finding.item, path, when or detected_at, text)

    # 8-1. 예외 조회. 조회가 실패하면 예외가 없는 것으로 보고 닫는다(fail-closed).
    reason = None
    try:
        exc = store.read_exception(rid, key)
    except Exception as err:
        log.warning("예외 조회 실패 → 닫는 쪽으로 진행: %s", type(err).__name__)
        exc, reason = None, "exception_lookup_failed"
    if exc is not None:
        expires = store.parse_iso(exc.get("expiresAt"))
        if expires and expires > detected_at:
            # 예외 한 건당 기록·알림은 한 번(타이머가 5분마다 반복하지 않게)
            if store.once("exc", f"{state_key}|{exc.get('registeredAt', '')}"):
                row.update({"result": "exception_allowed",
                            "exceptionExpiresAt": store.iso(expires)})
                store.write_history(row)
                alert("예외 허용", extra="만료 " + expires.astimezone(notify.KST).strftime("%m/%d %H:%M"))
            return "exception_allowed"
        reason = "exception_expired"
    row["reason"] = reason

    # 8-2. 모드 확인. audit이거나 이 항목의 복구가 꺼져 있으면 기록·발견 알림만.
    if config.mode() != "remediate" or finding.item not in config.remediate_items():
        # 같은 발견을 타이머가 5분마다 다시 알리지 않게 시간당 한 번만 표시한다.
        # 이벤트 경로는 변경이 있을 때만 오므로 매번 알리되, 표시는 같이 남긴다.
        first_this_hour = store.once("det", f"{state_key}|{store.hour_bucket()}")
        if path == "timer" and not first_this_hour:
            return "detected"
        row["result"] = "detected"
        if target.kind == "nsg" and finding.rule_name:
            try:  # 표시용: 이 규칙이 baseline(정상 규칙)에 있던 것인지
                row["inBaseline"] = finding.rule_name.lower() in store.read_baseline_rules(rid)
            except Exception:
                pass
        store.write_history(row)
        alert("발견")
        return "detected"

    # NSG: baseline(정상 규칙)에 있던 규칙이 위험해졌으면 지우지 않고 경보만.
    # baseline 조회가 실패하면 빈 집합으로 보고 위험 규칙을 지운다(fail-closed).
    if target.kind == "nsg" and finding.rule_name:
        try:
            normal = store.read_baseline_rules(rid)
        except Exception as err:
            log.warning("baseline 조회 실패 → 삭제 진행: %s", type(err).__name__)
            normal = set()
        if finding.rule_name.lower() in normal:
            if store.once("basemod", f"{state_key}|{store.hour_bucket()}"):
                row["result"] = "baseline_alert"
                store.write_history(row)
                notify.notify("경보", name, finding.item, path, detected_at,
                              f"정상 규칙 {finding.rule_name} 수정됨 · 자동 삭제 안 함")
            return "baseline_alert"

    # 8-3. 플래핑 감속. 다음 복구 가능 시각 전이면 미룬다(타이머 경로가 나중에 회수).
    if config.flap_enabled():
        try:
            next_allowed = store.flap_next_allowed(state_key)
        except Exception:
            next_allowed = None
        if next_allowed and next_allowed > detected_at:
            if store.once("thr", f"{state_key}|{store.iso(next_allowed)}"):
                row.update({"result": "throttled", "nextAllowedAt": store.iso(next_allowed)})
                store.write_history(row)
                alert("경보", extra="플래핑 감속 · 복구를 "
                      + next_allowed.astimezone(notify.KST).strftime("%H:%M:%S") + " 이후로 미룸")
            return "throttled"

    # 8-4. 복구
    try:
        outcome = remediate.remediate(target, finding)
    except Exception as err:
        log.error("복구 실패: %s %s %s", name, finding.item, type(err).__name__)
        outcome = "failed"
        row["error"] = type(err).__name__

    # 8-5. 복구 확인: 다시 조회해 안전한지 본다.
    # 직후 조회가 잠깐 옛 상태로 보일 수 있어, 위험으로 읽히면 2초 간격으로 2번 더 본다.
    after = None
    if outcome != "failed":
        for attempt in range(VERIFY_TRIES):
            after = inspect(target)
            if not _still_risky(after, finding):
                break
            if attempt < VERIFY_TRIES - 1:
                time.sleep(VERIFY_INTERVAL_SEC)
        else:
            outcome = "failed"
            row["error"] = "still_risky_after_remediation"
    done_at = store.utc_now()

    # 8-8. 플래핑 카운터(감속이 꺼져 있어도 횟수는 이력에 남긴다)
    next_allowed = None
    if outcome == remediate.REMEDIATED:
        try:
            count, next_allowed = store.flap_record(
                state_key, done_at, config.flap_window_min(), config.flap_limit(),
                enforce=config.flap_enabled())
            row["flapCount"] = count
        except Exception as err:
            log.warning("플래핑 카운터 기록 실패: %s", type(err).__name__)

    # 8-6. 기록
    row.update({
        "result": outcome,
        "remediatedAt": store.iso(done_at) if outcome == remediate.REMEDIATED else None,
        "after": after.summary if after else None,
    })
    # 이력 쓰기가 실패해도 알림은 보낸다. 오류는 맨 끝에서 다시 던져 큐가 재전달하게 한다
    # (재전달돼도 이미 안전하므로 아무것도 다시 쓰지 않는다).
    history_error = None
    try:
        store.write_history(row)
    except Exception as err:
        history_error = err
        log.error("이력 기록 실패: %s", type(err).__name__)

    # 8-7. 알림. 복구가 먼저, 알림이 나중(발견 알림의 시각은 감지 시각).
    if outcome == remediate.REMEDIATED:
        seconds = max(0, round((done_at - detected_at).total_seconds()))
        alert("발견")
        alert(CLOSE_KIND.get(reason, "닫음"), when=done_at, extra=f"감지 후 {seconds}초")
        if next_allowed:
            alert("경보", when=done_at, extra="플래핑 감속 시작 · 다음 복구는 "
                  + next_allowed.astimezone(notify.KST).strftime("%H:%M:%S") + " 이후")
    elif outcome == "failed":
        if store.once("fail", f"{state_key}|{store.hour_bucket()}"):
            alert("발견")
            alert("복구 실패", when=done_at, extra="수동 확인 필요")
    # already_safe: 다른 경로가 이미 닫았다. 알림 없음.

    log.info("처리: %s %s %s → %s", name, finding.item, finding.rule_name or "", outcome)
    if history_error is not None:
        raise history_error
    return outcome


def _summarize(results: List[str]) -> str:
    """여러 항목의 결과 중 대표 하나(로그·테스트용)."""
    for code in ("failed", "remediated", "detected", "throttled", "baseline_alert",
                 "exception_allowed", "already_safe"):
        if code in results:
            return code
    return "no_risk"


def process_event(event: dict, path: str = "event") -> str:
    """이벤트 한 건을 처리하고 결과 코드를 돌려준다.

    예외는 삼키지 않는다. 밖으로 나가야 큐가 메시지를 다시 전달한다.
    """
    parsed = parse_event(event, config.target_rg())

    # 1. 이벤트 경로 스위치(타이머 경로 단독 측정 때 false)
    if path == "event" and not config.get_bool("EVENT_PATH_ENABLED", True):
        log.info("건너뜀: EVENT_PATH_ENABLED=false (%s)", parsed.subject)
        return "skipped"

    # 3. 대상 분류
    target = parsed.target
    if target is None:
        log.info("무시: 대상 아님 (%s)", parsed.subject)
        return "ignored"

    # 4. 호출자 필터: 내 관리 ID가 바꾼 것이면 자기 변경이다(루프 차단 ①)
    my_oid = config.get("MI_OBJECT_ID").lower()
    if my_oid and parsed.caller_oid == my_oid:
        log.info("자기 변경: 무시 (%s)", target.name)
        return "self_change"

    # 2. 삭제 이벤트는 재조회 없이 기록만
    if parsed.event_type == DELETE_SUCCESS:
        row = _base_row(parsed, path, target.name, target.resource_id)
        row.update({"item": "", "result": "resource_deleted", "ruleName": target.rule,
                    "containerName": target.container})
        store.write_history(row)
        return "resource_deleted"

    # 5~7. 재조회 → 판정 → (안전하면) 재확인
    insp = inspect(target)
    if insp is None:
        return "gone"
    rechecks = 0
    if not insp.findings:
        interval = config.get_int("RECHECK_INTERVAL_SEC", 5)
        for _ in range(config.get_int("RECHECK_COUNT", 3)):
            time.sleep(interval)
            rechecks += 1
            insp = inspect(target)
            if insp is None:
                return "gone"
            if insp.findings:
                break

    base = _base_row(parsed, path, insp.name, insp.resource_id)
    if not insp.findings:
        base.update({"item": "", "result": "no_risk", "rechecks": rechecks})
        store.write_history(base)
        return "no_risk"

    # 8. 위험 항목마다 처리
    results = [handle_finding(target, insp, f, path, base, rechecks) for f in insp.findings]
    return _summarize(results)


def run_timer_scan() -> str:
    """타이머 경로(개발서 10-7): rg-target의 스토리지 계정과 NSG를 전부 훑는다.

    이벤트 경로의 상태에 기대지 않는다. 재확인은 생략한다(5분마다 다시 돈다).
    안전한 리소스는 이력에 쓰지 않는다.
    """
    rg = config.target_rg().lower()
    sub = config.subscription_id().lower()
    prefix = f"/subscriptions/{sub}/resourcegroups/{rg}/providers"

    targets = [Target("storage", rg, n.lower(),
                      f"{prefix}/microsoft.storage/storageaccounts/{n.lower()}")
               for n in azure_io.list_storage_account_names(rg)]
    targets += [Target("nsg", rg, n.lower(),
                       f"{prefix}/microsoft.network/networksecuritygroups/{n.lower()}")
                for n in azure_io.list_nsg_names(rg)]

    found, errors = 0, 0
    for target in targets:
        try:
            insp = inspect(target)
            if insp is None or not insp.findings:
                continue
            base = _base_row(None, "timer", insp.name, insp.resource_id)
            for finding in insp.findings:
                found += 1
                handle_finding(target, insp, finding, "timer", base)
        except Exception as err:  # 한 리소스의 오류가 나머지 점검을 막지 않게
            errors += 1
            log.error("타이머 점검 오류: %s %s", target.name, type(err).__name__)

    log.info("TIMER scanned=%d findings=%d errors=%d", len(targets), found, errors)
    return f"scanned={len(targets)} findings={found} errors={errors}"
