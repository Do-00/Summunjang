"""처리 순서 테스트. Azure 조회·복구·Table·알림을 가짜로 바꿔서 돌린다."""
from datetime import timedelta

import pytest

from core import azure_io, notify, pipeline, remediate, store
from core.parse import OID_CLAIM

SUB = "/subscriptions/11111111-2222-3333-4444-555555555555"
ST_SUBJECT = (f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage"
              "/storageAccounts/sttarget01")
ST_ID = ST_SUBJECT.lower()
NSG_ID = (f"{SUB}/resourcegroups/rg-target/providers/microsoft.network"
          "/networksecuritygroups/vm-target-nsg").lower()
NSG_SUBJECT = NSG_ID + "/securityRules/allow-ssh-any"
SAFE = {"name": "sttarget01", "resource_id": ST_ID,
        "allow_blob_public_access": False, "https_only": True,
        "public_network_access": "Enabled", "default_action": "Deny"}
FIX = {"PUBLIC_BLOB": ("allow_blob_public_access", False),
       "HTTPS_OFF": ("https_only", True),
       "FW_ALLOW_ALL": ("default_action", "Deny")}


def open_rule(name="Allow-SSH-Any"):
    return {"name": name, "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
            "source_address_prefix": "*", "source_address_prefixes": [],
            "destination_port_range": "22", "destination_port_ranges": []}


def event(subject, event_type="Microsoft.Resources.ResourceWriteSuccess", oid="user-1"):
    return {"subject": subject, "eventType": event_type,
            "eventTime": "2026-11-16T05:03:11Z",
            "data": {"claims": {"idtyp": "user", OID_CLAIM: oid}}}


class World:
    """가짜 Azure + 가짜 Table. 복구하면 가짜 상태가 실제로 바뀐다."""

    def __init__(self):
        self.storage = dict(SAFE)
        self.late = []            # 앞에서부터 차례로 돌려줄 "옛 상태"(ARM 반영 지연 흉내)
        self.rules = []
        self.history, self.alerts = [], []
        self.exceptions, self.marks, self.flap = {}, set(), {}
        self.baseline = set()
        self.sleeps = 0
        self.remediate_error = None
        self.remediate_noop = False
        self.exception_error = False
        self.baseline_error = False

    def kinds(self):
        return [a.split("]")[0].lstrip("[") for a in self.alerts]

    def results(self):
        return [r["result"] for r in self.history]


@pytest.fixture
def w(monkeypatch):
    w = World()
    for key, value in {"TARGET_RG": "rg-target", "MODE": "remediate",
                       "SUBSCRIPTION_ID": "11111111-2222-3333-4444-555555555555",
                       "EVENT_PATH_ENABLED": "true", "MI_OBJECT_ID": "mi-1",
                       "REMEDIATE_ITEMS": "all", "FLAP_ENABLED": "false",
                       "RECHECK_INTERVAL_SEC": "5", "RECHECK_COUNT": "3"}.items():
        monkeypatch.setenv(key, value)

    def read_storage_state(rg, name):
        return w.late.pop(0) if w.late else dict(w.storage)

    def fake_remediate(target, finding):
        if w.remediate_error:
            raise w.remediate_error
        if finding.item == "NSG_MGMT_OPEN":
            before = len(w.rules)
            if not w.remediate_noop:
                w.rules = [r for r in w.rules if r["name"] != finding.rule_name]
            return remediate.REMEDIATED if before != len(w.rules) or w.remediate_noop \
                else remediate.ALREADY_SAFE
        field, safe_value = FIX[finding.item]
        if w.storage[field] == safe_value:
            return remediate.ALREADY_SAFE
        if not w.remediate_noop:
            w.storage[field] = safe_value
        return remediate.REMEDIATED

    def read_exception(rid, key):
        if w.exception_error:
            raise RuntimeError("table down")
        return w.exceptions.get(store.item_key(rid, key))

    def read_baseline_rules(nsg_id):
        if w.baseline_error:
            raise RuntimeError("table down")
        return set(w.baseline)

    def once(kind, key):
        mark = (kind, key)
        if mark in w.marks:
            return False
        w.marks.add(mark)
        return True

    def flap_record(key, now, window_min, limit, enforce):
        times = [t for t in w.flap.get(key, {}).get("recent", [])
                 if t > now - timedelta(minutes=window_min)] + [now]
        nxt = now + timedelta(minutes=min(5, 2 ** (len(times) - limit - 1))) \
            if enforce and len(times) > limit else None
        w.flap[key] = {"recent": times, "next": nxt}
        return len(times), nxt

    monkeypatch.setattr(azure_io, "read_storage_state", read_storage_state)
    monkeypatch.setattr(azure_io, "read_nsg", lambda rg, name: (NSG_ID, "vm-target-nsg", list(w.rules)))
    monkeypatch.setattr(azure_io, "list_storage_account_names", lambda rg: ["sttarget01"])
    monkeypatch.setattr(azure_io, "list_nsg_names", lambda rg: ["vm-target-nsg"])
    monkeypatch.setattr(remediate, "remediate", fake_remediate)
    monkeypatch.setattr(store, "write_history", lambda row: w.history.append(dict(row)))
    monkeypatch.setattr(store, "read_exception", read_exception)
    monkeypatch.setattr(store, "read_baseline_rules", read_baseline_rules)
    monkeypatch.setattr(store, "once", once)
    monkeypatch.setattr(store, "flap_record", flap_record)
    monkeypatch.setattr(store, "flap_next_allowed", lambda key: w.flap.get(key, {}).get("next"))
    monkeypatch.setattr(notify, "send", lambda content: w.alerts.append(content) or True)
    monkeypatch.setattr(pipeline.time, "sleep", lambda s: setattr(w, "sleeps", w.sleeps + 1))
    return w


# ------------------------------------------------------------ Audit 모드(1주차)

def test_audit_detects_and_notifies_without_fixing(w, monkeypatch):
    monkeypatch.setenv("MODE", "audit")
    w.storage["allow_blob_public_access"] = True
    assert pipeline.process_event(event(ST_SUBJECT)) == "detected"
    row = w.history[0]
    assert (row["item"], row["result"], row["path"]) == ("PUBLIC_BLOB", "detected", "event")
    assert row["callerObjectId"] == "user-1" and row["callerType"] == "user"
    assert w.alerts[0].startswith("[발견] sttarget01 · 공개 Blob 허용")
    assert w.storage["allow_blob_public_access"] is True   # 고치지 않았다
    assert w.sleeps == 0


def test_alert_has_no_subscription_id(w):
    w.storage["https_only"] = False
    pipeline.process_event(event(ST_SUBJECT))
    assert all("11111111" not in a and "/subscriptions" not in a for a in w.alerts)


def test_audit_nsg_marks_baseline_flag(w, monkeypatch):
    monkeypatch.setenv("MODE", "audit")
    w.rules = [open_rule()]
    assert pipeline.process_event(event(NSG_SUBJECT)) == "detected"
    row = w.history[0]
    assert (row["item"], row["ruleName"], row["inBaseline"]) == \
        ("NSG_MGMT_OPEN", "Allow-SSH-Any", False)
    assert "규칙 Allow-SSH-Any" in w.alerts[0]


# --------------------------------------------------------------- 재확인·필터

def test_safe_change_is_rechecked_three_times_then_no_risk(w):
    assert pipeline.process_event(event(ST_SUBJECT)) == "no_risk"
    assert w.sleeps == 3 and w.results() == ["no_risk"] and w.alerts == []


def test_late_arm_reflection_is_caught_by_recheck(w):
    w.late = [dict(SAFE)]                       # 첫 조회는 옛 상태(안전)
    w.storage["default_action"] = "Allow"
    assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert w.sleeps == 1 and w.history[0]["item"] == "FW_ALLOW_ALL"


def test_self_change_is_ignored(w):
    w.storage["allow_blob_public_access"] = True
    assert pipeline.process_event(event(ST_SUBJECT, oid="MI-1")) == "self_change"
    assert w.history == [] and w.alerts == []


def test_event_path_switch(w, monkeypatch):
    monkeypatch.setenv("EVENT_PATH_ENABLED", "false")
    w.storage["allow_blob_public_access"] = True
    assert pipeline.process_event(event(ST_SUBJECT)) == "skipped"
    assert w.history == [] and w.storage["allow_blob_public_access"] is True


def test_other_resource_is_ignored(w):
    subject = f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Compute/virtualMachines/vm"
    assert pipeline.process_event(event(subject)) == "ignored"


def test_delete_event_is_recorded_without_lookup(w, monkeypatch):
    monkeypatch.setattr(azure_io, "read_nsg",
                        lambda rg, name: pytest.fail("삭제 이벤트는 조회하지 않는다"))
    assert pipeline.process_event(
        event(NSG_SUBJECT, "Microsoft.Resources.ResourceDeleteSuccess")) == "resource_deleted"
    assert w.history[0]["ruleName"] == "allow-ssh-any"


def test_missing_resource_ends_quietly(w, monkeypatch):
    monkeypatch.setattr(azure_io, "read_storage_state", lambda rg, name: None)
    assert pipeline.process_event(event(ST_SUBJECT)) == "gone"


def test_history_failure_is_raised_so_queue_redelivers(w, monkeypatch):
    w.storage["allow_blob_public_access"] = True

    def boom(row):
        raise RuntimeError("table down")

    monkeypatch.setattr(store, "write_history", boom)
    with pytest.raises(RuntimeError):
        pipeline.process_event(event(ST_SUBJECT))


def test_history_failure_after_remediation_still_alerts_then_raises(w, monkeypatch):
    w.storage["https_only"] = False

    def boom(row):
        raise RuntimeError("table down")

    monkeypatch.setattr(store, "write_history", boom)
    with pytest.raises(RuntimeError):
        pipeline.process_event(event(ST_SUBJECT))
    assert w.storage["https_only"] is True          # 복구는 됐다
    assert w.kinds() == ["발견", "닫음"]             # 알림도 나갔다


def test_stale_read_right_after_fix_is_rechecked_not_failed(w):
    risky = {**SAFE, "https_only": False}
    w.storage["https_only"] = False
    w.late = [dict(risky), dict(risky)]   # 판정 조회, 그리고 복구 직후의 옛 상태 조회
    assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert w.sleeps == 1 and w.results() == ["remediated"]


def test_audit_event_detection_is_not_repeated_by_timer_in_same_hour(w, monkeypatch):
    monkeypatch.setenv("MODE", "audit")
    w.storage["https_only"] = False
    assert pipeline.process_event(event(ST_SUBJECT)) == "detected"
    pipeline.run_timer_scan()
    assert w.results() == ["detected"] and w.kinds() == ["발견"]
    # 이벤트 경로는 변경이 다시 오면 다시 알린다
    assert pipeline.process_event(event(ST_SUBJECT)) == "detected"
    assert w.kinds() == ["발견", "발견"]


def test_container_delete_event_keeps_container_name(w):
    subject = ST_SUBJECT + "/blobServices/default/containers/benign-test"
    assert pipeline.process_event(
        event(subject, "Microsoft.Resources.ResourceDeleteSuccess")) == "resource_deleted"
    assert w.history[0]["containerName"] == "benign-test"


# ---------------------------------------------------------------------- 복구

@pytest.mark.parametrize("field,value,item", [
    ("allow_blob_public_access", True, "PUBLIC_BLOB"),
    ("https_only", False, "HTTPS_OFF"),
    ("default_action", "Allow", "FW_ALLOW_ALL"),
])
def test_storage_item_is_remediated(w, field, value, item):
    w.storage[field] = value
    assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert w.storage[field] == FIX[item][1]
    row = w.history[0]
    assert (row["item"], row["result"]) == (item, "remediated")
    assert row["remediatedAt"] and row["flapCount"] == 1 and "after" in row
    assert w.kinds() == ["발견", "닫음"]          # 복구 뒤에 발견 → 닫음 순서
    assert "감지 후" in w.alerts[1]


def test_two_items_at_once_are_both_remediated(w):
    w.storage.update({"allow_blob_public_access": True, "https_only": False})
    assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert sorted(r["item"] for r in w.history) == ["HTTPS_OFF", "PUBLIC_BLOB"]
    assert w.results() == ["remediated", "remediated"]


def test_only_enabled_items_are_remediated(w, monkeypatch):
    monkeypatch.setenv("REMEDIATE_ITEMS", "PUBLIC_BLOB")
    w.storage["https_only"] = False
    assert pipeline.process_event(event(ST_SUBJECT)) == "detected"
    assert w.storage["https_only"] is False and w.kinds() == ["발견"]


def test_nsg_rule_not_in_baseline_is_deleted(w):
    w.rules = [open_rule()]
    assert pipeline.process_event(event(NSG_SUBJECT)) == "remediated"
    assert w.rules == [] and w.kinds() == ["발견", "닫음"]
    assert w.history[0]["ruleName"] == "Allow-SSH-Any"


def test_nsg_rule_in_baseline_is_alerted_not_deleted(w):
    w.rules = [open_rule("Corp-SSH")]
    w.baseline = {"corp-ssh"}
    assert pipeline.process_event(event(NSG_SUBJECT)) == "baseline_alert"
    assert len(w.rules) == 1 and w.kinds() == ["경보"]
    assert "자동 삭제 안 함" in w.alerts[0]
    # 같은 시간대에 다시 와도 경보는 한 번
    pipeline.process_event(event(NSG_SUBJECT))
    assert w.kinds() == ["경보"] and w.results() == ["baseline_alert"]


def test_baseline_lookup_failure_deletes_rule_fail_closed(w):
    w.rules = [open_rule("Corp-SSH")]
    w.baseline, w.baseline_error = {"corp-ssh"}, True
    assert pipeline.process_event(event(NSG_SUBJECT)) == "remediated"
    assert w.rules == []


def test_already_safe_is_recorded_without_alert(w, monkeypatch):
    w.storage["allow_blob_public_access"] = True
    monkeypatch.setattr(remediate, "remediate", lambda t, f: remediate.ALREADY_SAFE)
    w.late = [dict(w.storage)]      # 판정 때는 위험, 확인 때는 (다른 경로가 닫아) 안전
    w.storage["allow_blob_public_access"] = False
    assert pipeline.process_event(event(ST_SUBJECT)) == "already_safe"
    assert w.results() == ["already_safe"] and w.alerts == []


def test_remediation_error_is_failed_and_alerted_once_per_hour(w):
    w.storage["allow_blob_public_access"] = True
    w.remediate_error = PermissionError("403")
    assert pipeline.process_event(event(ST_SUBJECT)) == "failed"
    assert w.history[0]["error"] == "PermissionError"
    assert w.kinds() == ["발견", "복구 실패"]
    pipeline.process_event(event(ST_SUBJECT))
    assert w.results() == ["failed", "failed"] and w.kinds() == ["발견", "복구 실패"]


def test_still_risky_after_remediation_is_failed(w):
    w.storage["https_only"] = False
    w.remediate_noop = True          # 복구 호출은 성공했다는데 실제로는 안 바뀐 경우
    assert pipeline.process_event(event(ST_SUBJECT)) == "failed"
    assert w.history[0]["error"] == "still_risky_after_remediation"


# ---------------------------------------------------------------------- 예외

def add_exception(w, key, hours):
    now = store.utc_now()
    w.exceptions[store.item_key(ST_ID, key)] = {
        "expiresAt": store.iso(now + timedelta(hours=hours)),
        "registeredAt": store.iso(now)}


def test_valid_exception_is_allowed_and_alerted_once(w):
    add_exception(w, "PUBLIC_BLOB", 24)
    w.storage["allow_blob_public_access"] = True
    assert pipeline.process_event(event(ST_SUBJECT)) == "exception_allowed"
    assert w.storage["allow_blob_public_access"] is True
    assert w.kinds() == ["예외 허용"] and "만료" in w.alerts[0]
    assert pipeline.run_timer_scan().endswith("errors=0")
    assert w.kinds() == ["예외 허용"] and w.results() == ["exception_allowed"]


def test_exception_is_per_item(w):
    add_exception(w, "PUBLIC_BLOB", 24)
    w.storage.update({"allow_blob_public_access": True, "https_only": False})
    pipeline.process_event(event(ST_SUBJECT))
    assert w.storage["allow_blob_public_access"] is True      # 예외
    assert w.storage["https_only"] is True                    # 이건 닫힌다


def test_expired_exception_is_closed_with_reason(w):
    add_exception(w, "PUBLIC_BLOB", -1)
    w.storage["allow_blob_public_access"] = True
    assert pipeline.run_timer_scan().endswith("errors=0")
    assert w.storage["allow_blob_public_access"] is False
    assert w.history[0]["reason"] == "exception_expired" and w.history[0]["path"] == "timer"
    assert w.kinds() == ["발견", "닫음·예외 만료"]


def test_exception_lookup_failure_closes_fail_closed(w):
    add_exception(w, "PUBLIC_BLOB", 24)
    w.exception_error = True
    w.storage["allow_blob_public_access"] = True
    assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert w.history[0]["reason"] == "exception_lookup_failed"
    assert w.kinds() == ["발견", "닫음·예외 조회 실패"]


# -------------------------------------------------------------------- 플래핑

def test_flap_counter_is_recorded_even_when_throttle_is_off(w):
    for _ in range(5):
        w.storage["https_only"] = False
        assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert [r["flapCount"] for r in w.history] == [1, 2, 3, 4, 5]


def test_flap_throttle_delays_after_fourth_remediation(w, monkeypatch):
    monkeypatch.setenv("FLAP_ENABLED", "true")
    for _ in range(4):
        w.storage["https_only"] = False
        assert pipeline.process_event(event(ST_SUBJECT)) == "remediated"
    assert w.kinds()[-1] == "경보" and "플래핑 감속 시작" in w.alerts[-1]
    w.storage["https_only"] = False
    assert pipeline.process_event(event(ST_SUBJECT)) == "throttled"
    assert w.storage["https_only"] is False                   # 미뤄졌다(꺼진 건 아니다)
    alerts_before = len(w.alerts)
    assert pipeline.process_event(event(ST_SUBJECT)) == "throttled"
    assert len(w.alerts) == alerts_before                     # 감속 경보는 한 번
    # 다음 복구 가능 시각이 지나면 타이머가 회수한다
    key = store.item_key(ST_ID, "HTTPS_OFF")
    w.flap[key]["next"] = store.utc_now() - timedelta(seconds=1)
    pipeline.run_timer_scan()
    assert w.storage["https_only"] is True


# -------------------------------------------------------------------- 타이머

def test_timer_scan_fixes_everything_and_skips_safe_resources(w):
    assert pipeline.run_timer_scan() == "scanned=2 findings=0 errors=0"
    assert w.history == []                                    # 안전하면 기록하지 않는다
    w.storage["default_action"] = "Allow"
    w.rules = [open_rule()]
    assert pipeline.run_timer_scan() == "scanned=2 findings=2 errors=0"
    assert w.storage["default_action"] == "Deny" and w.rules == []
    assert {r["path"] for r in w.history} == {"timer"}
    assert w.sleeps == 0                                      # 타이머는 재확인을 생략한다


def test_timer_scan_survives_one_resource_error(w, monkeypatch):
    def broken(rg, name):
        raise RuntimeError("arm down")

    monkeypatch.setattr(azure_io, "read_storage_state", broken)
    w.rules = [open_rule()]
    assert pipeline.run_timer_scan() == "scanned=2 findings=1 errors=1"
    assert w.rules == []


def test_timer_in_audit_mode_alerts_once_per_hour(w, monkeypatch):
    monkeypatch.setenv("MODE", "audit")
    w.storage["https_only"] = False
    pipeline.run_timer_scan()
    pipeline.run_timer_scan()
    assert w.results() == ["detected"] and w.kinds() == ["발견"]
