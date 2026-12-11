"""공개 대시보드 테스트: Azure 없이 화면·안전망·실패 처리를 확인한다.

실행 (dashboard_app 폴더에서):  python -m pytest -q tests
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import data  # noqa: E402
import render  # noqa: E402

NOW = datetime(2026, 12, 11, 3, 0, tzinfo=timezone.utc)
SUB = "11111111-2222-3333-4444-555555555555"


def row(**kw):
    base = {"recordedAt": "2026-12-11T02:59:00Z", "resourceName": "sttarget12345", "item": "PUBLIC_BLOB",
            "result": "remediated", "path": "event",
            "detectedAt": "2026-12-11T02:58:50Z", "remediatedAt": "2026-12-11T02:58:53Z",
            "before": "allowBlobPublicAccess=True", "after": "allowBlobPublicAccess=False"}
    base.update(kw)
    return base


def ok(d):
    return {"ok": True, "data": d}


def sections(history=None, queue=None, functions=None, vm=None):
    series = [(NOW - timedelta(minutes=i), i % 4) for i in range(5, 0, -1)]
    return {
        "history": history or ok([row()]),
        "queue": queue or ok({"incoming": series, "active": series}),
        "functions": functions or ok({"instances": series, "executions": series}),
        "vm": vm or ok({"name": "vm-target", "power": "중지됨(할당 취소)", "cpu": []}),
    }


def html_of(**kw):
    return render.page(sections(**kw), NOW, 60, 3)


def test_page_renders_core_parts():
    out = html_of()
    assert "수문장" in out and "닫음" in out and "공개 Blob 허용" in out
    assert out.count("<svg") == 4
    assert "3.0" in out  # 감지→복구 3초


def test_identifiers_are_scrubbed_everywhere():
    leaky = row(resourceName=f"/subscriptions/{SUB}/resourceGroups/rg-target", ruleName="rule-203.0.113.7",
                before="ipRules=[198.51.100.23/32]", after=SUB)
    out = html_of(history=ok([leaky]))
    assert SUB not in out
    assert "203.0.113.7" not in out and "198.51.100.23" not in out
    assert "/subscriptions/" + SUB[:8] not in out


def test_html_is_escaped():
    out = html_of(history=ok([row(resourceName="<script>alert(1)</script>")]))
    assert "<script>" not in out and "&lt;script&gt;" in out


def test_failed_section_does_not_break_page():
    out = html_of(queue={"ok": False, "error": "권한 없음(403)"},
                  vm={"ok": False, "error": f"x {SUB}"})
    assert "불러오지 못함" in out and "권한 없음(403)" in out
    assert SUB not in out
    assert "탐지·복구 이력" in out  # 나머지 구역은 그대로


def test_load_test_rows_are_hidden_but_counted():
    rows = [row(), row(loadTest=True, result="no_risk"), row(loadTest=True, result="remediated")]
    out = html_of(history=ok(rows))
    assert "2건은 표에서 뺐다" in out


def test_empty_data():
    out = html_of(history=ok([]), queue=ok({"incoming": [], "active": []}),
                  functions=ok({"instances": [], "executions": []}))
    assert "표시할 이력이 없다" in out and "데이터 없음" in out


def test_no_external_resources_or_scripts():
    out = html_of()
    assert "<script" not in out.lower() and "http://" not in out and "https://" not in out


def test_short_error_hides_message_text():
    class Boom(Exception):
        status_code = 403
    msg = data.short_error(Boom(f"/subscriptions/{SUB}/x denied"))
    assert msg == "권한 없음(403)"
    assert data.short_error(KeyError("SB_ID")) == "앱 설정 누락"


def test_cached_catches_failures(monkeypatch):
    data._cache.clear()

    def bad():
        raise RuntimeError("boom")
    res = data.cached("t1", bad)
    assert res == {"ok": False, "error": "RuntimeError"}
    calls = []
    res2 = data.cached("t1", lambda: calls.append(1) or [])
    assert res2["ok"] is False and not calls  # 60초 안에는 캐시를 쓴다


def test_parse_resource_id_case_insensitive():
    p = data.parse_resource_id(f"/subscriptions/{SUB}/resourcegroups/rg-target/providers/"
                               "Microsoft.Compute/virtualMachines/vm-target")
    assert p == {"subscription": SUB, "group": "rg-target", "name": "vm-target"}


def test_metric_points_and_fill_minutes():
    t = NOW.replace(second=0)
    fake = SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[
        SimpleNamespace(timestamp=t, total=5, maximum=None),
        SimpleNamespace(timestamp=t + timedelta(minutes=1), total=None, maximum=None)])])])
    assert data.metric_points(fake, "total") == [(t, 5), (t + timedelta(minutes=1), 0)]
    filled = data.fill_minutes({NOW: 3}, 5, NOW)
    assert len(filled) == 5 and filled[-1] == (NOW, 3) and filled[0][1] == 0


def test_settings_bounds(monkeypatch):
    monkeypatch.setenv("WINDOW_MINUTES", "99999")
    assert data.window_minutes() == 1440
    monkeypatch.setenv("WINDOW_MINUTES", "abc")
    assert data.window_minutes() == 60


def test_function_registered_get_only():
    import function_app
    funcs = function_app.app.get_functions()
    assert len(funcs) == 1
    trig = [b for b in funcs[0].get_bindings() if b.type == "httpTrigger"][0]
    assert trig.route == "dashboard"
    assert [m.lower() if isinstance(m, str) else m.value.lower() for m in trig.methods] == ["get"]
    assert str(trig.auth_level).lower().endswith("anonymous")
