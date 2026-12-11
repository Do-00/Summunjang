"""공개 대시보드 화면 만들기 (순수 함수: Azure를 부르지 않는다).

입력은 data.py가 모은 구역별 결과다. 구역마다 {"ok": True, "data": ...} 또는
{"ok": False, "error": "..."} 모양이다. 한 구역이 실패해도 나머지는 그린다.

보안 원칙
- 화면에는 리소스 '이름'만. 구독 ID·전체 리소스 ID·IP·호출자 ID는 넣지 않는다.
- 모든 글자는 HTML 이스케이프한다.
- 안전망: 출력 직전에 GUID 모양과 IPv4 모양을 한 번 더 가린다(scrub).
- 외부 스크립트·CDN 없음. 그래프는 인라인 SVG.
"""
import html
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

KST = timezone(timedelta(hours=9))

ITEM_LABEL = {
    "PUBLIC_BLOB": "공개 Blob 허용",
    "HTTPS_OFF": "HTTPS 미강제",
    "FW_ALLOW_ALL": "방화벽 전체 허용",
    "NSG_MGMT_OPEN": "관리 포트(22/3389) 개방",
}
RESULT_LABEL = {
    "detected": "발견", "remediated": "닫음", "already_safe": "이미 닫힘", "failed": "복구 실패",
    "exception_allowed": "예외 허용", "throttled": "감속", "baseline_alert": "경보",
    "no_risk": "위험 없음", "resource_deleted": "삭제 이벤트",
}
PATH_LABEL = {"event": "이벤트", "timer": "타이머"}

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])")
_SUBPATH = re.compile(r"/subscriptions/[^\s\"'<>]*", re.IGNORECASE)


def scrub(text: str) -> str:
    """식별값 모양을 가린다. 화면에 나갈 모든 글자에 적용한다."""
    text = _SUBPATH.sub("/subscriptions/…", text)
    text = _GUID.sub("•••", text)
    return _IPV4.sub("•.•.•.•", text)


def esc(value) -> str:
    return html.escape(scrub("" if value is None else str(value)))


def parse_iso(value) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def kst(dt: Optional[datetime], fmt: str = "%m/%d %H:%M:%S") -> str:
    return dt.astimezone(KST).strftime(fmt) if dt else ""


def seconds_to_fix(row: dict) -> Optional[float]:
    a, b = parse_iso(row.get("detectedAt")), parse_iso(row.get("remediatedAt"))
    return round((b - a).total_seconds(), 1) if a and b else None


# ------------------------------------------------------------------ 조각

def failed(section: dict) -> str:
    return (f"<p class='err'>불러오지 못함 — {esc(section.get('error', '알 수 없는 오류'))}</p>"
            "<p class='muted'>권한 반영 중이거나 리소스가 꺼져 있을 수 있다. 잠시 뒤 새로 고침.</p>")


def count_table(counter: Counter) -> str:
    if not counter:
        return "<p class='muted'>없음</p>"
    top = max(counter.values())
    rows = "".join(
        f"<tr><td>{esc(k)}</td><td class='num'>{v}</td>"
        f"<td><span class='bar' style='width:{max(2, int(200 * v / top))}px'></span></td></tr>"
        for k, v in counter.most_common())
    return f"<table>{rows}</table>"


def svg_bars(points: Iterable, title: str, unit: str = "") -> str:
    """points: [(라벨(datetime 또는 str), 값)]. 값이 None이면 0으로 그린다."""
    points = list(points)
    if not points:
        return f"<p class='muted'>{esc(title)}: 데이터 없음</p>"
    values = [p[1] or 0 for p in points]
    top = max(values) or 1
    width, height, pad = 640, 120, 18
    bar_w = max(1.0, (width - 2 * pad) / len(points))
    bars = []
    for i, (_, v) in enumerate(points):
        h = (height - 2 * pad) * (v or 0) / top
        x = pad + i * bar_w
        y = height - pad - h
        bars.append(f"<rect x='{x:.1f}' y='{y:.1f}' width='{max(0.6, bar_w - 1):.1f}' "
                    f"height='{h:.1f}' class='b'/>")

    def lab(p):
        return kst(p[0], "%H:%M") if isinstance(p[0], datetime) else str(p[0])

    first, last = lab(points[0]), lab(points[-1])
    return (f"<figure><figcaption>{esc(title)} <span class='muted'>(최대 {esc(f'{top:g}')}{esc(unit)})</span>"
            f"</figcaption><svg viewBox='0 0 {width} {height}' role='img' aria-label='{esc(title)}'>"
            f"{''.join(bars)}<line x1='{pad}' y1='{height - pad}' x2='{width - pad}' y2='{height - pad}' class='axis'/>"
            f"<text x='{pad}' y='{height - 3}' class='t'>{esc(first)}</text>"
            f"<text x='{width - pad}' y='{height - 3}' class='t' text-anchor='end'>{esc(last)}</text>"
            f"</svg></figure>")


# ------------------------------------------------------------------ 구역

def history_section(section: dict, limit: int = 40) -> str:
    if not section.get("ok"):
        return failed(section)
    rows = section["data"]
    real = [r for r in rows if not r.get("loadTest")]
    load_count = len(rows) - len(real)

    by_result = Counter(RESULT_LABEL.get(r.get("result"), r.get("result") or "?") for r in real)
    closed = [r for r in real if r.get("result") == "remediated"]
    by_item = Counter(ITEM_LABEL.get(r.get("item"), r.get("item") or "?") for r in closed)

    path_rows = ""
    for path in ("event", "timer"):
        times = sorted(s for s in (seconds_to_fix(r) for r in closed if r.get("path") == path)
                       if s is not None)
        if times:
            path_rows += (f"<tr><td>{esc(PATH_LABEL[path])}</td><td class='num'>{len(times)}</td>"
                          f"<td class='num'>{times[len(times) // 2]}</td><td class='num'>{times[-1]}</td></tr>")
    by_path = (f"<table><tr><th>감지 경로</th><th>닫은 건수</th><th>중앙값(초)</th><th>최댓값(초)</th></tr>"
               f"{path_rows}</table>" if path_rows else "<p class='muted'>아직 닫은 기록이 없다</p>")

    shown = [r for r in real if r.get("result") not in ("no_risk", "resource_deleted")]
    shown.sort(key=lambda r: parse_iso(r.get("recordedAt")) or datetime.min.replace(tzinfo=timezone.utc),
               reverse=True)
    lines = ""
    for r in shown[:limit]:
        secs = seconds_to_fix(r)
        cells = [
            kst(parse_iso(r.get("recordedAt"))),
            r.get("resourceName", ""),
            ITEM_LABEL.get(r.get("item"), r.get("item", "")),
            RESULT_LABEL.get(r.get("result"), r.get("result", "")),
            PATH_LABEL.get(r.get("path"), r.get("path", "")),
            r.get("ruleName", ""),
            "" if secs is None else secs,
            r.get("before", ""),
            r.get("after", ""),
        ]
        css = re.sub(r"[^a-z_]", "", str(r.get("result", "")))
        lines += f"<tr class='{css}'>" + "".join(f"<td>{esc(c)}</td>" for c in cells) + "</tr>"
    table = (("<table class='hist'><tr><th>시각(KST)</th><th>리소스</th><th>항목</th><th>결과</th>"
              "<th>경로</th><th>규칙</th><th>감지→복구(초)</th><th>조치 전</th><th>조치 후</th></tr>"
              f"{lines}</table>") if lines else "<p class='muted'>표시할 이력이 없다</p>")

    load_note = (f"<p class='muted'>부하 실험으로 처리한 합성·실험 메시지 {load_count}건은 표에서 뺐다.</p>"
                 if load_count else "")
    return (f"<div class='grid'><div><h3>결과별 건수</h3>{count_table(by_result)}</div>"
            f"<div><h3>항목별 닫은 건수</h3>{count_table(by_item)}</div>"
            f"<div><h3>감지→복구 시간</h3>{by_path}</div></div>"
            f"<h3>최근 이력</h3>{load_note}{table}")


def elasticity_section(queue: dict, func_stats: dict, window_min: int) -> str:
    parts = [f"<p class='muted'>최근 {window_min}분, 1분 단위. 설정 변경 이벤트가 몰리면 큐가 쌓이고 "
             "처리 인스턴스가 늘었다가, 비면 다시 줄어든다.</p>"]
    if queue.get("ok"):
        parts.append(svg_bars(queue["data"].get("incoming", []), "큐로 들어온 메시지 수", "건/분"))
        parts.append(svg_bars(queue["data"].get("active", []), "큐에 쌓인 메시지 수(최대)", "건"))
    else:
        parts.append("<h3>큐</h3>" + failed(queue))
    if func_stats.get("ok"):
        parts.append(svg_bars(func_stats["data"].get("instances", []), "처리 인스턴스 수", "개"))
        parts.append(svg_bars(func_stats["data"].get("executions", []), "함수 실행 수", "회/분"))
    else:
        parts.append("<h3>함수</h3>" + failed(func_stats))
    return "".join(parts)


def vm_section(section: dict) -> str:
    if not section.get("ok"):
        return failed(section)
    d = section["data"]
    state = d.get("power", "알 수 없음")
    cpu = d.get("cpu", [])
    body = f"<p>보호 대상 VM <b>{esc(d.get('name', ''))}</b> 전원 상태: <b>{esc(state)}</b></p>"
    if cpu:
        body += svg_bars(cpu, "VM CPU 사용률(평균)", "%")
    else:
        body += "<p class='muted'>VM이 중지돼 있으면 CPU 수치가 없다 (평소에는 중지가 정상).</p>"
    return body


STYLE = """
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:20px auto;max-width:1000px;padding:0 14px;color:#1c2833;background:#fff}
h1{font-size:21px;margin:0 0 4px} h2{font-size:16px;margin:26px 0 8px;border-bottom:1px solid #d5d8dc;padding-bottom:4px}
h3{font-size:14px;margin:14px 0 6px}
table{border-collapse:collapse;font-size:12.5px} td,th{border:1px solid #d5d8dc;padding:3px 7px;text-align:left;vertical-align:top}
th{background:#f2f4f4} .num{text-align:right} .bar{background:#5d6d7e;height:10px;display:inline-block}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.hist{width:100%} .hist td:nth-child(1),.hist td:nth-child(4),.hist td:nth-child(5){white-space:nowrap} .remediated td:nth-child(4){color:#1e8449;font-weight:600}
.failed td:nth-child(4){color:#c0392b;font-weight:700} .detected td:nth-child(4){color:#b9770e}
.muted{color:#7b8a8b;font-size:12.5px} .err{color:#c0392b}
figure{margin:10px 0} figcaption{font-size:13px;margin-bottom:2px}
svg{width:100%;height:auto;background:#fbfcfc;border:1px solid #eaeded}
svg .b{fill:#2e86c1} svg .axis{stroke:#aab7b8} svg .t{font-size:10px;fill:#7b8a8b}
.flow{font-size:12.5px;background:#f8f9f9;border:1px solid #eaeded;padding:8px 10px}
"""


def page(sections: dict, generated_at: datetime, window_min: int, history_days: int) -> str:
    return (
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='refresh' content='60'>"
        "<title>수문장 관제 화면</title>"
        f"<style>{STYLE}</style></head><body>"
        "<h1>수문장 — Azure 보안 설정 자동 탐지·복구 관제 화면</h1>"
        f"<p class='muted'>갱신 {esc(kst(generated_at, '%Y-%m-%d %H:%M:%S'))} (한국 시간) · 60초마다 자동 새로 고침 · "
        "읽기 전용 화면</p>"
        "<p class='flow'>설정 변경 → Event Grid(리소스 그룹 이벤트) → Service Bus 큐 → Azure Functions "
        "(재조회·판정·자동 복구) → Table 이력 · Discord 알림 &nbsp;|&nbsp; 5분 주기 타이머 전체 점검(안전망)</p>"
        f"<h2>1. 탐지·복구 이력 (최근 {history_days}일)</h2>{history_section(sections['history'])}"
        f"<h2>2. 탄력성 — 큐와 처리 인스턴스</h2>"
        f"{elasticity_section(sections['queue'], sections['functions'], window_min)}"
        f"<h2>3. 보호 대상 상태</h2>{vm_section(sections['vm'])}"
        "<p class='muted' style='margin-top:28px'>이 화면은 별도 리소스 그룹의 읽기 전용 앱이 만든다. "
        "보안 시스템(복구 함수)에는 들어오는 진입점이 없다. 리소스 이름만 표시한다.</p>"
        "</body></html>")
