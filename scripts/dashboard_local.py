"""이력 대시보드(확장 1의 대체안): history를 읽어 HTML 한 장을 만든다.

실행:  python scripts/dashboard_local.py --days 7
결과:  results/dashboard.html (브라우저로 연다. 외부 스크립트·키 없음)
화면에는 리소스 '이름'만 나온다. 구독 ID·IP·호출자 ID는 넣지 않는다.
"""
import argparse
import html
from collections import Counter
from datetime import timedelta

from _common import RESULTS, load_env, require

load_env()
require("GUARD_TABLE_ENDPOINT")

from core import notify, store  # noqa: E402
from core.evaluate import ITEM_LABEL  # noqa: E402

RESULT_LABEL = {
    "detected": "발견", "remediated": "닫음", "already_safe": "이미 닫힘", "failed": "복구 실패",
    "exception_allowed": "예외 허용", "throttled": "감속", "baseline_alert": "경보",
    "no_risk": "위험 없음", "resource_deleted": "삭제 이벤트",
}
PAGE = """<!doctype html><html lang="ko"><meta charset="utf-8">
<title>보안 설정 이력</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;color:#1c2833}}
h1{{font-size:20px}} h2{{font-size:15px;margin-top:28px}}
table{{border-collapse:collapse;font-size:13px}} td,th{{border:1px solid #d5d8dc;padding:4px 8px;text-align:left}}
th{{background:#f2f4f4}} .bar{{background:#5d6d7e;height:12px;display:inline-block;vertical-align:middle}}
.remediated{{color:#1e8449}} .failed{{color:#c0392b;font-weight:bold}} .detected{{color:#b9770e}}
small{{color:#7b8a8b}}
</style>
<h1>보안 설정 자동 탐지·복구 이력</h1>
<small>최근 {days}일 · 생성 {made} (한국 시간) · 읽기 전용</small>
<h2>결과별 건수</h2>{by_result}
<h2>항목별 닫은 건수</h2>{by_item}
<h2>감지 경로별 감지→복구 시간</h2>{by_path}
<h2>최근 이력 ({shown}건, 위험 없음·삭제 이벤트 제외)</h2>
<table><tr><th>시각</th><th>리소스</th><th>항목</th><th>결과</th><th>경로</th><th>규칙</th><th>사유</th><th>감지→복구(초)</th><th>조치 전</th><th>조치 후</th></tr>
{rows}</table></html>"""


def bars(counter: Counter) -> str:
    if not counter:
        return "<p>없음</p>"
    top = max(counter.values())
    lines = "".join(
        f"<tr><td>{html.escape(str(k))}</td><td>{v}</td>"
        f"<td><span class='bar' style='width:{int(240 * v / top)}px'></span></td></tr>"
        for k, v in counter.most_common())
    return f"<table>{lines}</table>"


def seconds(row: dict):
    a, b = store.parse_iso(row.get("detectedAt")), store.parse_iso(row.get("remediatedAt"))
    return round((b - a).total_seconds(), 1) if a and b else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--limit", type=int, default=200)
    args = parser.parse_args()

    now = store.utc_now()
    rows = []
    for back in range(args.days):
        day = (now - timedelta(days=back)).strftime("%Y%m%d")
        rows += [dict(e) for e in store.table(store.HISTORY).query_entities(
            "PartitionKey eq @pk", parameters={"pk": day})]
    rows = [r for r in rows if not r.get("loadTest")]

    by_result = Counter(RESULT_LABEL.get(r.get("result"), r.get("result")) for r in rows)
    closed = [r for r in rows if r.get("result") == "remediated"]
    by_item = Counter(ITEM_LABEL.get(r.get("item"), r.get("item")) for r in closed)
    path_lines = ""
    for path in ("event", "timer"):
        times = sorted(s for s in (seconds(r) for r in closed if r.get("path") == path)
                       if s is not None)
        if times:
            path_lines += (f"<tr><td>{path}</td><td>{len(times)}</td>"
                           f"<td>{times[len(times) // 2]}</td><td>{times[-1]}</td></tr>")
    by_path = (f"<table><tr><th>경로</th><th>건수</th><th>중앙값(초)</th><th>최댓값(초)</th></tr>"
               f"{path_lines}</table>" if path_lines else "<p>없음</p>")

    shown = [r for r in rows if r.get("result") not in ("no_risk", "resource_deleted")][:args.limit]
    lines = ""
    for r in shown:
        when = store.parse_iso(r.get("recordedAt"))
        cells = [
            when.astimezone(notify.KST).strftime("%m/%d %H:%M:%S") if when else "",
            r.get("resourceName", ""), ITEM_LABEL.get(r.get("item"), r.get("item", "")),
            RESULT_LABEL.get(r.get("result"), r.get("result", "")), r.get("path", ""),
            r.get("ruleName", ""), r.get("reason", ""),
            "" if seconds(r) is None else seconds(r),
            r.get("before", ""), r.get("after", ""),
        ]
        css = html.escape(str(r.get("result", "")))
        lines += f"<tr class='{css}'>" + "".join(
            f"<td>{html.escape(str(c))}</td>" for c in cells) + "</tr>\n"

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "dashboard.html"
    out.write_text(PAGE.format(
        days=args.days, made=now.astimezone(notify.KST).strftime("%Y-%m-%d %H:%M"),
        by_result=bars(by_result), by_item=bars(by_item), by_path=by_path,
        shown=len(shown), rows=lines), encoding="utf-8")
    print(f"이력 {len(rows)}행을 읽었다. 저장: {out}")


if __name__ == "__main__":
    main()
