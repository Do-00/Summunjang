"""부하 실험 수치 수집(개발서 13-5). 실험 직후에 돌려 CSV로 남긴다.

큐 수치는 Azure Monitor에서, 함수 수치는 Application Insights 로그에서 분 단위로 뽑는다.
로그는 2~5분 늦게 들어오므로 실험이 끝나고 5분 뒤에 실행한다.

예)  python scripts/collect_metrics.py --segments results/load_segments_main.csv
     python scripts/collect_metrics.py --start 2026-11-30T05:00:00Z --end 2026-11-30T05:40:00Z --tag test

신원: az login 한 내 계정. az 명령을 안에서 부른다(az monitor metrics list, az rest).
"""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone

from _common import RESULTS, load_env, optional, require

load_env()

SUB = require("SUBSCRIPTION_ID")
GUARD_RG = optional("GUARD_RG", "rg-guard")
NAMESPACE = require("SERVICEBUS_NAMESPACE").split(".")[0]
QUEUE = require("QUEUE_NAME")
FUNC_APP = require("FUNC_APP")
APPINSIGHTS = optional("APPINSIGHTS_NAME") or FUNC_APP

SB_ID = (f"/subscriptions/{SUB}/resourceGroups/{GUARD_RG}"
         f"/providers/Microsoft.ServiceBus/namespaces/{NAMESPACE}")
AI_ID = (f"/subscriptions/{SUB}/resourceGroups/{GUARD_RG}"
         f"/providers/microsoft.insights/components/{APPINSIGHTS}")

KQL = """
let s = datetime({start}); let e = datetime({end});
let ev = traces
| where timestamp between (s .. e) and message startswith "EVENT "
| extend wait_ms = tolong(extract(@"wait_ms=(-?\\d+)", 1, message)),
         work_ms = tolong(extract(@"work_ms=(\\d+)", 1, message))
| summarize handled = count(), instances = dcount(cloud_RoleInstance),
            avg_work_ms = round(avg(work_ms)), max_work_ms = max(work_ms),
            avg_wait_ms = round(avg(wait_ms)), max_wait_ms = max(wait_ms)
  by minute = bin(timestamp, 1m);
let rq = requests
| where timestamp between (s .. e) and name has "on_config_event"
| summarize executions = count(), failures = countif(success == false),
            exec_seconds = round(sum(duration) / 1000.0, 1)
  by minute = bin(timestamp, 1m);
ev | join kind=fullouter rq on minute
| project minute = coalesce(minute, minute1), handled, instances, avg_work_ms, max_work_ms,
          avg_wait_ms, max_wait_ms, executions, failures, exec_seconds
| order by minute asc
"""


def az(*args) -> dict:
    result = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"az 명령 실패: az {' '.join(args[:4])} …\n{result.stderr.strip()[:600]}")
    return json.loads(result.stdout or "{}")


def minute_key(text: str) -> str:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(
        timezone.utc).strftime("%Y-%m-%dT%H:%M")


def queue_metrics(start: str, end: str) -> dict:
    column = {"IncomingMessages": ("incoming", "total"),
              "OutgoingMessages": ("outgoing", "total"),
              "ActiveMessages": ("active_max", "maximum")}
    rows: dict = {}
    # 메트릭마다 지원하는 집계가 다르다(건수는 Total, 쌓인 수는 Maximum). 호출을 나눈다.
    for metrics, aggregation in ((["IncomingMessages", "OutgoingMessages"], "Total"),
                                 (["ActiveMessages"], "Maximum")):
        data = az("monitor", "metrics", "list", "--resource", SB_ID,
                  "--metrics", *metrics,
                  "--interval", "PT1M", "--start-time", start, "--end-time", end,
                  "--aggregation", aggregation,
                  "--filter", f"EntityName eq '{QUEUE}'")
        for metric in data.get("value", []):
            name, field = column[metric["name"]["value"]]
            for series in metric.get("timeseries", []):
                for point in series.get("data", []):
                    rows.setdefault(minute_key(point["timeStamp"]), {})[name] = point.get(field) or 0
    return rows


def real_change_results(start_dt, end_dt) -> dict:
    """진짜 변경(빈 NSG의 load-open-ssh 규칙)의 처리 결과를 history에서 센다."""
    from collections import Counter

    from core import store
    counts: Counter = Counter()
    for day in {start_dt.strftime("%Y%m%d"), end_dt.strftime("%Y%m%d")}:
        for row in store.table(store.HISTORY).query_entities(
                "PartitionKey eq @pk and recordedAt ge @lo and recordedAt le @hi",
                parameters={"pk": day, "lo": store.iso(start_dt), "hi": store.iso(end_dt)}):
            if row.get("ruleName") == "load-open-ssh" and row.get("item") == "NSG_MGMT_OPEN":
                counts[row.get("result")] += 1
    return dict(counts)


def function_metrics(start: str, end: str) -> dict:
    app_id = az("resource", "show", "--ids", AI_ID).get("properties", {}).get("AppId")
    if not app_id:
        sys.exit("Application Insights의 AppId를 못 찾았다. .env의 FUNC_APP(또는 APPINSIGHTS_NAME) 확인.")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"query": KQL.format(start=start, end=end)}, f)
        body = f.name
    data = az("rest", "--method", "post",
              "--url", f"https://api.applicationinsights.io/v1/apps/{app_id}/query",
              "--resource", "https://api.applicationinsights.io",
              "--headers", "Content-Type=application/json", "--body", f"@{body}")
    rows: dict = {}
    for table in data.get("tables", []):
        names = [c["name"] for c in table["columns"]]
        for values in table["rows"]:
            record = dict(zip(names, values))
            rows[minute_key(str(record.pop("minute")))] = record
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--segments", help="load_test.py가 남긴 구간 시각표 CSV")
    parser.add_argument("--start", help="UTC ISO (예: 2026-11-30T05:00:00Z)")
    parser.add_argument("--end")
    parser.add_argument("--tag", default="")
    args = parser.parse_args()

    tag = args.tag
    if args.segments:
        with open(args.segments, newline="", encoding="utf-8") as f:
            segments = list(csv.DictReader(f))
        start, end = segments[0]["start_utc"], segments[-1]["end_utc"]
        tag = tag or args.segments.split("load_segments_")[-1].replace(".csv", "")
    elif args.start and args.end:
        start, end = args.start, args.end
    else:
        parser.error("--segments 또는 --start/--end가 필요하다.")
    to_utc = lambda t: datetime.fromisoformat(t.replace("Z", "+00:00")).astimezone(timezone.utc)  # noqa: E731
    start_dt, end_dt = to_utc(start), to_utc(end) + timedelta(minutes=2)
    start_s, end_s = (d.strftime("%Y-%m-%dT%H:%M:%SZ") for d in (start_dt, end_dt))

    queue = queue_metrics(start_s, end_s)
    func = function_metrics(start_s, end_s)

    fields = ["minute_utc", "incoming", "outgoing", "active_max", "handled", "instances",
              "avg_work_ms", "max_work_ms", "avg_wait_ms", "max_wait_ms",
              "executions", "failures", "exec_seconds"]
    rows = []
    cursor = start_dt.replace(second=0, microsecond=0)
    while cursor <= end_dt:
        key = cursor.strftime("%Y-%m-%dT%H:%M")
        row = {"minute_utc": key}
        row.update(queue.get(key, {}))
        row.update(func.get(key, {}))
        rows.append({k: (row.get(k) if row.get(k) is not None else 0) for k in fields})
        cursor += timedelta(minutes=1)

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"metrics_{tag or 'run'}.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    total = lambda k: sum(float(r[k] or 0) for r in rows)  # noqa: E731
    peak = lambda k: max(float(r[k] or 0) for r in rows)  # noqa: E731
    print(f"저장: {out} ({len(rows)}분)")
    print(f"들어온 메시지 {total('incoming'):.0f}건, 처리 {total('handled'):.0f}건, "
          f"실패 {total('failures'):.0f}건")
    print(f"쌓인 메시지 최고 {peak('active_max'):.0f}건, 인스턴스 최고 {peak('instances'):.0f}개, "
          f"최대 대기 {peak('max_wait_ms') / 1000:.1f}초")
    print(f"실행 횟수 {total('executions'):.0f}회, 실행 시간 합 {total('exec_seconds'):.0f}초 "
          "(비용 계산에 쓴다)")
    try:
        results = real_change_results(start_dt, end_dt)
        print(f"진짜 변경의 처리 결과(history): {results or '없음'} "
              "→ 복구 성공률 = remediated ÷ 진짜 변경 건수(구간 시각표의 real_total 합)")
    except Exception as err:
        print(f"history 조회는 건너뜀({type(err).__name__}). .env의 GUARD_TABLE_ENDPOINT 확인")
    if total("handled") == 0:
        print("처리 건수가 0이다. 로그가 아직 안 들어왔을 수 있다. 5분 뒤 다시 실행한다.")


if __name__ == "__main__":
    main()
