"""측정 집계(절차서 7-6): 측정 CSV에 history의 감지 경로·플래핑 카운터를 붙이고 표를 낸다.

실행:  python scripts/summarize_measure.py results/measure_20261124.csv [다른 CSV ...]
신원:  az login 한 내 계정
"""
import csv
import statistics
import sys
from datetime import timedelta

from _common import RESULTS, load_env, require

load_env()
require("GUARD_TABLE_ENDPOINT")

from core import store  # noqa: E402


def history_between(start, end) -> list:
    days = {start.strftime("%Y%m%d"), end.strftime("%Y%m%d")}
    rows = []
    for day in days:
        rows += list(store.table(store.HISTORY).query_entities(
            "PartitionKey eq @pk", parameters={"pk": day}))
    return rows


def main() -> None:
    files = sys.argv[1:]
    if not files:
        sys.exit(__doc__)
    trials = []
    for name in files:
        if name.endswith("summary_joined.csv"):
            continue                      # 이 스크립트가 만든 파일은 다시 읽지 않는다
        with open(name, newline="", encoding="utf-8") as f:
            trials += list(csv.DictReader(f))
    if not trials:
        sys.exit("읽을 시행이 없다. 측정 CSV 경로를 확인한다.")

    for t in trials:
        t["detect_path"], t["flap_count"] = "", ""
        t0, t_close = store.parse_iso(t["t0"]), store.parse_iso(t["t_close"])
        if not (t0 and t_close):
            continue
        for h in history_between(t0, t_close):
            done = store.parse_iso(h.get("remediatedAt"))
            if (h.get("item") == t["item"] and h.get("result") == "remediated" and done
                    and t0 - timedelta(seconds=2) <= done <= t_close + timedelta(seconds=10)):
                t["detect_path"] = h.get("path", "")
                t["flap_count"] = h.get("flapCount", "")
                break

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "summary_joined.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(trials[0].keys()))
        writer.writeheader()
        writer.writerows(trials)

    print("| 항목 | 측정 경로 | 성공/시행 | 중앙값(초) | 최댓값(초) | 감지 경로(이력) | 측정 방식 |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for key in sorted({(t["item"], t["path"]) for t in trials}):
        mine = [t for t in trials if (t["item"], t["path"]) == key]
        ok = [float(t["exposure_s"]) for t in mine if t["success"] == "True"]
        paths = ",".join(sorted({t["detect_path"] for t in mine if t["detect_path"]})) or "-"
        methods = ",".join(sorted({t["method"] for t in mine}))
        median = f"{statistics.median(ok):.1f}" if ok else "-"
        longest = f"{max(ok):.1f}" if ok else "-"
        print(f"| {key[0]} | {key[1]} | {len(ok)}/{len(mine)} | {median} | {longest} | {paths} | {methods} |")

    opened = [t for t in trials if t["item"] == "NSG_MGMT_OPEN" and t["method"] == "socket"
              and t["open_delay_s"] and t["exposure_s"]]
    if opened:
        total = sum(float(t["exposure_s"]) - float(t["open_delay_s"]) for t in opened)
        print(f"\n22번 포트가 실제로 열려 있던 누적 시간: {total:.1f}초 ({len(opened)}회)")
    print(f"\n결과 표현: \"{len(trials)}회 표본에서 실패 "
          f"{sum(1 for t in trials if t['success'] != 'True')}건\" (신뢰도 100%라고 쓰지 않는다)")
    print(f"저장: {out}")


if __name__ == "__main__":
    main()
