"""부하 실험 그래프 2장(절차서 8-8).

예)  python scripts/make_charts.py --metrics results/metrics_main.csv \\
         --segments results/load_segments_main.csv --limit results/metrics_limit1.csv

그래프 ①: 시간에 따른 분당 유입량 · 쌓인 메시지 수 · 인스턴스 수 (구간 경계 표시)
그래프 ②: 부하 구간별 건당 처리 시간과 대기 시간 (+ 인스턴스 한도 1과의 비교)
글자 깨짐을 피하려고 그래프 안의 글자는 영어로 쓴다. 보고서 캡션은 한글로 단다.
"""
import argparse
import csv
from datetime import datetime, timezone

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from _common import RESULTS  # noqa: E402


def read(path: str) -> list:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def minute(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(
        timezone.utc).replace(second=0, microsecond=0)


def num(row: dict, key: str) -> float:
    try:
        return float(row.get(key) or 0)
    except ValueError:
        return 0.0


def chart_timeline(metrics: list, segments: list, out) -> None:
    start = minute(metrics[0]["minute_utc"] + ":00+00:00")
    x = [(minute(r["minute_utc"] + ":00+00:00") - start).total_seconds() / 60 for r in metrics]

    fig, ax = plt.subplots(figsize=(9, 4.2))
    ax.bar(x, [num(r, "incoming") for r in metrics], width=0.8, color="#b9c7dd",
           label="Incoming messages / min")
    ax.plot(x, [num(r, "active_max") for r in metrics], color="#c0392b", linewidth=2,
            label="Queue backlog (active messages)")
    ax.set_xlabel("Elapsed time (min)")
    ax.set_ylabel("Messages")
    ax2 = ax.twinx()
    ax2.step(x, [num(r, "instances") for r in metrics], where="mid", color="#1e8449",
             linewidth=2, label="Function instances")
    ax2.set_ylabel("Instances")
    ax2.set_ylim(bottom=0)

    for seg in segments:
        offset = (minute(seg["start_utc"]) - start).total_seconds() / 60
        ax.axvline(offset, color="gray", linestyle=":", linewidth=1)
        ax.text(offset + 0.2, 1.01, seg["segment"], fontsize=8, color="gray", va="bottom",
                transform=ax.get_xaxis_transform())

    lines, labels = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines + lines2, labels + labels2, loc="upper left", fontsize=8)
    ax.set_title("Load vs. queue backlog vs. instances", pad=18)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def segment_stats(metrics: list, segments: list) -> list:
    """구간별 (이름, 평균 처리 ms, 평균 대기 ms, 최대 대기 ms). 처리 건수로 가중 평균한다."""
    stats = []
    for seg in segments:
        lo, hi = minute(seg["start_utc"]), minute(seg["end_utc"])
        rows = [r for r in metrics
                if lo <= minute(r["minute_utc"] + ":00+00:00") <= hi and num(r, "handled") > 0]
        handled = sum(num(r, "handled") for r in rows)
        if not handled:
            continue
        work = sum(num(r, "avg_work_ms") * num(r, "handled") for r in rows) / handled
        wait = sum(num(r, "avg_wait_ms") * num(r, "handled") for r in rows) / handled
        stats.append((seg["segment"], work, wait, max(num(r, "max_wait_ms") for r in rows)))
    return stats


def elasticity_summary(metrics: list, segments: list) -> list:
    """탄력성 표에 쓸 관측값 몇 줄을 만든다."""
    lines = []
    times = [minute(r["minute_utc"] + ":00+00:00") for r in metrics]
    instances = [num(r, "instances") for r in metrics]
    backlog = [num(r, "active_max") for r in metrics]
    lines.append(f"인스턴스 수: 최저 {min(instances):.0f} → 최고 {max(instances):.0f}")
    lines.append(f"쌓인 메시지 최고값: {max(backlog):.0f}건")
    idle = sum(1 for v in instances if v == 0)
    lines.append(f"인스턴스가 0이던 시간: {idle}분 / {len(instances)}분 ({100 * idle / len(instances):.0f}%)")

    loaded = [s for s in segments if float(s.get("real_per_min") or 0) or float(s.get("synthetic_per_min") or 0)]
    if loaded:
        end = minute(loaded[-1]["end_utc"])         # 마지막 주입이 끝난 시각
        after = [(t, b, i) for t, b, i in zip(times, backlog, instances) if t >= end]
        drained = next((t for t, b, _ in after if b == 0), None)
        scaled_in = next((t for t, _, i in after if i == 0), None)
        fmt = lambda t: "관측 구간 안에 도달 못 함" if t is None else f"{(t - end).total_seconds() / 60:.0f}분"  # noqa: E731
        lines.append(f"주입 종료 → 쌓인 메시지 0: {fmt(drained)}")
        lines.append(f"주입 종료 → 인스턴스 0: {fmt(scaled_in)}")
    first = next((r for r in metrics if num(r, "handled") > 0), None)
    if first:
        lines.append(f"첫 처리 분의 최대 대기(콜드 스타트 포함): {num(first, 'max_wait_ms') / 1000:.1f}초")
    return lines


def chart_latency(stats: list, limit_stats: list, out) -> None:
    labels = [s[0] for s in stats] + [f"{s[0]}\n(limit=1)" for s in limit_stats]
    work = [s[1] / 1000 for s in stats + limit_stats]
    wait = [s[2] / 1000 for s in stats + limit_stats]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(9, 4.2))
    ax.bar([i - 0.2 for i in x], work, width=0.4, color="#5d6d7e", label="Processing time per event (avg)")
    ax.bar([i + 0.2 for i in x], wait, width=0.4, color="#e67e22", label="Queue wait time (avg)")
    for i, value in enumerate(wait):
        ax.text(i + 0.2, value, f"{value:.1f}s", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel("Seconds")
    ax.set_title("Per-event processing and wait time by load level")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--metrics", required=True)
    parser.add_argument("--segments", required=True)
    parser.add_argument("--limit", help="인스턴스 한도 1로 돌린 실험의 metrics CSV")
    parser.add_argument("--limit-segments", help="그 실험의 구간 시각표(기본: load_segments_limit1.csv)")
    args = parser.parse_args()

    metrics, segments = read(args.metrics), read(args.segments)
    RESULTS.mkdir(exist_ok=True)
    chart_timeline(metrics, segments, RESULTS / "chart1_timeline.png")

    stats = segment_stats(metrics, segments)
    limit_stats = []
    if args.limit:
        limit_segments = read(args.limit_segments or str(RESULTS / "load_segments_limit1.csv"))
        limit_stats = [s for s in segment_stats(read(args.limit), limit_segments) if s[0] == "high"]
    chart_latency(stats, limit_stats, RESULTS / "chart2_latency.png")

    print("| 구간 | 건당 처리(초) | 평균 대기(초) | 최대 대기(초) |")
    print("| --- | --- | --- | --- |")
    for name, work, wait, longest in stats + [(f"{s[0]} (한도 1)",) + s[1:] for s in limit_stats]:
        print(f"| {name} | {work / 1000:.1f} | {wait / 1000:.1f} | {longest / 1000:.1f} |")
    print("\n탄력성 관측값")
    for line in elasticity_summary(metrics, segments):
        print(" -", line)
    print(f"\n그래프: {RESULTS / 'chart1_timeline.png'}, {RESULTS / 'chart2_latency.png'}")


if __name__ == "__main__":
    main()
