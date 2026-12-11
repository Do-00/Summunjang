"""탄력성 부하 실험(개발서 13절). 시나리오: "여러 팀이 동시에 설정을 바꾼 상황".

진짜 변경 = VM에 붙이지 않은 빈 NSG(team-a-nsg …)에 위험 규칙을 실제로 추가 → 탐지·복구됨
합성 메시지 = 같은 모양의 메시지를 큐에 직접 넣음 → 안전한 NSG를 가리키므로 no_risk

예)  python scripts/load_test.py setup --count 10         빈 NSG 만들기 (8-2)
     python scripts/load_test.py burst --count 50          합성 메시지 한꺼번에 (8-4)
     python scripts/load_test.py real --n 3                진짜 변경 3건 (8-3 확인)
     python scripts/load_test.py profile --low 3 --mid-real 5 --mid-syn 40 --high 300   본 실험 (8-5)
     python scripts/load_test.py high --rate 300 --minutes 5 --tag limit1               한도 비교 (8-6)
     python scripts/load_test.py cleanup                   남은 위험 규칙 삭제
     python scripts/load_test.py teardown                  빈 NSG 삭제

신원: az login 한 내 계정(큐 보내기 역할 + rg-target 소유자).
실험 전: 알림 끄기(WEBHOOK_URL 비움), MODE=remediate, FLAP_ENABLED=false 확인.
"""
import argparse
import csv
import json
import string
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from datetime import datetime, timezone

from _common import RESULTS, load_env, my_credential, optional, require

load_env()

from azure.core.exceptions import ResourceNotFoundError  # noqa: E402
from azure.mgmt.network import NetworkManagementClient  # noqa: E402
from azure.mgmt.network.models import NetworkSecurityGroup, SecurityRule  # noqa: E402
from azure.servicebus import ServiceBusClient, ServiceBusMessage  # noqa: E402

SUB = require("SUBSCRIPTION_ID")
RG = require("TARGET_RG")
NAMESPACE = require("SERVICEBUS_NAMESPACE")
QUEUE = require("QUEUE_NAME")
LOCATION = optional("LOCATION", "koreacentral")
RULE = "load-open-ssh"
OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier"

cred = my_credential()
network = NetworkManagementClient(cred, SUB)


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clock() -> str:
    return datetime.now().strftime("%H:%M:%S")


def team_nsgs() -> list:
    """부하 실험용 빈 NSG 이름(만들어진 것만). VM의 NSG는 절대 포함하지 않는다."""
    names = sorted(n.name for n in network.network_security_groups.list(RG)
                   if n.name.startswith("team-") and n.name.endswith("-nsg"))
    return names


@lru_cache(maxsize=1)
def split_groups():
    """앞 절반은 진짜 변경용, 뒤 절반은 합성 메시지가 가리키는 안전한 NSG."""
    names = team_nsgs()
    if len(names) < 2:
        raise SystemExit("빈 NSG가 2개 이상 필요하다. 먼저 setup을 실행한다.")
    half = len(names) // 2
    return names[:half], names[half:]


# ---------------------------------------------------------------- 준비·정리

def cmd_setup(args) -> None:
    for letter in string.ascii_lowercase[:args.count]:
        name = f"team-{letter}-nsg"
        network.network_security_groups.begin_create_or_update(
            RG, name, NetworkSecurityGroup(location=LOCATION)).result()
        print(f"만듦: {name}")
    for nsg in network.network_security_groups.list(RG):
        if nsg.name.startswith("team-"):
            attached = bool(nsg.network_interfaces) or bool(nsg.subnets)
            print(f"  {nsg.name}: 연결 대상 {'있음 !!' if attached else '없음'}, "
                  f"사용자 규칙 {len(nsg.security_rules or [])}개")


def delete_rule(nsg: str) -> bool:
    try:
        network.security_rules.get(RG, nsg, RULE)
    except ResourceNotFoundError:
        return False
    network.security_rules.begin_delete(RG, nsg, RULE).result()
    return True


def cmd_cleanup(_args) -> None:
    removed = [n for n in team_nsgs() if delete_rule(n)]
    print(f"남은 위험 규칙 {len(removed)}개 삭제: {removed}")


def cmd_teardown(_args) -> None:
    for name in team_nsgs():
        network.network_security_groups.begin_delete(RG, name).result()
        print(f"삭제: {name}")


# -------------------------------------------------------------------- 부하

def add_risky_rule(nsg: str) -> bool:
    try:
        network.security_rules.begin_create_or_update(RG, nsg, RULE, SecurityRule(
            protocol="Tcp", access="Allow", direction="Inbound", priority=300,
            source_address_prefix="*", source_port_range="*",
            destination_address_prefix="*", destination_port_range="22")).result()
        return True
    except Exception as err:
        print(f"  진짜 변경 실패 {nsg}: {type(err).__name__}")
        return False


def real_burst(n: int) -> int:
    """빈 NSG n개에 동시에 22번 Any 허용 규칙을 추가한다(요청 한도 429는 SDK가 재시도)."""
    real, _safe = split_groups()
    picks = real[:n]            # NSG 하나에 한 건씩. 진짜 변경용 NSG 수를 넘기지 않는다
    if n > len(real):
        print(f"  (진짜 변경용 NSG가 {len(real)}개라 {len(real)}건만 일으킨다)")
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(picks)))) as pool:
        return sum(pool.map(add_risky_rule, picks))


def make_event(nsg: str) -> str:
    subject = (f"/subscriptions/{SUB}/resourceGroups/{RG}"
               f"/providers/Microsoft.Network/networkSecurityGroups/{nsg}")
    return json.dumps({
        "id": str(uuid.uuid4()), "subject": subject,
        "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "dataVersion": "2", "metadataVersion": "1",
        "data": {"loadTest": True, "status": "Succeeded",
                 "operationName": "Microsoft.Network/networkSecurityGroups/write",
                 "claims": {"idtyp": "app",
                            OID_CLAIM: "00000000-0000-0000-0000-000000000000"}},
    })


def send_synthetic(sender, count: int) -> int:
    _real, safe = split_groups()
    batch = sender.create_message_batch()
    for i in range(count):
        message = ServiceBusMessage(make_event(safe[i % len(safe)]),
                                    content_type="application/json")
        try:
            batch.add_message(message)
        except ValueError:
            sender.send_messages(batch)
            batch = sender.create_message_batch()
            batch.add_message(message)
    if len(batch) > 0:
        sender.send_messages(batch)
    return count


def run_minute(sender, real_n: int, synthetic_n: int) -> tuple:
    """1분 동안: 진짜 변경은 분 시작에, 합성 메시지는 10초마다 6번에 나눠 보낸다."""
    start = time.monotonic()
    done_real = real_burst(real_n) if real_n else 0
    sent = 0
    for step in range(6):
        share = synthetic_n // 6 + (1 if step < synthetic_n % 6 else 0)
        if share:
            sent += send_synthetic(sender, share)
        wait = start + (step + 1) * 10 - time.monotonic()
        if wait > 0:
            time.sleep(wait)
    print(f"  {clock()} 진짜 {done_real}건, 합성 {sent}건")
    return done_real, sent


def run_segments(segments: list, tag: str) -> None:
    """segments: (이름, 분, 분당 진짜 변경, 분당 합성). 구간 시각을 CSV로 남긴다."""
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"load_segments_{tag}.csv"
    rows = []
    client = ServiceBusClient(NAMESPACE, cred)
    try:
        with client, client.get_queue_sender(QUEUE) as sender:
            for name, minutes, real_n, synthetic_n in segments:
                started = utc()
                print(f"[{clock()}] 구간 {name}: {minutes}분, 분당 진짜 {real_n} + 합성 {synthetic_n}")
                real_total = synthetic_total = 0
                for _ in range(minutes):
                    if real_n or synthetic_n:
                        done, sent = run_minute(sender, real_n, synthetic_n)
                        real_total += done
                        synthetic_total += sent
                    else:
                        time.sleep(60)
                rows.append({"segment": name, "start_utc": started, "end_utc": utc(),
                             "real_per_min": real_n, "synthetic_per_min": synthetic_n,
                             "real_total": real_total, "synthetic_total": synthetic_total})
    finally:
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["segment", "start_utc", "end_utc",
                                                   "real_per_min", "synthetic_per_min",
                                                   "real_total", "synthetic_total"])
            writer.writeheader()
            writer.writerows(rows)
        print(f"구간 시각표 저장: {out}")
        print(f"합계: 진짜 변경 {sum(r['real_total'] for r in rows)}건, "
              f"합성 메시지 {sum(r['synthetic_total'] for r in rows)}건")
        # 마지막에 반드시: 빈 NSG에 남은 위험 규칙 삭제(복구가 못 닫은 것이 있으면 여기서 닫는다)
        time.sleep(20)
        cmd_cleanup(None)


def cmd_profile(args) -> None:
    m = args.segment_min
    run_segments([
        ("idle", m, 0, 0),
        ("low", m, args.low, 0),
        ("mid", m, args.mid_real, args.mid_syn),
        ("high", m, 0, args.high),
        ("low2", m, args.low, 0),
        ("idle2", args.final_idle_min, 0, 0),
    ], args.tag)


def cmd_high(args) -> None:
    run_segments([("high", args.minutes, 0, args.rate), ("drain", args.drain_min, 0, 0)], args.tag)


def cmd_burst(args) -> None:
    client = ServiceBusClient(NAMESPACE, cred)
    with client, client.get_queue_sender(QUEUE) as sender:
        print(f"{clock()} (UTC {utc()}) 합성 메시지 {send_synthetic(sender, args.count)}건을 넣었다.")


def cmd_real(args) -> None:
    print(f"{clock()} 진짜 변경 {real_burst(args.n)}건을 일으켰다. 1분 뒤 history와 "
          "`load_test.py cleanup` 출력(0개여야 정상)을 본다.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("setup"); p.add_argument("--count", type=int, default=10)
    p.set_defaults(func=cmd_setup)
    sub.add_parser("cleanup").set_defaults(func=cmd_cleanup)
    sub.add_parser("teardown").set_defaults(func=cmd_teardown)
    p = sub.add_parser("burst"); p.add_argument("--count", type=int, required=True)
    p.set_defaults(func=cmd_burst)
    p = sub.add_parser("real"); p.add_argument("--n", type=int, default=1)
    p.set_defaults(func=cmd_real)
    p = sub.add_parser("profile")
    p.add_argument("--low", type=int, default=3, help="낮음: 분당 진짜 변경")
    p.add_argument("--mid-real", type=int, default=5, help="중간: 분당 진짜 변경")
    p.add_argument("--mid-syn", type=int, default=40, help="중간: 분당 합성")
    p.add_argument("--high", type=int, default=300, help="높음: 분당 합성")
    p.add_argument("--segment-min", type=int, default=5)
    p.add_argument("--final-idle-min", type=int, default=10)
    p.add_argument("--tag", default="main")
    p.set_defaults(func=cmd_profile)
    p = sub.add_parser("high")
    p.add_argument("--rate", type=int, default=300)
    p.add_argument("--minutes", type=int, default=5)
    p.add_argument("--drain-min", type=int, default=10, help="주입 뒤 비워지기를 기다리는 시간")
    p.add_argument("--tag", default="limit1")
    p.set_defaults(func=cmd_high)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
