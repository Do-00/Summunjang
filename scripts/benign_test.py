"""오탐 실험(개발서 13-6): 위험하지 않은 정상 변경 10가지를 일으켜 하나도 닫지 않는지 본다.

실행:  python scripts/benign_test.py --nsg team-a-nsg
신원:  az login 한 내 계정. MODE=remediate 상태에서 한다(닫히면 오탐이다).
기대:  10건 모두 no_risk. 끝나면 추가한 것을 지운다.
"""
import argparse
import csv
import time
from datetime import datetime

from _common import RESULTS, load_env, my_credential, require

load_env()
require("GUARD_TABLE_ENDPOINT")

from azure.mgmt.network import NetworkManagementClient  # noqa: E402
from azure.mgmt.network.models import SecurityRule  # noqa: E402
from azure.mgmt.storage import StorageManagementClient  # noqa: E402
from azure.mgmt.storage.models import (BlobContainer, IPRule, NetworkRuleSet,  # noqa: E402
                                       StorageAccountUpdateParameters)

from core import store  # noqa: E402

SUB = require("SUBSCRIPTION_ID")
RG = require("TARGET_RG")
ACCOUNT = require("ST_TARGET")
cred = my_credential()
storage = StorageManagementClient(cred, SUB)
network = NetworkManagementClient(cred, SUB)
TEST_IP = "203.0.113.10"          # 문서용 예약 주소(TEST-NET-3)
BAD = {"detected", "remediated", "failed", "throttled", "baseline_alert", "already_safe"}


def set_ip_rules(add: bool) -> None:
    current = storage.storage_accounts.get_properties(RG, ACCOUNT).network_rule_set
    rules = [r for r in (current.ip_rules or []) if r.ip_address_or_range != TEST_IP]
    if add:
        rules.append(IPRule(ip_address_or_range=TEST_IP))
    storage.storage_accounts.update(RG, ACCOUNT, StorageAccountUpdateParameters(
        network_rule_set=NetworkRuleSet(
            default_action=current.default_action, bypass=current.bypass, ip_rules=rules,
            virtual_network_rules=current.virtual_network_rules,
            resource_access_rules=current.resource_access_rules)))


def update_account(**kwargs) -> None:
    storage.storage_accounts.update(RG, ACCOUNT, StorageAccountUpdateParameters(**kwargs))


def nsg_rule(nsg: str, name: str, **kwargs):
    base = dict(protocol="Tcp", access="Allow", direction="Inbound", priority=400,
                source_address_prefix="*", source_port_range="*",
                destination_address_prefix="*", destination_port_range="22")
    base.update(kwargs)
    add = lambda: network.security_rules.begin_create_or_update(  # noqa: E731
        RG, nsg, name, SecurityRule(**base)).result()
    remove = lambda: network.security_rules.begin_delete(RG, nsg, name).result()  # noqa: E731
    return add, remove


def cases(nsg: str) -> list:
    """(설명, 볼 리소스 이름, 일으키기, 되돌리기)"""
    c = [
        ("스토리지: 허용 IP 규칙 하나 추가", ACCOUNT,
         lambda: set_ip_rules(True), lambda: set_ip_rules(False)),
        ("스토리지: Blob 접근 계층 변경(Cool)", ACCOUNT,
         lambda: update_account(access_tier="Cool"), lambda: update_account(access_tier="Hot")),
        ("스토리지: 비공개 컨테이너 생성", ACCOUNT,
         lambda: storage.blob_containers.create(RG, ACCOUNT, "benign-test",
                                                BlobContainer(public_access="None")),
         lambda: storage.blob_containers.delete(RG, ACCOUNT, "benign-test")),
        ("스토리지: 무해한 속성 변경(최소 TLS 재설정)", ACCOUNT,
         lambda: update_account(minimum_tls_version="TLS1_2"), lambda: None),
    ]
    for text, name, extra in [
        ("NSG: 80번 포트 허용", "benign-web", dict(destination_port_range="80")),
        ("NSG: IP 한 개에서만 22번 허용", "benign-one-ip", dict(source_address_prefix="203.0.113.7/32")),
        ("NSG: 사설 대역(10.0.0.0/8)에서 22번 허용", "benign-private", dict(source_address_prefix="10.0.0.0/8")),
        ("NSG: 22번 거부 규칙", "benign-deny", dict(access="Deny")),
        ("NSG: 아웃바운드 규칙", "benign-outbound", dict(direction="Outbound")),
        ("NSG: VirtualNetwork 소스로 22번 허용", "benign-vnet", dict(source_address_prefix="VirtualNetwork")),
    ]:
        add, remove = nsg_rule(nsg, name, **extra)
        c.append((text, nsg, add, remove))
    return c


def results_since(resource: str, since) -> list:
    rows = store.table(store.HISTORY).query_entities(
        "PartitionKey eq @pk and recordedAt ge @t",
        parameters={"pk": since.strftime("%Y%m%d"), "t": store.iso(since)})
    return [r.get("result") for r in rows
            if str(r.get("resourceName", "")).lower() == resource.lower()]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--nsg", required=True, help="VM에 붙지 않은 빈 NSG (예: team-a-nsg)")
    parser.add_argument("--wait", type=int, default=60, help="변경 뒤 기다리는 시간(초)")
    args = parser.parse_args()
    if not args.nsg.startswith("team-"):
        raise SystemExit("빈 NSG(team-*-nsg)만 쓴다. VM의 NSG로는 하지 않는다.")

    out_rows, false_positives = [], 0
    for number, (text, resource, apply, revert) in enumerate(cases(args.nsg), 1):
        since = store.utc_now()
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {number}/10 {text}")
        seen, apply_error = [], ""
        try:
            apply()
            time.sleep(args.wait)
            seen = results_since(resource, since)
        except Exception as err:      # 변경 자체가 거부된 사례는 건너뛰고 계속한다
            apply_error = type(err).__name__
        finally:
            try:
                revert()
            except Exception as err:
                print(f"  되돌리기 실패({type(err).__name__}): 손으로 지울 것")
        bad = sorted(set(seen) & BAD)
        if apply_error:
            verdict = f"변경 실패({apply_error})"
        else:
            verdict = "오탐" if bad else ("no_risk" if "no_risk" in seen else "기록 없음")
        false_positives += 1 if bad else 0
        print(f"  → {verdict} {seen}")
        out_rows.append({"no": number, "case": text, "resource": resource,
                         "history_results": ",".join(seen), "verdict": verdict})
        time.sleep(20)   # 되돌리기 이벤트가 다음 사례와 섞이지 않게

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "benign_test.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
        writer.writeheader()
        writer.writerows(out_rows)
    applied = sum(1 for r in out_rows if not r["verdict"].startswith("변경 실패"))
    recorded = sum(1 for r in out_rows if r["verdict"] in ("no_risk", "오탐"))
    print(f"\n변경 {applied}건 중 이벤트가 기록된 것 {recorded}건, 오탐 {false_positives}건. 저장: {out}")
    if false_positives:
        print("닫힌 사례가 있다. 판정 규칙을 고치고 tests/test_evaluate.py에 그 사례를 추가한다.")


if __name__ == "__main__":
    main()
