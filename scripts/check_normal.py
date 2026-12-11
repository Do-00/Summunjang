"""정상 상태 확인(개발서 11절 D-1). 세션을 시작·종료할 때, 측정 전에 실행한다.

실행:  python scripts/check_normal.py
신원:  az login 한 내 계정
하나라도 실패면 종료 코드 1. 실패한 줄을 먼저 닫고 나서 다음 일을 한다.
"""
import sys

from _common import load_env, optional, require, tcp_open

load_env()
require("SUBSCRIPTION_ID")
require("GUARD_TABLE_ENDPOINT")

from core import azure_io, config, store  # noqa: E402
from core.evaluate import evaluate_nsg, evaluate_storage  # noqa: E402

failures = 0


def check(ok: bool, text: str) -> None:
    global failures
    print(("  통과  " if ok else "  실패  ") + text)
    if not ok:
        failures += 1


def main() -> None:
    rg = config.target_rg()

    print("[스토리지]")
    for name in azure_io.list_storage_account_names(rg):
        state = azure_io.read_storage_state(rg, name)
        risky = {f.item for f in evaluate_storage(state)}
        check("PUBLIC_BLOB" not in risky, f"{name}: 익명 액세스 꺼짐")
        check("HTTPS_OFF" not in risky, f"{name}: HTTPS 강제")
        check("FW_ALLOW_ALL" not in risky, f"{name}: 방화벽 기본 동작 Deny")
        acct = azure_io.storage_client().storage_accounts.get_properties(rg, name)
        ip_rules = (acct.network_rule_set.ip_rules or []) if acct.network_rule_set else []
        check(len(ip_rules) >= 1, f"{name}: 허용 IP 규칙 유지({len(ip_rules)}개)")
        public = [c.name for c in azure_io.storage_client().blob_containers.list(rg, name)
                  if str(getattr(c.public_access, "value", c.public_access) or "None").lower() != "none"]
        check(not public, f"{name}: 컨테이너 공개 수준 없음" + (f" → {public}" if public else ""))

    print("[NSG]")
    for name in azure_io.list_nsg_names(rg):
        nsg_id, _n, rules = azure_io.read_nsg(rg, name)
        risky = [f.rule_name for f in evaluate_nsg(rules)]
        check(not risky, f"{name}: 위험 규칙 없음" + (f" → {risky}" if risky else ""))
        normal = store.read_baseline_rules(nsg_id)
        extra = [r["name"] for r in rules if r["name"].lower() not in normal]
        check(not extra, f"{name}: baseline에 없는 규칙 없음" + (f" → {extra}" if extra else ""))

    print("[예외 목록]")
    now = store.utc_now()
    valid = [e for e in store.list_exceptions()
             if (store.parse_iso(e.get("expiresAt")) or now) > now]
    check(not valid, "유효한 예외 없음"
          + (" → " + ", ".join(f"{e.get('resourceName')}:{e.get('itemKey')}" for e in valid)
             if valid else ""))

    vm_ip = optional("VM_IP")
    if vm_ip:
        print("[도달성]")
        check(not tcp_open(vm_ip, 22), "VM 22번 포트 닫힘(timed out)")

    print("\n직접 확인할 것: MODE·EVENT_PATH_ENABLED 값, VM이 '중지됨(할당 취소됨)'인지, 비용 분석")
    if failures:
        print(f"\n실패 {failures}건. 먼저 닫는다.")
        sys.exit(1)
    print("\n전부 정상.")


if __name__ == "__main__":
    main()
