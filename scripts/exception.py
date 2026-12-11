"""예외 목록 관리(개발서 10-9). 바꾸기 전에 먼저 등록한다.

예)  python scripts/exception.py add --resource sttarget12345 --item PUBLIC_BLOB --hours 24 --reason "시연"
     python scripts/exception.py add --resource vm-target-nsg --item repro-open-ssh --minutes 6 --reason "만료 시험"
     python scripts/exception.py list
     python scripts/exception.py remove --resource sttarget12345 --item PUBLIC_BLOB

--item: 스토리지는 항목 코드(PUBLIC_BLOB, HTTPS_OFF, FW_ALLOW_ALL), NSG는 규칙 이름.
신원:  az login 한 내 계정(rg-guard 스토리지의 Table 데이터 권한). 재현용 서비스 주체에는 이 권한이 없다.
"""
import argparse
import getpass
import sys
from datetime import timedelta

from _common import load_env, require

load_env()
require("SUBSCRIPTION_ID")
require("GUARD_TABLE_ENDPOINT")

from core import azure_io, config, notify, store  # noqa: E402

STORAGE_ITEMS = ("PUBLIC_BLOB", "HTTPS_OFF", "FW_ALLOW_ALL")


def resolve(resource: str, item: str):
    """(리소스 ID, 리소스 이름, 키)를 찾는다. 실제로 있는 리소스만 등록한다."""
    rg = config.target_rg()
    if item.upper() in STORAGE_ITEMS:
        state = azure_io.read_storage_state(rg, resource)
        if state is None:
            sys.exit(f"스토리지 계정 {resource}이(가) {rg}에 없다.")
        return state["resource_id"], state["name"], item.upper()
    nsg = azure_io.read_nsg(rg, resource)
    if nsg is None:
        sys.exit(f"NSG {resource}이(가) {rg}에 없다. 스토리지면 --item에 항목 코드를 쓴다.")
    return nsg[0], nsg[1], item


def cmd_add(args) -> None:
    hours = args.minutes / 60 if args.minutes else args.hours
    if hours <= 0:
        sys.exit("기간은 0보다 커야 한다.")
    if hours > config.exception_max_hours():
        sys.exit(f"거부: 상한({config.exception_max_hours()}시간 = 7일)을 넘는다.")
    if not args.reason.strip():
        sys.exit("사유(--reason)는 필수다.")
    resource_id, name, key = resolve(args.resource, args.item)
    expires = store.utc_now() + timedelta(hours=hours)
    store.write_exception(resource_id, name, key, expires, args.reason.strip(),
                          f"local:{getpass.getuser()}")
    print(f"등록: {name} · {key} · 만료 "
          f"{expires.astimezone(notify.KST).strftime('%m/%d %H:%M')} (한국 시간)")
    print("이제 설정을 바꾼다. 닫히지 않고 '예외 허용' 알림이 한 번 온다.")


def cmd_list(_args) -> None:
    now = store.utc_now()
    rows = store.list_exceptions()
    if not rows:
        print("예외 없음.")
        return
    for e in sorted(rows, key=lambda x: x.get("expiresAt", "")):
        expires = store.parse_iso(e.get("expiresAt"))
        status = "유효" if expires and expires > now else "만료"
        when = expires.astimezone(notify.KST).strftime("%m/%d %H:%M") if expires else "?"
        print(f"[{status}] {e.get('resourceName')} · {e.get('itemKey')} · 만료 {when} · "
              f"{e.get('reason')} · {e.get('registeredBy')}")


def cmd_remove(args) -> None:
    resource_id, name, key = resolve(args.resource, args.item)
    removed = store.delete_exception(store.item_key(resource_id, key))
    print(f"삭제: {name} · {key}" if removed else "그런 예외가 없다.")
    if removed:
        print("설정이 아직 열려 있으면 다음 타이머 주기(5분 안)에 닫힌다.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add")
    add.add_argument("--resource", required=True)
    add.add_argument("--item", required=True)
    add.add_argument("--hours", type=float, default=24)
    add.add_argument("--minutes", type=float, default=0, help="시험용: 분 단위 만료")
    add.add_argument("--reason", required=True)
    add.set_defaults(func=cmd_add)
    sub.add_parser("list").set_defaults(func=cmd_list)
    remove = sub.add_parser("remove")
    remove.add_argument("--resource", required=True)
    remove.add_argument("--item", required=True)
    remove.set_defaults(func=cmd_remove)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
