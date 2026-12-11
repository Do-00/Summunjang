"""정상 상태 스냅샷: rg-target의 NSG별 사용자 규칙 이름을 baseline Table에 저장한다.

실행:  python scripts/snapshot_baseline.py
신원:  az login 한 내 계정 (rg-guard 스토리지에 Storage Table Data Contributor 필요)

다시 실행하면 이전 nsgrule 행을 지우고 지금 상태로 다시 채운다.
실행 전에 tmp-setup 같은 임시 규칙이 남아 있지 않은지 확인한다.
남아 있으면 그 규칙이 "정상"으로 저장된다.
"""
from _common import load_env, require

load_env()
require("SUBSCRIPTION_ID")
require("GUARD_TABLE_ENDPOINT")

from core import azure_io, config, store  # noqa: E402  (.env를 읽은 뒤에 import)


def main() -> None:
    rg = config.target_rg()
    rows = []
    names = azure_io.list_nsg_names(rg)
    for nsg_name in names:
        nsg = azure_io.read_nsg(rg, nsg_name)
        if nsg is None:
            continue
        nsg_id, _name, rules = nsg
        print(f"- {nsg_name}: 사용자 규칙 {len(rules)}개")
        for rule in rules:
            print(f"    · {rule['name']}")
            rows.append((nsg_id, rule["name"]))

    saved = store.replace_baseline_rules(rows)
    print(f"NSG {len(names)}개를 확인했고, baseline에 {saved}행을 저장했다.")


if __name__ == "__main__":
    main()
