"""env.sh의 이름들로 스크립트용 .env를 만들거나 갱신한다.

실행:  source env.sh && python scripts/make_env.py
이미 .env가 있으면 손으로 넣은 값(WEBHOOK_URL, REPRO_*)은 그대로 두고 이름 값만 새로 쓴다.
.env는 .gitignore에 있어 커밋되지 않는다.
"""
import os
import sys
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"

# .env의 키 → (env.sh가 export한 변수, 뒤에 붙일 것)
FROM_SHELL = {
    "SUBSCRIPTION_ID": ("SUB", ""),
    "TARGET_RG": ("RG_TARGET", ""),
    "GUARD_RG": ("RG_GUARD", ""),
    "QUEUE_NAME": ("QUEUE", ""),
    "ST_TARGET": ("ST_TARGET", ""),
    "NSG_NAME": ("NSG_NAME", ""),
    "FUNC_APP": ("FUNC_APP", ""),
    "VM_IP": ("VM_IP", ""),
}
KEEP = ("WEBHOOK_URL", "REPRO_TENANT_ID", "REPRO_CLIENT_ID", "REPRO_CLIENT_SECRET")
ORDER = ("SUBSCRIPTION_ID", "TARGET_RG", "GUARD_RG", "GUARD_TABLE_ENDPOINT",
         "SERVICEBUS_NAMESPACE", "QUEUE_NAME", "ST_TARGET", "NSG_NAME", "CONTAINER",
         "FUNC_APP", "VM_IP") + KEEP


def main() -> None:
    missing = [v for v in ("SUB", "RG_TARGET", "RG_GUARD", "ST_GUARD", "SB_NS", "QUEUE",
                           "ST_TARGET", "NSG_NAME", "FUNC_APP") if not os.environ.get(v)]
    if missing:
        sys.exit(f"환경변수가 없다: {missing}. 먼저 `source env.sh`를 실행한다.")

    old = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                old[key.strip()] = value.strip()

    values = {key: os.environ.get(var, "") + tail for key, (var, tail) in FROM_SHELL.items()}
    values["GUARD_TABLE_ENDPOINT"] = f"https://{os.environ['ST_GUARD']}.table.core.windows.net"
    values["SERVICEBUS_NAMESPACE"] = f"{os.environ['SB_NS']}.servicebus.windows.net"
    values["CONTAINER"] = old.get("CONTAINER") or "data"
    if not values["VM_IP"]:
        values["VM_IP"] = old.get("VM_IP", "")      # 조회가 안 됐으면 예전 값을 지우지 않는다
    for key in KEEP:
        values[key] = old.get(key, "")

    ENV_FILE.write_text("".join(f"{key}={values[key]}\n" for key in ORDER), encoding="utf-8")
    filled = {key: ("채워짐" if values[key] else "비어 있음") for key in ("VM_IP",) + KEEP}
    print(f".env를 썼다({len(ORDER)}줄). " + ", ".join(f"{k}: {v}" for k, v in filled.items()))


if __name__ == "__main__":
    main()
