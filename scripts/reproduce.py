"""설정 실수 재현 + 노출 시간 측정(개발서 10-10).

재현용 서비스 주체(.env의 REPRO_*)로 실행한다. 복구 주체와 이력에서 구분된다.

예)  python scripts/reproduce.py --items public_blob --rounds 1
     python scripts/reproduce.py --items public_blob,https,nsg --rounds 10 --interval 360
     python scripts/reproduce.py --items fw --rounds 10 --interval 360            (허용 IP 밖에서)
     python scripts/reproduce.py --items public_blob,https,fw --path timer --rounds 3 --interval 360
     python scripts/reproduce.py --items nsg --path timer --rounds 3 --interval 360   (VM 중지 상태)

노출 시간 = 닫힘이 관측된 시각 − 변경 요청을 보낸 시각.
어떤 방식으로 끝나든(Ctrl+C·오류) finally에서 대상이 열려 있으면 스크립트가 직접 닫는다.
"""
import argparse
import csv
import statistics
import time
from datetime import datetime, timezone

from _common import (RESULTS, http_code, load_env, optional, repro_credential,
                     require, tcp_open)

load_env()

from azure.core.exceptions import ResourceNotFoundError  # noqa: E402
from azure.mgmt.network import NetworkManagementClient  # noqa: E402
from azure.mgmt.network.models import SecurityRule  # noqa: E402
from azure.mgmt.storage import StorageManagementClient  # noqa: E402
from azure.mgmt.storage.models import (BlobContainer, NetworkRuleSet,  # noqa: E402
                                       StorageAccountUpdateParameters)

from core.azure_io import rule_to_dict  # noqa: E402
from core.evaluate import evaluate_nsg, evaluate_storage  # noqa: E402

SUB = require("SUBSCRIPTION_ID")
RG = require("TARGET_RG")
ACCOUNT = require("ST_TARGET")
NSG = require("NSG_NAME")
CONTAINER = optional("CONTAINER", "data")
VM_IP = optional("VM_IP")
RULE = "repro-open-ssh"

cred = repro_credential()
storage = StorageManagementClient(cred, SUB)
network = NetworkManagementClient(cred, SUB)

BLOB_HTTPS = f"https://{ACCOUNT}.blob.core.windows.net/{CONTAINER}/sample.txt"
BLOB_HTTP = f"http://{ACCOUNT}.blob.core.windows.net/{CONTAINER}/sample.txt"


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(dt) -> str:
    return dt.isoformat(timespec="milliseconds") if dt else ""


# ------------------------------------------------------------ 현재 설정 조회

def storage_state() -> dict:
    acct = storage.storage_accounts.get_properties(RG, ACCOUNT)
    rules = acct.network_rule_set
    text = lambda v: None if v is None else str(getattr(v, "value", v))  # noqa: E731
    return {"allow_blob_public_access": acct.allow_blob_public_access,
            "https_only": acct.enable_https_traffic_only,
            "public_network_access": text(acct.public_network_access),
            "default_action": text(rules.default_action) if rules else None}


def storage_risky(item_code: str) -> bool:
    return item_code in {f.item for f in evaluate_storage(storage_state())}


def nsg_rules() -> list:
    nsg = network.network_security_groups.get(RG, NSG)
    return [rule_to_dict(r) for r in (nsg.security_rules or [])]


def everything_normal() -> list:
    """정상이 아닌 것의 목록. 비어 있어야 시행을 시작한다(한 번에 하나만 연다)."""
    problems = [f.item for f in evaluate_storage(storage_state())]
    problems += [f"NSG 규칙 {f.rule_name}" for f in evaluate_nsg(nsg_rules())]
    return problems


# ------------------------------------------------------------------ 항목 정의

class Item:
    code = ""          # 항목 코드
    name = ""          # 명령행 이름

    def apply(self): ...
    def revert(self): ...
    def risky(self) -> bool: ...
    def probe(self): ...            # 밖에서 본 상태. 정상일 때의 값과 달라지면 "열림"
    def cleanup(self): ...          # 시행 뒤 뒷정리(위험과 무관한 흔적 지우기)

    use_config = False              # True면 밖에서 보는 대신 설정값 조회로 잰다
    label = "http"

    def observed(self):
        return self.risky() if self.use_config else self.probe()

    def method(self) -> str:
        return "config" if self.use_config else self.label


class PublicBlob(Item):
    code, name = "PUBLIC_BLOB", "public_blob"

    def apply(self):
        storage.storage_accounts.update(
            RG, ACCOUNT, StorageAccountUpdateParameters(allow_blob_public_access=True))
        # 계정 플래그가 반영돼야 컨테이너를 공개로 바꿀 수 있다. 복구가 먼저 끝나면
        # 실패하는데, 그 경우는 "열림을 관측하기 전에 닫힘"으로 기록된다.
        for _ in range(8):
            try:
                storage.blob_containers.update(RG, ACCOUNT, CONTAINER,
                                               BlobContainer(public_access="Blob"))
                return
            except Exception:
                if not self.risky():
                    return      # 복구가 이미 계정을 닫았다. 더 기다리면 노출 시간만 부풀려진다
                time.sleep(1)

    def cleanup(self):
        # 컨테이너에 공개 수준이 남아 있으면 비공개로 되돌린다(계정이 닫혀 있어 실제 공개는 아니다).
        try:
            level = storage.blob_containers.get(RG, ACCOUNT, CONTAINER).public_access
            if str(getattr(level, "value", level) or "None").lower() != "none":
                storage.blob_containers.update(RG, ACCOUNT, CONTAINER,
                                               BlobContainer(public_access="None"))
        except Exception:
            pass

    def revert(self):
        storage.storage_accounts.update(
            RG, ACCOUNT, StorageAccountUpdateParameters(allow_blob_public_access=False))
        try:
            storage.blob_containers.update(RG, ACCOUNT, CONTAINER,
                                           BlobContainer(public_access="None"))
        except Exception:
            pass

    def risky(self):
        return storage_risky(self.code)

    def probe(self):
        return http_code(BLOB_HTTPS)


class HttpsOff(Item):
    code, name = "HTTPS_OFF", "https"

    def apply(self):
        storage.storage_accounts.update(
            RG, ACCOUNT, StorageAccountUpdateParameters(enable_https_traffic_only=False))

    def revert(self):
        storage.storage_accounts.update(
            RG, ACCOUNT, StorageAccountUpdateParameters(enable_https_traffic_only=True))

    def risky(self):
        return storage_risky(self.code)

    def probe(self):
        return http_code(BLOB_HTTP)     # 자격증명 없는 http 요청


class FirewallAllowAll(Item):
    code, name = "FW_ALLOW_ALL", "fw"

    def _set(self, action: str):
        current = storage.storage_accounts.get_properties(RG, ACCOUNT).network_rule_set
        rules = NetworkRuleSet(
            default_action=action,
            bypass=current.bypass if current else None,
            ip_rules=current.ip_rules if current else None,
            virtual_network_rules=current.virtual_network_rules if current else None,
            resource_access_rules=current.resource_access_rules if current else None)
        storage.storage_accounts.update(
            RG, ACCOUNT, StorageAccountUpdateParameters(network_rule_set=rules))

    def apply(self):
        self._set("Allow")

    def revert(self):
        self._set("Deny")

    def risky(self):
        return storage_risky(self.code)

    def probe(self):
        return http_code(BLOB_HTTPS)    # 허용 IP 밖에서 재야 코드가 바뀐다


class NsgOpen(Item):
    code, name = "NSG_MGMT_OPEN", "nsg"

    label = "socket"

    def __init__(self, observe: str):
        self.use_config = observe == "config"   # socket(도달성) 또는 config(규칙 조회)

    def apply(self):
        network.security_rules.begin_create_or_update(RG, NSG, RULE, SecurityRule(
            protocol="Tcp", access="Allow", direction="Inbound", priority=310,
            source_address_prefix="*", source_port_range="*",
            destination_address_prefix="*", destination_port_range="22")).result()

    def revert(self):
        try:
            network.security_rules.begin_delete(RG, NSG, RULE).result()
        except ResourceNotFoundError:
            pass

    def risky(self):
        try:
            network.security_rules.get(RG, NSG, RULE)
            return True
        except ResourceNotFoundError:
            return False

    def probe(self):
        return tcp_open(VM_IP, 22)


# ---------------------------------------------------------------------- 시행

def trial(item: Item, path: str, number: int, timeout: int) -> dict:
    row = {"date": now().strftime("%Y-%m-%d"), "item": item.code, "path": path,
           "trial": number, "method": item.method(),
           "t0": "", "t_open": "", "t_close": "", "open_delay_s": "", "exposure_s": "",
           "open_observed": False, "success": False, "note": ""}

    problems = everything_normal()
    if problems:
        row["note"] = "시작 전 정상 아님: " + ", ".join(problems)
        print("  중단:", row["note"])
        return row

    baseline = item.observed()
    t_open = t_close = None
    try:
        t0 = now()
        row["t0"] = stamp(t0)
        item.apply()

        # 열림 관측
        while True:
            elapsed = (now() - t0).total_seconds()
            if item.observed() != baseline:
                t_open = now()
                row["open_observed"] = True
                break
            still = item.risky()
            if elapsed > 3 and not still:
                row["note"] = "열림을 관측하기 전에 닫힘"
                break
            if elapsed > 20 and still and not item.use_config:
                # 밖에서 본 응답이 안 바뀌는 항목·위치다. 이후 시행도 설정값 조회로 잰다.
                item.use_config = True
                row["method"] = "config"
                baseline = False
                continue
            if elapsed > timeout:
                row["note"] = "열림 관측 시간 초과"
                break
            time.sleep(1)
        row["t_open"] = stamp(t_open)
        if t_open:
            row["open_delay_s"] = round((t_open - t0).total_seconds(), 1)

        # 닫힘 관측: 밖에서 본 상태가 정상으로 돌아오고 설정도 안전해야 한다
        while (now() - t0).total_seconds() <= timeout:
            if item.observed() == baseline and not item.risky():
                t_close = now()
                break
            time.sleep(1)

        if t_close:
            row["t_close"] = stamp(t_close)
            row["exposure_s"] = round((t_close - t0).total_seconds(), 1)
            row["success"] = True
        else:
            row["note"] = (row["note"] + " / " if row["note"] else "") + f"{timeout}초 안에 안 닫힘"
    except KeyboardInterrupt:
        row["note"] = "사용자 중단(Ctrl+C)"
        raise
    except Exception as err:
        row["note"] = f"오류: {type(err).__name__}"
    finally:
        # 반드시 실행: 아직 열려 있으면 스크립트가 직접 닫는다
        try:
            if item.risky():
                item.revert()
                print("  (스크립트가 직접 닫았다)")
        except Exception as err:
            print(f"  !! 원복 실패: {type(err).__name__}. 포털에서 손으로 닫을 것 !!")
        item.cleanup()
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--items", required=True,
                        help="public_blob,https,fw,nsg 중 쉼표로 (한 바퀴에 순서대로 돈다)")
    parser.add_argument("--path", choices=["event", "timer"], default="event")
    parser.add_argument("--rounds", type=int, default=1, help="바퀴 수")
    parser.add_argument("--interval", type=int, default=360, help="한 바퀴의 길이(초)")
    parser.add_argument("--timeout", type=int, default=0, help="기본: 이벤트 120, 타이머 420")
    parser.add_argument("--nsg-observe", choices=["socket", "config"], default="",
                        help="기본: 이벤트 경로 socket(VM 켠 상태), 타이머 경로 config(VM 중지)")
    parser.add_argument("--out", default="", help="CSV 파일 이름(기본: results/measure_날짜.csv)")
    args = parser.parse_args()

    timeout = args.timeout or (120 if args.path == "event" else 420)
    observe = args.nsg_observe or ("socket" if args.path == "event" else "config")
    table = {"public_blob": PublicBlob(), "https": HttpsOff(),
             "fw": FirewallAllowAll(), "nsg": NsgOpen(observe)}
    names = [n.strip() for n in args.items.split(",") if n.strip()]
    for name in names:
        if name not in table:
            parser.error(f"모르는 항목: {name}")
    if "nsg" in names and observe == "socket" and not VM_IP:
        parser.error(".env의 VM_IP가 비어 있다(도달성 측정에 필요).")

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / (args.out or f"measure_{datetime.now().strftime('%Y%m%d')}.csv")
    rows = []
    try:
        for round_no in range(1, args.rounds + 1):
            round_start = time.monotonic()
            for name in names:
                item = table[name]
                print(f"[{datetime.now().strftime('%H:%M:%S')}] {round_no}/{args.rounds} "
                      f"{item.code} ({args.path})")
                row = trial(item, args.path, round_no, timeout)
                rows.append(row)
                write_header = not out.exists()
                with open(out, "a", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=list(row.keys()))
                    if write_header:
                        writer.writeheader()
                    writer.writerow(row)
                print(f"  → 성공={row['success']} 노출={row['exposure_s']}초 "
                      f"방식={row['method']} {row['note']}")
            if round_no < args.rounds:
                wait = args.interval - (time.monotonic() - round_start)
                if wait > 0:
                    print(f"  다음 바퀴까지 {int(wait)}초 대기")
                    time.sleep(wait)
    except KeyboardInterrupt:
        print("\n중단했다. 열려 있던 설정은 닫았다.")
    finally:
        summarize(rows)
        print(f"저장: {out}")


def summarize(rows: list) -> None:
    print("\n항목           성공/시행   중앙값(초)  최댓값(초)")
    for code in sorted({r["item"] for r in rows}):
        mine = [r for r in rows if r["item"] == code]
        times = [r["exposure_s"] for r in mine if r["success"]]
        median = f"{statistics.median(times):.1f}" if times else "-"
        longest = f"{max(times):.1f}" if times else "-"
        print(f"{code:<14} {len(times)}/{len(mine):<9} {median:<11} {longest}")
    opened = [r for r in rows if r["item"] == "NSG_MGMT_OPEN" and r["method"] == "socket"
              and r["t_open"] and r["t_close"]]
    if opened:
        total = sum(r["exposure_s"] - r["open_delay_s"] for r in opened)
        print(f"22번 포트가 실제로 열려 있던 누적 시간: {total:.1f}초 ({len(opened)}회)")


if __name__ == "__main__":
    main()
