"""항목별 복구 호출(개발서 10-5).

이 파일에는 설정을 **안전하게 만드는** 호출만 있다.
설정을 위험하게 만드는 코드는 Function 어디에도 두지 않는다.
"""
import logging
import time

from azure.core.exceptions import HttpResponseError, ResourceNotFoundError
from azure.mgmt.storage.models import (BlobContainer, NetworkRuleSet,
                                       StorageAccountUpdateParameters)

from . import azure_io
from .evaluate import (FW_ALLOW_ALL, HTTPS_OFF, NSG_MGMT_OPEN, PUBLIC_BLOB,
                       Finding, evaluate_storage)
from .parse import Target

log = logging.getLogger("guard")

REMEDIATED = "remediated"
ALREADY_SAFE = "already_safe"


def remediate(target: Target, finding: Finding) -> str:
    """위험 항목 하나를 복구한다. 반환: remediated 또는 already_safe.

    실패하면 예외를 던진다(부르는 쪽이 failed로 기록한다).
    """
    if finding.item == NSG_MGMT_OPEN:
        return _delete_nsg_rule(target, finding.rule_name or "")
    return _fix_storage(target, finding.item)


# ---------------------------------------------------------------- 스토리지

def _fix_storage(target: Target, item: str) -> str:
    rg, account = target.resource_group, target.name
    client = azure_io.storage_client()

    # 멱등: 쓰기 직전에 다시 읽어 이미 안전하면 아무것도 쓰지 않는다.
    # (쓰기가 없으면 이벤트도 없다. 루프 차단 ②)
    state = azure_io.read_storage_state(rg, account)
    if state is None:
        return ALREADY_SAFE
    if item not in {f.item for f in evaluate_storage(state)}:
        return ALREADY_SAFE

    if item == PUBLIC_BLOB:
        # ① 계정 플래그가 실제 차단이다. 바꿀 속성만 담아 보낸다(부분 업데이트).
        client.storage_accounts.update(
            rg, account, StorageAccountUpdateParameters(allow_blob_public_access=False))
        _reset_container_access(rg, account)  # ② 뒷정리. 실패해도 ①이 됐으면 성공
        return REMEDIATED

    if item == HTTPS_OFF:
        client.storage_accounts.update(
            rg, account, StorageAccountUpdateParameters(enable_https_traffic_only=True))
        return REMEDIATED

    if item == FW_ALLOW_ALL:
        # 기본 동작만 Deny로 바꾼다. 기존 IP 규칙·가상 네트워크 규칙·우회 설정은
        # 그대로 담아 보낸다(빼고 보내면 지워져 내 접속이 끊긴다).
        current = client.storage_accounts.get_properties(rg, account).network_rule_set
        if current is None:
            rules = NetworkRuleSet(default_action="Deny")
        else:
            rules = NetworkRuleSet(
                default_action="Deny",
                bypass=current.bypass,
                ip_rules=current.ip_rules,
                virtual_network_rules=current.virtual_network_rules,
                resource_access_rules=current.resource_access_rules,
            )
        client.storage_accounts.update(
            rg, account, StorageAccountUpdateParameters(network_rule_set=rules))
        return REMEDIATED

    raise ValueError(f"모르는 항목: {item}")


def _reset_container_access(rg: str, account: str) -> None:
    """공개 수준이 남아 있는 컨테이너를 비공개로. 실패는 경고만 남긴다."""
    client = azure_io.storage_client()
    try:
        for container in client.blob_containers.list(rg, account):
            level = str(getattr(container.public_access, "value", container.public_access) or "None")
            if level.lower() != "none":
                client.blob_containers.update(
                    rg, account, container.name, BlobContainer(public_access="None"))
    except Exception as exc:
        log.warning("컨테이너 접근 수준 정리 실패(계정 차단은 완료): %s", type(exc).__name__)


# --------------------------------------------------------------------- NSG

def _delete_nsg_rule(target: Target, rule_name: str) -> str:
    """위험 규칙을 삭제하고 완료를 기다린다. 이미 없으면 already_safe.

    이벤트 경로와 타이머 경로가 같은 규칙을 동시에 지우면 한쪽이 "없음"이나
    "다른 작업 진행 중" 오류를 받는다. 잠깐 쉬고 다시 확인해서 없으면 성공으로 본다.
    """
    if not rule_name:
        raise ValueError("규칙 이름이 없다")
    rules = azure_io.network_client().security_rules
    last_error = None
    for attempt in range(3):
        try:
            rules.get(target.resource_group, target.name, rule_name)
        except ResourceNotFoundError:
            return ALREADY_SAFE if attempt == 0 else REMEDIATED
        try:
            rules.begin_delete(target.resource_group, target.name, rule_name).result()
            return REMEDIATED
        except ResourceNotFoundError:
            return ALREADY_SAFE
        except HttpResponseError as exc:
            last_error = exc
            log.warning("규칙 삭제 재시도(%d): %s", attempt + 1, type(exc).__name__)
            time.sleep(3)
    raise last_error
