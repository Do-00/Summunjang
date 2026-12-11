"""Azure 관리 SDK로 현재 설정을 읽는다(1주차는 읽기만. 복구 쓰기는 2주차 remediate.py).

SDK 모델을 evaluate가 받는 단순한 dict로 바꿔서 돌려준다.
"""
import logging
from functools import lru_cache
from typing import List, Optional, Tuple

from azure.core.exceptions import ResourceNotFoundError
from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.storage import StorageManagementClient

from . import config

# Azure SDK의 HTTP 로그가 너무 많아 경고 이상만 남긴다.
logging.getLogger("azure").setLevel(logging.WARNING)


def _text(value) -> Optional[str]:
    """SDK의 enum 값을 문자열로. None은 None."""
    if value is None:
        return None
    return str(getattr(value, "value", value))


@lru_cache(maxsize=1)
def credential() -> DefaultAzureCredential:
    # Azure에서는 Function의 관리 ID, 노트북에서는 az login 계정이 쓰인다.
    return DefaultAzureCredential()


@lru_cache(maxsize=1)
def storage_client() -> StorageManagementClient:
    return StorageManagementClient(credential(), config.subscription_id())


@lru_cache(maxsize=1)
def network_client() -> NetworkManagementClient:
    return NetworkManagementClient(credential(), config.subscription_id())


def read_storage_state(resource_group: str, account: str) -> Optional[dict]:
    """계정 속성을 읽는다. 계정이 없으면 None."""
    try:
        acct = storage_client().storage_accounts.get_properties(resource_group, account)
    except ResourceNotFoundError:
        return None
    rules = acct.network_rule_set
    return {
        "name": acct.name,
        "resource_id": (acct.id or "").lower(),
        "allow_blob_public_access": acct.allow_blob_public_access,
        "https_only": acct.enable_https_traffic_only,
        "public_network_access": _text(acct.public_network_access),
        "default_action": _text(rules.default_action) if rules else None,
    }


def rule_to_dict(rule) -> dict:
    return {
        "name": rule.name,
        "direction": _text(rule.direction),
        "access": _text(rule.access),
        "protocol": _text(rule.protocol),
        "priority": rule.priority,
        "source_address_prefix": rule.source_address_prefix,
        "source_address_prefixes": list(rule.source_address_prefixes or []),
        "destination_port_range": rule.destination_port_range,
        "destination_port_ranges": list(rule.destination_port_ranges or []),
    }


def read_nsg(resource_group: str, nsg_name: str) -> Optional[Tuple[str, str, List[dict]]]:
    """NSG 전체를 읽어 (리소스 ID, 이름, 사용자 규칙 목록)을 돌려준다. 없으면 None.

    security_rules에는 사용자 규칙만 들어 있다(기본 규칙은 default_security_rules).
    """
    try:
        nsg = network_client().network_security_groups.get(resource_group, nsg_name)
    except ResourceNotFoundError:
        return None
    rules = [rule_to_dict(r) for r in (nsg.security_rules or [])]
    return (nsg.id or "").lower(), nsg.name, rules


def list_nsg_names(resource_group: str) -> List[str]:
    return [n.name for n in network_client().network_security_groups.list(resource_group)]


def list_storage_account_names(resource_group: str) -> List[str]:
    return [a.name for a in
            storage_client().storage_accounts.list_by_resource_group(resource_group)]
