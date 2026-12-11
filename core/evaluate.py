"""4대 위험 설정 판정. 순수 함수만 있다(입력은 조회한 설정, 출력은 위험 목록).

Azure를 부르지 않으므로 노트북에서 단위 테스트로 검증한다(tests/test_evaluate.py).
"""
import ipaddress
from dataclasses import dataclass
from typing import Iterable, List, Optional

PUBLIC_BLOB = "PUBLIC_BLOB"
HTTPS_OFF = "HTTPS_OFF"
FW_ALLOW_ALL = "FW_ALLOW_ALL"
NSG_MGMT_OPEN = "NSG_MGMT_OPEN"

ITEM_LABEL = {
    PUBLIC_BLOB: "공개 Blob 허용",
    HTTPS_OFF: "HTTPS 미강제",
    FW_ALLOW_ALL: "방화벽 전체 허용",
    NSG_MGMT_OPEN: "관리 포트(22/3389) 개방",
}

MGMT_PORTS = (22, 3389)
SAFE_SERVICE_TAGS = {"virtualnetwork", "azureloadbalancer"}
UNION_LIMIT = 2 ** 24  # 허용된 공인 주소가 이 개수를 넘으면 위험(/8 하나 크기)

# 공인 주소로 세지 않는 대역(사설·예약). 서로 겹치지 않아야 한다.
_NON_PUBLIC_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
)]


@dataclass(frozen=True)
class Finding:
    item: str                       # 항목 코드
    detail: str                     # 탐지 시점의 관련 설정값 요약
    rule_name: Optional[str] = None  # NSG일 때 위험 규칙 이름
    reason: Optional[str] = None     # NSG일 때 "immediate" 또는 "union"


# ---------------------------------------------------------------- 스토리지

def evaluate_storage(state: dict) -> List[Finding]:
    """state 키: allow_blob_public_access, https_only, public_network_access, default_action"""
    findings: List[Finding] = []

    if state.get("allow_blob_public_access") is True:
        findings.append(Finding(PUBLIC_BLOB, "allowBlobPublicAccess=true"))

    if state.get("https_only") is False:
        findings.append(Finding(HTTPS_OFF, "supportsHttpsTrafficOnly=false"))

    # 값이 비어 오면 Azure 기본값으로 본다: 공용 네트워크 Enabled, 기본 동작 Allow
    pna = str(state.get("public_network_access") or "Enabled").lower()
    action = str(state.get("default_action") or "Allow").lower()
    if pna == "enabled" and action == "allow":
        findings.append(Finding(
            FW_ALLOW_ALL, "publicNetworkAccess=Enabled, defaultAction=Allow"))

    return findings


# --------------------------------------------------------------------- NSG

def _as_list(single, plural) -> List[str]:
    """단수 필드와 배열 필드를 합쳐 하나의 목록으로 만든다."""
    values: List[str] = []
    if single not in (None, ""):
        values.append(str(single))
    for v in plural or []:
        if v not in (None, ""):
            values.append(str(v))
    return [v.strip() for v in values if v.strip()]


def port_spec_includes(spec: str, port: int) -> bool:
    """"*", "22", "20-25" 형태의 포트 표기가 port를 포함하는지."""
    spec = spec.strip()
    if spec == "*":
        return True
    try:
        if "-" in spec:
            low, high = spec.split("-", 1)
            return int(low) <= port <= int(high)
        return int(spec) == port
    except ValueError:
        return False


def _is_candidate(rule: dict) -> bool:
    """인바운드·허용·TCP(또는 전체)·관리 포트 포함인 규칙만 판정 대상이다."""
    if str(rule.get("direction") or "").lower() != "inbound":
        return False
    if str(rule.get("access") or "").lower() != "allow":
        return False
    if str(rule.get("protocol") or "*").lower() not in ("*", "tcp"):
        return False
    ports = _as_list(rule.get("destination_port_range"),
                     rule.get("destination_port_ranges"))
    return any(port_spec_includes(p, port) for p in ports for port in MGMT_PORTS)


def _public_address_count(networks: Iterable[ipaddress.IPv4Network]) -> int:
    """대역들의 합집합에서 사설·예약 대역을 뺀 주소 개수."""
    total = 0
    for net in ipaddress.collapse_addresses(networks):
        count = net.num_addresses
        for private in _NON_PUBLIC_V4:
            if private.subnet_of(net):
                count -= private.num_addresses
            elif net.subnet_of(private):
                count = 0
                break
        total += max(count, 0)
    return total


def evaluate_nsg(rules: List[dict]) -> List[Finding]:
    """rules의 각 항목 키: name, direction, access, protocol,
    source_address_prefix(es), destination_port_range(s)"""
    immediate: dict = {}          # 규칙 이름 -> 근거
    networks_by_rule: dict = {}   # 규칙 이름 -> [IPv4Network]

    for rule in rules:
        if not _is_candidate(rule):
            continue
        name = str(rule.get("name") or "")
        sources = _as_list(rule.get("source_address_prefix"),
                           rule.get("source_address_prefixes"))
        for src in sources:
            try:
                net = ipaddress.ip_network(src, strict=False)
            except ValueError:
                # CIDR·IP가 아니면 "*" 또는 서비스 태그다.
                if src.lower() not in SAFE_SERVICE_TAGS:
                    immediate.setdefault(name, f"source={src}")
                continue
            if net.version == 6:
                # IPv6는 전체 개방(::/0)만 위험으로 본다. 그 밖의 IPv6 대역은 한계로 기록.
                if net.prefixlen == 0:
                    immediate.setdefault(name, f"source={src}")
                continue
            networks_by_rule.setdefault(name, []).append(net)

    findings = [Finding(NSG_MGMT_OPEN, detail, rule_name=name, reason="immediate")
                for name, detail in immediate.items()]

    # 합집합 판정: 각각은 작아도 합치면 큰 경우(0.0.0.0/1 + 128.0.0.0/1 등).
    # 즉시 위험으로 잡힌 규칙의 대역은 빼고 센다(그 규칙은 어차피 따로 처리된다).
    all_networks = [n for name, nets in networks_by_rule.items()
                    if name not in immediate for n in nets]
    total = _public_address_count(all_networks)
    if total > UNION_LIMIT:
        for name, nets in networks_by_rule.items():
            if name in immediate:
                continue
            if _public_address_count(nets) == 0:
                continue  # 사설 대역만 허용한 규칙은 건드리지 않는다
            findings.append(Finding(
                NSG_MGMT_OPEN, f"public_address_union={total}",
                rule_name=name, reason="union"))

    return findings
