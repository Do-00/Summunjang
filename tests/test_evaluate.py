"""판정 규칙 단위 테스트. Azure 없이 돈다:  python -m pytest -q"""
from core.evaluate import (FW_ALLOW_ALL, HTTPS_OFF, PUBLIC_BLOB, evaluate_nsg,
                           evaluate_storage, port_spec_includes)


def rule(name="r1", source="*", port="22", direction="Inbound", access="Allow",
         protocol="Tcp", sources=None, ports=None):
    return {
        "name": name, "direction": direction, "access": access, "protocol": protocol,
        "source_address_prefix": source, "source_address_prefixes": sources or [],
        "destination_port_range": port, "destination_port_ranges": ports or [],
    }


def risky_names(rules):
    return sorted(f.rule_name for f in evaluate_nsg(rules))


# ---------------------------------------------------------------- 스토리지

SAFE = {"allow_blob_public_access": False, "https_only": True,
        "public_network_access": "Enabled", "default_action": "Deny"}


def items(state):
    return [f.item for f in evaluate_storage(state)]


def test_storage_safe():
    assert items(SAFE) == []


def test_storage_public_blob():
    assert items({**SAFE, "allow_blob_public_access": True}) == [PUBLIC_BLOB]


def test_storage_https_off():
    assert items({**SAFE, "https_only": False}) == [HTTPS_OFF]


def test_storage_firewall_allow_all():
    assert items({**SAFE, "default_action": "Allow"}) == [FW_ALLOW_ALL]


def test_storage_firewall_missing_values_are_defaults():
    # 값이 비어 오면 Azure 기본값(Enabled + Allow)으로 본다
    assert items({**SAFE, "public_network_access": None, "default_action": None}) == [FW_ALLOW_ALL]


def test_storage_public_network_disabled_is_safe():
    assert items({**SAFE, "public_network_access": "Disabled", "default_action": "Allow"}) == []


def test_storage_multiple_items_at_once():
    state = {"allow_blob_public_access": True, "https_only": False,
             "public_network_access": "Enabled", "default_action": "Allow"}
    assert items(state) == [PUBLIC_BLOB, HTTPS_OFF, FW_ALLOW_ALL]


# --------------------------------------------------------------------- 포트

def test_port_spec():
    assert port_spec_includes("*", 22)
    assert port_spec_includes("22", 22)
    assert port_spec_includes("20-25", 22)
    assert port_spec_includes("0-65535", 3389)
    assert not port_spec_includes("80", 22)
    assert not port_spec_includes("23-80", 22)
    assert not port_spec_includes("abc", 22)


# ------------------------------------------------- NSG: 절차서 3-7의 사례들

def test_star_source_is_risky():
    assert risky_names([rule(source="*")]) == ["r1"]


def test_internet_tag_is_risky():
    assert risky_names([rule(source="Internet")]) == ["r1"]


def test_zero_slash_zero_is_risky():
    assert risky_names([rule(source="0.0.0.0/0")]) == ["r1"]


def test_split_halves_are_risky_together():
    rules = [rule("a", "0.0.0.0/1"), rule("b", "128.0.0.0/1")]
    assert risky_names(rules) == ["a", "b"]


def test_three_hundred_slash16_is_risky():
    # /16 300개 = 약 1,966만 개 > 2^24(약 1,678만 개)
    sources = [f"{20 + i // 256}.{i % 256}.0.0/16" for i in range(300)]
    assert risky_names([rule(source=None, sources=sources)]) == ["r1"]


def test_private_slash8_only_is_safe():
    assert risky_names([rule(source="10.0.0.0/8")]) == []


def test_single_ip_is_safe():
    assert risky_names([rule(source="203.0.113.7")]) == []
    assert risky_names([rule(source="203.0.113.7/32")]) == []


def test_port_range_including_22_is_target():
    assert risky_names([rule(port="20-25")]) == ["r1"]


def test_port_80_is_not_target():
    assert risky_names([rule(port="80")]) == []


def test_outbound_is_not_target():
    assert risky_names([rule(direction="Outbound")]) == []


def test_deny_is_not_target():
    assert risky_names([rule(access="Deny")]) == []


def test_azurecloud_tag_is_risky():
    assert risky_names([rule(source="AzureCloud")]) == ["r1"]


def test_virtualnetwork_tag_is_safe():
    assert risky_names([rule(source="VirtualNetwork")]) == []
    assert risky_names([rule(source="AzureLoadBalancer")]) == []


# ------------------------------------------------------- NSG: 추가 경계 사례

def test_rdp_port_is_target():
    assert risky_names([rule(port="3389")]) == ["r1"]


def test_port_list_field_is_read():
    assert risky_names([rule(port=None, ports=["80", "443", "22"])]) == ["r1"]


def test_source_list_field_is_read():
    assert risky_names([rule(source=None, sources=["10.0.0.0/8", "Internet"])]) == ["r1"]


def test_udp_only_rule_is_not_target():
    assert risky_names([rule(protocol="Udp")]) == []


def test_any_protocol_is_target():
    assert risky_names([rule(protocol="*")]) == ["r1"]


def test_exactly_one_slash8_is_not_over_limit():
    # 정확히 2^24개는 "넘지 않음"이다
    assert risky_names([rule(source="20.0.0.0/8")]) == []


def test_slash8_plus_one_more_is_over_limit():
    rules = [rule("a", "20.0.0.0/8"), rule("b", "30.0.0.0/24")]
    assert risky_names(rules) == ["a", "b"]


def test_private_rule_is_spared_when_union_is_risky():
    rules = [rule("a", "0.0.0.0/1"), rule("b", "128.0.0.0/1"), rule("c", "10.0.0.0/8")]
    assert risky_names(rules) == ["a", "b"]


def test_overlapping_ranges_are_not_double_counted():
    # 같은 /9를 두 번 써도 합집합은 /9 하나(2^23)라 안전
    rules = [rule("a", "20.0.0.0/9"), rule("b", "20.0.0.0/9")]
    assert risky_names(rules) == []


def test_case_insensitive_fields():
    assert risky_names([rule(source="internet", direction="inbound", access="allow",
                             protocol="TCP")]) == ["r1"]


def test_ipv6_any_is_risky():
    assert risky_names([rule(source="::/0")]) == ["r1"]


def test_reason_is_reported():
    findings = evaluate_nsg([rule("a", "*"), rule("b", "0.0.0.0/1"), rule("c", "128.0.0.0/1")])
    reasons = {f.rule_name: f.reason for f in findings}
    assert reasons == {"a": "immediate", "b": "union", "c": "union"}


def test_immediate_rule_ranges_do_not_push_others_over_the_limit():
    # a는 서비스 태그로 즉시 위험. b는 정확히 /8 하나라 혼자서는 넘지 않는다.
    rules = [rule("a", source=None, sources=["Internet"]), rule("b", "20.0.0.0/8")]
    findings = evaluate_nsg(rules)
    assert [(f.rule_name, f.reason) for f in findings] == [("a", "immediate")]


def test_zero_address_without_mask_is_not_public():
    assert risky_names([rule(source="0.0.0.0")]) == []
