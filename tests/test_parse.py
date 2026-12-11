"""이벤트 파싱 단위 테스트. subject 모양은 11월 10일 실험에서 확인한 것."""
from core.parse import OID_CLAIM, parse_event, parse_subject

SUB = "/subscriptions/11111111-2222-3333-4444-555555555555"


def test_storage_account_subject():
    t = parse_subject(f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage"
                      "/storageAccounts/stTarget01", "rg-target")
    assert (t.kind, t.name, t.rule) == ("storage", "sttarget01", None)
    assert t.resource_id.endswith("/storageaccounts/sttarget01")


def test_container_subject_goes_up_to_account():
    t = parse_subject(f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage"
                      "/storageAccounts/sttarget01/blobServices/default/containers/data",
                      "rg-target")
    assert (t.kind, t.name) == ("storage", "sttarget01")
    assert t.resource_id.endswith("/storageaccounts/sttarget01")


def test_nsg_rule_subject_with_lowercase_resourcegroups():
    # NSG 이벤트는 resourcegroups가 소문자로 온다
    t = parse_subject(f"{SUB}/resourcegroups/rg-target/providers/Microsoft.Network"
                      "/networkSecurityGroups/vm-target-nsg/securityRules/Allow-SSH-Any",
                      "rg-target")
    assert (t.kind, t.name, t.rule) == ("nsg", "vm-target-nsg", "allow-ssh-any")
    assert t.resource_id.endswith("/networksecuritygroups/vm-target-nsg")


def test_nsg_subject_without_rule():
    t = parse_subject(f"{SUB}/resourceGroups/RG-Target/providers/Microsoft.Network"
                      "/networkSecurityGroups/team-a-nsg", "rg-target")
    assert (t.kind, t.name, t.rule) == ("nsg", "team-a-nsg", None)


def test_other_resource_group_is_ignored():
    assert parse_subject(f"{SUB}/resourceGroups/rg-guard/providers/Microsoft.Storage"
                         "/storageAccounts/stguard01", "rg-target") is None


def test_other_resource_type_is_ignored():
    assert parse_subject(f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Compute"
                         "/virtualMachines/vm-target", "rg-target") is None
    assert parse_subject("", "rg-target") is None


def test_parse_event_reads_caller_from_long_claim_key():
    event = {
        "subject": f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage"
                   "/storageAccounts/sttarget01",
        "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        "eventTime": "2026-11-16T05:03:11.123Z",
        "data": {
            "operationName": "Microsoft.Storage/storageAccounts/write",
            "claims": {"idtyp": "user", OID_CLAIM: "AAAA-BBBB", "oid": "wrong"},
        },
    }
    p = parse_event(event, "rg-target")
    assert p.caller_oid == "aaaa-bbbb"
    assert p.caller_type == "user"
    assert p.target.kind == "storage"
    assert p.load_test is False


def test_parse_event_tolerates_missing_parts():
    p = parse_event({"subject": "x"}, "rg-target")
    assert p.target is None and p.caller_oid == "" and p.event_type == ""


def test_load_test_flag():
    p = parse_event({"subject": "x", "data": {"loadTest": True}}, "rg-target")
    assert p.load_test is True


def test_other_storage_sub_resources_are_ignored():
    # 개발서 10-3의 3번: 계정·컨테이너·NSG·NSG 규칙만 대상이다
    base = f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage/storageAccounts/sttarget01"
    for tail in ("/providers/Microsoft.Authorization/locks/test-readonly",
                 "/blobServices/default",
                 "/fileServices/default/shares/x",
                 "/providers/microsoft.insights/diagnosticSettings/d"):
        assert parse_subject(base + tail, "rg-target") is None, tail


def test_container_name_is_kept():
    t = parse_subject(f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Storage"
                      "/storageAccounts/sttarget01/blobServices/default/containers/Data",
                      "rg-target")
    assert t.container == "data" and t.rule is None


def test_other_nsg_sub_resources_are_ignored():
    assert parse_subject(f"{SUB}/resourceGroups/rg-target/providers/Microsoft.Network"
                         "/networkSecurityGroups/vm-target-nsg/providers/microsoft.insights"
                         "/diagnosticSettings/d", "rg-target") is None
