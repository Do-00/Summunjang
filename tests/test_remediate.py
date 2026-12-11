"""복구 호출 테스트. 가짜 SDK 클라이언트로 "무엇을 보내는지"를 확인한다."""
import pytest
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError
from azure.mgmt.storage.models import IPRule, NetworkRuleSet

from core import azure_io, remediate
from core.evaluate import Finding
from core.parse import Target

ST = Target("storage", "rg-target", "sttarget01", "/subscriptions/x/…/sttarget01")
NSG = Target("nsg", "rg-target", "vm-target-nsg", "/subscriptions/x/…/vm-target-nsg")


class Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeStorage:
    def __init__(self, state, rule_set=None, containers=()):
        self.state, self.rule_set = state, rule_set
        self.containers = list(containers)
        self.updates, self.container_updates = [], []
        self.storage_accounts = self
        self.blob_containers = Obj(list=lambda rg, a: self.containers,
                                   update=self._container_update)

    def get_properties(self, rg, account):
        return Obj(network_rule_set=self.rule_set)

    def update(self, rg, account, params):
        self.updates.append(params.as_dict()["properties"])

    def _container_update(self, rg, account, name, body):
        self.container_updates.append((name, body.as_dict()["properties"]["publicAccess"]))


@pytest.fixture
def storage(monkeypatch):
    def make(state, **kw):
        fake = FakeStorage(state, **kw)
        monkeypatch.setattr(azure_io, "storage_client", lambda: fake)
        monkeypatch.setattr(azure_io, "read_storage_state", lambda rg, a: fake.state)
        return fake
    return make


SAFE = {"allow_blob_public_access": False, "https_only": True,
        "public_network_access": "Enabled", "default_action": "Deny"}


def test_public_blob_sends_only_the_flag_and_resets_containers(storage):
    fake = storage({**SAFE, "allow_blob_public_access": True},
                   containers=[Obj(name="data", public_access="Blob"),
                               Obj(name="private", public_access="None")])
    assert remediate.remediate(ST, Finding("PUBLIC_BLOB", "")) == "remediated"
    assert fake.updates == [{"allowBlobPublicAccess": False}]     # 부분 업데이트
    assert fake.container_updates == [("data", "None")]


def test_container_cleanup_failure_does_not_fail_remediation(storage):
    fake = storage({**SAFE, "allow_blob_public_access": True})

    def boom(rg, a):
        raise RuntimeError("list failed")

    fake.blob_containers.list = boom
    assert remediate.remediate(ST, Finding("PUBLIC_BLOB", "")) == "remediated"


def test_https_sends_only_the_flag(storage):
    fake = storage({**SAFE, "https_only": False})
    assert remediate.remediate(ST, Finding("HTTPS_OFF", "")) == "remediated"
    assert fake.updates == [{"supportsHttpsTrafficOnly": True}]


def test_firewall_keeps_ip_rules_and_bypass(storage):
    current = NetworkRuleSet(default_action="Allow", bypass="AzureServices",
                             ip_rules=[IPRule(ip_address_or_range="203.0.113.7")])
    fake = storage({**SAFE, "default_action": "Allow"}, rule_set=current)
    assert remediate.remediate(ST, Finding("FW_ALLOW_ALL", "")) == "remediated"
    acls = fake.updates[0]["networkAcls"]
    assert acls["defaultAction"] == "Deny"
    assert acls["bypass"] == "AzureServices"
    assert [r["value"] for r in acls["ipRules"]] == ["203.0.113.7"]   # 내 IP 규칙 보존


def test_storage_is_idempotent_when_already_safe(storage):
    fake = storage(dict(SAFE))
    assert remediate.remediate(ST, Finding("HTTPS_OFF", "")) == "already_safe"
    assert fake.updates == []                       # 쓰기가 없으면 이벤트도 없다


def test_storage_gone_is_already_safe(storage):
    fake = storage(None)
    assert remediate.remediate(ST, Finding("PUBLIC_BLOB", "")) == "already_safe"
    assert fake.updates == []


class FakeRules:
    def __init__(self, exists=True, delete_errors=()):
        self.exists, self.delete_errors = exists, list(delete_errors)
        self.deleted = []

    def get(self, rg, nsg, rule):
        if not self.exists:
            raise ResourceNotFoundError("gone")
        return Obj(name=rule)

    def begin_delete(self, rg, nsg, rule):
        if self.delete_errors:
            raise self.delete_errors.pop(0)
        self.deleted.append(rule)
        self.exists = False
        return Obj(result=lambda: None)


@pytest.fixture
def rules(monkeypatch):
    def make(**kw):
        fake = FakeRules(**kw)
        monkeypatch.setattr(azure_io, "network_client", lambda: Obj(security_rules=fake))
        monkeypatch.setattr(remediate.time, "sleep", lambda s: None)
        return fake
    return make


def finding(rule="open-ssh"):
    return Finding("NSG_MGMT_OPEN", "source=*", rule_name=rule, reason="immediate")


def test_nsg_rule_is_deleted(rules):
    fake = rules()
    assert remediate.remediate(NSG, finding()) == "remediated"
    assert fake.deleted == ["open-ssh"]


def test_nsg_rule_already_gone_is_already_safe(rules):
    fake = rules(exists=False)
    assert remediate.remediate(NSG, finding()) == "already_safe"
    assert fake.deleted == []


def test_nsg_conflict_is_retried(rules):
    fake = rules(delete_errors=[HttpResponseError("AnotherOperationInProgress")])
    assert remediate.remediate(NSG, finding()) == "remediated"
    assert fake.deleted == ["open-ssh"]


def test_nsg_repeated_error_is_raised(rules):
    rules(delete_errors=[HttpResponseError("x")] * 3)
    with pytest.raises(HttpResponseError):
        remediate.remediate(NSG, finding())
