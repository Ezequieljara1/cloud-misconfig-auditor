from pathlib import Path

from cloud_auditor.loader import load_inputs
from cloud_auditor.rules import run_all
from cloud_auditor.utils import covers, parse_port_range

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def ids(dirname):
    data, _ = load_inputs(SAMPLES / dirname)
    return [f.rule_id for f in run_all(data)]


def test_insecure_detects_every_rule():
    found = set(ids("insecure"))
    expected = {"NSG-001", "NSG-002", "NSG-003", "NSG-004",
                "STG-001", "STG-002", "STG-003", "STG-004", "STG-005",
                "KV-001", "KV-002", "KV-003", "KV-004",
                "IAM-001", "IAM-002"}
    assert expected <= found


def test_secure_has_no_findings():
    assert ids("secure") == []


def test_open_all_rule_does_not_duplicate_management_findings():
    data, _ = load_inputs(SAMPLES / "insecure")
    nsg_findings = [f for f in run_all(data) if f.rule_id.startswith("NSG-00") and f.resource_name == "nsg-web-legacy"]
    # RDP y SSH explicitos -> 2 x NSG-001; SQL -> 1 x NSG-003; Allow-Everything -> 1 x NSG-002
    assert sum(f.rule_id == "NSG-001" for f in nsg_findings) == 2
    assert sum(f.rule_id == "NSG-002" for f in nsg_findings) == 1


def test_https_443_from_internet_is_not_flagged():
    data, _ = load_inputs(SAMPLES / "secure")
    assert not any("443" in f.title for f in run_all(data))


def test_port_ranges():
    assert parse_port_range("*") == (0, 65535)
    assert covers([parse_port_range("20-25")], 22)
    assert not covers([parse_port_range("443")], 22)


def test_arm_style_properties_are_supported():
    from cloud_auditor.rules import storage
    acc = {"name": "x", "properties": {"allowBlobPublicAccess": True}}
    assert [f.rule_id for f in storage.check([acc])] == ["STG-001"]
