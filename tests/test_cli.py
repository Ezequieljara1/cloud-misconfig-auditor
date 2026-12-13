import json
from pathlib import Path

from cloud_auditor.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_reports_are_written(tmp_path):
    code = main(["-i", str(SAMPLES / "insecure"), "-o", str(tmp_path)])
    assert code == 0
    for name in ("report.csv", "report.json", "report.html"):
        assert (tmp_path / name).is_file()
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["summary"]["CRITICAL"] >= 1


def test_fail_on_returns_1_for_insecure(tmp_path):
    assert main(["-i", str(SAMPLES / "insecure"), "-o", str(tmp_path), "--fail-on", "high"]) == 1


def test_fail_on_returns_0_for_secure(tmp_path):
    assert main(["-i", str(SAMPLES / "secure"), "-o", str(tmp_path), "--fail-on", "low"]) == 0


def test_missing_input_dir_returns_2(tmp_path):
    assert main(["-i", str(tmp_path / "no-existe"), "-o", str(tmp_path)]) == 2


def test_html_escapes_content(tmp_path):
    bad = tmp_path / "in"
    bad.mkdir()
    (bad / "storage_accounts.json").write_text(
        json.dumps([{"name": "<script>alert(1)</script>", "allowBlobPublicAccess": True}]), encoding="utf-8")
    out = tmp_path / "out"
    main(["-i", str(bad), "-o", str(out), "-f", "html"])
    html_text = (out / "report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text


def test_utf16_input_is_supported(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    (d / "users.json").write_bytes(json.dumps({"value": [
        {"userPrincipalName": "a@contoso.example", "isAdmin": True, "isMfaRegistered": False}]}).encode("utf-16"))
    assert main(["-i", str(d), "-o", str(tmp_path / "o"), "--fail-on", "critical"]) == 1
