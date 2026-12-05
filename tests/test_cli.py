import json

from ca_drift.cli import main
from ca_drift.graph import CLOUDS
from tests.test_drift import BINDINGS, live_matching


def test_check_live_file_exits_zero_when_in_sync(tmp_path):
    live_path = tmp_path / "live.json"
    bindings_path = tmp_path / "bindings.json"
    report_path = tmp_path / "report.json"
    live_path.write_text(json.dumps(live_matching()), encoding="utf-8")
    bindings_path.write_text(json.dumps(BINDINGS), encoding="utf-8")

    code = main(
        [
            "check",
            "--live",
            str(live_path),
            "--bindings",
            str(bindings_path),
            "--output",
            str(report_path),
        ]
    )
    assert code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["inSync"] is True
    assert report["counts"]["missing"] == 0


def test_check_live_file_exits_two_on_drift(tmp_path, capsys):
    live = live_matching()
    live["policies"][0]["state"] = "disabled"
    live_path = tmp_path / "live.json"
    bindings_path = tmp_path / "bindings.json"
    live_path.write_text(json.dumps(live), encoding="utf-8")
    bindings_path.write_text(json.dumps(BINDINGS), encoding="utf-8")

    code = main(["check", "--live", str(live_path), "--bindings", str(bindings_path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "DRIFT" in captured.out
    assert "state" in captured.out


def test_check_without_credentials_exits_one(capsys, monkeypatch):
    for name in (
        "GRAPH_ACCESS_TOKEN",
        "AZURE_TENANT_ID",
        "AZURE_CLIENT_ID",
        "AZURE_CLIENT_SECRET",
        "AZURE_FEDERATED_TOKEN_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    code = main(["check"])
    captured = capsys.readouterr()
    assert code == 1
    assert "GRAPH_ACCESS_TOKEN" in captured.err


def test_export_writes_graph_collections(tmp_path, monkeypatch):
    class FakeClient:
        def __init__(self, cloud, token):
            self.cloud = cloud

        def list_policies(self):
            return [{"displayName": "CA001 - example"}]

        def list_named_locations(self):
            return [{"displayName": "CA-NL-Corporate-Trusted-Egress"}]

    monkeypatch.setattr("ca_drift.cli.acquire_token", lambda cloud: "token")
    monkeypatch.setattr("ca_drift.cli.GraphClient", FakeClient)
    output = tmp_path / "live.json"
    code = main(["export", "--output", str(output), "--cloud", "public"])
    assert code == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["graphBaseUrl"] == CLOUDS["public"].graph_base
    assert payload["policies"][0]["displayName"].startswith("CA001")
