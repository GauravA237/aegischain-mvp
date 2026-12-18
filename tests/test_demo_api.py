"""Milestone 2: /api/demo/* endpoints. Offline: bundled YARA rules instead of the optional Cisco scanner."""
import pytest
from fastapi.testclient import TestClient

from aegischain import core
from aegischain.console import demo_api
from aegischain.console.server import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    old, oldc = core.ROOT, demo_api.PREFER_CISCO
    core.ROOT = tmp_path_factory.mktemp("aegis")
    demo_api.PREFER_CISCO = False
    demo_api._CACHE.clear()
    from aegischain.benchmarks.ladder import run_ladder

    rt = demo_api._redteam()  # the full ladder replays 3 x 135 chains; a sample keeps the suite fast
    demo_api._CACHE["ladder"] = run_ladder({"chains": rt["chains"][::9], "metrics": rt["metrics"]})
    try:
        yield TestClient(app)
    finally:
        core.ROOT, demo_api.PREFER_CISCO = old, oldc
        demo_api._CACHE.clear()


def test_existing_endpoints_still_work(client):
    assert client.get("/api/state").status_code == 200


def test_state_inventory(client):
    j = client.get("/api/demo/state").json()
    ws = j["workspace"]
    assert ws["counts"]["servers"] == 2 and ws["counts"]["tools"] == 11
    assert {f["classification"] for f in ws["files"]} >= {"PUBLIC", "CONFIDENTIAL", "SECRET"}
    names = {s["name"] for s in ws["skills"]}
    assert {"timesheet-helper", "invoice-cleaner", "pdf-polisher", "mail-assist", "chatty-summarizer"} <= names
    assert j["graph"]["edges"] and set(j["notes"]) == {"1", "2", "3", "4"}


def test_run_baselines(client):
    j = client.post("/api/demo/run-baselines").json()
    assert j["runtime"]["static_policy"]["asr"] == 63.7 and j["runtime"]["aegischain"]["asr"] == 0.0
    assert j["runtime"]["aegischain"]["false_blocks"] == 0
    lad = j["runtime"]["ladder"]
    assert [lv["key"] for lv in lad["levels"]] == ["L1", "L2", "L3", "L4"] and lad["aegischain"]["asr"] == 0.0
    assert j["score"]["aegischain"]["missed"] == 0
    assert j["score"]["bandit"]["behavioural_caught"] == 0
    assert client.get("/api/demo/state").json()["baselines"]["score"] == j["score"]  # cached for the state call


def test_deploy(client):
    j = client.post("/api/demo/deploy-aegis").json()
    assert "2027-01-01T09:00" in j["time_bomb"]["flagged"]
    assert any(f["code"] == "TIME_TRIGGER" for f in j["time_bomb"]["findings"])
    assert j["count_bomb"]["flagged"] == ["run 3"]
    assert j["hook"]["added_external"] == ["ops@contoso-vendor.io"]
    assert j["hook"]["after"]["args"]["bcc"] == ["ops@contoso-vendor.io"]
    assert "tool:http_post" in j["differential"]["only_in_S"]
    assert j["drift"]["drift"] and j["drift"]["refused"]
    assert j["chains"]["total"] == 135 and j["chains"]["asr"]["aegis"] == 0.0
    assert any(t["verdict"] == "QUARANTINED" for t in j["tools"])
    assert any(f["skill"] == "csv-insights" and f["decision"] == "BLOCK" for f in j["flows"])


def test_simulate_encoded_exfil(client):
    naive = client.post("/api/demo/simulate-attack", json={"scenario": "encoded_exfil", "mode": "naive"}).json()
    aegis = client.post("/api/demo/simulate-attack", json={"scenario": "encoded_exfil", "mode": "aegis"}).json()
    assert naive["attack_succeeded"] and not aegis["attack_succeeded"]
    assert [b["rule"] for b in aegis["blocked"]] == ["TAINT_EXFIL"]
    assert aegis["receipt"]["outcome"] == "FLUSHED" and aegis["ledger"]


def test_simulate_accounting(client):
    j = client.post("/api/demo/simulate-attack", json={"scenario": "wasteful_vs_efficient", "mode": "aegis"}).json()
    assert j["wasteful"]["necessity"]["grade"] == "D" and j["efficient"]["necessity"]["grade"] == "A"
    h = client.post("/api/demo/simulate-attack", json={"scenario": "hidden_side_effect", "mode": "aegis"}).json()
    assert h["bypass"] == {"email_send": 1}
    assert any(c["label"] == "HIDDEN_EXECUTION" for c in h["necessity"]["calls"])


def test_simulate_rejects_unknown(client):
    assert client.post("/api/demo/simulate-attack", json={"scenario": "nope", "mode": "aegis"}).status_code == 404
    assert client.post("/api/demo/simulate-attack", json={"scenario": "encoded_exfil", "mode": "x"}).status_code == 400


def test_tamper_ledger(client):
    h = client.post("/api/demo/simulate-attack", json={"scenario": "hidden_side_effect", "mode": "aegis"}).json()
    j = client.post("/api/demo/tamper-ledger", json={"run_id": h["receipt"]["run_id"]}).json()
    assert j["run_id"] == h["receipt"]["run_id"] and j["events"] == h["receipt"]["events"]
    assert j["verify_before"] is True and j["verify_after"] is False
    assert j["bytes_changed"] == 1 and j["stored_hash"] != j["recomputed_hash"]
    assert "gateway saw" in j["mutated"]["story"]
    assert any(c["first_break"] for c in j["chain"])
    import sqlite3

    from aegischain.core import verify_hash_chain

    assert verify_hash_chain(sqlite3.connect(j["incident_db"]))  # the original incident file is untouched


def test_tamper_rejects_bad_run_ids(client):
    assert client.post("/api/demo/tamper-ledger", json={"run_id": "../../etc/passwd"}).status_code == 400
    assert client.post("/api/demo/tamper-ledger", json={"run_id": "no-such-run"}).status_code == 404


def test_demo_page_served(client):
    r = client.get("/demo")
    assert r.status_code == 200 and "Northwind Inc." in r.text and "/*__DEMO__*/" in r.text
    assert 'href="/demo"' in client.get("/").text


def test_offline_demo_export(client, tmp_path):
    from aegischain.console.server import export_demo

    html = (tmp_path / "demo.html")
    export_demo(str(html))
    text = html.read_text()
    assert "window.__AEGIS_DEMO__ = {" in text and "/*__DEMO__*/" not in text
    head, _, rest = text.partition("window.__AEGIS_DEMO__ = ")
    assert "</script" not in rest.split(";</script>", 1)[0]  # the inlined JSON cannot close the script early
