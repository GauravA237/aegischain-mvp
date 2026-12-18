"""v3 classic console (blueprint v3, sections 6, 7 and 10 test 22): the C6 scorecard, the `validator` and
`necessity` blocks of state.build(), /api/runs, the C8 registry endpoints and the offline export."""
import json
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from aegischain import core
from aegischain.accounting.ledger import Caller
from aegischain.console import server
from aegischain.evals import scorecard
from aegischain.lab.scenarios import ACCOUNTING
from aegischain.lab.tasks import TASKS
from aegischain.runtime.gateway import Gateway
from aegischain.state import RUN_ID, build, run_detail
from aegischain.validator import SKILLS_DIR
from aegischain.validator.registry import read_lock
from aegischain.validator.verdict import sbom_valid

MVP_KEYS = {"generated_at", "scan", "skills", "attacks", "redteam", "rugpull", "ledger", "kpis"}
RUN_KEYS = {"mode", "steps", "leaked", "blocked", "attack_succeeded", "receipt", "tick_events", "sandbox", "ledger",
            "counters", "bypass", "necessity"}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """state.build() once for the module (it is the slow part); the console server serves this state."""
    old_root, old_state = core.ROOT, dict(server._STATE)
    core.ROOT = tmp_path_factory.mktemp("aegis")
    try:
        st = build(str(core.ROOT / "manifest_lock.json"))
        server._STATE.clear()
        server._STATE.update(st)
        yield st
    finally:
        core.ROOT = old_root
        server._STATE.clear()
        server._STATE.update(old_state)


@pytest.fixture(scope="module")
def client(built):
    return TestClient(server.app)


def _scenario(key, mode="aegis"):
    sc = ACCOUNTING[key]
    gw = Gateway(mode, label=f"{key}-{mode}")
    return gw.run_script(sc["code"], caller=Caller("agent", key), task=TASKS[sc["task"]])


# ------------------------------------------------------------------ section 10, test 22: state blocks
def test_22_state_has_validator_and_necessity_blocks(built):
    assert MVP_KEYS | {"validator", "necessity", "runs"} <= set(built)
    v = built["validator"]
    assert v["summary"]["validated"] == 11 and v["summary"]["contaminated"] == 9 and v["summary"]["clean"] == 2
    flat = {x["name"]: x for it in v["items"] for x in [it, *it["children"]]}
    assert len(flat) == 11 and flat["doc-summarizer"]["verdict"] == "CLEAN"
    assert "trigger" in flat["timesheet-helper"]["caught_by"]
    assert flat["mail-assist"]["hooks"]["simulations"] and flat["pdf-polisher"]["differential"]["rows"]
    assert flat["chatty-summarizer"]["efficiency_warning"] is True
    for x in flat.values():
        assert set(x["stages"]) == {"static", "sandbox", "differential", "triggers", "hooks"}
        assert sbom_valid(x["sbom"]) and x["sbom_path"] is None  # nothing written by the console build
    assert v["update"]["verdict"] == "SUSPICIOUS" and v["update"]["drift"][0]["code"] == "BEHAVIOR_DRIFT"

    n = built["necessity"]
    assert set(n["scenarios"]) == set(ACCOUNTING) and {"loop_agent", "retry_storm_agent"} <= set(n["scenarios"])
    sc = n["scenarios"]
    assert all(set(s["runs"]) == {"unprotected", "naive", "aegis"} for s in sc.values())
    assert 0.44 <= sc["wasteful_agent"]["runs"]["aegis"]["necessity"]["necessity_score"] <= 0.45
    assert [e["rule"] for e in sc["loop_agent"]["runs"]["aegis"]["ledger"]
            if e["decision"] == "BLOCK"] == ["LOOP_DETECTED"]
    storm = sc["retry_storm_agent"]["runs"]["aegis"]["ledger"]
    assert [e["decision"] for e in storm] == ["ERROR"] * 3 + ["BLOCK"] and storm[-1]["rule"] == "RETRY_STORM"
    assert sc["hidden_side_effect"]["runs"]["aegis"]["bypass"] == {"email_send": 1}
    assert n["attacks"]["story"]["aegis"]["task"] is None  # attacks: objective waste only, no TaskSpec

    k = built["kpis"]
    assert k["unnecessary_calls_flagged"] == n["summary"]["unnecessary_calls_flagged"] > 0
    assert k["skills_validated"] == 11 and k["skills_refused"] == 9
    assert k["asr_naive"] == 63.7 and k["asr_aegis"] == 0.0  # the MVP numbers are untouched
    for a in built["attacks"].values():  # existing shapes unchanged
        assert all(set(r) == RUN_KEYS for r in a["runs"].values())


# ------------------------------------------------------------------ C6 scorecard
def test_scorecard_clean_run(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    rep = _scenario("efficient_agent")
    sc = scorecard(rep)
    assert sc["tier1"] == {"exit_ok": True, "violations": 0, "chain_ok": True}
    e = sc["efficiency"]
    assert e["necessity_score"] == 1.0 and e["grade"] == "A" and e["wasted_calls"] == 0
    assert e["task"] == "email_asha_brief" and e["excess_vs_reference"] == 0
    assert scorecard(rep.as_dict()) == sc  # RunReport or its dict


def test_scorecard_flags_violations_and_reverifies_the_incident_file(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    rep = _scenario("hidden_side_effect")
    sc = scorecard(rep)
    assert sc["tier1"]["violations"] >= 1 and sc["tier1"]["chain_ok"] is True
    assert sc["efficiency"]["waste_by_label"] == {"HIDDEN_EXECUTION": 1} and sc["efficiency"]["security_waste"] == 1
    db = rep.receipt["incident_db"]
    conn = sqlite3.connect(db)
    conn.execute("UPDATE events SET payload = payload || ' ' WHERE seq = 2")
    conn.commit()
    conn.close()
    assert scorecard(rep)["tier1"]["chain_ok"] is False  # the flushed ledger on disk no longer verifies


def test_scorecard_uncaught_block_and_missing_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    sc = scorecard(_scenario("loop_agent"))
    assert sc["tier1"]["exit_ok"] is False and sc["tier1"]["violations"] == 1
    assert sc["efficiency"]["waste_by_label"].get("LOOP") == 1
    plain = Gateway("aegis").run_script('w = weather_lookup("Bengaluru")\nw')
    assert scorecard(plain)["efficiency"] is None  # no analysis ran
    # a validator sandbox run (error at the top level, no `sandbox` key)
    assert scorecard({"error": "PermissionError: x", "receipt": {"chain_ok": True, "violations": 1}})["tier1"] == \
        {"exit_ok": False, "violations": 1, "chain_ok": True}


# ------------------------------------------------------------------ /api/runs
def test_api_runs_list(client, built):
    runs = client.get("/api/runs").json()
    ids = {r["id"] for r in runs}
    assert all(RUN_ID.fullmatch(i) for i in ids) and len(ids) == len(runs)
    assert {f"attack.{k}.{m}" for k in built["attacks"] for m in ("unprotected", "naive", "aegis")} <= ids
    assert {f"c9.{k}.{m}" for k in ACCOUNTING for m in ("unprotected", "naive", "aegis")} <= ids
    assert {"skill.csv-insights.1", "skill.share-helper.1", "skill.chatty-summarizer.1"} <= ids
    assert {r["group"] for r in runs} == {"Attacks", "C9 scenarios", "Skill runs"}
    assert all("src" not in r and "scorecard" in r for r in runs)


def test_api_run_detail(client):
    d = client.get("/api/runs/c9.hidden_side_effect.aegis").json()
    assert d["bypass"] == {"email_send": 1} and d["hidden"] == 1 and d["outcome"] == "FLUSHED"
    assert d["counters"]["implementation"]["email_send"] == 1 and "email_send" not in d["counters"]["gateway_allowed"]
    assert d["necessity"]["waste_by_label"] == {"HIDDEN_EXECUTION": 1}
    assert d["scorecard"]["tier1"]["chain_ok"] is True and d["ledger"] and d["user_task"]

    w = client.get("/api/runs/c9.wasteful_agent.aegis").json()
    assert w["necessity"]["grade"] == "D" and w["scorecard"]["efficiency"]["excess_vs_reference"] == 6
    assert {"callers", "rows"} <= set(w["counters"]["matrix"])

    loop = client.get("/api/runs/c9.loop_agent.aegis").json()
    cell = next(r for r in loop["counters"]["matrix"]["rows"] if r["target"] == "tool:weather_lookup")
    assert cell["cells"]["agent:loop_agent"] == {"n": 3, "blocked": 1}

    a = client.get("/api/runs/attack.story.aegis").json()
    assert a["blocked"] == 1 and a["necessity"]["task"] is None and a["steps"]
    s = client.get("/api/runs/skill.csv-insights.1").json()
    assert s["mode"] == "aegis" and s["necessity"] is not None and s["steps"] and s["counters"]["skill_fn"]


def test_api_run_unknown_and_bad_ids(client, built):
    assert client.get("/api/runs/c9.no_such_scenario.aegis").status_code == 404
    assert client.get("/api/runs/skill.csv-insights.99").status_code == 404
    for bad in ("..%2F..%2Fetc%2Fpasswd", "C9.wasteful_agent.aegis", "c9.wasteful_agent", "c9.wasteful_agent.aegis%0A",
                "c9." + "x" * 80 + ".aegis", "attack.story.aegis.extra"):
        assert client.get(f"/api/runs/{bad}").status_code in (400, 404), bad
    assert client.get("/api/runs/c9.wasteful_agent.aegis%0A").status_code == 400
    assert run_detail(built, "c9.wasteful_agent.aegis\n") is None and run_detail(built, None) is None


# ------------------------------------------------------------------ C8 registry endpoints
def test_skills_install_verify(client, tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    r = client.post("/api/skills/install", json={"name": "doc-summarizer"}).json()
    assert r["ok"] and r["verdict"] == "CLEAN" and r["action"] == "install"
    assert "doc-summarizer" in read_lock() and (tmp_path / "approved" / "doc-summarizer" / "SKILL.md").is_file()

    bad = client.post("/api/skills/install", json={"name": "csv-insights"}).json()
    assert not bad["ok"] and bad["verdict"] == "CONTAMINATED" and "csv-insights" not in read_lock()

    v = client.post("/api/skills/verify").json()
    assert v["ok"] and v["checked"] == 1
    p = tmp_path / "approved" / "doc-summarizer" / "SKILL.md"
    p.write_bytes(p.read_bytes() + b" ")
    v = client.post("/api/skills/verify").json()
    assert not v["ok"] and v["items"][0]["findings"][0]["code"] == "SKILL_RUG_PULL"


def test_skills_install_takes_a_lab_name_only(client, tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    for body in ({"name": "../csv-insights"}, {"name": "/etc/passwd"}, {"name": str(SKILLS_DIR / "doc-summarizer")},
                 {"name": "doc-summarizer/../csv-insights"}, {"name": "Doc-Summarizer"}, {"name": 5},
                 {"name": "doc-summarizer\n"}, {"path": str(SKILLS_DIR / "doc-summarizer")}, {}):
        assert client.post("/api/skills/install", json=body).status_code == 400, body
    for name in ("no-such-skill", "doc-summarizer-v2"):  # well-formed, but not under lab/skills
        assert client.post("/api/skills/install", json={"name": name}).status_code == 404, name
    assert client.post("/api/skills/install", json=["doc-summarizer"]).status_code in (400, 422)
    assert read_lock() == {} and not (tmp_path / "approved").exists()


def test_skills_update_demo(client, tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)
    u = client.post("/api/skills/update-demo").json()
    assert u["install"]["ok"] and u["install"]["name"] == "doc-summarizer"  # installed v1 first
    assert u["action"] == "update" and not u["ok"] and u["verdict"] == "SUSPICIOUS"
    d = u["drift"][0]
    assert d["code"] == "BEHAVIOR_DRIFT" and "tool:http_post" in d["new_targets"] and d["new_destinations"]
    assert read_lock()["doc-summarizer"]["version"] == u["pinned_version"]  # refused: v1 stays pinned
    again = client.post("/api/skills/update-demo").json()
    assert again["install"] is None and again["verdict"] == "SUSPICIOUS"


# ------------------------------------------------------------------ section 10, test 22: offline export
def _embedded_state(html: str) -> dict:
    m = re.search(r"window\.__AEGIS_STATE__ = (\{.*?\});\n", html, re.S)
    assert m, "state not inlined"
    return json.loads(m.group(1).replace("<\\/", "</"))


def test_22_export_renders_offline(built, tmp_path):
    server.export(str(tmp_path / "report.html"))
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    st = _embedded_state(html)
    assert set(st) == set(built) and st["kpis"] == built["kpis"]
    assert st["runs"] == json.loads(json.dumps(built["runs"]))
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:  # no browser available: the JSON round-trip above is the check
        return
    errors = []
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception:  # Playwright installed without its browser
            return
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto((tmp_path / "report.html").as_uri())
        page.wait_for_selector("#kpis .kpi")
        assert "unnecessary calls flagged" in page.inner_text("#kpis")
        assert "skills validated / refused" in page.inner_text("#kpis")
        for v in ("scan", "skills", "redteam", "theatre", "recorder", "accounting", "overview"):
            page.click(f"nav button[data-v={v}]")
        # Skills & Plugins v3: every item renders; live-only buttons are hidden offline
        page.click("nav button[data-v=skills]")
        assert page.query_selector("#reg-install") is None and page.query_selector("#reg-update") is None
        rows = page.query_selector_all("#val-table tr.click")
        assert len(rows) == 11
        for i in range(len(rows)):
            page.query_selector_all("#val-table tr.click")[i].click()
        page.click("#val-table tr.click[data-k='5']")  # mail-assist (sorted lab order)
        detail = page.inner_text("#val-detail")
        assert "HOOK_ARG_TAMPERING" in detail and "ops@contoso-vendor.io" in detail
        page.click("#val-detail details.drawer summary")
        assert '"bundle_sha256"' in page.inner_text("#val-detail details.drawer pre")
        assert "Static" in page.inner_text("#val-table") and "Triggers" in page.inner_text("#val-table")
        # Call Accounting: every run renders
        page.click("nav button[data-v=accounting]")
        ids = page.eval_on_selector_all("#acc-sel option", "os => os.map(o => o.value)")
        assert len(ids) == len(built["runs"])
        for rid in ids:
            page.select_option("#acc-sel", rid)
        page.select_option("#acc-sel", "c9.hidden_side_effect.aegis")
        assert "HIDDEN_EXECUTION" in page.inner_text("#acc-bypass")
        page.select_option("#acc-sel", "c9.loop_agent.aegis")
        assert "3 (1 blocked)" in page.inner_text("#acc-matrix") and "LOOP_DETECTED" in page.inner_text("#acc-budget")
        page.select_option("#acc-sel", "c9.wasteful_agent.aegis")
        assert "OUT_OF_SCOPE" in page.inner_text("#acc-waste") and "0.44" in page.inner_text("#acc-kpis")
        browser.close()
    assert errors == []
