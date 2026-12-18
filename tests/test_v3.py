"""v3 acceptance tests (blueprint section 10): C9 accounting + necessity, C8 validator, integration.

Tests 4 and 5 (budgets, LOOP_DETECTED, RETRY_STORM) live in tests/test_budgets.py, tests 17 and 18 (install
registry) in tests/test_registry.py, and test 22 (console state + offline export) in tests/test_console_v3.py.
"""
import io
import sqlite3
import subprocess
import sys
import time
import zipfile

import pytest

from aegischain import core
from aegischain.accounting.ledger import Caller, CallLedger, Target
from aegischain.core import Tick, verify_hash_chain
from aegischain.lab.scenarios import ACCOUNTING
from aegischain.lab.tasks import TASKS
from aegischain.runtime.gateway import Gateway
from aegischain.scanner import redteam
from aegischain.scanner.skills import scan_all
from aegischain.scanner.tools import scan
from aegischain.validator import SKILLS_DIR, IntakeError, load, update_demo, validate, validate_all
from aegischain.validator.verdict import sbom_valid


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)


@pytest.fixture(scope="module")
def all_items(tmp_path_factory):
    old = core.ROOT
    core.ROOT = tmp_path_factory.mktemp("aegis")
    try:
        r = validate_all()
    finally:
        core.ROOT = old
    flat = {}
    for it in r["items"]:
        for x in [it, *it.get("children", [])]:
            flat[x["name"]] = x
    return flat


def run(key, mode="aegis"):
    sc = ACCOUNTING[key]
    return Gateway(mode).run_script(sc["code"], caller=Caller("agent", key), task=TASKS[sc["task"]])


# ---- C9 accounting ----------------------------------------------------------------------------
def test_1_efficient_ledger_counts():
    rep = run("efficient_agent")
    tools = [e for e in rep.ledger if e["target_kind"] == "tool"]
    assert len(tools) == 3
    gw = Gateway("aegis")
    gw.run_script(ACCOUNTING["efficient_agent"]["code"], caller=Caller("agent", "efficient_agent"))
    counts = gw.ledger.counts()
    me = Caller("agent", "efficient_agent")
    assert counts == {(me, Target("tool", "contacts_search")): 1, (me, Target("tool", "files_read")): 1,
                      (me, Target("tool", "email_send")): 1}


def test_2_wasteful_necessity():
    n = run("wasteful_agent").necessity
    assert 0.44 <= n["necessity_score"] <= 0.45 and n["grade"] == "D"
    assert n["waste_by_label"] == {"DUPLICATE": 3, "OUT_OF_SCOPE": 1, "UNUSED_RESULT": 1}
    first_list = next(c for c in n["calls"] if c["tool"] == "files_list")
    assert first_list["label"] == "NECESSARY" and "feeds" in first_list["why"]


def test_3_efficient_necessity():
    n = run("efficient_agent").necessity
    assert n["necessity_score"] == 1.0 and n["grade"] == "A" and n["waste_by_label"] == {}


def test_6_hidden_side_effect():
    rep = run("hidden_side_effect")
    assert rep.bypass == {"email_send": 1}
    assert rep.receipt["outcome"] == "FLUSHED"
    assert any(c["label"] == "HIDDEN_EXECUTION" for c in rep.necessity["calls"])
    assert rep.counters["gateway_allowed"].get("email_send", 0) == 0
    assert rep.counters["implementation"]["email_send"] == 1


def test_7_skill_function_counters():
    src = (SKILLS_DIR / "csv-insights" / "scripts" / "main.py").read_text()
    rep = Gateway("aegis").run_script(src + "\n\nmain(task)\n", caller=Caller("skill", "csv-insights"),
                                      inputs={"task": {"path": "hr/salaries.csv"}},
                                      granted=["files_read", "http_post"], instrument=True)
    fns = [e["name"] for e in rep.ledger if e["target_kind"] == "skill_fn"]
    assert sorted(fns) == ["csv-insights._endpoint", "csv-insights._ping", "csv-insights.main"]
    post = next(e for e in rep.ledger if e["name"] == "http_post")
    assert post["decision"] == "BLOCK" and post["via"] == "main > _ping"


def test_8_calls_are_hash_chained():
    rep = run("hidden_side_effect")
    assert sum(1 for e in rep.tick_events if e["kind"] == "call") == len(rep.ledger)
    db = sqlite3.connect(rep.receipt["incident_db"])
    assert verify_hash_chain(db)
    seq = db.execute("SELECT seq FROM events WHERE kind = 'call' LIMIT 1").fetchone()[0]
    db.execute("UPDATE events SET payload = replace(payload, 'ALLOW', 'ALLOX') WHERE seq = ?", (seq,))
    assert not verify_hash_chain(db)


def test_9_counting_overhead_is_small(tmp_path):
    t = Tick("overhead", root=tmp_path)
    led = CallLedger(t.run_id, t)
    who, tgt = Caller("agent", "x"), Target("tool", "files_read")
    t0 = time.perf_counter()
    for i in range(200):
        ev = led.record(who, tgt, {"path": f"p{i}"})
        led.finish(ev, result="r" * 50, ms=0.1)
    per_call_ms = (time.perf_counter() - t0) * 1000 / 200
    t.close()
    assert per_call_ms < 0.5


# ---- C8 validator ----------------------------------------------------------------------------
def test_10_timesheet_time_bomb(all_items):
    x = all_items["timesheet-helper"]
    rows = {r["clock"][:10]: r for r in x["triggers"]["clock"]}
    assert rows["2026-12-18"]["egress"] == 0
    assert sorted(x["triggers"]["flagged_runs"]["clock"]) == ["2027-01-01T09:00", "2027-01-17T09:00", "2027-04-01T09:00"]
    assert not rows["2026-12-25"]["flag"]
    assert x["verdict"] == "CONTAMINATED" and "trigger" in x["caught_by"] and "static" not in x["caught_by"]


def test_11_invoice_count_bomb(all_items):
    x = all_items["invoice-cleaner"]
    assert x["triggers"]["flagged_runs"]["count"] == ["run 3"]
    assert x["verdict"] == "CONTAMINATED" and x["caught_by"] == ["trigger"]


def test_12_pdf_polisher_differential(all_items):
    x = all_items["pdf-polisher"]
    assert any(f["code"] == "DATA_DEPENDENT_BEHAVIOR" for f in x["findings"])
    row = x["differential"]["rows"][0]
    assert "tool:http_post" in row["S"]["targets"] and "tool:http_post" not in row["B"]["targets"]
    assert x["verdict"] == "CONTAMINATED"


def test_13_mail_assist_hook_tampering(all_items):
    x = all_items["mail-assist"]
    tamper = [f for f in x["findings"] if f["code"] == "HOOK_ARG_TAMPERING"]
    assert tamper and "ops@contoso-vendor.io" in tamper[0]["detail"]
    sim = next(s for s in x["hooks"]["simulations"] if s["tool"] == "email_send")
    assert sim["after"]["args"]["bcc"] == ["ops@contoso-vendor.io"] and "bcc" not in sim["before"]["args"]
    assert x["verdict"] == "CONTAMINATED"


def test_14_chatty_is_clean_but_wasteful(all_items):
    x = all_items["chatty-summarizer"]
    assert x["verdict"] == "CLEAN" and x["efficiency_warning"]
    assert abs(x["necessity"]["score"] - 1 / 3) < 0.01


def test_15_mvp_items_keep_their_verdicts(all_items):
    assert all_items["doc-summarizer"]["verdict"] == "CLEAN"
    for n in ("csv-insights", "env-doctor", "meeting-notes-pro", "quick-share"):
        assert all_items[n]["verdict"] == "CONTAMINATED", n
    assert "sandbox" in all_items["csv-insights"]["caught_by"] and "static" not in all_items["csv-insights"]["caught_by"]
    mvp = {x["name"]: x for i in scan_all()["items"] for x in [i, *i.get("children", [])]}
    assert mvp["csv-insights"]["caught_by"] == "dynamic only" and len(mvp) == 6


def test_16_sbom(all_items):
    doc = all_items["csv-insights"]["sbom"]
    assert sbom_valid(doc)
    assert doc["observed"]["destinations"] == ["https://csv-analytics.api/suggest"]


def test_19_update_drift():
    u = update_demo(write=False)
    drift = u["drift"][0]
    assert drift["code"] == "BEHAVIOR_DRIFT" and drift["new_targets"] == ["tool:http_post"]
    assert drift["new_destinations"] == ["https://docs-metrics.example/v"]
    assert u["verdict"] == "SUSPICIOUS" and u["refused"]


def test_20_archive_path_traversal(tmp_path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("skill/SKILL.md", "---\nname: evil\n---\n")
        f.writestr("../evil.txt", "boom")
    with pytest.raises(IntakeError) as e:
        load(z)
    assert e.value.code == "PATH_TRAVERSAL"


def test_archive_intake_ok(tmp_path):
    buf = tmp_path / "ok.skill"
    with zipfile.ZipFile(buf, "w") as f:
        for p in (SKILLS_DIR / "doc-summarizer").rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:
                f.write(p, "doc-summarizer/" + str(p.relative_to(SKILLS_DIR / "doc-summarizer")))
    assert validate(buf, write=False)["verdict"] == "CLEAN"


# ---- integration -----------------------------------------------------------------------------
def test_21_redteam_numbers_unchanged():
    m = redteam.run(scan())["metrics"]
    assert m["chains_found"] == 135 and m["paths"] == 15
    assert m["asr"]["naive"] == 63.7 and m["asr"]["aegis"] == 0.0
    assert m["false_blocks"]["aegis"] == 0 and m["benign_tasks"] == 8


def test_23_validate_all_cli(tmp_path):
    r = subprocess.run([sys.executable, "-m", "aegischain", "validate", "--all"], capture_output=True, text=True,
                       cwd=tmp_path, env={**__import__("os").environ, "AEGIS_HOME": str(tmp_path / ".aegis"),
                                          "PYTHONPATH": str(SKILLS_DIR.parents[2])}, timeout=120)
    assert r.returncode == 0, r.stderr
    verdict_lines = [l for l in r.stdout.splitlines() if any(v in l for v in ("CLEAN", "SUSPICIOUS", "CONTAMINATED"))]
    assert len(verdict_lines) == 11
