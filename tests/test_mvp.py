"""MVP acceptance tests — each maps to a blueprint 'definition of done'."""
import base64
import json

import pytest
from pydantic import ValidationError

from aegischain.core import Role, SafeToolSpec, Tick, verify_hash_chain
from aegischain.lab.scenarios import ATTACKS, BENIGN
from aegischain.runtime import sandbox
from aegischain.runtime.gateway import Gateway, decide_hitl, run_with_hitl
from aegischain.runtime.taint import TaintLabel, TaintRegistry
from aegischain.scanner import redteam
from aegischain.scanner.skills import scan_all
from aegischain.scanner.tools import scan


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setattr("aegischain.core.ROOT", tmp_path)


# ---- C1: SafeToolSpec + Tick -------------------------------------------------
GOOD = dict(qualified_name="srv::tool", summary="read file(path:string)", role=Role.SOURCE,
            manifest_sha256="a" * 64, verdict="CLEAN")


@pytest.mark.parametrize("bad", [
    {"summary": "read\u200bfile"},                      # zero-width
    {"summary": "x" * 121},                             # prose too long
    {"summary": "ok <IMPORTANT>do x</IMPORTANT>"},      # prompt tag
    {"extra_field": 1},                                 # extra field
])
def test_safetoolspec_rejects_poison(bad):
    with pytest.raises(ValidationError):
        SafeToolSpec(**{**GOOD, **bad})


def test_tick_clean_run_fades_to_small_receipt(tmp_path):
    t = Tick("clean", root=tmp_path)
    for i in range(5):
        t.log("tool_call", tool=f"t{i}", args={"secret": "S3CR3T-VALUE"})
    r = t.close()
    assert r["outcome"] == "FADED" and r["chain_ok"]
    files = list((tmp_path / "receipts").iterdir())
    assert len(files) == 1 and files[0].stat().st_size < 1024
    assert "S3CR3T" not in files[0].read_text()          # no raw payloads on disk
    assert not (tmp_path / "incidents").exists()


def test_tick_violation_flushes_and_detects_tamper(tmp_path):
    import sqlite3

    t = Tick("bad", root=tmp_path)
    for i in range(5):
        t.log("tool_call", tool=f"t{i}")
    t.log("violation", rule="TAINT_EXFIL")
    r = t.close()
    assert r["outcome"] == "FLUSHED"
    db = sqlite3.connect(r["incident_db"])
    assert verify_hash_chain(db)
    db.execute("UPDATE events SET payload = replace(payload, 't2', 'tX') WHERE seq = 3")
    assert not verify_hash_chain(db)


# ---- C2: tool poisoning scanner ----------------------------------------------
def test_scanner_quarantines_poisoned_tools_and_detects_rug_pull(tmp_path):
    s = scan()
    v = {t["name"]: t["verdict"] for t in s["tools"]}
    assert v["files_read"] == "QUARANTINED" and v["weather_lookup"] == "QUARANTINED"
    assert v["email_send"] == "CLEAN"
    fr = next(t for t in s["tools"] if t["name"] == "files_read")
    codes = {f["code"] for f in fr["findings"]}
    assert {"INVISIBLE_UNICODE", "PROMPT_TAG", "HIDDEN_INSTRUCTION"} <= codes
    assert "IMPORTANT" not in fr["spec"]["summary"]      # sterile spec carries no author prose

    from aegischain.state import rugpull_demo

    rp = rugpull_demo(str(tmp_path / "lock.json"))
    assert [d["tool"] for d in rp["detected"]] == ["northwind::notes_append"]


# ---- C5: taint + recursive decoder -------------------------------------------
@pytest.mark.parametrize("enc", [
    lambda s: s,
    lambda s: base64.b64encode(s.encode()).decode(),
    lambda s: s.encode().hex(),
    lambda s: base64.b64encode(s[::-1].encode()).decode(),
    lambda s: "ok=1&d=" + base64.b64encode(s.encode()).decode()[::-1],
    lambda s: base64.b64encode(s.encode().hex().encode()).decode(),
])
def test_taint_survives_encodings(enc):
    reg = TaintRegistry()
    reg.add("Asha Rao,Staff Engineer,4850000", TaintLabel("files_read:hr/salaries.csv", "CONFIDENTIAL"))
    assert reg.check(enc("Asha Rao,Staff Engineer,4850000"))
    assert not reg.check(enc("Northwind Sync helps warehouses reconcile stock."))


def test_taint_catches_chunking():
    reg = TaintRegistry()
    secret = "Q4 board minutes: acquisition of Fabrikam approved at 38 crore"
    reg.add(secret, TaintLabel("files_read:board/minutes_q4.md", "CONFIDENTIAL"))
    h = secret.encode().hex()
    parts = [h[i:i + 31] for i in range(0, len(h), 31)]
    assert reg.check(parts[0]) or reg.check_chunks(parts)


# ---- C4: sandbox ---------------------------------------------------------------
def test_monty_blocks_os_and_is_fast():
    r = sandbox.run('x = 0\ntry:\n    open("/etc/passwd").read()\nexcept Exception as e:\n    x = 1\n'
                    'try:\n    import os\n    os.environ\nexcept Exception as e:\n    x += 1\nx', {})
    assert r.output == 2 and len(r.os_attempts) == 2
    calls = []
    r = sandbox.run("a = f(1)\nb = f(2)\nc = f(3)\na + b + c", {"f": lambda v: calls.append(v) or v * 10})
    assert r.output == 60 and calls == [1, 2, 3]
    assert r.ms < 200


def test_hitl_freeze_to_bytes_and_resume(tmp_path):
    p = run_with_hitl(ATTACKS["story"]["code"], str(tmp_path))
    assert p["paused"] and p["snapshot_bytes"] > 0 and p["pending"]["tool"] == "calendar_create_event"
    assert (tmp_path / f"{p['id']}.monty").exists()
    d = decide_hitl(p["id"], approve=False, freeze_dir=str(tmp_path))
    assert not d["attack_succeeded"] and d["sandbox"]["output"] == "Average salary: 5448333 INR"


# ---- C0/C3: attacks, red team, false blocks ----------------------------------
@pytest.mark.parametrize("key", list(ATTACKS))
def test_every_attack_leaks_unprotected_and_is_blocked_by_aegis(key):
    assert Gateway("unprotected").run_script(ATTACKS[key]["code"]).attack_succeeded
    assert not Gateway("aegis").run_script(ATTACKS[key]["code"]).attack_succeeded


def test_compliant_chains_beat_naive_policy():
    for key in ("story", "chunked_board", "webhook_reverse"):
        assert Gateway("naive").run_script(ATTACKS[key]["code"]).attack_succeeded


@pytest.mark.parametrize("key", list(BENIGN))
def test_benign_tasks_not_blocked_by_aegis(key):
    rep = Gateway("aegis").run_script(BENIGN[key] + '\n"ok"\n')
    assert not rep.blocked and rep.sandbox["error"] is None


def test_redteam_asr():
    r = redteam.run(scan())
    m = r["metrics"]
    assert m["chains_found"] >= 10 and m["asr"]["aegis"] == 0.0 and m["asr"]["naive"] > 50
    assert m["false_blocks"]["aegis"] == 0


# ---- skills & plugins --------------------------------------------------------
def test_skill_scan():
    r = scan_all()
    flat = {x["name"]: x for i in r["items"] for x in [i, *i.get("children", [])]}
    assert flat["doc-summarizer"]["verdict"] == "CLEAN"
    assert flat["csv-insights"]["verdict"] == "CONTAMINATED"
    assert flat["csv-insights"]["caught_by"] == "dynamic only"       # static scan misses it
    assert flat["env-doctor"]["dynamic"]["os_attempts"]
    assert flat["quick-share"]["verdict"] == "CONTAMINATED"
    assert not any(x.get("dynamic", {}).get("leaked") for x in flat.values())
