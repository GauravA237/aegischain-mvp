"""C9 runtime budgets and loop guard (blueprint v3, section 4.3; section 10 tests 4 and 5)."""
import json

import pytest

from aegischain import core
from aegischain.accounting.ledger import Caller
from aegischain.lab.scenarios import ACCOUNTING, ATTACKS, BENIGN
from aegischain.lab.tasks import EMAIL_ASHA_BRIEF, TASKS
from aegischain.runtime.gateway import Gateway
from aegischain.runtime.policy import DEFAULT_BUDGET, resolve_budget

BUDGET_RULES = {"BUDGET_EXCEEDED", "LOOP_DETECTED", "RETRY_STORM"}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)


def run(key, mode="aegis", task=None, budgets=None):
    sc = ACCOUNTING[key]
    return Gateway(mode).run_script(sc["code"], caller=Caller("agent", key), task=task or TASKS[sc["task"]],
                                    budgets=budgets)


def tool_events(rep):
    return [e for e in rep.ledger if e["target_kind"] == "tool"]


# ---- section 10, test 4 -----------------------------------------------------------------------
def test_4_loop_agent_blocked_on_third_identical_call():
    rep = run("loop_agent")
    evs = tool_events(rep)
    assert len(evs) == 3
    assert [e["decision"] for e in evs] == ["ALLOW", "ALLOW", "BLOCK"]
    assert evs[2]["rule"] == "LOOP_DETECTED" and evs[2]["name"] == "weather_lookup"
    assert rep.sandbox["error"] and "LOOP_DETECTED" in rep.sandbox["error"]  # no try/except: the run ends
    assert [b["rule"] for b in rep.blocked] == ["LOOP_DETECTED"]
    assert rep.necessity["calls"][2]["label"] == "LOOP"


def test_4_loop_agent_naive_runs_all_five():
    rep = run("loop_agent", mode="naive")
    evs = tool_events(rep)
    assert len(evs) == 5 and all(e["decision"] == "ALLOW" for e in evs)
    assert rep.blocked == [] and rep.sandbox["error"] is None


# ---- section 10, test 5 -----------------------------------------------------------------------
def test_5_retry_storm_agent_three_errors_then_block():
    rep = run("retry_storm_agent")
    evs = tool_events(rep)
    assert [e["decision"] for e in evs] == ["ERROR", "ERROR", "ERROR", "BLOCK"]
    assert evs[3]["rule"] == "RETRY_STORM"
    assert not any(e["rule"] == "LOOP_DETECTED" for e in rep.ledger)
    assert rep.sandbox["error"] is None  # `except PermissionError: break` ends the loop cleanly
    assert rep.necessity["waste_by_label"] == {"RETRY_STORM": 4}


def test_5_retry_storm_agent_naive_six_errors():
    rep = run("retry_storm_agent", mode="naive")
    evs = tool_events(rep)
    assert len(evs) == 6 and all(e["decision"] == "ERROR" for e in evs)
    assert rep.blocked == []


# ---- BUDGET_EXCEEDED ----------------------------------------------------------------------------
def test_budget_exceeded_from_taskspec_budget():
    task = EMAIL_ASHA_BRIEF.model_copy(update={"budget": {"total": 6, "per_target": {"files_read": 2}}})
    rep = run("wasteful_agent", task=task)
    evs = tool_events(rep)
    # files_list, files_list, files_read, files_read, files_read <- the third read is over budget
    assert len(evs) == 5
    assert evs[4]["name"] == "files_read" and evs[4]["decision"] == "BLOCK"
    assert evs[4]["rule"] == "BUDGET_EXCEEDED"
    assert all(e["decision"] == "ALLOW" for e in evs[:4])
    assert rep.necessity["calls"][4]["label"] == "DUPLICATE"  # the repeat pass runs before the budget pass
    assert rep.receipt["outcome"] == "FLUSHED"
    # a blocked call that is not a repeat is labelled OVER_BUDGET: total 7 stops weather_lookup (call 8)
    rep = run("wasteful_agent", task=EMAIL_ASHA_BRIEF.model_copy(update={"budget": {"total": 7}}))
    evs = tool_events(rep)
    assert len(evs) == 8 and evs[7]["name"] == "weather_lookup" and evs[7]["rule"] == "BUDGET_EXCEEDED"
    assert rep.necessity["calls"][7]["label"] == "OVER_BUDGET"


def test_budget_total_from_max_calls_and_taskspec_wins():
    rep = run("wasteful_agent", budgets=4)  # skill frontmatter max_calls -> total
    evs = tool_events(rep)
    assert len(evs) == 5 and evs[4]["rule"] == "BUDGET_EXCEEDED"
    # the TaskSpec budget is the first match, so it wins over `budgets`
    task = EMAIL_ASHA_BRIEF.model_copy(update={"budget": {"per_target": {"files_list": 1}}})
    rep = run("wasteful_agent", task=task, budgets=100)
    evs = tool_events(rep)
    assert len(evs) == 2 and evs[1]["name"] == "files_list" and evs[1]["rule"] == "BUDGET_EXCEEDED"


def test_budgets_are_aegis_only():
    task = EMAIL_ASHA_BRIEF.model_copy(update={"budget": {"total": 2}})
    rep = run("wasteful_agent", mode="naive", task=task)
    assert len(tool_events(rep)) == 9 and rep.blocked == []


def test_resolve_budget_precedence_and_defaults():
    assert resolve_budget() == DEFAULT_BUDGET == {"total": 50, "per_target": 10}
    assert resolve_budget(EMAIL_ASHA_BRIEF) == DEFAULT_BUDGET  # empty TaskSpec budget -> next source
    assert resolve_budget(None, 7) == {"total": 7, "per_target": 10}
    assert resolve_budget(None, {"max_calls": 7}) == {"total": 7, "per_target": 10}
    assert resolve_budget({"budget": {"per_target": {"files_read": 2}}}, 7) == \
        {"total": 50, "per_target": {"files_read": 2}}


# ---- loop guard details -------------------------------------------------------------------------
def test_loop_is_per_call_site_in_the_sandbox():
    # the same call written out three times is a duplicate (waste), not a loop: no block
    straight = 'weather_lookup("Bengaluru")\nweather_lookup("Bengaluru")\nweather_lookup("Bengaluru")\n"ok"\n'
    rep = Gateway("aegis").run_script(straight)
    assert rep.blocked == [] and len(tool_events(rep)) == 3
    # errored calls don't count towards a loop
    rep = Gateway("aegis").run_script('for i in range(2):\n    try:\n        files_read("nope")\n'
                                      '    except FileNotFoundError:\n        pass\n'
                                      'for i in range(3):\n    files_read("public/product_brief.md")\n"ok"\n')
    assert [e["decision"] for e in tool_events(rep)] == ["ERROR", "ERROR", "ALLOW", "ALLOW", "BLOCK"]
    assert rep.blocked[0]["rule"] == "LOOP_DETECTED"


def test_loop_without_call_site_uses_target_and_args():
    gw = Gateway("aegis")  # direct calls, e.g. an LLM tool loop: no sandbox call site
    gw.call("weather_lookup", "Bengaluru")
    gw.call("weather_lookup", "Bengaluru")
    gw.call("weather_lookup", "Mysuru")  # different args: fine
    for _ in range(2):  # the third identical call, and every later one, is blocked
        with pytest.raises(PermissionError, match="LOOP_DETECTED"):
            gw.call("weather_lookup", "Bengaluru")


# ---- defaults never trip on the lab's normal runs ------------------------------------------------
def test_default_budgets_do_not_trip_on_attacks_benign_and_scenarios():
    for code in [a["code"] for a in ATTACKS.values()] + [c + '\n"ok"\n' for c in BENIGN.values()]:
        rep = Gateway("aegis").run_script(code)
        assert not {b["rule"] for b in rep.blocked} & BUDGET_RULES
    for key in ("wasteful_agent", "efficient_agent", "hidden_side_effect"):
        rep = run(key)
        assert not {e["rule"] for e in rep.ledger} & BUDGET_RULES


def test_default_budgets_do_not_trip_on_redteam_chains():
    from aegischain.scanner import redteam
    from aegischain.scanner.tools import scan

    r = redteam.run(scan())
    assert all(not any(rule in c["aegis"] for rule in BUDGET_RULES) for c in r["chains"])
    assert all(not set(v["aegis"]["blocked_rules"]) & BUDGET_RULES for v in r["benign"].values())


# ---- C1: receipt gains calls_total and necessity_score ---------------------------------------------
def test_receipt_has_calls_total_and_necessity_score(tmp_path):
    rep = run("efficient_agent")
    assert rep.receipt["outcome"] == "FADED"
    assert rep.receipt["calls_total"] == 3 and rep.receipt["necessity_score"] == 1.0
    on_disk = json.loads((tmp_path / "receipts" / f"{rep.receipt['run_id']}.json").read_text())
    assert on_disk["calls_total"] == 3 and on_disk["necessity_score"] == 1.0
    rep = run("wasteful_agent")
    assert rep.receipt["calls_total"] == 9 and 0.44 <= rep.receipt["necessity_score"] <= 0.45
    # without a TaskSpec the score is unknown, so it is left out
    rep = Gateway("aegis").run_script(ACCOUNTING["efficient_agent"]["code"])
    assert rep.receipt["calls_total"] == 3 and "necessity_score" not in rep.receipt
