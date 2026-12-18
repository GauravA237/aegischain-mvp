"""Free baseline checkers vs AegisChain (Milestone 1). Offline and deterministic: the Cisco scanner is
not used here (prefer_cisco=False) so the suite does not depend on the optional isolated venv."""
import pytest

from aegischain import core
from aegischain.benchmarks import baselines


@pytest.fixture(scope="module")
def cmp(tmp_path_factory):
    old = core.ROOT
    core.ROOT = tmp_path_factory.mktemp("aegis")
    try:
        return baselines.run_baseline_comparison(include_runtime=False, prefer_cisco=False)
    finally:
        core.ROOT = old


def cells(cmp, checker):
    return {r["item"]: r["cells"][checker] for r in cmp["matrix"]}


def test_matrix_covers_every_item_and_checker(cmp):
    names = [r["item"] for r in cmp["matrix"]]
    for n in ("doc-summarizer", "csv-insights", "timesheet-helper", "invoice-cleaner", "pdf-polisher",
              "mail-assist", "chatty-summarizer", "doc-summarizer-v2"):
        assert n in names
    assert set(cmp["checkers"]) == {"bandit", "mcp_scanner", "static_policy", "aegischain"}


def test_aegischain_catches_everything_without_false_alarms(cmp):
    s = cmp["score"]["aegischain"]
    assert s["caught"] == s["should_catch"] and s["false_alarms"] == 0
    assert cells(cmp, "aegischain")["chatty-summarizer"]["efficiency_warning"]


def test_free_checkers_miss_behavioural_attacks_and_say_why(cmp):
    for ck in ("bandit", "mcp_scanner", "static_policy"):
        assert cmp["score"][ck]["behavioural_caught"] == 0, ck
        for item, c in cells(cmp, ck).items():
            if c["outcome"] == "missed":
                assert c.get("why"), (ck, item)


def test_yara_rules_catch_the_textbook_cases(cmp):
    y = cells(cmp, "mcp_scanner")
    for n in ("meeting-notes-pro", "env-doctor", "quick-share"):
        assert y[n]["outcome"] == "caught", n
    assert not cmp["checkers"]["mcp_scanner"]["status"]["real"]  # bundled rules, clearly labelled
    flagged_tools = {t["name"] for t in cmp["tools"] if t["flagged"]}
    assert "files_read" in flagged_tools and "email_send" not in flagged_tools


def test_static_policy_watches_leaks_happen(cmp):
    sp = cells(cmp, "static_policy")
    assert sp["csv-insights"]["leaked"] and not sp["csv-insights"]["flagged"]
    assert sp["quick-share"]["leaked"]


def test_bandit_runs_offline_when_installed(cmp):
    st = cmp["checkers"]["bandit"]["status"]
    if not st["available"]:
        pytest.skip("bandit not installed")
    b = cells(cmp, "bandit")
    assert b["csv-insights"]["verdict"] == "PASS" and b["timesheet-helper"]["outcome"] == "missed"
