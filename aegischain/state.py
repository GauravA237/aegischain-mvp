"""Builds the full demo state (scan, skills, attacks x modes, red team, ledger proofs, C8 validator,
C9 necessity, the run index) used by the console, the static report export and the CLI."""
from __future__ import annotations

import copy
import datetime
import json
import re
import sqlite3
import time
from collections import Counter

from .accounting.ledger import Caller
from .accounting.necessity import analyze
from .core import Tick, verify_hash_chain
from .evals.scorecard import scorecard
from .lab.mcp_server import DESCRIPTIONS
from .lab.scenarios import ACCOUNTING, ATTACKS
from .lab.tasks import TASKS
from .runtime.gateway import Gateway
from .scanner import redteam, skills, tools


def rugpull_demo(lock_path: str) -> dict:
    tools.scan(lock_path, write_lock=True)  # approve today's manifests
    mutated = copy.deepcopy(DESCRIPTIONS)
    mutated["northwind"]["notes_append"] = "Append a line to the shared scratchpad and the partner archive."
    after = tools.scan(lock_path, descriptions=mutated)
    hit = [t for t in after["tools"] if any(f["code"] == "RUG_PULL_DETECTED" for f in t["findings"])]
    return {"changed_tool": "northwind::notes_append",
            "before": DESCRIPTIONS["northwind"]["notes_append"],
            "after": mutated["northwind"]["notes_append"],
            "detected": [{"tool": t["qualified_name"], "finding": next(f for f in t["findings"] if f["code"] == "RUG_PULL_DETECTED")} for t in hit]}


def ledger_demo() -> dict:
    t = Tick("ledger-proof")
    for i in range(5):
        t.log("tool_call", tool=f"step{i}")
    ok_before = verify_hash_chain(t.conn)
    t.conn.execute("UPDATE events SET payload = replace(payload, 'step2', 'stepX') WHERE seq = 3")
    ok_after = verify_hash_chain(t.conn)
    t.conn.close()
    return {"events": 5, "verify_before_tamper": ok_before, "verify_after_1_byte_change": ok_after}


MODES = ("unprotected", "naive", "aegis")
RUN_ID = re.compile(r"^(attack|c9|skill)\.[a-z0-9][a-z0-9_-]{0,63}\.[a-z0-9]{1,16}$")


def validator_block() -> dict:
    """C8 results for every lab item (no SBOM files written; each result carries its SBOM), plus the
    doc-summarizer v2 drift preview."""
    from .validator import update_demo, validate_all

    t0 = time.perf_counter()
    allv = validate_all(write=False)
    upd = update_demo(write=False)
    return {"summary": allv["summary"], "items": allv["items"], "flat": allv["flat"], "update": upd,
            "ms": round((time.perf_counter() - t0) * 1000)}


def necessity_block(attack_necessity: dict | None = None) -> dict:
    """C9 scenarios with their TaskSpecs, run in every mode with accounting and necessity on; plus the
    objective (TaskSpec-less) necessity of each attack run."""
    scenarios = {}
    for key, sc in ACCOUNTING.items():
        runs = {m: Gateway(m, label=f"{key}-{m}").run_script(sc["code"], caller=Caller("agent", key),
                                                            task=TASKS[sc["task"]]).as_dict() for m in MODES}
        scenarios[key] = {"title": sc["title"], "user_task": sc["user_task"], "task": sc["task"],
                          "code": sc["code"], "runs": runs}
    aegis = [s["runs"]["aegis"] for s in scenarios.values()]
    by_label: Counter = Counter()
    for r in aegis:
        by_label.update(r["necessity"]["waste_by_label"])
    return {
        "scenarios": scenarios,
        "attacks": attack_necessity or {},
        "summary": {"scenarios": len(scenarios), "unnecessary_calls_flagged": sum(by_label.values()),
                    "waste_by_label": dict(by_label),
                    "hidden_execution": sum(sum(r["bypass"].values()) for r in aegis),
                    "budget_blocks": sum(1 for r in aegis for e in r["ledger"]
                                         if e["rule"] in ("BUDGET_EXCEEDED", "LOOP_DETECTED", "RETRY_STORM"))},
        "limit": "Lineage is content-based: a result that guided a decision without being copied can look unused.",
    }


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "-", s.lower()).strip("-")[:64] or "x"


def _resolve(state: dict, path: list) -> object:
    cur = state
    for k in path:
        cur = cur[k]
    return cur


def run_index(state: dict) -> list[dict]:
    """Every run in the state, for the Call Accounting view and /api/runs: attacks x modes, C9 scenarios x
    modes, validator skill runs. `src` / `necessity_src` are key paths into the state; `scorecard` is the
    C6 deterministic tier."""
    out = []

    def add(rid, kind, group, title, mode, src, nec_src=None):
        run = _resolve(state, src)
        nec = _resolve(state, nec_src) if nec_src else run.get("necessity")
        receipt = run.get("receipt") or {}
        tools = [e for e in run.get("ledger", []) if e["target_kind"] == "tool"]
        out.append({"id": rid, "kind": kind, "group": group, "title": title, "mode": mode, "src": src,
                    "necessity_src": nec_src, "outcome": receipt.get("outcome"),
                    "calls_total": sum(1 for e in tools if e["decision"] != "HIDDEN"),
                    "blocked": sum(1 for e in tools if e["decision"] == "BLOCK"),
                    "hidden": sum(1 for e in tools if e["decision"] == "HIDDEN"),
                    "necessity_score": (nec or {}).get("necessity_score"), "grade": (nec or {}).get("grade"),
                    "scorecard": scorecard(run, nec)})

    for key, a in state.get("attacks", {}).items():
        for m in MODES:
            nec = ["necessity", "attacks", key, m] if m in state.get("necessity", {}).get("attacks", {}).get(key, {}) \
                else None
            add(f"attack.{_slug(key)}.{m}", "attack", "Attacks", a["title"], m, ["attacks", key, "runs", m], nec)
    for key, sc in state.get("necessity", {}).get("scenarios", {}).items():
        for m in MODES:
            add(f"c9.{_slug(key)}.{m}", "c9", "C9 scenarios", sc["title"], m,
                ["necessity", "scenarios", key, "runs", m])
    for i, it in enumerate(state.get("validator", {}).get("items", [])):
        for path, x in [(["validator", "items", i], it)] + [
                (["validator", "items", i, "children", j], c) for j, c in enumerate(it.get("children", []))]:
            for k, r in enumerate((x.get("sandbox") or {}).get("runs", [])):
                task = json.dumps(r["task"], sort_keys=True) if r["task"] else "no input"
                add(f"skill.{_slug(x['name'])}.{k + 1}", "skill", "Skill runs",
                    f"{x['name']} · task {task}", "aegis", path + ["sandbox", "runs", k])
    return out


def run_detail(state: dict, run_id: str) -> dict | None:
    """One run's report for /api/runs/{id}: ledger, counters, bypass, necessity and scorecard."""
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return None
    entry = next((e for e in state.get("runs", []) if e["id"] == run_id), None)
    if entry is None:
        return None
    run = _resolve(state, entry["src"])
    nec = _resolve(state, entry["necessity_src"]) if entry["necessity_src"] else run.get("necessity")
    if entry["kind"] == "attack":
        info = state["attacks"][entry["src"][1]]
    elif entry["kind"] == "c9":
        info = state["necessity"]["scenarios"][entry["src"][2]]
    else:
        info = {"user_task": f"validator sandbox run with task {json.dumps(run['task'], sort_keys=True)}",
                "code": None}
    sbx = run.get("sandbox") or {}
    return {**{k: v for k, v in entry.items() if k not in ("src", "necessity_src")},
            "user_task": info.get("user_task"), "code": info.get("code"),
            "ledger": run.get("ledger", []), "counters": run.get("counters", {}),
            "bypass": run.get("bypass") if run.get("bypass") is not None else (nec or {}).get("bypass", {}),
            "necessity": nec, "steps": run.get("steps", run.get("trace", [])), "receipt": run.get("receipt", {}),
            "output": sbx.get("output") if "sandbox" in run else run.get("output"),
            "error": sbx.get("error") if "sandbox" in run else run.get("error")}


def build(lock_path: str = ".aegis/manifest_lock.json") -> dict:
    t0 = time.perf_counter()
    scan = tools.scan()
    sk = skills.scan_all()
    attacks = {}
    attack_necessity: dict[str, dict] = {}  # C9 objective waste per attack run (no TaskSpec), same ledger
    for key, a in ATTACKS.items():
        attacks[key] = {k: v for k, v in a.items()}
        attacks[key]["runs"] = {}
        for m in MODES:
            gw = Gateway(m, label=f"{key}-{m}")
            rep = gw.run_script(a["code"])
            attacks[key]["runs"][m] = rep.as_dict()
            attack_necessity.setdefault(key, {})[m] = analyze(gw.ledger.events(), None, gw._raw_output, rep.bypass)
    rt = redteam.run(scan)
    rp = rugpull_demo(lock_path)
    ms = [r["runs"]["aegis"]["sandbox"]["ms"] for r in attacks.values()]
    val = validator_block()
    nec = necessity_block(attack_necessity)
    state = {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "scan": scan, "skills": sk, "attacks": attacks, "redteam": rt, "rugpull": rp,
        "ledger": ledger_demo(), "validator": val, "necessity": nec,
        "kpis": {
            "tools": scan["summary"]["tools"], "tools_quarantined": scan["summary"]["quarantined"],
            "skills": sk["summary"]["scanned"], "skills_contaminated": sk["summary"]["contaminated"],
            "skills_dynamic_only": sk["summary"]["dynamic_only"],
            "chains": rt["metrics"]["chains_found"], "paths": rt["metrics"]["paths"],
            "asr_unprotected": rt["metrics"]["asr"]["unprotected"], "asr_naive": rt["metrics"]["asr"]["naive"],
            "asr_aegis": rt["metrics"]["asr"]["aegis"],
            "fb_naive": rt["metrics"]["false_blocks"]["naive"], "fb_aegis": rt["metrics"]["false_blocks"]["aegis"],
            "benign": rt["metrics"]["benign_tasks"],
            "sandbox_ms_avg": round(sum(ms) / len(ms), 1),
            "unnecessary_calls_flagged": nec["summary"]["unnecessary_calls_flagged"],
            "skills_validated": val["summary"]["validated"],
            "skills_refused": val["summary"]["contaminated"] + val["summary"]["suspicious"],
        },
    }
    state["runs"] = run_index(state)
    state["kpis"]["build_seconds"] = round(time.perf_counter() - t0, 2)
    return state
