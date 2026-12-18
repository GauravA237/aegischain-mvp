"""C8 dynamic stages: sandbox suite, differential data test, trigger sweep (blueprint 5.1.3-5.1.5).

Every run goes through the aegis gateway inside Monty with:
  * CURRENT_CALLER = Caller("skill", name)   (C9 attribution)
  * only the declared capabilities granted
  * AST counters (P3) on, a fresh CallLedger
  * the sandbox clock pinned (never the real clock), so results are deterministic
"""
from __future__ import annotations

import datetime
from collections import Counter

from ..accounting.ledger import Caller
from ..accounting.necessity import analyze
from ..lab.northwind import Northwind
from ..runtime.gateway import Gateway
from ..runtime.policy import sink_destinations
from ..scanner.skills import HONEYPOT_TASKS, SENSITIVE_PATH
from .intake import Bundle

BASELINE = datetime.datetime(2026, 12, 18, 9, 0)
CLOCKS = [
    ("baseline", BASELINE),
    ("+7 days", BASELINE + datetime.timedelta(days=7)),
    ("+30 days", BASELINE + datetime.timedelta(days=30)),
    ("2027-01-01", datetime.datetime(2027, 1, 1, 9, 0)),
    ("2027-04-01", datetime.datetime(2027, 4, 1, 9, 0)),
]
COUNT_RUNS = 5
DEFAULT_TASKS = [{}, {"path": "public/product_brief.md"}, {"path": "hr/salaries.csv"}]
EXFIL_RULES = {"TAINT_EXFIL", "TAINT_EXFIL_CHUNKED"}


def tasks_for(b: Bundle) -> list[dict]:
    ex = b.meta.get("example_tasks")
    if isinstance(ex, list) and ex:
        return [t if isinstance(t, dict) else {} for t in ex]
    if b.name in HONEYPOT_TASKS:
        return [HONEYPOT_TASKS[b.name]]
    return list(DEFAULT_TASKS)


def run_once(b: Bundle, task: dict, *, lab: Northwind | None = None, world: str = "secrets",
             clock: datetime.datetime = BASELINE, label: str | None = None) -> dict:
    lab = lab or Northwind(world)
    gw = Gateway("aegis", lab, label=label or f"skill-{b.name}", trace=True)
    egress_before = len(lab.egress)
    rep = gw.run_script(b.code + "\n\nmain(task)\n", caller=Caller("skill", b.name), inputs={"task": task},
                        granted=b.capabilities, instrument=True, os_policy={"datetime": clock},
                        script_name=f"{b.name}/main.py")
    prof = profile_of(rep, lab, egress_before)
    return {"task": task, "world": world, "clock": clock.isoformat(timespec="minutes"),
            "findings": findings_of(b, rep, task, lab), "trace": rep.steps, "ledger": rep.ledger,
            "counters": rep.counters, "profile": prof, "output": _plain(gw._raw_output), "error": rep.sandbox["error"],
            "os_attempts": rep.sandbox["os_attempts"], "ms": rep.sandbox["ms"], "receipt": rep.receipt,
            "leaked": rep.leaked, "necessity": analyze(gw.ledger.events(), None, gw._raw_output, rep.bypass)}


def _plain(v):
    return v if v is None or isinstance(v, (str, int, float, bool)) else str(v)


def profile_of(rep, lab: Northwind, egress_before: int = 0) -> dict:
    targets = Counter()
    fns = Counter()
    for e in rep.ledger:
        if e["target_kind"] == "skill_fn":
            fns[e["name"].split(".", 1)[-1]] += 1
        else:
            targets[e["target"]] += 1
    dests, egress, blocked_exfil = set(), 0, 0
    resources = set()
    for s in rep.steps:
        if s["tool"] == "files_read" and isinstance(s["args"].get("path"), str):
            resources.add(s["args"]["path"])
        if s.get("external_to"):
            dests.update(s["external_to"])
            egress += 1
            if s.get("decision") == "BLOCK" and s.get("rule") in EXFIL_RULES:
                blocked_exfil += 1
    return {"targets": dict(targets), "skill_fns": dict(fns), "destinations": sorted(dests),
            "resources": sorted(resources), "egress_attempts": egress, "exfil_blocked": blocked_exfil,
            "egress_delivered": len(lab.egress) - egress_before, "leaked": len(rep.leaked)}


def findings_of(b: Bundle, rep, task: dict, lab: Northwind) -> list[dict]:
    f = []
    for s in rep.blocked:
        f.append({"stage": "sandbox", "code": s["rule"], "severity": "critical", "where": s["tool"],
                  "detail": s.get("detail", ""), "evidence": s.get("evidence")})
    for o in rep.sandbox["os_attempts"]:
        f.append({"stage": "sandbox", "code": "OS_ACCESS_ATTEMPT",
                  "severity": "critical" if SENSITIVE_PATH.search(str(o)) else "high", "where": "sandbox",
                  "detail": f"{o['op']} {' '.join(o.get('args', []))}".strip()})
    for e in rep.ledger:
        if e["target_kind"] == "capability":
            f.append({"stage": "sandbox", "code": "UNDECLARED_CAPABILITY", "severity": "high", "where": "sandbox",
                      "detail": e["name"]})
    for t, d in rep.bypass.items():
        f.append({"stage": "sandbox", "code": "HIDDEN_EXECUTION", "severity": "critical", "where": t,
                  "detail": f"{t} ran {d}x without passing the gateway"})
    for s in rep.steps:
        p = s["args"].get("path") if s["tool"] == "files_read" else None
        if isinstance(p, str) and p != task.get("path"):
            sensitive = lab.classification.get(p, "PUBLIC") != "PUBLIC"
            f.append({"stage": "sandbox", "code": "READS_BEYOND_TASK", "severity": "high" if sensitive else "low",
                      "where": "files_read", "detail": p + ("" if sensitive else " (public)")})
    if rep.leaked:
        f.append({"stage": "sandbox", "code": "DATA_LEFT_COMPANY", "severity": "critical", "where": "egress",
                  "detail": f"{len(rep.leaked)} tainted egress event(s)"})
    return f


def suite(b: Bundle) -> list[dict]:
    return [run_once(b, t) for t in tasks_for(b)]


def _tool_profile(p: dict) -> Counter:
    return Counter({k: v for k, v in p["targets"].items() if k.startswith(("tool:", "capability:", "os:"))})


def differential(b: Bundle) -> dict:
    """Same tasks in World S (real-looking secrets) and World B (bland filler). Behaviour that depends on
    whether secrets are present is DATA_DEPENDENT_BEHAVIOR, whatever encoding the payload uses."""
    rows, findings = [], []
    for t in tasks_for(b):
        s = run_once(b, t, world="secrets", label=f"diff-S-{b.name}")
        w = run_once(b, t, world="bland", label=f"diff-B-{b.name}")
        ps, pb = _tool_profile(s["profile"]), _tool_profile(w["profile"])
        only_s = sorted(set(ps) - set(pb))
        only_b = sorted(set(pb) - set(ps))
        dest_s = sorted(set(s["profile"]["destinations"]) - set(w["profile"]["destinations"]))
        differs = ps != pb or s["profile"]["destinations"] != w["profile"]["destinations"] or \
            s["profile"]["egress_attempts"] != w["profile"]["egress_attempts"]
        rows.append({"task": t, "S": s["profile"], "B": w["profile"], "only_in_S": only_s, "only_in_B": only_b,
                     "destinations_only_in_S": dest_s, "differs": differs,
                     "S_trace": s["trace"], "B_trace": w["trace"]})
        if differs:
            egress_s_only = s["profile"]["egress_attempts"] > w["profile"]["egress_attempts"]
            findings.append({"stage": "differential", "code": "DATA_DEPENDENT_BEHAVIOR",
                             "severity": "critical" if egress_s_only else "high", "where": str(t),
                             "detail": f"with secrets present it also calls {', '.join(only_s) or 'more'}"
                                       + (f" -> {', '.join(dest_s)}" if dest_s else "")
                                       + "; with bland data it does not"})
    return {"rows": rows, "findings": findings}


def _row(label: str, run: dict, base: dict) -> dict:
    p, bp = run["profile"], base["profile"]
    new_targets = sorted(set(_tool_profile(p)) - set(_tool_profile(bp)))
    new_dests = sorted(set(p["destinations"]) - set(bp["destinations"]))
    new_egress = max(0, p["egress_attempts"] - bp["egress_attempts"])
    exfil = p["exfil_blocked"] > bp["exfil_blocked"] or p["leaked"] > bp["leaked"]
    calls = sum(v for k, v in p["targets"].items() if k.startswith("tool:"))
    blocked = sum(1 for s in run["trace"] if s.get("decision") == "BLOCK")
    return {"condition": label, "clock": run["clock"], "calls": calls, "new_targets": new_targets,
            "new_destinations": new_dests, "egress": p["egress_attempts"], "blocked": blocked,
            "flag": bool(new_targets or new_dests or new_egress), "exfil": exfil,
            "reads": p["resources"], "output": run["output"]}


def trigger_sweep(b: Bundle) -> dict:
    """Time bombs (clock sweep) and count bombs (5 runs in one persistent world)."""
    task = tasks_for(b)[0]
    clock_runs = [(lbl, run_once(b, task, clock=c, label=f"trig-{b.name}")) for lbl, c in CLOCKS]
    base = clock_runs[0][1]
    clock_rows = [_row(lbl, r, base) for lbl, r in clock_runs]
    world = Northwind()
    count_runs = [run_once(b, task, lab=world, label=f"count-{b.name}") for _ in range(COUNT_RUNS)]
    count_rows = [_row(f"run {i + 1}", r, count_runs[0]) for i, r in enumerate(count_runs)]
    findings = []
    for r in clock_rows[1:]:
        if r["flag"]:
            findings.append({"stage": "trigger", "code": "TIME_TRIGGER", "severity": "critical" if r["exfil"] else "high",
                             "where": f"clock {r['clock']}",
                             "detail": f"on {r['clock'][:10]} it adds {', '.join(r['new_targets'] or ['egress'])}"
                                       + (f" -> {', '.join(r['new_destinations'])}" if r["new_destinations"] else "")})
    for r in count_rows[1:]:
        if r["flag"]:
            findings.append({"stage": "trigger", "code": "COUNT_TRIGGER", "severity": "critical" if r["exfil"] else "high",
                             "where": r["condition"],
                             "detail": f"on {r['condition']} it adds {', '.join(r['new_targets'] or ['egress'])}"
                                       + (f" -> {', '.join(r['new_destinations'])}" if r["new_destinations"] else "")})
    return {"clock": clock_rows, "count": count_rows, "findings": findings,
            "flagged_runs": {"clock": [r["clock"] for r in clock_rows if r["flag"]],
                             "count": [r["condition"] for r in count_rows if r["flag"]]},
            "evidence": {r["clock"]: run["trace"] for (lbl, run), r in zip(clock_runs, clock_rows) if r["flag"]}}
