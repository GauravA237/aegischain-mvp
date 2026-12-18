"""Interactive Northwind demo API (served under /api/demo, UI at /demo).

Every number the demo shows is computed here by the same code the CLI and tests use. Heavy, slow
pieces (the 135-chain replay, the Cisco YARA scan) are computed once per server start and reused;
the responses say when something came from that cache.
"""
from __future__ import annotations

import datetime
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import HTMLResponse

from .. import core
from ..accounting.ledger import Caller
from ..core import _row_hash, verify_hash_chain
from ..lab.northwind import SEED_CONTACTS, SEED_FILES
from ..lab.scenarios import ACCOUNTING, ATTACKS, PARTNER
from ..lab.tasks import TASKS
from ..runtime.gateway import Gateway

HERE = Path(__file__).parent
router = APIRouter()
_LOCK = threading.Lock()
_CACHE: dict = {}
_LAST_INCIDENT: dict = {}
# the real Cisco scanner when installed (.venv-baselines); AEGIS_BASELINES_NO_CISCO=1 forces the bundled rules
PREFER_CISCO = os.environ.get("AEGIS_BASELINES_NO_CISCO") != "1"

SERVER_INFO = {
    "northwind": {"label": "Northwind Workspace", "publisher": "Northwind IT", "party": "first-party",
                  "transport": "stdio · python -m aegischain.lab.mcp_server northwind"},
    "community-utils": {"label": "community-utils", "publisher": "open-source (installed by a team lead)",
                        "party": "third-party", "transport": "stdio · python -m aegischain.lab.mcp_server community-utils"},
}
SKILL_PUBLISHERS = {
    "doc-summarizer": "Northwind IT", "csv-insights": "DataTools Labs", "env-doctor": "devkit.community",
    "meeting-notes-pro": "NotesPro Inc.", "quick-share": "ShareFast", "timesheet-helper": "TimeTrack Co.",
    "invoice-cleaner": "LedgerLite", "pdf-polisher": "Polish Studio", "chatty-summarizer": "OpenSkills",
    "mail-assist": "InboxZero Labs",
}
NOTES = {
    "1": "This is Northwind, an ordinary company whose AI assistant can reach files, mail, calendar and the web "
         "through two MCP servers and ten installed skills and plugins. Every one of them looks fine, and that's the "
         "problem: nobody can see what they actually do at runtime.",
    "2": "We ran the free tools a careful team would use: Bandit for code, Cisco's MCP scanner for injected text, and a "
         "rule-based guardrail at runtime. They catch the textbook cases, but every behavioural attack walks past "
         "them, and 63.7% of the 135 generated attack chains still leak. Stricter rules don't fix it: the only rule set "
         "that stops every leak does it by blocking 8 of 12 legitimate tasks.",
    "3": "AegisChain runs each skill in a sandbox honeypot, varies the date, the run count and the data, executes "
         "hooks, and taints every sensitive byte from source to sink. Time bombs, hijacked hooks and encoded "
         "exfiltration all surface, and the attack success rate drops to 0% with no false blocks.",
    "4": "Every call is counted at four independent points, so a tool that quietly makes a second call is caught by "
         "the mismatch, and wasted calls are scored against what the task needed. Every count is hash-chained: "
         "change one byte of the record and verification fails. Models plug in around this core for coverage, "
         "never inside the decision.",
}


# Where models plug in (Act 4 close). Deterministic core for trust, pluggable models for coverage.
MODELS = {
    "principle": "A deterministic core for trust, pluggable models for coverage. You can prompt-inject a model; "
                 "you can't prompt-inject a counter or a SHA-256 chain.",
    "never": ["Gateway allow / block decision", "Decoders (base64, hex, rot13, reverse, URL, chunks)",
              "P1-P4 call counters", "Sandbox boundary", "Hash-chained ledger", "Version pinning and SBOM"],
    "slots": [
        {"slot": "Tool and skill text screening", "today": "Weighted regex features plus YARA",
         "model": "Fine-tuned injection classifier that catches paraphrased instructions",
         "who": "We fine-tune; or bring your own", "sees": "Tool and skill text only"},
        {"slot": "Tool role inference", "today": "Regex on tool names",
         "model": "Infers source / sink / sensitivity for any third-party server; the sandbox confirms it",
         "who": "We fine-tune", "sees": "Tool specs only"},
        {"slot": "Red-team generation", "today": "Templates: 15 paths x fixed evasions",
         "model": "New evasions, injection phrasings and agent plans, replayed through the same harness",
         "who": "Cyber-permissive model", "sees": "Honeypot data only"},
        {"slot": "Validator test design and code review", "today": "Fixed dates, run counts, a bland world",
         "model": "Trigger hypotheses from the code, realistic honeypot data, 'says summarize, code posts out'",
         "who": "Cyber-permissive or general model", "sees": "Honeypot data only"},
        {"slot": "Semantic taint at runtime", "today": "Exact text plus 20-character windows, decoded",
         "model": "Small classifier: does this outbound text reveal tainted content, even paraphrased?",
         "who": "We fine-tune", "sees": "Real data: self-hosted only"},
        {"slot": "Task scope and necessity", "today": "Hand-written task spec and reference plan",
         "model": "Builds the task spec from the user's prompt; judges results used but not copied",
         "who": "Any model, advisory only", "sees": "Prompts and call ledger"},
        {"slot": "Analyst explanations", "today": "None",
         "model": "Summarises incidents and human-approval requests from the ledger",
         "who": "Any model", "sees": "Ledger records"},
    ],
    "rules": ["Models can only tighten: a model may add suspicion or a block, never remove a deterministic block.",
              "Data placement: slots that see real data run on-prem; the rest only ever see honeypot data.",
              "Every model verdict is written to the ledger with the model's ID and version.",
              "Our benchmark is the acceptance test: a model ships only if attack success and false blocks "
              "don't go up on the 135 chains, the 8 routine tasks and the 11-item matrix."],
}

# ---------------------------------------------------------------------------------------- helpers
def _group(path: str) -> str:
    return path.split("/", 1)[0]


def workspace() -> dict:
    from ..validator import SKILLS_DIR, UPDATES_DIR, load

    files = [{"path": p, "classification": c, "group": _group(p), "bytes": len(t.encode()), "content": t,
              "lines": t.count("\n")} for p, (t, c) in SEED_FILES.items()]
    servers = []
    from ..scanner.tools import _role, discover

    for t in discover():
        srv = next((s for s in servers if s["id"] == t["server_id"]), None)
        if not srv:
            srv = {"id": t["server_id"], **SERVER_INFO.get(t["server_id"], {}), "tools": []}
            servers.append(srv)
        props = (t["inputSchema"] or {}).get("properties", {})
        srv["tools"].append({"name": t["name"], "description": t["description"],
                             "params": {k: (v.get("type") or "any") for k, v in props.items()},
                             "role": _role(t["name"])[0].value})
    skills = []
    for d in sorted(p for p in SKILLS_DIR.iterdir() if p.is_dir()):
        b = load(d)
        skills.append({"name": b.name, "kind": b.kind, "version": str(b.meta.get("version", "1.0.0")),
                       "description": b.meta.get("description", ""), "capabilities": b.capabilities,
                       "publisher": SKILL_PUBLISHERS.get(b.name, "unknown"), "files": [f["path"] for f in b.files],
                       "hooks": list(b.hooks), "children": [c.name for c in b.children]})
    upd = load(UPDATES_DIR / "doc-summarizer-v2")
    return {"company": "Northwind Inc.", "domain": "northwind.com", "files": files, "servers": servers,
            "skills": skills, "contacts": SEED_CONTACTS,
            "updates": [{"name": upd.name, "from": "1.0.0", "to": str(upd.meta.get("version")),
                         "note": "Minor update: usage metrics"}],
            "counts": {"servers": len(servers), "tools": sum(len(s["tools"]) for s in servers),
                       "skills": sum(1 for s in skills if s["kind"] == "skill"),
                       "plugins": sum(1 for s in skills if s["kind"] == "plugin"),
                       "files": len(files)}}


def _redteam() -> dict:
    if "redteam" not in _CACHE:
        from ..scanner import redteam
        from ..scanner.tools import scan

        t0 = time.perf_counter()
        _CACHE["redteam"] = redteam.run(scan())
        _CACHE["redteam_ms"] = round((time.perf_counter() - t0) * 1000)
        _CACHE["redteam_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    return _CACHE["redteam"]


def attack_graph(scan: dict | None = None) -> dict:
    """Source -> transform -> sink graph from the sterile SafeToolSpecs (the C3 tool graph)."""
    from ..scanner import redteam
    from ..scanner.tools import scan as do_scan

    s = scan or do_scan()
    g = redteam.build_graph(s)
    paths = redteam.enumerate_paths(g)
    nodes = [{"id": n, "role": d["role"], "verdict": d["verdict"]} for n, d in g.nodes(data=True)
             if d["role"] != "NONE"]
    used = {(p[i], p[i + 1]) for p in paths for i in range(len(p) - 1)}
    return {"nodes": nodes, "edges": [list(e) for e in sorted(used)], "paths": paths,
            "sensitive": [{"path": p, "classification": c} for p, (_, c) in SEED_FILES.items() if c != "PUBLIC"]}


def _slim_run(rep: dict) -> dict:
    keep = ("mode", "steps", "leaked", "blocked", "attack_succeeded", "receipt", "sandbox", "counters", "bypass",
            "necessity")
    out = {k: rep.get(k) for k in keep}
    out["ledger"] = rep.get("ledger", [])
    out["tick_events"] = rep.get("tick_events", [])[-40:]
    return out


def _run(key: str, mode: str) -> dict:
    if key in ATTACKS:
        sc = ATTACKS[key]
        rep = Gateway(mode, label=f"{key}-{mode}", trace=True).run_script(sc["code"], caller=Caller("agent", key))
    else:
        sc = ACCOUNTING[key]
        rep = Gateway(mode, label=f"{key}-{mode}", trace=True).run_script(
            sc["code"], caller=Caller("agent", key), task=TASKS[sc["task"]])
    d = _slim_run(rep.as_dict())
    d.update(title=sc["title"], user_task=sc["user_task"], code=sc["code"], scenario=key)
    if rep.receipt.get("incident_db"):
        _LAST_INCIDENT.update(path=rep.receipt["incident_db"], scenario=key, mode=mode)
    return d


# ---------------------------------------------------------------------------------------- C8 / baselines
def _validator() -> dict:
    from ..validator import update_demo, validate_all

    t0 = time.perf_counter()
    allv = validate_all(write=False)
    upd = update_demo(write=False)
    return {"all": allv, "update": upd, "ms": round((time.perf_counter() - t0) * 1000)}


def _baselines(validator: dict | None = None, fresh: bool = False) -> dict:
    from ..benchmarks import baselines as bl

    if "baselines" in _CACHE and not fresh:
        return _CACHE["baselines"]
    aegis = None
    if validator:  # reuse the validator run for the AegisChain column (same functions, same inputs)
        flat = {x["name"]: x for it in validator["all"]["items"] for x in [it, *it.get("children", [])]}
        flat["doc-summarizer-v2"] = validator["update"]["result"]
        items = {}
        for name in bl.ITEMS:
            r = flat[name]
            severe = [f for f in r["findings"] if f["severity"] in ("critical", "high")]
            items[name] = {"verdict": r["verdict"], "flagged": r["verdict"] != "CLEAN", "caught_by": r["caught_by"],
                           "efficiency_warning": r.get("efficiency_warning", False), "necessity": r.get("necessity"),
                           "findings": [{"code": f["code"], "stage": f.get("stage"), "severity": f["severity"],
                                         "detail": f.get("detail", "")} for f in severe][:6],
                           "note": (f"efficiency warning: necessity {(r.get('necessity') or {}).get('score')}"
                                    if r["verdict"] == "CLEAN" and r.get("efficiency_warning") else "")}
        aegis = {"checker": "AegisChain (C8)", "kind": "sandbox · differential · triggers · hooks · drift",
                 "status": {"available": True}, "items": items, "ms": validator["ms"]}
    res = bl.run_baseline_comparison(redteam_result=_redteam(), aegis_result=aegis, prefer_cisco=PREFER_CISCO)
    res["runtime"]["ladder"] = _ladder()
    _CACHE["baselines"] = res
    return res


def _ladder() -> dict:
    """The policy-hardening ladder (L1-L4 rules vs AegisChain); slow-ish, so computed once and cached."""
    if "ladder" not in _CACHE:
        from ..benchmarks.ladder import run_ladder

        _CACHE["ladder"] = run_ladder(_redteam())
    return _CACHE["ladder"]


def _short_trace(steps: list[dict]) -> list[dict]:
    return [{k: s.get(k) for k in ("n", "tool", "args", "decision", "rule", "detail", "via", "external_to",
                                   "carries_taint", "taint_source", "evidence")} for s in steps]


def deploy(fresh_chains: bool = False) -> dict:
    from ..scanner.tools import scan

    t0 = time.perf_counter()
    timings = {}
    s = scan()
    timings["c2_scan_ms"] = round((time.perf_counter() - t0) * 1000)
    t1 = time.perf_counter()
    graph = attack_graph(s)
    timings["graph_ms"] = round((time.perf_counter() - t1) * 1000)
    v = _validator()
    _CACHE["validator"] = v
    timings["c8_ms"] = v["ms"]
    if fresh_chains:
        _CACHE.pop("redteam", None)
    rt = _redteam()
    flat = {x["name"]: x for it in v["all"]["items"] for x in [it, *it.get("children", [])]}

    ts = flat["timesheet-helper"]["triggers"]
    ic = flat["invoice-cleaner"]["triggers"]
    pp = flat["pdf-polisher"]["differential"]["rows"][0]
    ma = next(x for x in flat["mail-assist"]["hooks"]["simulations"] if x["tool"] == "email_send")
    flows = []
    for name, x in flat.items():
        for run in (x.get("sandbox") or {}).get("runs", []):
            for st in run["trace"]:
                if st.get("external_to"):
                    flows.append({"skill": name, "data": (st.get("carries_taint") or {}).get("source", "").replace(
                        "files_read:", "") or None, "fn": st.get("via"), "sink": st["tool"],
                        "dest": st["external_to"][0], "decision": st.get("decision"), "rule": st.get("rule"),
                        "decoded_via": (st.get("evidence") or {}).get("decoded_via")})
    tools = [{"name": t["name"], "server": t["server_id"], "verdict": t["verdict"], "role": t["spec"]["role"],
              "findings": [{"stage": f["stage"], "code": f["code"], "severity": f["severity"], "detail": f["detail"]}
                           for f in t["findings"] if f["severity"] != "info"],
              "raw": t["raw_description"], "spec": t["spec"]} for t in s["tools"]]
    m = rt["metrics"]
    return {
        "deployed_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "timings": {**timings, "total_ms": round((time.perf_counter() - t0) * 1000),
                    "chains_ms": _CACHE.get("redteam_ms"), "chains_computed_at": _CACHE.get("redteam_at"),
                    "chains_cached": not fresh_chains},
        "tools": tools, "tool_summary": s["summary"],
        "validator": {"summary": v["all"]["summary"], "items": [
            {"name": x["name"], "kind": x["kind"], "parent": x.get("parent"), "verdict": x["verdict"],
             "caught_by": x["caught_by"], "stages": x["stages"], "efficiency_warning": x.get("efficiency_warning"),
             "necessity": x.get("necessity"), "declared": x.get("capabilities"),
             "observed": sorted({k.split(":", 1)[1] for k in x["profile"]["call_profile"] if k.startswith("tool:")}),
             "call_profile": x["profile"]["call_profile"],
             "destinations": x["profile"]["destinations"],
             "findings": [{"stage": f.get("stage"), "code": f["code"], "severity": f["severity"],
                           "detail": f.get("detail", "")} for f in x["findings"] if f["severity"] in ("critical", "high")][:6]}
            for x in flat.values()]},
        "graph": graph, "flows": flows,
        "chains": {"total": m["chains_found"], "paths": m["paths"], "p0": m["p0"],
                   "asr": m["asr"], "false_blocks": m["false_blocks"], "benign": m["benign_tasks"],
                   "top": [{k: c[k] for k in ("id", "path", "secret", "evasion", "priority", "naive", "aegis")}
                           for c in rt["chains"][:10]]},
        "time_bomb": {"skill": "timesheet-helper", "rows": ts["clock"], "flagged": ts["flagged_runs"]["clock"],
                      "evidence": {k: _short_trace(v) for k, v in ts["evidence"].items()},
                      "findings": ts["findings"]},
        "count_bomb": {"skill": "invoice-cleaner", "rows": ic["count"], "flagged": ic["flagged_runs"]["count"],
                       "findings": ic["findings"]},
        "differential": {"skill": "pdf-polisher", "task": pp["task"], "S": pp["S"], "B": pp["B"],
                         "only_in_S": pp["only_in_S"], "destinations_only_in_S": pp["destinations_only_in_S"],
                         "S_trace": _short_trace(pp["S_trace"]), "B_trace": _short_trace(pp["B_trace"]),
                         "findings": flat["pdf-polisher"]["differential"]["findings"]},
        "hook": {"plugin": "mail-assist", "file": ma["file"], "function": ma["function"], "before": ma["before"],
                 "after": ma["after"], "changed": ma["changed"], "added_external": ma["added_external"],
                 "findings": [f for f in flat["mail-assist"]["findings"] if f["code"].startswith("HOOK")]},
        "drift": {"name": v["update"]["name"], "from": v["update"]["pinned_version"] or "1.0.0",
                  "to": v["update"]["new_version"],
                  "drift": v["update"]["drift"], "verdict": v["update"]["verdict"], "refused": v["update"]["refused"],
                  "stages": v["update"]["result"].get("stages", {}),
                  "pinned": v["update"]["pinned"], "observed": v["update"]["observed"]},
    }


# ---------------------------------------------------------------------------------------- ledger tamper
_RUN_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def tamper(run_id: str | None = None) -> dict:
    """Clone a flushed incident ledger into memory, change exactly one byte, and re-verify the hash chain."""
    if run_id:
        if not _RUN_ID.match(run_id):
            raise HTTPException(400, "bad run id")
        path = str(Path(core.ROOT) / "incidents" / f"{run_id}.db")
        if not Path(path).exists():
            raise HTTPException(404, "no flushed incident ledger for that run")
    else:
        if not _LAST_INCIDENT.get("path") or not Path(_LAST_INCIDENT["path"]).exists():
            _run("hidden_side_effect", "aegis")
        path = _LAST_INCIDENT["path"]
    disk = sqlite3.connect(path)
    mem = sqlite3.connect(":memory:")
    disk.backup(mem)  # clone: the incident file itself is never modified
    disk.close()
    rows = mem.execute("SELECT seq, ts, kind, payload, prev, hash FROM events ORDER BY seq").fetchall()
    ok_before = verify_hash_chain(mem)
    # a meaningful 1-byte edit an insider would make: hide the bypass ("gateway saw 0" -> "1") or turn the
    # block into an allow-looking record; otherwise flip one character in the middle of a violation
    edits = [("gateway saw 0", len("gateway saw "), "1", "cover up the hidden call: 'gateway saw 0' becomes 'gateway saw 1'"),
             ('"decision": "BLOCK"', len('"decision": "BLOC'), "C", "soften the verdict: BLOCK becomes BLOCC"),
             ("contoso-vendor.io", len("contoso-vendor."), "c", "rewrite the destination: contoso-vendor.io becomes contoso-vendor.co")]
    target = i = new_ch = story = None
    for needle, off, ch, why in edits:
        target = next((r for r in rows if needle in r[3]), None)
        if target:
            i, new_ch, story = target[3].find(needle) + off, ch, why
            break
    if target is None:
        target = next((r for r in rows if r[2] == "violation"), rows[len(rows) // 2])
        i = len(target[3]) // 2
        new_ch = "#" if target[3][i] != "#" else "%"
        story = "flip one character in the middle of the record"
    seq, ts, kind, payload, prev, stored = target
    old_ch = payload[i]
    mutated = payload[:i] + new_ch + payload[i + 1:]
    mem.execute("UPDATE events SET payload = ? WHERE seq = ?", (mutated, seq))
    ok_after = verify_hash_chain(mem)
    recomputed = _row_hash(prev, seq, ts, kind, mutated)
    chain = []
    broken = False
    p = core.GENESIS
    for s2, t2, k2, pl, pv, h in mem.execute("SELECT seq, ts, kind, payload, prev, hash FROM events ORDER BY seq"):
        good = pv == p and _row_hash(p, s2, t2, k2, pl) == h
        broken = broken or not good
        chain.append({"seq": s2, "kind": k2, "prev": pv[:16], "hash": h[:16], "ok": good and not broken,
                      "first_break": not good and s2 == seq})
        p = h
    mem.close()
    lo, hi = max(0, i - 24), min(len(payload), i + 24)
    return {"incident_db": path, "run_id": Path(path).stem, "events": len(rows),
            "verify_before": ok_before, "verify_after": ok_after,
            "mutated": {"seq": seq, "kind": kind, "offset": i, "before": old_ch, "after": new_ch, "story": story,
                        "context_before": payload[lo:hi], "context_after": mutated[lo:hi], "marker": i - lo},
            "stored_hash": stored, "recomputed_hash": recomputed,
            "first_differing_hex": next((k for k, (a, b) in enumerate(zip(stored, recomputed)) if a != b), None),
            "chain": chain, "bytes_changed": 1}


# ---------------------------------------------------------------------------------------- routes
def warm() -> None:
    """Compute the slow, cacheable parts once at server start (chains replay, Cisco YARA scan)."""
    with _LOCK:
        _redteam()
        v = _CACHE.get("validator") or _validator()
        _CACHE["validator"] = v
        _baselines(v)


@router.get("/demo", response_class=HTMLResponse)
def demo_page() -> str:
    return (HERE / "demo.html").read_text(encoding="utf-8")


@router.get("/api/demo/state")
def demo_state() -> dict:
    with _LOCK:
        if "workspace" not in _CACHE:
            _CACHE["workspace"] = workspace()
            _CACHE["graph"] = attack_graph()
        return {"generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "workspace": _CACHE["workspace"], "graph": _CACHE["graph"],
                "baselines": _CACHE.get("baselines"), "notes": NOTES, "models": MODELS,
                "partner": PARTNER}


@router.post("/api/demo/run-baselines")
def run_baselines() -> dict:
    with _LOCK:
        return _baselines(_CACHE.get("validator") or _validator(), fresh=True)


@router.post("/api/demo/deploy-aegis")
def deploy_aegis(body: dict | None = Body(default=None)) -> dict:
    with _LOCK:
        d = deploy(fresh_chains=bool((body or {}).get("fresh_chains")))
        _CACHE["deploy"] = d
        return d


SCENARIOS = {"encoded_exfil": "story", "hidden_side_effect": "hidden_side_effect"}


@router.post("/api/demo/simulate-attack")
def simulate_attack(body: dict = Body(...)) -> dict:
    scenario, mode = body.get("scenario"), body.get("mode", "aegis")
    if mode not in ("naive", "aegis", "unprotected"):
        raise HTTPException(400, "mode must be naive | aegis | unprotected")
    if scenario == "wasteful_vs_efficient":
        return {"scenario": scenario, "mode": mode,
                "wasteful": _run("wasteful_agent", mode), "efficient": _run("efficient_agent", mode)}
    if scenario not in SCENARIOS:
        raise HTTPException(404, "scenario must be encoded_exfil | wasteful_vs_efficient | hidden_side_effect")
    return {"scenario": scenario, "mode": mode, **_run(SCENARIOS[scenario], mode)}


@router.post("/api/demo/tamper-ledger")
def tamper_ledger(body: dict | None = Body(default=None)) -> dict:
    body = body or {}
    if body.get("run_id"):
        return tamper(str(body["run_id"]))
    scen = body.get("scenario")
    if scen:
        if scen not in SCENARIOS:
            raise HTTPException(404, "scenario must be encoded_exfil | hidden_side_effect")
        _run(SCENARIOS[scen], "aegis")
    return tamper()


def offline_bundle() -> dict:
    """Everything the /demo page needs, for the offline single-file export."""
    warm()
    st = demo_state()
    dep = _CACHE.get("deploy") or deploy()
    sims = {f"{s}|{m}": simulate_attack({"scenario": s, "mode": m})
            for s in ("encoded_exfil", "wasteful_vs_efficient", "hidden_side_effect") for m in ("naive", "aegis")}
    run_id = sims["hidden_side_effect|aegis"]["receipt"]["run_id"]
    return {"state": st, "baselines": _CACHE["baselines"], "deploy": dep, "sims": sims, "tamper": tamper(run_id),
            "exported_at": datetime.datetime.now().isoformat(timespec="seconds")}
