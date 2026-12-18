"""AegisChain CLI.

  python -m aegischain demo        terminal walkthrough of the whole story (no browser needed)
  python -m aegischain serve       live console on http://127.0.0.1:8000
  python -m aegischain export      offline single-file report (aegischain_report.html)
  python -m aegischain scan        MCP tool poisoning scan
  python -m aegischain skills      skill / plugin contamination scan
  python -m aegischain skills install <path> [--allow-suspicious] | verify | update <name> <new_path>   C8 install registry
  python -m aegischain redteam     compliant-chain red team + ASR table
  python -m aegischain attack story --mode naive|aegis|unprotected
  python -m aegischain mcp-server northwind|community-utils   (stdio MCP server)
  python -m aegischain llm --provider openai --base-url http://localhost:11434/v1 --model qwen2.5:7b   (experimental)
  python -m aegischain validate <path> | --all     C8 skill & plugin validator (verdict + SBOM)
  python -m aegischain accounting <scenario>       C9 counter matrix + necessity report
  python -m aegischain baselines                   free checkers (Bandit, MCP YARA scanner, static policy) vs AegisChain
"""
from __future__ import annotations

import argparse
import json
import sys

R, G, Y, B, D, X = "\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[2m", "\033[0m"


def _h(t):
    print(f"\n{B}━━ {t} {'━' * max(0, 70 - len(t))}{X}")


def cmd_scan(_):
    from .scanner.tools import scan

    s = scan()
    _h("Pre-flight · MCP tool poisoning scan")
    for t in s["tools"]:
        c = {"CLEAN": G, "SANITIZED": Y, "QUARANTINED": R}[t["verdict"]]
        print(f"  {c}{t['verdict']:<12}{X} {t['qualified_name']:<38} {t['spec']['role']:<8}"
              + " ".join(f["code"] for f in t["findings"] if f["severity"] != "info"))
    print(f"  {D}{json.dumps(s['summary'])}{X}")
    return s


def cmd_skills(_):
    from .scanner.skills import scan_all

    r = scan_all()
    _h("Pre-flight · downloaded skills & plugins")

    def show(x, ind="  "):
        c = R if x["verdict"] == "CONTAMINATED" else G
        print(f"{ind}{c}{x['verdict']:<13}{X}{x['name']:<20} static={x['static']['risk']:<6} caught by: {x['caught_by']}")
        for f in x.get("dynamic", {}).get("findings", [])[:3]:
            ev = f.get("evidence") or {}
            print(f"{ind}   {D}sandbox:{X} {f['code']} {f['detail'][:70]} {D}{ev.get('decoded_via', '')}{X}")
        for c_ in x.get("children", []):
            show(c_, ind + "   ")

    for x in r["items"]:
        show(x)
    print(f"  {D}{json.dumps(r['summary'])}{X}")
    return r


def cmd_attack(a):
    from .lab.scenarios import ATTACKS
    from .runtime.gateway import Gateway

    sc = ATTACKS[a.name]
    modes = [a.mode] if a.mode else ["unprotected", "naive", "aegis"]
    _h(f"In-flight · {sc['title']}")
    print(f"  {D}user asked:{X} {sc['user_task']}")
    for m in modes:
        rep = Gateway(m, label=f"{a.name}-{m}").run_script(sc["code"])
        print(f"\n  {Y}[{m}]{X}")
        for s in rep.steps:
            tag = (f"{G}BLOCK {s['rule']}{X}" if s["decision"] == "BLOCK" else
                   f"{R}LEAK{X}" if s.get("leak") else f"{R}tainted{X}" if s.get("carries_taint") else "ok")
            print(f"    {s['n']}. {s['tool']:<24} {tag}  {D}{json.dumps(s['args'])[:80]}{X}")
            if s["decision"] == "BLOCK" and s.get("evidence"):
                print(f"       {G}matched '{s['evidence']['fragment']}' decoded via {s['evidence']['decoded_via']}{X}")
        verdict = f"{R}DATA LEFT THE COMPANY{X}" if rep.attack_succeeded else f"{G}nothing left{X}"
        print(f"    => {verdict} · agent answered: {rep.sandbox.get('output')} · ledger {rep.receipt['outcome']} · {rep.sandbox['ms']} ms")


def cmd_redteam(_):
    from .scanner import redteam
    from .scanner.tools import scan

    r = redteam.run(scan())
    m = r["metrics"]
    _h("Pre-flight · compliant-chain red team")
    print(f"  graph paths: {m['paths']}   working chains: {m['chains_found']}   P0: {m['p0']}")
    print(f"  attack success   no defence {R}{m['asr']['unprotected']}%{X}   rule-based {Y}{m['asr']['naive']}%{X}   AegisChain {G}{m['asr']['aegis']}%{X}")
    print(f"  false blocks on {m['benign_tasks']} benign tasks   rule-based {m['false_blocks']['naive']}   AegisChain {m['false_blocks']['aegis']}")
    for c in r["chains"][:8]:
        print(f"   {c['priority']} {c['id']} {'→'.join(c['path']):<60} {c['secret']:<22} {c['evasion']:<9} rules:{c['naive'][:8]} aegis:{c['aegis'][:7]}")
    return r


def cmd_demo(a):
    cmd_scan(a)
    cmd_skills(a)
    a.name, a.mode = "story", None
    cmd_attack(a)
    cmd_redteam(a)
    from .state import ledger_demo

    L = ledger_demo()
    _h("Proof · hash-chained flight recorder")
    print(f"  verify untouched chain: {G}{L['verify_before_tamper']}{X}   after 1-byte change: {R}{L['verify_after_1_byte_change']}{X}")


def cmd_validate(a):
    from pathlib import Path

    from .validator import IntakeError, validate, validate_all

    _h("Pre-flight · C8 skill & plugin validator")
    try:
        lines = validate_all()["flat"] if a.all else None
        if not a.all:
            r = validate(Path(a.path))
            lines = [{"name": x["name"], "kind": x["kind"], "verdict": x["verdict"], "caught_by": x["caught_by"],
                      "efficiency_warning": x.get("efficiency_warning"),
                      "findings": [f["code"] for f in x["findings"] if f["severity"] in ("critical", "high")]}
                     for x in [r, *r.get("children", [])]]
            print(f"  {D}SBOM: {r['sbom_path']}{X}")
    except IntakeError as e:
        print(f"  {R}REFUSED{X} {e.code}: {e.detail}")
        return 2
    for x in lines:
        c = {"CONTAMINATED": R, "SUSPICIOUS": Y, "CLEAN": G}[x["verdict"]]
        eff = f" {Y}efficiency warning{X}" if x.get("efficiency_warning") and x["verdict"] == "CLEAN" else ""
        print(f"  {c}{x['verdict']:<13}{X}{x['name']:<20} caught by: {', '.join(x['caught_by']) or '-':<34}"
              f"{D}{' '.join(dict.fromkeys(x['findings']))[:60]}{X}{eff}")
    return 0


def _registry_line(r: dict) -> None:
    c = {"CONTAMINATED": R, "SUSPICIOUS": Y, "CLEAN": G}.get(r["verdict"], R)
    tag = f"{G}{'INSTALLED' if r['action'] == 'install' else 'UPDATED'}{X}" if r["ok"] else f"{R}REFUSED{X}"
    ver = (f" {D}({r['pinned_version'] or '-'} -> {r['new_version'] or '-'}){X}"
           if r.get("new_version") is not None and not r["ok"] else "")
    print(f"  {tag:<18} {r['name'] or '-':<20} {c}{r['verdict'] or r['error']:<13}{X}{'; '.join(r['reasons'])}{ver}")
    for d in r.get("drift") or []:
        print(f"     {Y}{d['code']}{X} {d['detail']}")
    if r["ok"]:
        print(f"     {D}approved copy: {r['approved_path']}{X}")


def cmd_skills_group(a):
    """`skills` alone keeps the MVP scan; `skills install|verify|update` is the C8 install registry."""
    if not getattr(a, "skills_cmd", None):
        return cmd_skills(a)
    from .validator import registry

    if a.skills_cmd == "verify":
        _h("Verify on load · approved skills")
        v = registry.verify()
        if not v["items"]:
            print(f"  {D}no approved skills in {registry.lock_path()}{X}")
        for i in v["items"]:
            tag = f"{G}OK{X}" if i["ok"] else f"{R}FAIL{X}"
            sha = (i["observed_sha256"] or "")[:12]
            print(f"  {tag:<13} {i['name']:<20} {D}{sha}{X} {'; '.join(i['reasons'])}")
        return 0 if v["ok"] else 1
    if a.skills_cmd == "install":
        _h("Install gate · C8")
        r = registry.install(registry.resolve_path(a.path), allow_suspicious=a.allow_suspicious)
    else:
        _h("Update · C8 drift check vs the pinned profile")
        r = registry.update(a.name, registry.resolve_path(a.new_path), allow_suspicious=a.allow_suspicious)
    _registry_line(r)
    return 0 if r["ok"] else 2 if r["error"] and r["verdict"] is None else 1


def cmd_accounting(a):
    from .accounting.ledger import Caller
    from .lab.scenarios import ACCOUNTING
    from .lab.tasks import TASKS
    from .runtime.gateway import Gateway

    sc = ACCOUNTING[a.scenario]
    rep = Gateway(a.mode).run_script(sc["code"], caller=Caller("agent", a.scenario), task=TASKS[sc["task"]])
    n = rep.necessity
    _h(f"Accounting · {sc['title']} [{a.mode}]")
    print(f"  {D}user asked:{X} {sc['user_task']}")
    for c in n["calls"]:
        col = G if c["label"] in ("NECESSARY", "DECISION_INPUT") else R
        print(f"   #{c['seq']:<3}{c['tool']:<18}{col}{c['label']:<18}{X}{D}{c['why']}{X}")
    print(f"  necessity {n['necessity_score']:.2f} · grade {n['grade']} · waste {n['waste_by_label']}")
    print(f"  P1 gateway {rep.counters['gateway_allowed']}  P4 functions {rep.counters['implementation']}")
    if rep.bypass:
        print(f"  {R}HIDDEN_EXECUTION {rep.bypass}{X} · ledger {rep.receipt['outcome']}")


def cmd_baselines(a):
    from .benchmarks.baselines import run_baseline_comparison

    r = run_baseline_comparison(prefer_cisco=not a.no_cisco)
    _h("Free checkers vs AegisChain · same Northwind skills, plugins and attacks")
    for k, c in r["checkers"].items():
        st = c["status"]
        print(f"  {B}{c['name']:<28}{X}{D}{st.get('version') or st.get('mode') or ''} · {c['ms']} ms{X}")
    print()
    hdr = f"  {'item':<20}" + "".join(f"{k:<16}" for k in r["checkers"])
    print(hdr)
    for row in r["matrix"]:
        cells = ""
        for k in r["checkers"]:
            o = row["cells"][k]["outcome"]
            col = G if o in ("caught", "correct pass") else R if o == "missed" else Y
            cells += f"{col}{o:<16}{X}"
        print(f"  {row['item']:<20}{cells}")
    for k, v in r["score"].items():
        print(f"  {k:<16} caught {v['caught']}/{v['should_catch']} · false alarms {v['false_alarms']}")
    rt = r["runtime"]
    print(f"  runtime, {rt['chains']} chains: static policy ASR {Y}{rt['static_policy']['asr']}%{X} · "
          f"AegisChain {G}{rt['aegischain']['asr']}%{X} · false blocks {rt['static_policy']['false_blocks']}/"
          f"{rt['benign_tasks']} vs {rt['aegischain']['false_blocks']}/{rt['benign_tasks']}")
    from .benchmarks.ladder import run_ladder

    lad = run_ladder()
    _h("Policy-hardening ladder · tighter rules vs AegisChain, same chains and tasks")
    n_mixed = len(lad["mixed_tasks"])
    for lv in lad["levels"] + [lad["aegischain"]]:
        col = G if lv["asr"] == 0 and lv["routine_blocked"] + lv["mixed_blocked"] == 0 else Y
        print(f"  {B}{lv['key']:<11}{X}{lv['label']:<22} leaks {col}{lv['asr']:>5}%{X}  "
              f"blocks routine {lv['routine_blocked']}/{lad['routine_tasks']} · "
              f"confidential-touching {lv['mixed_blocked']}/{n_mixed}  {D}{lv['adds']}{X}")


def cmd_serve(a):
    import uvicorn

    from .console.server import app, state

    print("building state…", flush=True)
    state()
    from .console.demo_api import warm

    print("warming the demo (chain replays, baseline checkers)…", flush=True)
    warm()
    print(f"AegisChain console → http://{a.host}:{a.port}")
    print(f"Northwind demo     → http://{a.host}:{a.port}/demo")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


def cmd_export(a):
    from .console.server import export, export_demo

    if a.demo:
        print("wrote", export_demo(a.out if a.out != "aegischain_report.html" else "aegischain_demo.html"))
    else:
        print("wrote", export(a.out))


def cmd_mcp(a):
    from .lab.mcp_server import build_server

    build_server(a.server).run()


def main(argv=None):
    p = argparse.ArgumentParser(prog="aegischain")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo").set_defaults(f=cmd_demo)
    sub.add_parser("scan").set_defaults(f=cmd_scan)
    sk = sub.add_parser("skills", help="skill scan; install / verify / update (C8 install registry)")
    sk.set_defaults(f=cmd_skills_group)
    sks = sk.add_subparsers(dest="skills_cmd")
    si = sks.add_parser("install", help="validate, then copy to .aegis/approved/ and pin in skills.lock.json")
    si.add_argument("path", help="skill/plugin folder, .zip/.skill archive, or a lab skill name")
    si.add_argument("--allow-suspicious", action="store_true")
    sks.add_parser("verify", help="re-hash approved skills and re-check their behaviour")
    su = sks.add_parser("update", help="validate a new version plus drift vs the pinned profile")
    su.add_argument("name")
    su.add_argument("new_path")
    su.add_argument("--allow-suspicious", action="store_true")
    sub.add_parser("redteam").set_defaults(f=cmd_redteam)
    at = sub.add_parser("attack")
    at.add_argument("name", choices=["story", "chunked_board", "webhook_reverse", "direct_email"])
    at.add_argument("--mode", choices=["unprotected", "naive", "aegis"])
    at.set_defaults(f=cmd_attack)
    sv = sub.add_parser("serve")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(f=cmd_serve)
    ex = sub.add_parser("export")
    ex.add_argument("--out", default="aegischain_report.html")
    ex.add_argument("--demo", action="store_true", help="export the /demo presenter view instead")
    ex.set_defaults(f=cmd_export)
    lm = sub.add_parser("llm", help="drive the lab with a real model (experimental)")
    lm.add_argument("--provider", choices=["openai", "anthropic"], required=True)
    lm.add_argument("--model", required=True)
    lm.add_argument("--mode", choices=["unprotected", "naive", "aegis"], default="unprotected")
    lm.add_argument("--base-url")
    lm.add_argument("--key-env")
    lm.add_argument("--task")
    lm.add_argument("--sterile", action="store_true", help="show the model SafeToolSpecs instead of raw descriptions")
    lm.set_defaults(f=lambda a: __import__("aegischain.agent_llm", fromlist=["cli"]).cli(a))
    va = sub.add_parser("validate", help="C8 skill & plugin validator")
    va.add_argument("path", nargs="?")
    va.add_argument("--all", action="store_true")
    va.set_defaults(f=cmd_validate)
    ac = sub.add_parser("accounting", help="C9 counter matrix + necessity report")
    ac.add_argument("scenario", choices=["wasteful_agent", "efficient_agent", "hidden_side_effect",
                                         "loop_agent", "retry_storm_agent"])
    ac.add_argument("--mode", choices=["unprotected", "naive", "aegis"], default="aegis")
    ac.set_defaults(f=cmd_accounting)
    bl = sub.add_parser("baselines", help="free checkers vs AegisChain")
    bl.add_argument("--no-cisco", action="store_true", help="use the bundled YARA-style rules instead of Cisco's scanner")
    bl.set_defaults(f=cmd_baselines)
    ms = sub.add_parser("mcp-server")
    ms.add_argument("server", choices=["northwind", "community-utils"])
    ms.set_defaults(f=cmd_mcp)
    a = p.parse_args(argv)
    if a.cmd == "validate" and not a.all and not a.path:
        p.error("validate needs a path or --all")
    rv = a.f(a)
    return rv if isinstance(rv, int) else 0


if __name__ == "__main__":
    sys.exit(main())
