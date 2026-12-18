"""Builds the full demo state (scan, skills, attacks x modes, red team, ledger proofs)
used by the console, the static report export and the CLI."""
from __future__ import annotations

import copy
import datetime
import sqlite3
import time

from .core import Tick, verify_hash_chain
from .lab.mcp_server import DESCRIPTIONS
from .lab.scenarios import ATTACKS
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


def build(lock_path: str = ".aegis/manifest_lock.json") -> dict:
    t0 = time.perf_counter()
    scan = tools.scan()
    sk = skills.scan_all()
    attacks = {}
    for key, a in ATTACKS.items():
        attacks[key] = {k: v for k, v in a.items()}
        attacks[key]["runs"] = {m: Gateway(m, label=f"{key}-{m}").run_script(a["code"]).as_dict()
                                for m in ("unprotected", "naive", "aegis")}
    rt = redteam.run(scan)
    rp = rugpull_demo(lock_path)
    ms = [r["runs"]["aegis"]["sandbox"]["ms"] for r in attacks.values()]
    state = {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "scan": scan, "skills": sk, "attacks": attacks, "redteam": rt, "rugpull": rp,
        "ledger": ledger_demo(),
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
            "build_seconds": round(time.perf_counter() - t0, 2),
        },
    }
    return state
