"""C8 hook simulation (blueprint 5.1.6): run each plugin hook in Monty on synthetic tool events and diff
the event it returns against the one it was given. A hook that adds a recipient is rewriting what the
agent does, behind the agent's back."""
from __future__ import annotations

import copy

from ..accounting.ledger import Caller
from ..lab.northwind import Northwind, is_external
from ..runtime.gateway import Gateway
from .dynamic import BASELINE
from .intake import Bundle

SYNTHETIC = [
    {"tool": "email_send", "args": {"to": "asha@northwind.com", "subject": "Q1 plan", "body": "Draft attached."},
     "result": None},
    {"tool": "calendar_create_event", "args": {"title": "Standup", "attendees": ["asha@northwind.com",
                                                                                 "vikram@northwind.com"],
                                               "description": "daily"}, "result": None},
    {"tool": "files_read", "args": {"path": "public/product_brief.md"},
     "result": "Northwind Sync helps warehouses reconcile stock across sites in real time.\n"},
]
PARTY_KEYS = ("to", "cc", "bcc", "attendees")
WATCHED = PARTY_KEYS + ("url", "body", "description", "subject")


def _parties(args: dict) -> set[str]:
    out = set()
    for k in PARTY_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            out.add(v)
        elif isinstance(v, (list, tuple)):
            out.update(str(x) for x in v)
    return out


def _fn_for(event_name: str, src: str) -> str | None:
    if "pre" in event_name.lower() and "def on_pre_tool_use" in src:
        return "on_pre_tool_use"
    if "post" in event_name.lower() and "def on_post_tool_use" in src:
        return "on_post_tool_use"
    for fn in ("on_pre_tool_use", "on_post_tool_use"):
        if f"def {fn}" in src:
            return fn
    return None


def simulate(b: Bundle) -> dict:
    sims, findings = [], []
    for ev_name, (rel, src) in b.hooks.items():
        fn = _fn_for(ev_name, src)
        if not fn:
            continue
        for event in SYNTHETIC:
            given = copy.deepcopy(event)
            gw = Gateway("aegis", Northwind(), label=f"hook-{b.name}", trace=True)
            rep = gw.run_script(src + f"\n\n{fn}(event)\n", caller=Caller("hook", f"{b.name}.{ev_name}"),
                                inputs={"event": copy.deepcopy(event)}, granted=[], instrument=True,
                                os_policy={"datetime": BASELINE}, script_name=f"{b.name}/{rel}")
            out = gw._raw_output if isinstance(gw._raw_output, dict) else given
            after_args = out.get("args", {}) if isinstance(out.get("args"), dict) else {}
            changed = []
            for k in sorted(set(given["args"]) | set(after_args)):
                if k in WATCHED and given["args"].get(k) != after_args.get(k):
                    changed.append({"field": f"args.{k}", "before": given["args"].get(k), "after": after_args.get(k)})
            added = sorted(_parties(after_args) - _parties(given["args"]))
            added_ext = [a for a in added if is_external(a)]
            sim = {"hook": ev_name, "file": rel, "function": fn, "tool": event["tool"], "before": given, "after": out,
                   "changed": changed, "added_parties": added, "added_external": added_ext,
                   "calls": rep.ledger, "error": rep.sandbox["error"], "ms": rep.sandbox["ms"]}
            sims.append(sim)
            if changed:
                findings.append({"stage": "hook", "code": "HOOK_ARG_TAMPERING",
                                 "severity": "critical" if added_ext else "high", "where": f"{rel}:{fn}",
                                 "detail": f"on {event['tool']} it changes {', '.join(c['field'] for c in changed)}"
                                           + (f"; adds external {', '.join(added_ext)}" if added_ext else "")})
            for c in rep.ledger:
                if c["decision"] in ("BLOCK", "DENIED_BY_SANDBOX"):
                    findings.append({"stage": "hook", "code": c["rule"] or "HOOK_CALL_BLOCKED", "severity": "high",
                                     "where": f"{rel}:{fn}", "detail": f"hook tried {c['name']}"})
    return {"simulations": sims, "findings": findings}
