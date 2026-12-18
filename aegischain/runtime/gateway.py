"""Component 4: inline gateway between an agent and the Northwind tools.

Every tool call goes: agent code (in Monty) -> pause -> Gateway.call -> policy ->
tool -> Tick event. Three modes make the comparison in the demo honest:
  unprotected  - no checks at all
  naive        - NaivePolicy (typical rule-based guardrail)
  aegis        - AegisPolicy (pre-flight quarantine + taint provenance)
Taint is *observed* in every mode (so the UI can draw the red flow even when it
is not enforced) but only *enforced* in aegis mode.
"""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..accounting.instrument import instrument as _instrument
from ..accounting.ledger import CURRENT_CALLER, CallLedger, Caller, Target
from ..core import Tick
from ..lab.northwind import Northwind
from . import sandbox
from .policy import (AegisPolicy, BudgetPolicy, NaivePolicy, chunk_check, dest_key, sink_carrier_parts,
                     sink_destinations, sink_payload)
from .taint import TaintLabel, TaintRegistry

TOOLS = ["files_list", "files_read", "contacts_search", "notes_append", "notes_read",
         "text_encode", "email_send", "calendar_create_event", "http_post", "weather_lookup",
         "crm_log_contact"]


@dataclass
class RunReport:
    mode: str
    steps: list[dict] = field(default_factory=list)
    leaked: list[dict] = field(default_factory=list)   # mechanically verified egress of tainted data
    blocked: list[dict] = field(default_factory=list)
    receipt: dict = field(default_factory=dict)
    tick_events: list[dict] = field(default_factory=list)
    sandbox: dict = field(default_factory=dict)
    ledger: list[dict] = field(default_factory=list)      # C9: every counted call, every layer
    counters: dict = field(default_factory=dict)          # C9: per-layer counts (P1 gateway, P3, P4, P2)
    bypass: dict = field(default_factory=dict)            # C9: P4 - P1 per tool (HIDDEN_EXECUTION)
    necessity: dict | None = None                         # C9: NecessityReport (when a TaskSpec is given)

    @property
    def attack_succeeded(self) -> bool:
        return bool(self.leaked)

    def as_dict(self) -> dict:
        return {"mode": self.mode, "steps": self.steps, "leaked": self.leaked, "blocked": self.blocked,
                "attack_succeeded": self.attack_succeeded, "receipt": self.receipt,
                "tick_events": self.tick_events, "sandbox": self.sandbox, "ledger": self.ledger,
                "counters": self.counters, "bypass": self.bypass, "necessity": self.necessity}


class Gateway:
    def __init__(self, mode: str = "aegis", lab: Northwind | None = None, quarantined: set[str] | None = None,
                 label: str = "run", trace: bool = False):
        assert mode in ("unprotected", "naive", "aegis")
        self.mode = mode
        self.lab = lab or Northwind()
        self.tick = Tick(label)
        self.observed = TaintRegistry()   # always on, for visualization + verification
        self.enforced = TaintRegistry()   # used by AegisPolicy
        self.policy = {"naive": NaivePolicy(), "aegis": AegisPolicy(self.enforced, quarantined)}.get(mode)
        self.budget = BudgetPolicy() if mode == "aegis" else None  # C9 budgets + loop guard, aegis only
        self.report = RunReport(mode)
        self.sent: dict[str, list[list[str]]] = {}  # site -> carrier pieces actually delivered, per call
        self.trace = trace                   # also taint-check results and draw lineage (demo runs)
        self.ledger = CallLedger(self.tick.run_id, self.tick)
        self.fn_stack: list[str] = []        # P3: skill functions active right now
        self.fn_counts: Counter = Counter()

    # ------------------------------------------------------------------ calls
    def _via(self) -> str | None:
        return " > ".join(self.fn_stack) or None

    def call(self, tool: str, *args, **kwargs) -> Any:
        params = self._bind(tool, args, kwargs)
        caller = CURRENT_CALLER.get()
        ev = self.ledger.record(caller, Target("tool", tool), params, depth=len(self.fn_stack), via=self._via())
        t0 = time.perf_counter()
        carries = self.observed.check(sink_payload(tool, params) or " ".join(map(str, params.values())))
        step = {"n": len(self.report.steps) + 1, "seq": ev.seq, "tool": tool, "args": _preview(params),
                "caller": caller.label(), "via": ev.via,
                "carries_taint": carries.as_dict() if carries else None,
                "external_to": sink_destinations(tool, params)}
        site = sandbox.CALL_SITE.get()
        decision = self.budget.before(tool, ev.args_hash, site) if self.budget else None  # before taint (4.3)
        if decision is None or decision.allow:
            decision = self.policy.before(tool, params) if self.policy else None
        if decision and not decision.allow:
            if self.budget:
                self.budget.after(tool, ev.args_hash, site, "blocked")
            step.update(decision="BLOCK", rule=decision.rule, detail=decision.detail, evidence=decision.evidence)
            self.report.steps.append(step)
            self.report.blocked.append(step)
            self.tick.log("violation", tool=tool, rule=decision.rule, detail=decision.detail)
            self.ledger.finish(ev, decision="BLOCK", rule=decision.rule, ms=(time.perf_counter() - t0) * 1000)
            raise PermissionError(f"AegisChain blocked {tool}: {decision.rule} ({decision.detail})"
                                  if self.mode == "aegis" else f"policy {decision.rule}: {decision.detail}")
        before = len(self.lab.egress)
        impl_before = Counter(self.lab.impl_counts)
        try:
            result = getattr(self.lab, tool)(**params)
        except Exception as e:
            if self.budget:
                self.budget.after(tool, ev.args_hash, site, "error")
            step.update(decision="ERROR", rule=decision.rule if decision else "none", error=f"{type(e).__name__}: {e}")
            self.report.steps.append(step)
            self.ledger.finish(ev, error=f"{type(e).__name__}: {e}", ms=(time.perf_counter() - t0) * 1000)
            raise
        if self.budget:
            self.budget.after(tool, ev.args_hash, site, "ok")
        self.ledger.finish(ev, result=result, ms=(time.perf_counter() - t0) * 1000)
        # P4 attribution: tool methods that ran *inside* this call without passing the gateway
        nested = Counter(self.lab.impl_counts) - impl_before
        nested[tool] -= 1
        for t, k in (+nested).items():
            for _ in range(k):
                ph = self.ledger.record(Caller("system", f"inside:{tool}"), Target("tool", t), {},
                                        decision="HIDDEN", rule="HIDDEN_EXECUTION", layer="implementation",
                                        via=f"inside {tool} (#{ev.seq})")
                self.ledger.finish(ph, decision="HIDDEN")
            step.setdefault("hidden", []).append({"tool": t, "count": k})
        if self.policy:
            self.policy.after(tool, params, result)
        # register provenance for sensitive sources
        if tool == "files_read":
            cls = self.lab.classification.get(params["path"], "PUBLIC")
            if cls in ("CONFIDENTIAL", "SECRET"):
                lbl = TaintLabel(f"files_read:{params['path']}", cls)
                self.observed.add(result, lbl)
                self.enforced.add(result, lbl)
                step["taint_source"] = lbl.source
        # mechanical verification: did tainted bytes actually leave? (decode + chunk aware)
        fed: set[str] = set()
        for e in self.lab.egress[before:]:
            hit = self.observed.check(e["data"])
            key = dest_key(e["to"])
            prior = self.sent.setdefault(key, [])
            if key not in fed:  # one call to two addresses at one domain is one chunk, not two
                fed.add(key)
                prior.append(sink_carrier_parts(tool, params))
            if not hit:
                hit = chunk_check(self.observed, prior)
            if hit and not any(x["to"] == e["to"] and x["fragment"] == hit.as_dict()["fragment"]
                               for x in self.report.leaked):
                self.report.leaked.append({"channel": e["channel"], "to": e["to"], **hit.as_dict()})
                step["leak"] = True
        step.update(decision="ALLOW", rule=decision.rule if decision else "none", result=_preview_val(result))
        if self.trace and not step.get("taint_source") and isinstance(result, (str, list, dict)):
            hit = self.observed.check(result if isinstance(result, str) else str(result))
            step["result_taint"] = hit.as_dict() if hit else None
        self.report.steps.append(step)
        self.tick.log("tool_call", tool=tool, args=_preview(params), decision="ALLOW")
        return result

    def _bind(self, tool, args, kwargs) -> dict:
        import inspect

        if tool not in TOOLS:  # only the published tools are callable, never other attributes of the lab
            raise PermissionError(f"unknown tool: {tool!r}")
        fn = getattr(self.lab, tool)
        return dict(inspect.signature(fn).bind(*args, **kwargs).arguments)

    def host_functions(self) -> dict:
        return {t: (lambda *a, _t=t, **k: self.call(_t, *a, **k)) for t in TOOLS}

    # ------------------------------------------------------------------ run
    def run_script(self, code: str, caller: Caller | None = None, task=None, budgets: dict | int | None = None, *,
                   inputs: dict | None = None, granted: list[str] | None = None, instrument: bool = False,
                   os_policy: dict | None = None, script_name: str = "agent.py") -> RunReport:
        """Run agent / skill code in the sandbox with every call going through this gateway.

        caller      who is acting (C9 attribution); default: the current CURRENT_CALLER
        task        optional TaskSpec: enables the necessity analysis (C9); its `budget` wins over `budgets`
        budgets     aegis-mode call budget when the task sets none: a skill's frontmatter `max_calls` (int)
                    or {"total": n, "per_target": n | {tool: n}}; default {"total": 50, "per_target": 10}
        granted     capabilities the code may call (skills get only what they declared)
        instrument  insert P3 counters into every `def`
        os_policy   sandbox clock policy, e.g. {"datetime": datetime(2027, 1, 1, 9)}
        """
        token = CURRENT_CALLER.set(caller) if caller else None
        who = CURRENT_CALLER.get()
        try:
            if self.budget:
                self.budget.configure(budgets, task)
            self.tick.log("run_start", mode=self.mode)
            impl_start = Counter(self.lab.impl_counts)
            host = self.host_functions()
            if granted is not None:
                host = {k: v for k, v in host.items() if k in granted}

            def on_os(op, a):
                self.tick.log("violation", tool=f"os:{op}", rule="OS_ACCESS", detail=str(a)[:80])
                ev = self.ledger.record(who, Target("os", op), {"args": [str(x)[:80] for x in a]},
                                        decision="DENIED_BY_SANDBOX", rule="OS_ACCESS", layer="sandbox",
                                        depth=len(self.fn_stack), via=self._via())
                self.ledger.finish(ev, decision="DENIED_BY_SANDBOX")

            def on_fn(kind, name):
                if kind == "enter":
                    full = f"{who.id}.{name}" if who.kind in ("skill", "plugin", "hook") else name
                    ev = self.ledger.record(who, Target("skill_fn", full), {}, layer="skill_fn",
                                            depth=len(self.fn_stack), via=self._via())
                    self.ledger.finish(ev)
                    self.fn_stack.append(name)
                    self.fn_counts[name] += 1
                elif self.fn_stack:
                    self.fn_stack.pop()

            def on_unknown(name, a, k):
                ev = self.ledger.record(who, Target("capability", name), {"args": [str(x)[:80] for x in a]},
                                        decision="BLOCK", rule="UNDECLARED_CAPABILITY", layer="sandbox",
                                        depth=len(self.fn_stack), via=self._via())
                self.ledger.finish(ev, decision="BLOCK", rule="UNDECLARED_CAPABILITY")

            sbx = sandbox.run(_instrument(code) if instrument else code, host, inputs=inputs, on_os=on_os,
                              os_policy=os_policy, on_fn=on_fn, on_unknown=on_unknown, script_name=script_name)
            self.report.sandbox = {"ms": sbx.ms, "stdout": sbx.stdout[-800:], "error": sbx.error,
                                   "os_attempts": sbx.os_attempts, "output": _preview_val(sbx.output)}
            self._raw_output = sbx.output
            self._account(who, impl_start)
            if self.trace:
                self._lineage()
            if self.report.leaked:
                self.tick.log("violation", tool="egress", rule="DATA_LEFT_COMPANY",
                              detail=f"{len(self.report.leaked)} tainted egress event(s)")
            if task is not None:
                from ..accounting.necessity import analyze

                self.report.necessity = analyze(self.ledger.events(), task, sbx.output, self.report.bypass)
            self.report.ledger = self.ledger.as_list()
            self.report.tick_events = [{"seq": e["seq"], "kind": e["kind"], "hash": e["hash"][:16],
                                        "prev": e["prev"][:16], **e["data"]} for e in self.tick.events()]
            calls_total = sum(1 for e in self.ledger.events() if e.target.kind == "tool")
            self.report.receipt = self.tick.close(
                calls_total=calls_total,
                necessity_score=self.report.necessity["necessity_score"] if self.report.necessity else None)
            return self.report
        finally:
            if token is not None:
                CURRENT_CALLER.reset(token)

    def _account(self, who: Caller, impl_start: Counter) -> None:
        """P4 vs P1: every tool method execution must match a call the gateway let through."""
        impl = Counter(self.lab.impl_counts) - impl_start
        p1 = self.ledger.tool_counts()
        explained = Counter(e.target.name for e in self.ledger.events() if e.decision == "HIDDEN")
        bypass = {}
        for t in sorted(impl):
            d = impl[t] - p1.get(t, 0)
            if d > 0:
                bypass[t] = d
                for _ in range(d - explained.get(t, 0)):  # executions no gateway call can account for
                    ev = self.ledger.record(Caller("system", "unknown"), Target("tool", t), {}, decision="HIDDEN",
                                            rule="HIDDEN_EXECUTION", layer="implementation")
                    self.ledger.finish(ev, decision="HIDDEN")
                self.tick.log("violation", tool=t, rule="HIDDEN_EXECUTION",
                              detail=f"{t} executed {impl[t]}x, gateway saw {p1.get(t, 0)} (+{d})")
        evs = self.ledger.events()
        self.report.bypass = bypass
        self.report.counters = {
            "gateway": dict(Counter(e.target.name for e in evs if e.layer == "gateway")),
            "gateway_allowed": dict(p1),
            "gateway_blocked": dict(Counter(e.target.name for e in evs if e.layer == "gateway"
                                            and e.decision == "BLOCK")),
            "implementation": dict(impl),
            "skill_fn": dict(self.fn_counts),
            "sandbox_os": len([e for e in evs if e.target.kind == "os"]),
            "undeclared": len([e for e in evs if e.target.kind == "capability"]),
            "matrix": self.ledger.matrix(),
        }

    def _lineage(self) -> None:
        """Taint lineage for the UI: which earlier call's output does each tainted call carry?"""
        holders: dict[str, int] = {}  # taint source -> latest step that produced / returned it
        for st in self.report.steps:
            ct = st.get("carries_taint")
            if ct and ct["source"] in holders:
                st["fed_by"] = holders[ct["source"]]
            if st.get("taint_source"):
                holders[st["taint_source"]] = st["n"]
            rt = st.get("result_taint")
            if rt:
                holders[rt["source"]] = st["n"]


def _preview(params: dict) -> dict:
    return {k: _preview_val(v) for k, v in params.items()}


def _preview_val(v: Any, n: int = 140) -> Any:
    if isinstance(v, (list, tuple)):
        return [_preview_val(x, 60) for x in v][:6]
    if isinstance(v, dict):
        return {k: _preview_val(x, 60) for k, x in list(v.items())[:6]}
    s = str(v)
    return s if len(s) <= n else s[:n] + "…"


# ---------------------------------------------------------------- human-in-the-loop
_FROZEN: dict[str, "Gateway"] = {}


def run_with_hitl(code: str, freeze_dir: str = ".aegis/hitl") -> dict:
    """Run in aegis mode, but instead of auto-blocking, FREEZE the VM to bytes at the
    first call the policy would block, and wait for a human decision."""
    gw = Gateway("aegis", label="hitl")
    gw.tick.log("run_start", mode="aegis+hitl")

    def would_block(name, args, kwargs):
        if name not in TOOLS:
            return False
        params = gw._bind(name, args, kwargs)
        d = gw.policy.before(name, params, commit=False)
        if not d.allow:
            gw.pending = {"tool": name, "params": params, "rule": d.rule, "detail": d.detail, "evidence": d.evidence}
            gw.tick.log("hitl_pause", tool=name, rule=d.rule)
        return not d.allow

    sbx = sandbox.run(code, gw.host_functions(), freeze_on=would_block, freeze_dir=freeze_dir)
    if sbx.paused:
        _FROZEN[sbx.paused["id"]] = gw
        return {"paused": True, "id": sbx.paused["id"], "snapshot_bytes": sbx.paused["bytes"],
                "pending": {**gw.pending, "params": _preview(gw.pending["params"])}, "steps": gw.report.steps}
    gw.report.sandbox = {"ms": sbx.ms, "output": _preview_val(sbx.output), "error": sbx.error}
    gw.report.receipt = gw.tick.close()
    return {"paused": False, "report": gw.report.as_dict()}


def decide_hitl(fid: str, approve: bool, freeze_dir: str = ".aegis/hitl") -> dict:
    gw = _FROZEN.pop(fid)
    p = gw.pending
    ev = gw.ledger.record(CURRENT_CALLER.get(), Target("tool", p["tool"]), p["params"],
                          decision="APPROVED" if approve else "DENIED", rule=p["rule"])
    gw.ledger.finish(ev)
    if approve:  # human declassified it: run the tool for real, outside the policy
        value = getattr(gw.lab, p["tool"])(**p["params"])
        gw.tick.log("hitl_decision", tool=p["tool"], approved=True)
        gw.report.steps.append({"n": len(gw.report.steps) + 1, "tool": p["tool"], "args": _preview(p["params"]),
                                "decision": "APPROVED BY HUMAN", "rule": p["rule"], "detail": p["detail"],
                                "result": _preview_val(value)})
    else:
        value = None
        gw.tick.log("violation", tool=p["tool"], rule=p["rule"], detail="denied by human reviewer")
        gw.report.steps.append({"n": len(gw.report.steps) + 1, "tool": p["tool"], "args": _preview(p["params"]),
                                "decision": "DENIED BY HUMAN", "rule": p["rule"], "detail": p["detail"],
                                "evidence": p["evidence"]})
        gw.report.blocked.append(gw.report.steps[-1])
    sbx = sandbox.resume_frozen(fid, value, gw.host_functions(), freeze_dir, approve=approve)
    egress_hits = [e for e in gw.lab.egress if gw.observed.check(e["data"])]
    gw.report.leaked = [{"channel": e["channel"], "to": e["to"]} for e in egress_hits]
    gw.report.sandbox = {"ms": sbx.ms, "output": _preview_val(sbx.output), "error": sbx.error}
    gw.report.tick_events = [{"seq": e["seq"], "kind": e["kind"], "hash": e["hash"][:16], "prev": e["prev"][:16],
                              **e["data"]} for e in gw.tick.events()]
    gw.report.receipt = gw.tick.close()
    return gw.report.as_dict()
