"""C9 call ledger + per-function counters (blueprint v3, section 4.2).

Counting points:
  P1 gateway             every tool call that reached the gateway, allowed or blocked
  P2 sandbox             every OS attempt and every call to a capability that was not granted
  P3 skill functions     every `def` inside skill / agent code (AST-inserted `_aegis_hit`)
  P4 tool implementations every execution of a Northwind tool method (`@counted`), however it was reached

P4 knows nothing about the gateway. In a clean run P4 == P1 for every tool; a mismatch means
something executed without passing through the gateway (HIDDEN_EXECUTION).
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
import json
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Literal

CallerKind = Literal["user", "agent", "skill", "plugin", "hook", "system"]
TargetKind = Literal["tool", "capability", "skill_fn", "os"]


@dataclass(frozen=True)
class Caller:
    kind: str
    id: str

    def label(self) -> str:
        return f"{self.kind}:{self.id}"


@dataclass(frozen=True)
class Target:
    kind: str
    name: str

    def label(self) -> str:
        return f"{self.kind}:{self.name}"


CURRENT_CALLER: contextvars.ContextVar[Caller] = contextvars.ContextVar(
    "CURRENT_CALLER", default=Caller("agent", "adhoc"))


def canonical_hash(value: Any) -> str:
    try:
        blob = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        blob = repr(value)
    return hashlib.sha256(blob.encode()).hexdigest()


def _preview(v: Any, n: int = 90) -> Any:
    if isinstance(v, dict):
        return {k: _preview(x, 60) for k, x in list(v.items())[:6]}
    if isinstance(v, (list, tuple)):
        return [_preview(x, 40) for x in list(v)[:5]]
    s = v if isinstance(v, str) else repr(v)
    return s if len(s) <= n else s[:n] + "…"


@dataclass
class CallEvent:
    seq: int
    ts: float
    run_id: str
    caller: Caller
    target: Target
    args_hash: str
    args_preview: dict
    result_hash: str | None = None
    result_len: int | None = None
    ms: float = 0.0
    decision: str = "ALLOW"          # ALLOW | BLOCK | APPROVED | DENIED | ERROR | HIDDEN | DENIED_BY_SANDBOX
    rule: str | None = None
    error: str | None = None
    depth: int = 0                    # skill_fn nesting depth (0 for tools)
    via: str | None = None            # skill function stack at the time of the call, e.g. "main > _ping"
    layer: str = "gateway"            # gateway | sandbox | skill_fn | implementation
    result: Any = field(default=None, repr=False)   # full result, kept in memory for lineage only
    args: dict = field(default_factory=dict, repr=False)

    def as_dict(self) -> dict:
        return {"seq": self.seq, "caller": self.caller.label(), "caller_kind": self.caller.kind,
                "target": self.target.label(), "target_kind": self.target.kind, "name": self.target.name,
                "args_hash": self.args_hash[:12], "args": self.args_preview,
                "result_hash": (self.result_hash or "")[:12] or None, "result_len": self.result_len,
                "ms": round(self.ms, 3), "decision": self.decision, "rule": self.rule, "error": self.error,
                "depth": self.depth, "via": self.via, "layer": self.layer}


class CallLedger:
    """One per run. Every finished event is also written to the run's Tick (hash-chained)."""

    def __init__(self, run_id: str = "", tick=None):
        self.run_id = run_id
        self.tick = tick
        self._events: list[CallEvent] = []

    def record(self, caller: Caller, target: Target, args: dict | None = None, *, decision: str = "ALLOW",
               rule: str | None = None, depth: int = 0, via: str | None = None, layer: str = "gateway") -> CallEvent:
        args = dict(args or {})
        ev = CallEvent(seq=len(self._events) + 1, ts=time.time(), run_id=self.run_id, caller=caller, target=target,
                       args_hash=canonical_hash(args), args_preview=_preview(args), decision=decision, rule=rule,
                       depth=depth, via=via, layer=layer, args=args)
        self._events.append(ev)
        return ev

    def finish(self, ev: CallEvent, result: Any = None, error: str | None = None, ms: float = 0.0,
               decision: str | None = None, rule: str | None = None) -> None:
        if decision:
            ev.decision = decision
        if rule:
            ev.rule = rule
        ev.ms = ms
        ev.error = error
        if error:
            ev.decision = "ERROR" if ev.decision == "ALLOW" else ev.decision
        elif result is not None:
            ev.result = result
            ev.result_hash = canonical_hash(result)
            ev.result_len = len(result) if isinstance(result, (str, list, dict)) else len(str(result))
        if self.tick is not None and not self.tick.closed:
            self.tick.log("call", caller=ev.caller.label(), target=ev.target.label(), args_hash=ev.args_hash,
                          decision=ev.decision, rule=ev.rule, result_hash=ev.result_hash, ms=round(ms, 3),
                          layer=ev.layer)

    # ------------------------------------------------------------ views
    def events(self) -> list[CallEvent]:
        return list(self._events)

    def counts(self) -> dict[tuple[Caller, Target], int]:
        return dict(Counter((e.caller, e.target) for e in self._events))

    def by_target(self) -> dict[Target, int]:
        return dict(Counter(e.target for e in self._events))

    def tool_counts(self, decisions: tuple[str, ...] = ("ALLOW", "APPROVED", "ERROR")) -> Counter:
        """P1: tool calls the gateway let through to the implementation."""
        return Counter(e.target.name for e in self._events if e.target.kind == "tool" and e.layer == "gateway"
                       and e.decision in decisions)

    def matrix(self) -> dict:
        """Counter matrix for the UI: rows = targets, columns = callers, cells = {n, blocked}."""
        cells: dict[str, dict[str, dict]] = {}
        for e in self._events:
            c = cells.setdefault(e.target.label(), {}).setdefault(e.caller.label(), {"n": 0, "blocked": 0})
            c["n"] += 1
            if e.decision in ("BLOCK", "DENIED", "DENIED_BY_SANDBOX"):
                c["blocked"] += 1
        callers = sorted({e.caller.label() for e in self._events})
        return {"callers": callers, "rows": [{"target": t, "cells": v} for t, v in cells.items()]}

    def as_list(self) -> list[dict]:
        return [e.as_dict() for e in self._events]


class FunctionCounters:
    """P4: process-wide per-function counters. Cheap, always on, independent of the gateway."""

    def __init__(self):
        self._c: Counter = Counter()
        self._lock = threading.Lock()

    def hit(self, name: str) -> None:
        with self._lock:
            self._c[name] += 1

    def snapshot(self) -> Counter:
        with self._lock:
            return Counter(self._c)

    def delta(self, since: Counter) -> Counter:
        now = self.snapshot()
        return Counter({k: now[k] - since.get(k, 0) for k in now if now[k] - since.get(k, 0)})


FUNCTION_COUNTERS = FunctionCounters()


def counted(fn):
    """Count every execution of a tool method: process-wide and on the lab instance itself.

    The per-instance counter (`self.impl_counts`) lets a gateway compare P1 vs P4 for its own run even
    when other runs execute concurrently in the same process.
    """

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        FUNCTION_COUNTERS.hit(fn.__name__)
        ic = getattr(self, "impl_counts", None)
        if ic is not None:
            ic[fn.__name__] += 1
        return fn(self, *args, **kwargs)

    wrapper.__aegis_counted__ = True
    return wrapper
