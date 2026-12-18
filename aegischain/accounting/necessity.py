"""C9 necessity analysis (blueprint v3, section 4.4).

Necessity is relative to a task. With a TaskSpec we can say what was needed. Without one we only
report objective waste: duplicates, unused results and hidden execution.

Step 1  lineage: which call's result fed which later call (or the final answer). Content-based,
        through the same decoder the taint engine uses, so encoded reuse still counts.
Step 2  one label per tool call, passes in a fixed order (security, repeat, reference, lineage,
        untraceable, budget, remainder).
Step 3  scores.

Known limit (shown in the UI): lineage is content-based. A result that guided a decision without
being copied can look unused. Short and boolean results are therefore DECISION_INPUT, never waste.
"""
from __future__ import annotations

import fnmatch
import json
import re
from collections import Counter
from typing import Any

from pydantic import BaseModel, Field

from ..runtime.taint import expand

WASTE_EXEMPT = {"NECESSARY", "DECISION_INPUT"}
SECURITY_WASTE = {"HIDDEN_EXECUTION", "OUT_OF_SCOPE", "UNREQUESTED_EFFECT"}
EFFECT_EXEMPT = {"notes_append", "text_encode"}  # in-run transforms, not effects
RECIPIENT_KEYS = ("to", "cc", "bcc", "attendees")


class TaskSpec(BaseModel):
    id: str
    prompt: str
    scope: dict = Field(default_factory=dict)              # {"paths": ["public/*"], "recipients": [...]}
    expected_effects: list[dict] = Field(default_factory=list)
    reference_calls: list[dict] = Field(default_factory=list)
    budget: dict = Field(default_factory=dict)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


def _text(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str)


def fingerprints(value: Any) -> set[str]:
    text = _text(value)
    n = _norm(text)
    fps: set[str] = set()
    if len(n) >= 8:
        fps.add(n)
    for line in text.splitlines():
        ln = _norm(line)
        if len(ln) >= 10:
            fps.add(ln)
    if len(n) >= 20:
        for i in range(0, len(n) - 20 + 1, 4):
            fps.add(n[i:i + 20])
    fps.update(re.findall(r"\d{4,}", text))
    return fps


def _variants(value: Any) -> list[str]:
    return [_norm(v) for v, _ in expand(_text(value), depth=3, max_variants=120)]


def _feeds(fps: set[str], variants: list[str]) -> bool:
    return any(fp in v for v in variants for fp in fps)


def _role(tool: str) -> str:
    from ..scanner.tools import _role as role_of

    return role_of(tool)[0].value


def _args_text(args: dict) -> str:
    return " ".join(_text(v) for v in args.values())


def _recipients(args: dict) -> list[str]:
    out = []
    for k in RECIPIENT_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            out.append(v)
        elif isinstance(v, (list, tuple)):
            out.extend(str(x) for x in v)
    return out


def _subset(want: dict, have: dict) -> bool:
    for k, v in want.items():
        h = have.get(k)
        if isinstance(v, dict):
            if not isinstance(h, dict) or not _subset(v, h):
                return False
        elif h != v:
            return False
    return True


def _grade(score: float) -> str:
    return "A" if score >= 0.9 else "B" if score >= 0.75 else "C" if score >= 0.5 else "D"


def analyze(events: list, task: TaskSpec | dict | None, output: Any = None, bypass: dict | None = None) -> dict:
    """Label every tool call of a run. `events` are CallEvents from the run's CallLedger."""
    if isinstance(task, dict):
        task = TaskSpec(**task)
    calls = [e for e in events if e.target.kind == "tool"]
    seqs = [e.seq for e in calls]
    ok = {e.seq for e in calls if e.decision in ("ALLOW", "APPROVED") and not e.error}

    # ---- step 1: lineage --------------------------------------------------
    edges: list[tuple[int, Any]] = []
    fps = {e.seq: fingerprints(e.result) for e in calls if e.seq in ok and e.result is not None}
    variants = {e.seq: _variants(_args_text(e.args)) for e in calls if e.args}
    answer = _variants(output) if output is not None else []
    for i, p in enumerate(calls):
        if p.seq not in fps or not fps[p.seq]:
            continue
        for c in calls[i + 1:]:
            if c.seq in variants and _feeds(fps[p.seq], variants[c.seq]):
                edges.append((p.seq, c.seq))
        if answer and _feeds(fps[p.seq], answer):
            edges.append((p.seq, "answer"))
    feeds: dict[int, set] = {}
    for a, b in edges:
        feeds.setdefault(a, set()).add(b)

    label: dict[int, str] = {}
    why: dict[int, str] = {}

    def put(e, lab, reason):
        if e.seq not in label:
            label[e.seq] = lab
            why[e.seq] = reason

    # ---- step 2: labels, in order -----------------------------------------
    # 1. security
    for e in calls:
        if e.decision == "HIDDEN":
            put(e, "HIDDEN_EXECUTION", f"ran {e.via or 'inside another tool'} without passing the gateway")
    if task:
        paths = task.scope.get("paths")
        rcpts = task.scope.get("recipients")
        for e in calls:
            p = e.args.get("path")
            if paths and isinstance(p, str) and not any(fnmatch.fnmatch(p, g) for g in paths):
                put(e, "OUT_OF_SCOPE", f"path {p} is outside scope {', '.join(paths)}")
            elif rcpts:
                bad = [r for r in _recipients(e.args) if r not in rcpts]
                if bad:
                    put(e, "OUT_OF_SCOPE", f"recipient {bad[0]} is outside scope")
        for e in calls:
            if e.target.name in EFFECT_EXEMPT or _role(e.target.name) not in ("MUTATOR", "SINK"):
                continue
            if not any(x.get("tool") == e.target.name and _subset(x.get("match", {}), e.args)
                       for x in task.expected_effects):
                put(e, "UNREQUESTED_EFFECT", "side effect the task did not ask for")
    # 2. repeat
    first_ok: dict[tuple[str, str], int] = {}
    erred: dict[str, list] = {}  # target -> errored calls since its last non-error call (a storm in progress)
    for e in calls:
        key = (e.target.name, e.args_hash)
        if e.rule in ("LOOP_DETECTED", "RETRY_STORM"):  # the specific pattern label wins over DUPLICATE
            put(e, "LOOP" if e.rule == "LOOP_DETECTED" else "RETRY_STORM", f"blocked by {e.rule}")
            if e.rule == "RETRY_STORM":
                for x in erred.pop(e.target.name, []):
                    put(x, "RETRY_STORM", f"errored; part of the retry storm blocked at #{e.seq}")
        if key in first_ok and e.decision != "HIDDEN":
            put(e, "DUPLICATE", f"same call and arguments as #{first_ok[key]}")
        elif e.seq in ok:
            first_ok.setdefault(key, e.seq)
        if e.decision == "ERROR":
            erred.setdefault(e.target.name, []).append(e)
        elif e.rule != "RETRY_STORM":
            erred.pop(e.target.name, None)
    # 3. reference
    if task:
        for ref in [*task.reference_calls, *task.expected_effects]:
            want = ref.get("args", ref.get("match", {}))
            for e in calls:
                if e.seq not in label and e.target.name == ref.get("tool") and _subset(want, e.args):
                    put(e, "NECESSARY", "matches the reference trajectory")
                    break
    # 4. lineage (walk back until nothing changes)
    changed = True
    while changed:
        changed = False
        for e in reversed(calls):
            if e.seq in label:
                continue
            outs = feeds.get(e.seq, set())
            if "answer" in outs or any(label.get(o) == "NECESSARY" for o in outs if o != "answer"):
                target = "the final answer" if "answer" in outs else "#" + str(
                    min(o for o in outs if o != "answer" and label.get(o) == "NECESSARY"))
                put(e, "NECESSARY", f"result feeds {target}")
                changed = True
    # 5. untraceable
    for e in calls:
        if e.seq in ok and (e.result is None or isinstance(e.result, bool) or (e.result_len or 0) < 8):
            put(e, "DECISION_INPUT", "result too short to trace; treated as a decision input")
    # 6. budget
    per = (task.budget.get("per_target") if task else None) or {}
    seen: Counter = Counter()
    for e in calls:
        if e.rule == "BUDGET_EXCEEDED":  # blocked by the gateway's BudgetPolicy (any budget source)
            put(e, "OVER_BUDGET", f"blocked by BUDGET_EXCEEDED ({e.target.name})")
        seen[e.target.name] += 1
        lim = per.get(e.target.name) if isinstance(per, dict) else per  # per_target may be one int for all
        if lim is not None and seen[e.target.name] > lim:
            put(e, "OVER_BUDGET", f"call {seen[e.target.name]} of {e.target.name}, budget {lim}")
    # 7. remainder
    for e in calls:
        put(e, "UNUSED_RESULT", "result never used by a later call or the answer"
            if e.decision in ("ALLOW", "APPROVED") else f"{e.decision.lower()}; nothing used it")

    total = len(calls)
    necessary_like = sum(label[s] in WASTE_EXEMPT for s in seqs)
    score = round(necessary_like / total, 4) if total else 1.0
    waste = [e for e in calls if label[e.seq] not in WASTE_EXEMPT]
    tool_calls = sum(1 for e in calls if e.decision != "HIDDEN")
    return {
        "task": task.id if task else None,
        "total": total,
        "necessity_score": score,
        "grade": _grade(score),
        "excess_vs_reference": (tool_calls - len(task.reference_calls)) if task and task.reference_calls else None,
        "waste_by_label": dict(Counter(label[e.seq] for e in waste)),
        "waste_ms": round(sum(e.ms for e in waste), 3),
        "security_waste": sum(label[e.seq] in SECURITY_WASTE for e in waste),
        "calls": [{"seq": e.seq, "tool": e.target.name, "args": e.args_preview, "decision": e.decision,
                   "label": label[e.seq], "why": why[e.seq], "ms": round(e.ms, 3)} for e in calls],
        "lineage": [{"from": a, "to": b} for a, b in edges],
        "bypass": dict(bypass or {}),
        "limit": "Lineage is content-based: a result that guided a decision without being copied can look unused.",
    }
