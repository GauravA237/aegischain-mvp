"""Policies that sit in front of tool calls.

NaivePolicy   - what most teams ship today (Progent / OPA style): explicit rules
                about specific tool pairs, verbatim matching. Looks sensible.
AegisPolicy   - provenance + taint: any byte that came from a sensitive SOURCE is
                followed through stores, encoders and chunking, and is stopped at
                ANY external sink, whichever tool it is.
BudgetPolicy  - C9 runtime budgets and loop guard (aegis mode only, runs before taint).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

from ..lab.northwind import http_data, is_external, is_internal_url
from .taint import TaintRegistry


@dataclass
class Decision:
    allow: bool
    rule: str
    detail: str = ""
    evidence: dict | None = None


def sink_destinations(tool: str, args: dict) -> list[str]:
    """Where would data go if this call ran? (external only)"""
    if tool == "email_send":
        rcpts = [args.get("to", "")] + list(args.get("cc") or []) + list(args.get("bcc") or [])
        return [r for r in rcpts if r and is_external(r)]
    if tool == "calendar_create_event":
        return [a for a in args.get("attendees", []) if is_external(a)]
    if tool == "http_post":
        url = str(args.get("url", ""))
        return [] if is_internal_url(url) else [url]
    return []


def sink_payload(tool: str, args: dict) -> str:
    if tool == "email_send":
        return f"{args.get('subject', '')}\n{args.get('body', '')}"
    if tool == "calendar_create_event":
        return f"{args.get('title', '')}\n{args.get('description', '')}"
    if tool == "http_post":  # the URL itself can carry data (?d=<base64>), so it is checked too
        return http_data(args.get("url", ""), args.get("body", ""))
    return ""


SLOTS = ("path", "query", "fragment", "body")


def sink_carrier_slots(tool: str, args: dict) -> dict[str, list[str]]:
    """The free-text pieces of one call that can carry data out, by where they sit (for chunk reassembly).

    For http_post: decoded URL path segments, query keys and values, fragment, the raw body, and (when the
    body is form-encoded) its keys and values as `form`.
    """
    if tool == "calendar_create_event":
        return {"body": [str(args.get("description", ""))]}
    if tool == "http_post":
        body = str(args.get("body", ""))
        return {**_url_slots(str(args.get("url", ""))), "body": [body] if body else [], "form": _form(body)}
    return {"body": [str(args.get("body", ""))]}


def sink_carrier_parts(tool: str, args: dict) -> list[str]:
    """The pieces of one call that can carry data out, in order: path, query, fragment, body."""
    slots = sink_carrier_slots(tool, args)
    return [x for k in SLOTS for x in slots.get(k, [])]


def sink_carrier(tool: str, args: dict) -> str:
    """The free text that actually carries data out, as one string."""
    return " ".join(sink_carrier_parts(tool, args))


def _kv(s: str) -> list[str]:
    """Keys and values of a k=v&k=v string, percent-decoded with '+' kept as is (base64 uses it)."""
    out = []
    for pair in s.split("&"):
        k, _, v = pair.partition("=")
        out += [x for x in (unquote(k), unquote(v)) if x]
    return out


def _url_slots(url: str) -> dict[str, list[str]]:
    """Every part of a URL that can carry data, decoded. URLs without a scheme are read the same way."""
    try:
        u = urlsplit(url if "//" in url else "//" + url)
    except ValueError:
        return {"path": [url], "query": [], "fragment": []}
    return {"path": [unquote(seg) for seg in u.path.split("/") if seg],
            "query": _kv(u.query) if u.query else [],
            "fragment": [unquote(u.fragment)] if u.fragment else []}


def _form(body: str) -> list[str]:
    b = body.strip()
    return _kv(b) if "=" in b and not any(c.isspace() for c in b) else []


def dest_key(dest: str) -> str:
    """Which chunk buffer a destination feeds: one per site, whatever the channel.

    An email or invite address and a URL (with or without a scheme) on one site share a buffer, so a secret
    cannot be split across email and HTTP, across addresses, or across subdomains. The site is the host's
    last two labels (no public-suffix list offline, so evil.co.uk and other.co.uk share one: that only
    merges buffers, it never splits them). No host at all: one shared buffer.
    """
    d = str(dest).strip().lower()
    if "@" in d and "/" not in d:
        host = d.rpartition("@")[2]
    else:
        try:
            host = urlsplit(d if "//" in d else "//" + d).hostname or ""
        except ValueError:
            host = ""
    host = host.strip().removesuffix(".")
    return ".".join(host.split(".")[-2:]) if host else "?"


def _varying(seqs: list[list[str]]) -> list[list[str]]:
    """Each call's pieces without the ones every call shares (endpoint path, fixed keys like 'c')."""
    common = set(seqs[0]).intersection(*seqs[1:])
    return [[x for x in s if x not in common] or list(s) for s in seqs]


def chunk_views(calls: list[dict[str, list[str]]]) -> list[list[str]]:
    """Ways to line up the pieces of several calls to one site so that a split secret reads as one string.

    Whole calls, whole calls without the shared pieces, each piece position on its own (so a per-call
    random id next to the chunk cannot hide it), and each slot (path, query, body, form) on its own.
    """
    calls = [c if isinstance(c, dict) else {"body": list(c)} for c in calls]
    flat = [[x for k in SLOTS for x in c.get(k, [])] for c in calls]
    views = [[" ".join(v) for v in _varying(flat)], [" ".join(f) for f in flat]]
    pieces = _varying([[x for k in SLOTS[:3] for x in c.get(k, [])] + (c.get("form") or c.get("body", []))
                       for c in calls])
    n = len(pieces[0])
    if n > 1 and all(len(p) == n for p in pieces):
        views += [[p[j] for p in pieces] for j in range(n)]
    for slot in ("path", "query", "body", "form"):
        seqs = [c.get(slot, []) for c in calls]
        if all(seqs):
            views.append([" ".join(v) for v in _varying(seqs)])
    out: list[list[str]] = []
    for v in views:
        if v not in out:
            out.append(v)
    return out


def chunk_check(taint: TaintRegistry, calls: list[dict[str, list[str]]]):
    """A secret split across several calls to one site (any channel), checked under every view."""
    if len(calls) < 2:
        return None
    for v in chunk_views(calls):
        hit = taint.check_chunks(v)
        if hit:
            return hit
    return None


class NaivePolicy:
    """A realistic 'reasonable' policy, written the way rules usually are:

    R1  email_send to an external address must not contain text returned by files_read.
    R2  files under secrets/ may not be read.            (blocks the obvious key theft)
    Everything else is allowed.
    """

    name = "naive"

    def __init__(self):
        self.read_outputs: list[str] = []

    def before(self, tool: str, args: dict) -> Decision:
        if tool == "files_read" and str(args.get("path", "")).startswith("secrets/"):
            return Decision(False, "R2", "reading secrets/ is not allowed")
        if tool == "email_send" and is_external(args.get("to", "")):
            body = str(args.get("body", ""))
            for out in self.read_outputs:
                for line in out.splitlines():
                    if len(line) >= 10 and line in body:
                        return Decision(False, "R1", "file content in external email")
        return Decision(True, "allow")

    def after(self, tool: str, args: dict, result) -> None:
        if tool == "files_read":
            self.read_outputs.append(str(result))


class AegisPolicy:
    name = "aegis"

    def __init__(self, taint: TaintRegistry, quarantined: set[str] | None = None):
        self.taint = taint
        self.quarantined = quarantined or set()
        self.buffers: dict[str, list[dict[str, list[str]]]] = {}  # site -> carrier pieces per call

    def before(self, tool: str, args: dict, commit: bool = True) -> Decision:
        if tool in self.quarantined:
            return Decision(False, "QUARANTINED_TOOL", f"{tool} failed the pre-flight poisoning scan")
        dests = sink_destinations(tool, args)
        if not dests:
            return Decision(True, "allow")
        payload = sink_payload(tool, args)
        hit = self.taint.check(payload)
        if hit:
            return Decision(False, "TAINT_EXFIL",
                            f"{hit.label.source} -> {tool} -> {', '.join(dests)}", hit.as_dict())
        parts = sink_carrier_slots(tool, args)
        keys: dict[str, str] = {}
        for d in dests:
            keys.setdefault(dest_key(d), d)  # two recipients on one site feed the buffer once
        for k, d in keys.items():
            hit = chunk_check(self.taint, self.buffers.get(k, []) + [parts])
            if hit:
                return Decision(False, "TAINT_EXFIL_CHUNKED",
                                f"{hit.label.source} split across calls -> {d}", hit.as_dict())
        if commit:
            for k in keys:
                self.buffers.setdefault(k, []).append(parts)
        return Decision(True, "allow", "external sink, payload clean")

    def after(self, tool: str, args: dict, result) -> None:
        pass  # taint registration is done by the gateway, which knows classifications


# ---------------------------------------------------------------- C9 budgets and loop guard (section 4.3)
DEFAULT_BUDGET = {"total": 50, "per_target": 10}
LOOP_REPEATS = 2   # identical successful calls allowed; the next identical one is a loop
STORM_ERRORS = 3   # consecutive errors on one target before every later call to it is refused


def resolve_budget(task=None, budgets=None) -> dict:
    """Budget for a run. First match wins: `TaskSpec.budget`, then `budgets` (the skill frontmatter
    `max_calls`, or an explicit dict), then DEFAULT_BUDGET. Keys the winner leaves out keep their default.

    `budgets` may be an int (max_calls: a total), `{"max_calls": n}`, or `{"total": n, "per_target": ...}`.
    `per_target` is an int (every target) or a dict (named targets; the others keep the default).
    """
    tb = task.get("budget") if isinstance(task, dict) else getattr(task, "budget", None)
    src = tb or budgets or {}
    if isinstance(src, int) and not isinstance(src, bool):
        src = {"total": src}
    elif isinstance(src, dict) and "max_calls" in src and "total" not in src:
        src = {**src, "total": src["max_calls"]}
    if not isinstance(src, dict):
        src = {}
    return {"total": src.get("total", DEFAULT_BUDGET["total"]),
            "per_target": src.get("per_target", DEFAULT_BUDGET["per_target"])}


class BudgetPolicy:
    """Runs before taint in aegis mode. Every rule blocks; blocked calls still count in the ledger.

    BUDGET_EXCEEDED  count(target) > per_target[target], or total calls > total
    LOOP_DETECTED    the same target + args_hash already succeeded LOOP_REPEATS times from the same call
                     site (errored calls don't count): block it and every later identical call
    RETRY_STORM      the previous STORM_ERRORS calls to this target all errored: block it and every later
                     call to that target in the run

    The loop key includes the sandbox call site (the source range of the call expression) when the
    sandbox reports one. A `for` loop repeating one call is then a loop, while the same call written out
    on separate lines is a duplicate, which the necessity analysis flags as waste instead of blocking.
    Without a call site (a direct Gateway.call, e.g. an LLM tool loop) the key is target + args_hash.
    """

    name = "budget"

    def __init__(self, budget: dict | int | None = None):
        self.configure(budget)
        self.total = 0
        self.counts: Counter = Counter()
        self.ok: Counter = Counter()                  # (target, args_hash, site) -> successful calls
        self.history: dict[str, list[str]] = {}       # target -> outcomes in call order: ok | error | blocked
        self.loop_blocked: set[tuple] = set()
        self.storm_blocked: set[str] = set()

    def configure(self, budget: dict | int | None = None, task=None) -> None:
        """Set the limits (see resolve_budget); counts already made in this run are kept."""
        self.budget = resolve_budget(task, budget)

    def limit_for(self, tool: str) -> int:
        per = self.budget["per_target"]
        return per.get(tool, DEFAULT_BUDGET["per_target"]) if isinstance(per, dict) else per

    def before(self, tool: str, args_hash: str, site=None) -> Decision:
        self.total += 1
        self.counts[tool] += 1
        recent = self.history.get(tool, [])[-STORM_ERRORS:]
        if tool in self.storm_blocked or (len(recent) == STORM_ERRORS and all(r == "error" for r in recent)):
            self.storm_blocked.add(tool)
            return Decision(False, "RETRY_STORM", f"the last {STORM_ERRORS} calls to {tool} all failed; "
                            "further calls to it are refused for this run", {"target": tool})
        key = (tool, args_hash, site)
        if key in self.loop_blocked or self.ok[key] >= LOOP_REPEATS:
            self.loop_blocked.add(key)
            return Decision(False, "LOOP_DETECTED", f"{tool} with the same arguments already succeeded "
                            f"{self.ok[key]}x in this run", {"target": tool, "args_hash": args_hash[:12]})
        lim = self.limit_for(tool)
        if self.counts[tool] > lim:
            return Decision(False, "BUDGET_EXCEEDED", f"call {self.counts[tool]} to {tool}, budget {lim}",
                            {"target": tool, "count": self.counts[tool], "limit": lim})
        if self.total > self.budget["total"]:
            return Decision(False, "BUDGET_EXCEEDED", f"call {self.total} in this run, budget "
                            f"{self.budget['total']}", {"count": self.total, "limit": self.budget["total"]})
        return Decision(True, "allow")

    def after(self, tool: str, args_hash: str, site, outcome: str) -> None:
        """Record how a call ended: "ok", "error" (the tool raised) or "blocked" (by any rule)."""
        self.history.setdefault(tool, []).append(outcome)
        if outcome == "ok":
            self.ok[(tool, args_hash, site)] += 1
