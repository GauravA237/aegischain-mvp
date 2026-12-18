"""Policies that sit in front of tool calls.

NaivePolicy   - what most teams ship today (Progent / OPA style): explicit rules
                about specific tool pairs, verbatim matching. Looks sensible.
AegisPolicy   - provenance + taint: any byte that came from a sensitive SOURCE is
                followed through stores, encoders and chunking, and is stopped at
                ANY external sink, whichever tool it is.
"""
from __future__ import annotations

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
