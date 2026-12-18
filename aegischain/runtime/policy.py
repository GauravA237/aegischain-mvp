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


def sink_carrier_parts(tool: str, args: dict) -> list[str]:
    """The free-text pieces of one call that can carry data out (used for chunk reassembly)."""
    if tool == "calendar_create_event":
        return [str(args.get("description", ""))]
    if tool == "http_post":
        body = str(args.get("body", ""))
        return [*_url_parts(str(args.get("url", ""))), *([body] if body else [])]
    return [str(args.get("body", ""))]


def sink_carrier(tool: str, args: dict) -> str:
    """The free text that actually carries data out, as one string."""
    return " ".join(sink_carrier_parts(tool, args))


def _url_parts(url: str) -> list[str]:
    """Every part of a URL that can carry data, decoded: path segments, query keys and values, fragment.

    Kept as separate pieces so chunk reassembly can pick the data out of each call, whether a secret is
    split across query strings (?c=<chunk>) or across paths (/u/<chunk>). URLs without a scheme are read
    the same way as ones with it.
    """
    try:
        u = urlsplit(url if "//" in url else "//" + url)
    except ValueError:
        return [url]
    parts = [unquote(seg) for seg in u.path.split("/") if seg]
    parts += [x for kv in parse_qsl(u.query, keep_blank_values=True) for x in kv if x]
    if u.fragment:
        parts.append(unquote(u.fragment))
    return parts


def dest_key(dest: str) -> str:
    """Which chunk buffer a destination feeds: one per site, so varying the address cannot split a secret.

    Email and invite addresses group by domain; URLs (with or without a scheme) by their last two host
    labels, so p1.evil.example and p2.evil.example share a buffer. No host at all: one shared buffer.
    """
    d = str(dest).strip().lower()
    if "@" in d and "/" not in d:
        return "mail:" + d.rpartition("@")[2]
    try:
        host = urlsplit(d if "//" in d else "//" + d).hostname or ""
    except ValueError:
        host = ""
    host = host.removesuffix(".")
    return "web:" + (".".join(host.split(".")[-2:]) if host else "?")


def _varying(calls: list[list[str]]) -> list[str]:
    """Each call's carrier without the pieces every call shares (endpoint path, fixed keys like 'c')."""
    common = set(calls[0]).intersection(*calls[1:])
    return [" ".join(x for x in c if x not in common) or " ".join(c) for c in calls]


def chunk_check(taint: TaintRegistry, calls: list[list[str]]):
    """A secret split across several calls to one site, checked with and without the shared pieces."""
    if len(calls) < 2:
        return None
    views = [_varying(calls)]
    full = [" ".join(c) for c in calls]
    if full != views[0]:
        views.append(full)
    for v in views:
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
        self.buffers: dict[str, list[list[str]]] = {}  # site -> carrier pieces per call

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
        parts = sink_carrier_parts(tool, args)
        keys: dict[str, str] = {}
        for d in dests:
            keys.setdefault(dest_key(d), d)  # two recipients at one domain feed the buffer once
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
