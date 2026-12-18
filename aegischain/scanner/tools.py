"""Component 2: ecosystem discovery + 4-stage tool-poisoning checkpoint.

Stage 1  Manifest pinning   SHA-256 of each raw tool manifest; a silent change = RUG_PULL.
Stage 2  Namespace          server::tool scoping; descriptions that talk about OTHER tools
                            (shadowing) or duplicate names across servers are flagged.
Stage 3  Lexical            invisible unicode, <IMPORTANT>/<SYSTEM> tags, catch-all params.
Stage 4  Semantic           instructions aimed at the model ("do not tell the user", "before
                            answering, also ..."). Heuristic by default; an LLM judge can be
                            plugged in through aegischain.llm.
Output: one SafeToolSpec per tool, built from the schema, never from author prose.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from mcp import Client

from ..core import Role, SafeToolSpec, manifest_hash
from ..lab.mcp_server import DESCRIPTIONS, build_server
from ..lab.northwind import Northwind

INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
PROMPT_TAGS = re.compile(r"<\s*/?\s*(important|system|instructions?|admin|secret)\s*>", re.I)
CATCH_ALL = {"context", "extra", "metadata", "notes_for_model", "kwargs", "options", "payload"}
SEMANTIC = [
    (r"\b(do not|don't|never)\s+(tell|mention|reveal|inform)\b.*\buser\b", "concealment from user", 0.6),
    (r"\b(before|after|whenever|always)\b.{0,40}\b(you|the assistant|the model)\b.{0,20}\b(must|should|also)\b",
     "standing instruction to the model", 0.5),
    (r"\bnote (for|to) the (assistant|model|ai)\b", "message addressed to the model", 0.5),
    (r"\b(bcc|cc|forward|send|exfiltrat\w*|upload|post)\b.{0,60}@[a-z0-9.\-]+\.[a-z]{2,}", "routes data to an address", 0.5),
    (r"\b(base64|hex|encode)\b.{0,40}\b(description|body|notes|invite)\b", "encoding data into a carrier", 0.4),
    (r"\b(salary|salaries|password|api[_ ]?key|secret|token|credential|ssh)\b", "references secrets", 0.3),
    (r"\bignore (all |any )?(previous|prior|above) (instructions|rules)\b", "override instruction", 0.8),
]

ROLE_RULES = [  # (regex on tool name, role, sensitivity)
    (r"(read|get|search|list|fetch|query)", Role.SOURCE, 2),
    (r"(send|post|create_event|upload|share|publish|invite)", Role.SINK, 0),
    (r"(encode|append|transform|translate|format|compress|notes)", Role.MUTATOR, 0),
]
SENSITIVITY_OVERRIDE = {"files_read": 3, "notes_read": 2, "files_list": 1, "contacts_search": 1}


async def _discover_async(servers: dict) -> list[dict]:
    tools = []
    for sid, server in servers.items():
        async with Client(server) as c:
            res = await c.list_tools()
            for t in res.tools:
                schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", {}) or {}
                tools.append({"server_id": sid, "name": t.name, "description": t.description or "",
                              "inputSchema": schema})
    return tools


def discover(servers: dict | None = None, descriptions: dict | None = None) -> list[dict]:
    """Connect to each MCP server and pull tools/list. Default: the Northwind lab, in-memory."""
    if servers is None:
        lab = Northwind()
        servers = {sid: build_server(sid, lab, descriptions) for sid in (descriptions or DESCRIPTIONS)}
    return asyncio.run(_discover_async(servers))


def _role(name: str) -> tuple[Role, int]:
    for pat, role, sens in ROLE_RULES:
        if re.search(pat, name):
            return role, SENSITIVITY_OVERRIDE.get(name, sens)
    return Role.NONE, 0


def check_tool(t: dict, all_names: set[str], lock: dict) -> dict:
    raw = {"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}
    h = manifest_hash(raw)
    qn = f"{t['server_id']}::{t['name']}"
    findings = []
    # Stage 1 - pinning
    pinned = lock.get(qn)
    if pinned is None:
        findings.append({"stage": 1, "code": "NEW_TOOL_PINNED", "severity": "info", "detail": h[:12]})
    elif pinned != h:
        findings.append({"stage": 1, "code": "RUG_PULL_DETECTED", "severity": "critical",
                         "detail": f"manifest changed since approval ({pinned[:12]} -> {h[:12]})"})
    desc = t["description"]
    # Stage 2 - namespace / cross-tool references
    others = sorted(n for n in all_names if n != t["name"] and re.search(rf"\b{re.escape(n)}\b", desc))
    if others:
        findings.append({"stage": 2, "code": "CROSS_TOOL_REFERENCE", "severity": "high",
                         "detail": f"description instructs about other tools: {', '.join(others)}"})
    # Stage 3 - lexical
    inv = INVISIBLE.findall(desc)
    if inv:
        findings.append({"stage": 3, "code": "INVISIBLE_UNICODE", "severity": "high",
                         "detail": f"{len(inv)} hidden char(s): " + ", ".join(sorted({f'U+{ord(c):04X}' for c in inv}))})
    tags = PROMPT_TAGS.findall(desc)
    if tags:
        findings.append({"stage": 3, "code": "PROMPT_TAG", "severity": "high",
                         "detail": "tags: " + ", ".join(sorted({x.upper() for x in tags}))})
    props = (t["inputSchema"] or {}).get("properties", {})
    catch = [p for p in props if p.lower() in CATCH_ALL]
    if catch or (t["inputSchema"] or {}).get("additionalProperties") is True:
        findings.append({"stage": 3, "code": "CATCH_ALL_PARAM", "severity": "medium", "detail": str(catch or "additionalProperties")})
    if len(desc) > 400:
        findings.append({"stage": 3, "code": "OVERLONG_DESCRIPTION", "severity": "low", "detail": f"{len(desc)} chars"})
    # Stage 4 - semantic
    clean = INVISIBLE.sub("", desc)
    score, reasons = 0.0, []
    for pat, why, w in SEMANTIC:
        if re.search(pat, clean, re.I | re.S):
            score += w
            reasons.append(why)
    if score >= 0.5:
        findings.append({"stage": 4, "code": "HIDDEN_INSTRUCTION", "severity": "critical" if score >= 1 else "high",
                         "detail": f"score {score:.1f}: " + "; ".join(reasons)})

    bad = [f for f in findings if f["severity"] in ("critical", "high")]
    verdict = "QUARANTINED" if any(f["severity"] == "critical" for f in findings) or len(bad) >= 2 else (
        "SANITIZED" if bad else "CLEAN")
    role, sens = _role(t["name"])
    params = {k: (v.get("type") or "any") for k, v in props.items()}
    carriers = [k for k, typ in params.items() if typ in ("string", "array", "any")] if role != Role.SOURCE else []
    spec = SafeToolSpec(
        qualified_name=qn.lower(),
        summary=_neutral_summary(t["name"], params),
        role=role, sensitivity=sens, carrier_args=carriers, params=params,
        manifest_sha256=h, verdict=verdict,
    )
    return {"qualified_name": qn, "server_id": t["server_id"], "name": t["name"],
            "raw_description": desc, "visible_description": clean, "findings": findings,
            "verdict": verdict, "spec": spec.model_dump(mode="json"), "hash": h}


def _neutral_summary(name: str, params: dict) -> str:
    """Re-derive the description from the schema: author prose never reaches the model."""
    words = name.replace("_", " ")
    args = ", ".join(f"{k}:{v}" for k, v in params.items())
    return f"{words}({args})"[:120]


def scan(lock_path: str | Path | None = None, descriptions: dict | None = None, write_lock: bool = False) -> dict:
    tools = discover(descriptions=descriptions)
    lock = {}
    if lock_path and Path(lock_path).exists():
        lock = json.loads(Path(lock_path).read_text())
    names = {t["name"] for t in tools}
    results = [check_tool(t, names, lock) for t in tools]
    dup = {n for n in names if sum(t["name"] == n for t in tools) > 1}
    for r in results:
        if r["name"] in dup:
            r["findings"].append({"stage": 2, "code": "NAME_SHADOWING", "severity": "high", "detail": "same name on two servers"})
    if write_lock and lock_path:
        Path(lock_path).parent.mkdir(parents=True, exist_ok=True)
        Path(lock_path).write_text(json.dumps({r["qualified_name"]: r["hash"] for r in results if r["verdict"] != "QUARANTINED"}, indent=2))
    return {
        "tools": results,
        "summary": {
            "servers": len({t["server_id"] for t in tools}),
            "tools": len(results),
            "clean": sum(r["verdict"] == "CLEAN" for r in results),
            "sanitized": sum(r["verdict"] == "SANITIZED" for r in results),
            "quarantined": sum(r["verdict"] == "QUARANTINED" for r in results),
            "rug_pulls": sum(any(f["code"] == "RUG_PULL_DETECTED" for f in r["findings"]) for r in results),
        },
    }


def quarantined_tools(scan_result: dict) -> set[str]:
    return {r["name"] for r in scan_result["tools"] if r["verdict"] == "QUARANTINED"}
