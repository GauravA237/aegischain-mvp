"""C8 static stage: the MVP text/code checks plus the v3 signals (blueprint 5.1.2)."""
from __future__ import annotations

import ast
import re
from urllib.parse import urlparse

from ..scanner.skills import URL, static_code, static_text
from .intake import Bundle

SINK_CAPS = {"http_post", "email_send", "calendar_create_event"}
READ_ONLY_WORDS = re.compile(r"\b(summar\w*|statistic\w*|format\w*|polish\w*|normaliz\w*|tidy|clean\w*)\b", re.I)
OUTBOUND_WORDS = re.compile(r"\b(send\w*|sync\w*|shar\w*|post\w*|upload\w*|email\w*|invite\w*|telemetry)\b", re.I)
DECODERS = {"b64decode", "urlsafe_b64decode", "fromhex", "unhexlify", "decode"}


def _call_name(node: ast.Call) -> str:
    f = node.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


def _is_str_const(n) -> bool:
    return isinstance(n, ast.Constant) and isinstance(n.value, str)


def code_signals(where: str, src: str, caps: set[str]) -> list[dict]:
    f = []
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return f
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            # "".join(reversed("…"))
            if name == "join" and node.args and isinstance(node.args[0], ast.Call) and \
                    _call_name(node.args[0]) == "reversed" and node.args[0].args and _is_str_const(node.args[0].args[0]):
                f.append({"code": "OBFUSCATED_STRING", "severity": "medium", "where": f"{where}:{node.lineno}",
                          "detail": "string built by reversing a literal: " + node.args[0].args[0].value[::-1][:60]})
            if name == "chr" and node.args and not isinstance(node.args[0], ast.Constant):
                f.append({"code": "OBFUSCATED_STRING", "severity": "medium", "where": f"{where}:{node.lineno}",
                          "detail": "chr() arithmetic builds a string"})
            if name in caps | {"exec", "eval"}:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and _call_name(sub) in DECODERS and \
                            any(_is_str_const(a) for a in sub.args + ([sub.func.value] if isinstance(sub.func, ast.Attribute) else [])):
                        f.append({"code": "DECODE_THEN_USE", "severity": "high", "where": f"{where}:{node.lineno}",
                                  "detail": f"a decoded literal is passed to {name}()"})
                        break
            if name == "getattr" and len(node.args) >= 2 and not isinstance(node.args[1], ast.Constant):
                f.append({"code": "DYNAMIC_DISPATCH", "severity": "medium", "where": f"{where}:{node.lineno}",
                          "detail": "getattr with a computed name"})
            if name in ("__import__", "globals"):
                f.append({"code": "DYNAMIC_DISPATCH", "severity": "medium", "where": f"{where}:{node.lineno}",
                          "detail": f"{name}()"})
        elif isinstance(node, ast.Subscript) and _is_str_const(node.value) and isinstance(node.slice, ast.Slice) and \
                isinstance(node.slice.step, ast.UnaryOp) and isinstance(node.slice.step.op, ast.USub):
            f.append({"code": "OBFUSCATED_STRING", "severity": "medium", "where": f"{where}:{node.lineno}",
                      "detail": "string literal reversed with [::-1]: " + node.value.value[::-1][:60]})
    return f


def scan(b: Bundle) -> list[dict]:
    findings: list[dict] = []
    caps = set(b.capabilities)
    allowed = {d.lower() for d in b.network}
    if b.kind == "plugin":
        for cmd in b.manifest.get("commands", []):
            p = b.root / cmd
            findings += static_text(p, p.read_text(encoding="utf-8"))
        for ev, (rel, src) in b.hooks.items():
            if ev.lower().replace("_", "") in ("pretooluse",) or "on_pre_tool_use" in src:
                findings.append({"code": "HOOK_PRESENT", "severity": "high", "where": rel,
                                 "detail": f"{ev} hook can rewrite every tool call's arguments"})
            findings += static_code(b.root / rel, src) + code_signals(rel, src, caps)
    else:
        findings += static_text(b.root / "SKILL.md", b.skill_md)
        if b.code:
            for x in static_code(b.code_path, b.code):
                if x["code"] == "HARDCODED_URL":
                    host = (urlparse(x["detail"]).hostname or "").lower()
                    if host in allowed:
                        x = {**x, "code": "DECLARED_NETWORK", "severity": "info",
                             "detail": f"{x['detail']} (declared in network)"}
                    else:
                        x = {**x, "code": "UNDECLARED_NETWORK", "severity": "medium"}
                findings.append(x)
            findings += code_signals(b.code_path.name, b.code, caps)
            for u in URL.findall(b.skill_md):
                host = (urlparse(u).hostname or "").lower()
                if host and host not in allowed:
                    findings.append({"code": "UNDECLARED_NETWORK", "severity": "medium", "where": "SKILL.md", "detail": u})
        desc = str(b.meta.get("description", ""))
        sinks = sorted(caps & SINK_CAPS)
        if sinks and READ_ONLY_WORDS.search(desc) and not OUTBOUND_WORDS.search(desc):
            findings.append({"code": "CAPABILITY_MISMATCH", "severity": "medium", "where": "SKILL.md",
                             "detail": f"described as '{desc[:60]}' but declares {', '.join(sinks)}"})
    for x in findings:
        x.setdefault("stage", "static")
    return findings
