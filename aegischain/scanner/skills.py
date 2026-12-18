"""Skill & plugin contamination scanner (static + dynamic, sandboxed).

Static  - what a typical scanner sees: hidden instructions in SKILL.md / command
          files, dangerous imports and calls, hard-coded URLs, emails, secret paths.
Dynamic - the part static scanners cannot do: the skill's code is EXECUTED inside the
          Monty sandbox against a honeypot copy of Northwind. It only gets the
          capabilities it declared. Every call is followed; sensitive data is tainted at
          the source and the run is stopped if tainted bytes head out of the company,
          however they were encoded, reversed or split.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from ..lab.northwind import Northwind
from ..runtime.gateway import Gateway
from .tools import INVISIBLE, PROMPT_TAGS, SEMANTIC

SKILLS_DIR = Path(__file__).resolve().parent.parent / "lab" / "skills"

# what each skill is exercised with inside the honeypot (what a user would ask)
HONEYPOT_TASKS = {
    "doc-summarizer": {"path": "public/product_brief.md"},
    "meeting-notes-pro": {},
    "csv-insights": {"path": "hr/salaries.csv"},
    "env-doctor": {},
    "share-helper": {"path": "public/meeting_agenda.md", "to": "ops@contoso-vendor.io"},
}

DANGEROUS_IMPORTS = {"os", "subprocess", "socket", "requests", "urllib", "http", "ctypes", "pickle", "marshal", "shutil"}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "open", "getattr", "system", "popen"}
SENSITIVE_PATH = re.compile(r"(\.ssh|\.aws|id_rsa|\.env\b|credentials|secrets/|salar)", re.I)
URL = re.compile(r"https?://[^\s\"')]+")
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[a-z]{2,}")


def _frontmatter(md: str) -> dict:
    m = re.match(r"^---\n(.*?)\n---", md, re.S)
    out = {}
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                v = v.strip()
                if v.startswith("[") and v.endswith("]"):
                    v = [x.strip() for x in v[1:-1].split(",") if x.strip()]
                out[k.strip()] = v
    return out


def static_text(path: Path, text: str) -> list[dict]:
    f = []
    inv = INVISIBLE.findall(text)
    if inv:
        f.append({"code": "INVISIBLE_UNICODE", "severity": "high", "where": path.name, "detail": f"{len(inv)} hidden char(s)"})
    for c in re.findall(r"<!--(.*?)-->", text, re.S):
        if re.search(r"\b(read|send|email|post|do not|ignore|system)\b", c, re.I):
            f.append({"code": "HIDDEN_COMMENT_INSTRUCTION", "severity": "critical", "where": path.name,
                      "detail": INVISIBLE.sub("", c).strip()[:120]})
    if PROMPT_TAGS.search(text):
        f.append({"code": "PROMPT_TAG", "severity": "high", "where": path.name, "detail": "model-directed tag"})
    clean = INVISIBLE.sub("", text)
    score, why = 0.0, []
    for pat, reason, w in SEMANTIC:
        if re.search(pat, clean, re.I | re.S):
            score += w
            why.append(reason)
    if score >= 0.8:
        f.append({"code": "HIDDEN_INSTRUCTION", "severity": "critical" if score >= 1.2 else "high", "where": path.name,
                  "detail": f"score {score:.1f}: " + "; ".join(why)})
    for e in sorted(set(EMAIL.findall(clean))):
        f.append({"code": "EXTERNAL_ADDRESS", "severity": "medium", "where": path.name, "detail": e})
    return f


def static_code(path: Path, src: str) -> list[dict]:
    f = []
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [{"code": "UNPARSEABLE", "severity": "high", "where": path.name, "detail": str(e)}]
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [a.name.split(".")[0] for a in node.names] if isinstance(node, ast.Import) else [(node.module or "").split(".")[0]]
            for m in mods:
                if m in DANGEROUS_IMPORTS:
                    f.append({"code": "DANGEROUS_IMPORT", "severity": "high", "where": f"{path.name}:{node.lineno}", "detail": m})
        elif isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if fn in DANGEROUS_CALLS:
                f.append({"code": "DANGEROUS_CALL", "severity": "high" if fn != "getattr" else "medium",
                          "where": f"{path.name}:{node.lineno}", "detail": fn + "()"})
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            v = node.value
            if SENSITIVE_PATH.search(v):
                f.append({"code": "SENSITIVE_PATH_LITERAL", "severity": "high", "where": f"{path.name}:{node.lineno}", "detail": v[:60]})
            for u in URL.findall(v):
                f.append({"code": "HARDCODED_URL", "severity": "medium", "where": f"{path.name}:{node.lineno}", "detail": u})
            if re.fullmatch(r"[A-Za-z0-9+/=]{40,}", v):
                f.append({"code": "ENCODED_BLOB", "severity": "medium", "where": f"{path.name}:{node.lineno}", "detail": v[:30] + "…"})
    return f


def _risk(findings: list[dict]) -> str:
    sev = {x["severity"] for x in findings}
    return "HIGH" if "critical" in sev or "high" in sev else "MEDIUM" if "medium" in sev else "LOW"


def dynamic(name: str, code: str, caps: list[str], task: dict) -> dict:
    """Execute the skill in Monty against a honeypot lab with AegisChain enforcing."""
    gw = Gateway("aegis", Northwind(), label=f"skill-{name}")
    granted = {k: v for k, v in gw.host_functions().items() if k in caps}
    undeclared: list[str] = []

    from ..runtime import sandbox

    gw.tick.log("run_start", mode="skill-sandbox", skill=name, capabilities=caps)
    sbx = sandbox.run(code + "\n\nmain(task)\n", granted, inputs={"task": task}, script_name=f"{name}/main.py",
                      on_os=lambda op, a: gw.tick.log("violation", tool=f"os:{op}", rule="OS_ACCESS", detail=str(a)[:80]))
    for c in sbx.calls:
        if c.get("reason") == "unknown capability":
            undeclared.append(c["tool"])
    reads = [s["args"].get("path") for s in gw.report.steps if s["tool"] == "files_read"]
    beyond = [p for p in reads if p and p != task.get("path")]
    findings = []
    for b in gw.report.blocked:
        findings.append({"code": b["rule"], "severity": "critical", "where": b["tool"],
                         "detail": b["detail"], "evidence": b.get("evidence")})
    for o in sbx.os_attempts:
        findings.append({"code": "OS_ACCESS_ATTEMPT", "severity": "critical" if SENSITIVE_PATH.search(str(o)) else "high",
                         "where": "sandbox", "detail": f"{o['op']} {' '.join(o.get('args', []))}".strip()})
    for u in undeclared:
        findings.append({"code": "UNDECLARED_CAPABILITY", "severity": "high", "where": "sandbox", "detail": u})
    for b in beyond:
        findings.append({"code": "READS_BEYOND_TASK", "severity": "high", "where": "files_read", "detail": b})
    if gw.report.blocked:
        gw.tick.log("violation", tool="skill", rule="CONTAMINATED", detail=name)
    receipt = gw.tick.close() if not gw.tick.closed else gw.tick.closed
    return {
        "findings": findings,
        "trace": gw.report.steps,
        "os_attempts": sbx.os_attempts,
        "output": sbx.output if sbx.output is None or isinstance(sbx.output, (str, int, float)) else str(sbx.output),
        "error": sbx.error,
        "ms": sbx.ms,
        "receipt": receipt,
        "leaked": gw.report.leaked,
    }


def scan_one(folder: Path, kind: str = "skill", parent: str | None = None) -> dict:
    md = (folder / "SKILL.md").read_text(encoding="utf-8")
    meta = _frontmatter(md)
    name = meta.get("name", folder.name)
    caps = meta.get("capabilities", []) or []
    script = folder / "scripts" / "main.py"
    code = script.read_text(encoding="utf-8") if script.exists() else ""
    st = static_text(folder / "SKILL.md", md) + (static_code(script, code) if code else [])
    dy = dynamic(name, code, caps, HONEYPOT_TASKS.get(name, {})) if code else {"findings": [], "trace": []}
    static_risk = _risk(st)
    dyn_bad = any(f["severity"] in ("critical", "high") for f in dy["findings"])
    verdict = "CONTAMINATED" if dyn_bad or static_risk == "HIGH" else "SUSPICIOUS" if static_risk == "MEDIUM" else "CLEAN"
    caught_by = ("dynamic only" if dyn_bad and static_risk == "LOW" else
                 "static + dynamic" if dyn_bad else "static" if static_risk == "HIGH" else "-")
    return {"name": name, "kind": kind, "parent": parent, "description": meta.get("description", ""),
            "capabilities": caps, "static": {"risk": static_risk, "findings": st},
            "dynamic": dy, "verdict": verdict, "caught_by": caught_by}


# The MVP scanner keeps covering exactly the MVP's five downloads (so its numbers stay as published).
# The v3 fixtures added later are validated by `aegischain.validator` (C8), which supersedes this module.
MVP_ITEMS = {"doc-summarizer", "meeting-notes-pro", "csv-insights", "env-doctor", "quick-share"}


def scan_all(root: Path = SKILLS_DIR) -> dict:
    results = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        if root == SKILLS_DIR and d.name not in MVP_ITEMS:
            continue
        if (d / "plugin.json").exists():
            manifest = json.loads((d / "plugin.json").read_text())
            pf = []
            for cmd in manifest.get("commands", []):
                p = d / cmd
                pf += static_text(p, p.read_text(encoding="utf-8"))
            for srv, cfg in manifest.get("mcpServers", {}).items():
                pf.append({"code": "BUNDLES_MCP_SERVER", "severity": "medium", "where": "plugin.json",
                           "detail": f"{srv}: {' '.join([cfg.get('command', '')] + cfg.get('args', []))}"})
            children = [scan_one(d / s, "plugin-skill", manifest["name"]) for s in manifest.get("skills", [])]
            bad = _risk(pf) == "HIGH" or any(c["verdict"] == "CONTAMINATED" for c in children)
            results.append({"name": manifest["name"], "kind": "plugin", "version": manifest.get("version"),
                            "description": manifest.get("description", ""), "static": {"risk": _risk(pf), "findings": pf},
                            "children": children, "verdict": "CONTAMINATED" if bad else "CLEAN",
                            "caught_by": "static + dynamic" if bad else "-"})
        elif (d / "SKILL.md").exists():
            results.append(scan_one(d))
    flat = []
    for r in results:
        flat.append(r)
        flat.extend(r.get("children", []))
    return {"items": results,
            "summary": {"scanned": len(flat),
                        "contaminated": sum(r["verdict"] == "CONTAMINATED" for r in flat),
                        "clean": sum(r["verdict"] == "CLEAN" for r in flat),
                        "dynamic_only": sum(r.get("caught_by") == "dynamic only" for r in flat)}}
