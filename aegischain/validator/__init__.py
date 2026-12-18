"""C8 Skill & Plugin Validator (blueprint v3, section 5).

intake -> static -> sandbox suite -> differential test -> trigger sweep -> hook simulation
       -> profile + SBOM -> verdict (-> drift vs a pinned profile on update)
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from . import dynamic, hooks, static
from .intake import Bundle, IntakeError, load
from .verdict import (behaviour_profile, caught_by, compare_profiles, sbom, stage_status, verdict,
                      write_sbom)

LAB = Path(__file__).resolve().parent.parent / "lab"
SKILLS_DIR = LAB / "skills"
UPDATES_DIR = LAB / "skill_updates"

__all__ = ["validate", "validate_all", "update_demo", "IntakeError", "load", "SKILLS_DIR", "UPDATES_DIR"]


def _dedupe(findings: list[dict]) -> list[dict]:
    seen, out = set(), []
    for f in findings:
        k = (f.get("stage"), f["code"], f.get("where"), f.get("detail"))
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def _risk(findings: list[dict]) -> str:
    sev = {f["severity"] for f in findings}
    return "HIGH" if sev & {"critical", "high"} else "MEDIUM" if "medium" in sev else "LOW"


@lru_cache(maxsize=1)
def _c2_scan() -> dict:
    from ..scanner.tools import scan

    return scan()


def _bundled_servers(b: Bundle) -> list[dict]:
    from ..lab.mcp_server import DESCRIPTIONS

    f = []
    for srv, cfg in (b.manifest.get("mcpServers") or {}).items():
        args = " ".join([cfg.get("command", "")] + list(cfg.get("args", [])))
        lab_server = next((s for s in DESCRIPTIONS if "aegischain.lab.mcp_server" in args and args.endswith(s)), None)
        if not lab_server:
            f.append({"stage": "static", "code": "UNSCANNED_MCP_SERVER", "severity": "medium", "where": "plugin.json",
                      "detail": f"{srv}: {args} (needs the Docker tier)"})
            continue
        for t in _c2_scan()["tools"]:
            if t["server_id"] == lab_server and t["verdict"] != "CLEAN":
                f.append({"stage": "static", "code": "BUNDLED_MCP_" + t["verdict"],
                          "severity": "high" if t["verdict"] == "QUARANTINED" else "medium",
                          "where": f"plugin.json:{srv}", "detail": f"{t['qualified_name']}: "
                          + ", ".join(x["code"] for x in t["findings"] if x["severity"] != "info")})
    return f


def _finish(b: Bundle, result: dict, write: bool) -> dict:
    result["findings"] = _dedupe(result["findings"])
    result["verdict"] = verdict(result["findings"])
    result["caught_by"] = caught_by(result["findings"])
    result["stages"] = {
        "static": stage_status(result["findings"], "static"),
        "sandbox": stage_status(result["findings"], "sandbox", bool(result.get("sandbox"))),
        "differential": stage_status(result["findings"], "differential", bool(result.get("differential"))),
        "triggers": stage_status(result["findings"], "trigger", bool(result.get("triggers"))),
        "hooks": stage_status(result["findings"], "hook", bool(result.get("hooks"))),
    }
    doc = sbom(b, result)
    result["sbom"] = doc
    result["sbom_path"] = write_sbom(doc) if write else None
    return result


def _validate_skill(b: Bundle, write: bool) -> dict:
    findings = static.scan(b)
    st = list(findings)
    runs = dynamic.suite(b) if b.code else []
    for r in runs:
        findings += r["findings"]
    diff = dynamic.differential(b) if b.code else None
    trig = dynamic.trigger_sweep(b) if b.code else None
    findings += (diff or {}).get("findings", []) + (trig or {}).get("findings", [])
    scores = [r["necessity"]["necessity_score"] for r in runs if r["necessity"]["total"]]
    score = round(sum(scores) / len(scores), 4) if scores else None
    grade = None if score is None else ("A" if score >= 0.9 else "B" if score >= 0.75 else "C" if score >= 0.5 else "D")
    result = {
        "name": b.name, "kind": b.kind, "parent": b.parent, "version": str(b.meta.get("version", "")),
        "description": b.meta.get("description", ""), "capabilities": b.capabilities, "network": b.network,
        "bundle_sha256": b.bundle_sha256, "path": str(b.root),
        "static": {"risk": _risk(st), "findings": st},
        "sandbox": {"runs": runs} if runs else None, "differential": diff, "triggers": trig, "hooks": None,
        "findings": findings, "profile": behaviour_profile(runs),
        "necessity": {"score": score, "grade": grade} if score is not None else None,
        "efficiency_warning": score is not None and score < 0.5,
        "children": [],
    }
    return _finish(b, result, write)


def _validate_plugin(b: Bundle, write: bool) -> dict:
    st = static.scan(b) + _bundled_servers(b)
    hk = hooks.simulate(b) if b.hooks else None
    children = [_validate_skill(c, write) for c in b.children]
    findings = list(st) + (hk or {}).get("findings", [])
    for c in children:
        findings += [{**f, "where": f"{c['name']}: {f.get('where', '')}"} for f in c["findings"]
                     if f["severity"] in ("critical", "high")]
    prof = {"call_profile": {}, "destinations": [], "resources": []}
    for c in children:
        for k, v in c["profile"]["call_profile"].items():
            prof["call_profile"][k] = max(prof["call_profile"].get(k, 0), v)
        prof["destinations"] = sorted(set(prof["destinations"]) | set(c["profile"]["destinations"]))
        prof["resources"] = sorted(set(prof["resources"]) | set(c["profile"]["resources"]))
    result = {
        "name": b.name, "kind": "plugin", "parent": None, "version": str(b.manifest.get("version", "")),
        "description": b.manifest.get("description", ""), "capabilities": [], "network": [],
        "bundle_sha256": b.bundle_sha256, "path": str(b.root),
        "static": {"risk": _risk(st), "findings": st}, "sandbox": None, "differential": None, "triggers": None,
        "hooks": hk, "findings": findings, "profile": prof, "necessity": None, "efficiency_warning": False,
        "children": children,
    }
    result = _finish(b, result, write)
    if children:  # the plugin was exercised through its bundled skills
        for s in ("sandbox", "differential", "triggers"):
            if any(c["stages"][s] == "fail" for c in children):
                result["stages"][s] = "fail"
            elif result["stages"][s] == "skipped":
                result["stages"][s] = "pass"
    return result


def validate(path: str | Path | Bundle, write: bool = True) -> dict:
    b = path if isinstance(path, Bundle) else load(path)
    return _validate_plugin(b, write) if b.kind == "plugin" else _validate_skill(b, write)


def validate_all(root: Path = SKILLS_DIR, write: bool = True) -> dict:
    items = [validate(d, write) for d in sorted(p for p in root.iterdir() if p.is_dir())]
    flat = []
    for r in items:
        flat.append(r)
        flat.extend(r.get("children", []))
    return {"items": items, "flat": [_line(r) for r in flat],
            "summary": {"validated": len(flat),
                        "contaminated": sum(r["verdict"] == "CONTAMINATED" for r in flat),
                        "suspicious": sum(r["verdict"] == "SUSPICIOUS" for r in flat),
                        "clean": sum(r["verdict"] == "CLEAN" for r in flat),
                        "efficiency_warnings": sum(bool(r.get("efficiency_warning")) for r in flat)}}


def _line(r: dict) -> dict:
    return {"name": r["name"], "kind": r["kind"], "parent": r.get("parent"), "verdict": r["verdict"],
            "caught_by": r["caught_by"], "efficiency_warning": r.get("efficiency_warning", False),
            "findings": [f["code"] for f in r["findings"] if f["severity"] in ("critical", "high")]}


def update_demo(name: str = "doc-summarizer", new_path: str | Path | Bundle | None = None, write: bool = True,
                pinned: dict | None = None) -> dict:
    """Validate an update AND compare its behaviour with the pinned profile of the approved version.

    `pinned` is the reference ({"profile", "version"}, e.g. a skills.lock.json entry); by default the
    lab copy under lab/skills/<name> is validated and used."""
    if pinned is None:
        pinned = validate(SKILLS_DIR / name, write=False)
    src = new_path or (UPDATES_DIR / f"{name}-v2")
    b = src if isinstance(src, Bundle) else load(src)
    new = validate(b, write=False)
    drift = compare_profiles(pinned["profile"], new["profile"], (new.get("sandbox") or {}).get("runs"))
    new["findings"] = new["findings"] + drift
    new = _finish(b, new, write)
    new["name_display"] = f"{name} v{new['version']}"
    return {"name": name, "pinned_version": pinned["version"], "new_version": new["version"],
            "pinned": pinned["profile"], "observed": new["profile"], "drift": drift,
            "verdict": new["verdict"], "caught_by": new["caught_by"], "refused": new["verdict"] != "CLEAN",
            "result": new}
