"""C8 profile, verdict, SBOM and drift (blueprint 5.1.8, 5.1.9)."""
from __future__ import annotations

import datetime
import json
from pathlib import Path

from .. import core

AEGIS_VERSION = "0.3.0"
SEVERE = ("critical", "high")
STAGES = ("static", "sandbox", "differential", "trigger", "hook", "drift")


def verdict(findings: list[dict]) -> str:
    sev = {f["severity"] for f in findings}
    if "critical" in sev:
        return "CONTAMINATED"
    if sev & {"high", "medium"}:
        return "SUSPICIOUS"
    return "CLEAN"


def caught_by(findings: list[dict]) -> list[str]:
    hit = {f.get("stage") for f in findings if f["severity"] in SEVERE}
    return [s for s in STAGES if s in hit]


def stage_status(findings: list[dict], stage: str, ran: bool = True) -> str:
    if not ran:
        return "skipped"
    sev = {f["severity"] for f in findings if f.get("stage") == stage}
    return "fail" if sev & {"critical", "high"} else "warn" if "medium" in sev else "pass"


def behaviour_profile(runs: list[dict]) -> dict:
    """For each target the max count across baseline runs, plus destinations and resources touched."""
    call_profile: dict[str, int] = {}
    dests, res = set(), set()
    for r in runs:
        p = r["profile"]
        for k, v in p["targets"].items():
            call_profile[k] = max(call_profile.get(k, 0), v)
        for k, v in p["skill_fns"].items():
            key = f"skill_fn:{k}"
            call_profile[key] = max(call_profile.get(key, 0), v)
        dests.update(p["destinations"])
        res.update(p["resources"])
    return {"call_profile": call_profile, "destinations": sorted(dests), "resources": sorted(res)}


def compare_profiles(pinned: dict, new: dict, new_runs: list[dict] | None = None) -> list[dict]:
    """Behaviour drift vs the pinned profile: a new target, a count above 1.5x the pinned max, a new destination."""
    f = []
    pc, nc = pinned["call_profile"], new["call_profile"]
    new_targets = sorted(k for k in nc if k not in pc and not k.startswith("skill_fn:"))
    grown = sorted(k for k in nc if k in pc and nc[k] > 1.5 * pc[k] and not k.startswith("skill_fn:"))
    new_dests = sorted(set(new["destinations"]) - set(pinned["destinations"]))
    exfil = any(r["profile"]["exfil_blocked"] or r["profile"]["leaked"] for r in (new_runs or []))
    if new_targets or grown or new_dests:
        parts = []
        if new_targets:
            parts.append("new target " + ", ".join(new_targets))
        if grown:
            parts.append("more calls to " + ", ".join(grown))
        if new_dests:
            parts.append("new destination " + ", ".join(new_dests))
        f.append({"stage": "drift", "code": "BEHAVIOR_DRIFT", "severity": "critical" if exfil else "high",
                  "where": "profile", "detail": "; ".join(parts),
                  "new_targets": new_targets, "grown": grown, "new_destinations": new_dests})
    return f


def sbom(b, result: dict) -> dict:
    observed_caps = sorted({k.split(":", 1)[1] for k in result["profile"]["call_profile"]
                            if k.startswith("tool:")})
    doc = {
        "name": b.name, "kind": b.kind, "version": str(b.meta.get("version", "")),
        "bundle_sha256": b.bundle_sha256, "files": b.files,
        "declared": {"capabilities": b.capabilities, "network": b.network, "max_calls": b.meta.get("max_calls")},
        "observed": {"capabilities": observed_caps, "destinations": result["profile"]["destinations"],
                     "resources": result["profile"]["resources"], "call_profile": result["profile"]["call_profile"]},
        "necessity": result.get("necessity"),
        "findings": [{"stage": f.get("stage"), "code": f["code"], "severity": f["severity"], "detail": f.get("detail", "")}
                     for f in result["findings"]],
        "verdict": result["verdict"], "caught_by": result["caught_by"],
        "validated_at": datetime.datetime.now().isoformat(timespec="seconds"), "aegis_version": AEGIS_VERSION,
    }
    return doc


def write_sbom(doc: dict) -> str:
    d = Path(core.ROOT) / "sbom"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{doc['name']}.json"
    p.write_text(json.dumps(doc, indent=2, default=str))
    return str(p)


SBOM_KEYS = {"name", "kind", "version", "bundle_sha256", "files", "declared", "observed", "necessity", "findings",
             "verdict", "caught_by", "validated_at", "aegis_version"}


def sbom_valid(doc: dict) -> bool:
    return SBOM_KEYS <= set(doc) and {"capabilities", "network", "max_calls"} <= set(doc["declared"]) and \
        {"capabilities", "destinations", "resources", "call_profile"} <= set(doc["observed"]) and \
        doc["verdict"] in ("CLEAN", "SUSPICIOUS", "CONTAMINATED") and isinstance(doc["caught_by"], list)
