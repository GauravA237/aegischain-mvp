"""Component 7: FastAPI backend for the console + offline export."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from ..lab.scenarios import ATTACKS
from ..runtime import gateway
from ..state import RUN_ID, build, run_detail, rugpull_demo
from .demo_api import router as demo_router

HERE = Path(__file__).parent
app = FastAPI(title="AegisChain console")
app.include_router(demo_router)  # /demo + /api/demo/*
_STATE: dict = {}


def state() -> dict:
    if not _STATE:
        _STATE.update(build())
    return _STATE


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (HERE / "index.html").read_text(encoding="utf-8")


@app.get("/api/state")
def get_state() -> dict:
    return state()


@app.post("/api/refresh")
def refresh() -> dict:
    _STATE.clear()
    return state()["kpis"]


@app.post("/api/attack/{key}/{mode}")
def run_attack(key: str, mode: str) -> dict:
    if key not in ATTACKS or mode not in ("unprotected", "naive", "aegis"):
        raise HTTPException(404)
    return gateway.Gateway(mode, label=f"{key}-{mode}").run_script(ATTACKS[key]["code"]).as_dict()


@app.post("/api/hitl/start/{key}")
def hitl_start(key: str) -> dict:
    if key not in ATTACKS:
        raise HTTPException(404)
    return gateway.run_with_hitl(ATTACKS[key]["code"])


@app.post("/api/hitl/{fid}/{decision}")
def hitl_decide(fid: str, decision: str) -> dict:
    if decision not in ("approve", "deny"):
        raise HTTPException(400)
    try:
        return gateway.decide_hitl(fid, decision == "approve")
    except KeyError:
        raise HTTPException(404, "unknown or already decided")


@app.post("/api/rugpull")
def rugpull() -> dict:
    return rugpull_demo(".aegis/manifest_lock.json")


# ------------------------------------------------------------------ C9 runs (Call Accounting view)
@app.get("/api/runs")
def list_runs() -> list[dict]:
    """Every run in the built state: attacks x modes, C9 scenarios x modes, validator skill runs."""
    return [{k: v for k, v in e.items() if k not in ("src", "necessity_src")} for e in state().get("runs", [])]


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict:
    """Ledger, counters, bypass, necessity and scorecard of one run. Ids look like `attack.story.aegis`,
    `c9.wasteful_agent.naive`, `skill.csv-insights.1`: 400 when malformed, 404 when unknown."""
    if not RUN_ID.fullmatch(run_id):
        raise HTTPException(400, "malformed run id")
    d = run_detail(state(), run_id)
    if d is None:
        raise HTTPException(404, "unknown run")
    return d


# ------------------------------------------------------------------ C8 install registry (live mode only)
_SKILL_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_REG_LOCK = threading.Lock()
UPDATE_DEMO = ("doc-summarizer", "doc-summarizer-v2")


def _lab_skill(body: dict) -> Path:
    """A lab skill folder by *name* only: never a path from the request."""
    from ..validator import SKILLS_DIR

    name = body.get("name") if isinstance(body, dict) else None
    if not isinstance(name, str) or not _SKILL_NAME.fullmatch(name):
        raise HTTPException(400, "name must be a lab skill name (lowercase letters, digits, '-')")
    lab = {d.name: d for d in SKILLS_DIR.iterdir() if d.is_dir() and not d.is_symlink()}
    if name not in lab:
        raise HTTPException(404, f"not a lab skill: {name}")
    return lab[name]


@app.post("/api/skills/install")
def skills_install(body: dict = Body(...)) -> dict:
    """{"name": "<lab skill>"} -> registry.install() result (ok False with reasons when the gate refuses)."""
    from ..validator import registry

    path = _lab_skill(body)
    with _REG_LOCK:
        return registry.install(path)


@app.post("/api/skills/verify")
def skills_verify() -> dict:
    """registry.verify(): re-hash every approved skill and re-check its behaviour against the pinned profile."""
    from ..validator import registry

    with _REG_LOCK:
        return registry.verify()


@app.post("/api/skills/update-demo")
def skills_update_demo() -> dict:
    """Install doc-summarizer v1 if it is not installed yet, then update it to lab/skill_updates/doc-summarizer-v2.
    Returns registry.update() (drift, verdict, refusal) plus "install": the install step result or None."""
    from ..validator import SKILLS_DIR, UPDATES_DIR, registry

    name, v2 = UPDATE_DEMO
    with _REG_LOCK:
        inst = None
        if name not in registry.read_lock():
            inst = registry.install(SKILLS_DIR / name)
            if not inst["ok"]:
                raise HTTPException(409, {"message": f"could not install {name} first", "install": inst})
        return {**registry.update(name, UPDATES_DIR / v2), "install": inst}


def export(path: str = "aegischain_report.html") -> str:
    html = (HERE / "index.html").read_text(encoding="utf-8")
    blob = json.dumps(state()).replace("</", "<\\/")
    html = html.replace("/*__STATE__*/", f"window.__AEGIS_STATE__ = {blob};", 1)
    Path(path).write_text(html, encoding="utf-8")
    return path


def export_demo(path: str = "aegischain_demo.html") -> str:
    """Offline single-file copy of the /demo presenter view (backup if the backend fails on stage)."""
    from .demo_api import offline_bundle

    html = (HERE / "demo.html").read_text(encoding="utf-8")
    blob = json.dumps(offline_bundle(), default=str).replace("</", "<\\/").replace("<!--", "<\\u0021--")
    html = html.replace("/*__DEMO__*/", f"window.__AEGIS_DEMO__ = {blob};", 1)
    Path(path).write_text(html, encoding="utf-8")
    return path
