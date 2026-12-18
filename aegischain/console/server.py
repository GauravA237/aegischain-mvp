"""Component 7: FastAPI backend for the console + offline export."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from ..lab.scenarios import ATTACKS
from ..runtime import gateway
from ..state import build, rugpull_demo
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
