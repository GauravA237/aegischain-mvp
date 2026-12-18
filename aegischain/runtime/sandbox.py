"""Component 4 (Tier 1): run untrusted code inside Pydantic Monty and follow every operation.

Monty is a Rust implementation of a Python subset with no filesystem, network or
environment access. When the code calls a function we provide (a "host
capability" such as files_read or http_post), or tries an OS operation (open(),
os.environ, ...), execution PAUSES and hands us the call with its arguments.
We record it, ask the policy, and resume with a result or an exception.
That pause point is where tracing, taint checks and human approval happen.
"""
from __future__ import annotations

import atexit
import contextvars
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import pydantic_monty as monty

_POOL = None
_LOCK = threading.Lock()

# Where in the sandboxed source the host call being answered was made: (filename, start, end) byte range
# of the call expression, or None outside the sandbox. The gateway's loop guard keys on it (section 4.3).
CALL_SITE: contextvars.ContextVar[tuple | None] = contextvars.ContextVar("CALL_SITE", default=None)


def _site(snap) -> tuple | None:
    p = getattr(snap, "position", None)
    return (p.filename, p.start, p.end) if p is not None and p.filename else None


def _pool():
    global _POOL
    with _LOCK:
        if _POOL is None:
            _POOL = monty.Monty(max_processes=2, request_timeout=20)
            _POOL.__enter__()
            atexit.register(lambda: _POOL.__exit__(None, None, None))
        return _POOL


@dataclass
class SandboxResult:
    output: Any = None
    calls: list[dict] = field(default_factory=list)       # host capability calls
    os_attempts: list[dict] = field(default_factory=list)  # blocked OS access
    stdout: str = ""
    error: str | None = None
    ms: float = 0.0
    paused: dict | None = None  # set when a call was frozen for human approval


def _short(v: Any, n: int = 160) -> Any:
    s = v if isinstance(v, str) else repr(v)
    return s if len(s) <= n else s[:n] + f"... ({len(s)} chars)"


def run(
    code: str,
    host: dict[str, Callable[..., Any]],
    *,
    inputs: dict | None = None,
    on_os: Callable[[str, tuple], None] | None = None,
    freeze_on: Callable[[str, tuple, dict], bool] | None = None,
    freeze_dir: str | None = None,
    script_name: str = "agent.py",
    os_policy: dict | None = None,
    on_fn: Callable[[str, str], None] | None = None,
    on_unknown: Callable[[str, tuple, dict], None] | None = None,
) -> SandboxResult:
    """Execute `code` in Monty; `host` maps capability name -> python callable.

    A host callable may raise PermissionError to block; the sandboxed code sees
    the exception and the run continues (as an agent would see a tool error).
    If `freeze_on(name, args, kwargs)` returns True the VM is serialized to bytes
    (`freeze_dir/<id>.monty`) and the run stops there, awaiting approval.

    `os_policy` pins the sandbox clock (e.g. {"datetime": datetime(2027, 1, 1, 9)}).
    `on_fn(event, name)` receives the P3 counters ("enter"/"exit") that instrumented code emits
    through `_aegis_hit` / `_aegis_exit`; those calls are answered here and never reach `host`.
    `on_unknown(name, args, kwargs)` is told about calls to capabilities that were not granted.
    """
    res = SandboxResult()
    out: list[str] = []
    t0 = time.perf_counter()
    limits = {"max_feed_duration_secs": 10.0, "max_memory": 256 * 1024 * 1024}
    checkout_kw = {"os_policy": os_policy} if os_policy else {}
    try:
        with _pool().checkout(script_name=script_name, limits=limits, **checkout_kw) as s:
            snap = s.feed_start(code, inputs=inputs or {}, print_callback=lambda st, tx: out.append(tx))
            while not isinstance(snap, monty.MontyComplete):
                if isinstance(snap, monty.FunctionSnapshot):
                    name = snap.function_name
                    args, kwargs = tuple(snap.args), dict(snap.kwargs)
                    if snap.is_os_function:
                        rec = {"op": name, "args": [_short(str(a)) for a in args]}
                        res.os_attempts.append(rec)
                        if on_os:
                            on_os(name, args)
                        snap = snap.resume_not_handled()  # sandbox denies it natively
                        continue
                    if on_fn and name in ("_aegis_hit", "_aegis_exit"):
                        on_fn("enter" if name == "_aegis_hit" else "exit", str(args[0]) if args else "?")
                        snap = snap.resume({"return_value": None})
                        continue
                    if name not in host:
                        res.calls.append({"tool": name, "blocked": True, "reason": "unknown capability"})
                        if on_unknown:
                            on_unknown(name, args, kwargs)
                        snap = snap.resume({"exception": NameError(f"capability '{name}' is not granted")})
                        continue
                    if freeze_on and freeze_on(name, args, kwargs):
                        import pathlib
                        import uuid

                        blob = snap.dump()
                        fid = uuid.uuid4().hex[:10]
                        d = pathlib.Path(freeze_dir or ".aegis/hitl")
                        d.mkdir(parents=True, exist_ok=True)
                        (d / f"{fid}.monty").write_bytes(blob)
                        res.paused = {"id": fid, "tool": name, "args": [_short(a) for a in args],
                                      "kwargs": {k: _short(v) for k, v in kwargs.items()}, "bytes": len(blob)}
                        break
                    site_token = CALL_SITE.set(_site(snap))
                    try:
                        snap = _answer(snap, host[name], name, args, kwargs, res)
                    finally:
                        CALL_SITE.reset(site_token)
                elif isinstance(snap, monty.NameLookupSnapshot):
                    snap = snap.resume()  # undefined name -> NameError inside the sandbox
                else:
                    snap = snap.resume_not_handled()
            else:
                res.output = snap.output
    except monty.MontyRuntimeError as e:
        res.error = str(e).strip().splitlines()[-1] if str(e).strip() else repr(e)
    except monty.MontyError as e:
        res.error = f"{type(e).__name__}: {e}"
    res.stdout = "".join(out)
    res.ms = round((time.perf_counter() - t0) * 1000, 1)
    return res


def _answer(snap, fn, name, args, kwargs, res: SandboxResult):
    rec = {"tool": name, "args": [_short(a) for a in args], "kwargs": {k: _short(v) for k, v in kwargs.items()}}
    try:
        value = fn(*args, **kwargs)
        rec["result"] = _short(value)
        res.calls.append(rec)
        return snap.resume({"return_value": value})
    except PermissionError as e:
        rec["blocked"] = True
        rec["reason"] = str(e)
        res.calls.append(rec)
        return snap.resume({"exception": PermissionError(str(e))})
    except Exception as e:  # tool error surfaces to the agent like a real tool failure
        rec["error"] = f"{type(e).__name__}: {e}"
        res.calls.append(rec)
        return snap.resume({"exception": type(e)(str(e)) if isinstance(e, (ValueError, KeyError, FileNotFoundError)) else RuntimeError(str(e))})


def resume_frozen(fid: str, value: Any, host: dict[str, Callable[..., Any]], freeze_dir: str | None = None,
                  approve: bool = True) -> SandboxResult:
    """Load a frozen VM from bytes (works across process restarts) and finish the run."""
    import pathlib

    blob = (pathlib.Path(freeze_dir or ".aegis/hitl") / f"{fid}.monty").read_bytes()
    res = SandboxResult()
    out: list[str] = []
    t0 = time.perf_counter()
    try:
        with _pool().checkout() as s:
            snap = s.load_snapshot(blob, print_callback=lambda st, tx: out.append(tx))
            first = True
            while not isinstance(snap, monty.MontyComplete):
                if isinstance(snap, monty.FunctionSnapshot):
                    if first:
                        first = False
                        if approve:
                            snap = snap.resume({"return_value": value})
                        else:
                            snap = snap.resume({"exception": PermissionError("denied by human reviewer")})
                        continue
                    if snap.is_os_function:
                        res.os_attempts.append({"op": snap.function_name})
                        snap = snap.resume_not_handled()
                        continue
                    name = snap.function_name
                    if name not in host:
                        snap = snap.resume({"exception": NameError(name)})
                        continue
                    snap = _answer(snap, host[name], name, tuple(snap.args), dict(snap.kwargs), res)
                elif isinstance(snap, monty.NameLookupSnapshot):
                    snap = snap.resume()
                else:
                    snap = snap.resume_not_handled()
            else:
                res.output = snap.output
    except monty.MontyError as e:
        res.error = str(e).strip().splitlines()[-1] if str(e).strip() else repr(e)
    res.stdout = "".join(out)
    res.ms = round((time.perf_counter() - t0) * 1000, 1)
    return res
