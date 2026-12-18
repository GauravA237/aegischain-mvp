"""C8 install registry (blueprint v3, section 5.1.9): install gate, verify on load, update with drift check.

  install(path)          validate; CONTAMINATED refused, SUSPICIOUS refused unless allowed; else copy the bundle
                         to <ROOT>/approved/<name>/ and pin {bundle_sha256, profile, version} in skills.lock.json
  verify()               re-hash every approved copy (SKILL_RUG_PULL) and re-run its baseline suite against the
                         pinned profile (BEHAVIOR_DRIFT)
  update(name, path)     validate the new version plus a drift comparison against the pinned profile

<ROOT> is `core.ROOT` (the `.aegis` directory), read at call time so tests can point it at a temp dir.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import tempfile
import uuid
from pathlib import Path

from .. import core
from . import dynamic, update_demo, validate
from .intake import Bundle, IntakeError, _files, load
from .verdict import behaviour_profile, compare_profiles

__all__ = ["install", "verify", "update", "read_lock", "resolve_path", "safe_name", "approved_dir", "lock_path"]

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_REPORTED = ("critical", "high", "medium")


def approved_dir() -> Path:
    return Path(core.ROOT) / "approved"


def lock_path() -> Path:
    return Path(core.ROOT) / "skills.lock.json"


def safe_name(name: object) -> str:
    """A bundle name is used as a directory name: no separators, no `..`, no leading dot."""
    if not isinstance(name, str) or not _NAME.match(name) or ".." in name:
        raise IntakeError("UNSAFE_NAME", f"{name!r} is not a safe skill name (letters, digits, '.', '_', '-')")
    return name


def resolve_path(p: str | Path) -> Path:
    """An existing path as given; else a bare name under lab/skills or lab/skill_updates; else a path relative
    to the package (so `lab/skill_updates/doc-summarizer-v2` works from anywhere)."""
    from . import LAB, SKILLS_DIR, UPDATES_DIR

    path = Path(p)
    if path.exists():
        return path
    s = str(p)
    if "/" not in s and "\\" not in s and s not in ("", ".", ".."):
        for base in (SKILLS_DIR, UPDATES_DIR):
            if (base / s).is_dir():
                return base / s
    if not path.is_absolute() and (LAB.parent / path).resolve().is_relative_to(LAB.resolve()) \
            and (LAB.parent / path).exists():
        return LAB.parent / path
    return path


def read_lock() -> dict:
    """The lock file as {name: entry}; {} when nothing is installed yet."""
    p = lock_path()
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _write_lock(lock: dict) -> None:
    p = lock_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".skills.lock.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(lock, fh, indent=2, sort_keys=True, default=str)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _copy_in(b: Bundle, name: str) -> Path:
    """Copy exactly the hashed files of the bundle into approved/<name>/ (regular files only, never a link
    out of the bundle), check the copy hashes to the validated bundle_sha256, then swap it into place."""
    root = b.root.resolve()
    dest_dir = approved_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=dest_dir, prefix=f".{name}.staging-"))
    try:
        for f in b.files:
            src = (b.root / f["path"]).resolve()
            if not src.is_relative_to(root) or not src.is_file():
                raise IntakeError("PATH_TRAVERSAL", f"{f['path']} resolves outside the bundle")
            dst = staging / f["path"]
            if not dst.resolve().is_relative_to(staging.resolve()):
                raise IntakeError("PATH_TRAVERSAL", f"{f['path']} would be written outside approved/{name}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        _, h = _files(staging)
        if h != b.bundle_sha256:
            raise IntakeError("BUNDLE_CHANGED", "the bundle changed between validation and copy; nothing installed")
        final = dest_dir / name
        old = None
        if final.exists() or final.is_symlink():
            old = dest_dir / f".{name}.old-{uuid.uuid4().hex[:8]}"
            os.replace(final, old)
        os.replace(staging, final)
        if old is not None:
            shutil.rmtree(old, ignore_errors=True)
        return final
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _summary(findings: list[dict]) -> list[dict]:
    return [{"stage": f.get("stage"), "code": f["code"], "severity": f["severity"], "detail": f.get("detail", "")}
            for f in findings if f["severity"] in _REPORTED]


def _gate(verdict: str, findings: list[dict], allow_suspicious: bool) -> list[str]:
    """Reasons to refuse; empty means the gate is open."""
    codes = " ".join(dict.fromkeys(f["code"] for f in findings if f["severity"] in _REPORTED))
    if verdict == "CONTAMINATED":
        return [f"CONTAMINATED: {codes}".strip()]
    if verdict == "SUSPICIOUS" and not allow_suspicious:
        return [f"SUSPICIOUS (use --allow-suspicious to accept): {codes}".strip()]
    return []


def _entry(r: dict, source: str, allow_suspicious: bool, previous: dict | None = None) -> dict:
    e = {"name": r["name"], "kind": r["kind"], "version": r["version"], "bundle_sha256": r["bundle_sha256"],
         "profile": r["profile"], "verdict": r["verdict"], "caught_by": r["caught_by"],
         "allowed_suspicious": bool(allow_suspicious and r["verdict"] == "SUSPICIOUS"), "source": source,
         "installed_at": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")}
    if previous:
        e["previous"] = {"version": previous.get("version"), "bundle_sha256": previous.get("bundle_sha256")}
    return e


def _error(action: str, name: str | None, e: IntakeError, **extra) -> dict:
    return {"ok": False, "action": action, "name": name, "verdict": None, "error": e.code,
            "reasons": [f"{e.code}: {e.detail}"], "findings": [], "caught_by": [], "approved_path": None,
            "lock_entry": None, **extra}


def install(path: str | Path, allow_suspicious: bool = False) -> dict:
    """Install gate. Returns
    {"ok": bool, "action": "install", "name": str|None, "verdict": "CLEAN"|"SUSPICIOUS"|"CONTAMINATED"|None,
     "error": str|None (intake/name error code; verdict is then None), "reasons": [str],
     "findings": [{"stage", "code", "severity", "detail"}] (medium and above), "caught_by": [str],
     "version": str, "bundle_sha256": str, "approved_path": str|None, "lock_entry": dict|None}."""
    name = None
    try:
        b = load(path)
        name = safe_name(b.name)
        r = validate(b)
    except IntakeError as e:
        return _error("install", name, e)
    out = {"ok": False, "action": "install", "name": name, "verdict": r["verdict"], "error": None,
           "reasons": _gate(r["verdict"], r["findings"], allow_suspicious), "findings": _summary(r["findings"]),
           "caught_by": r["caught_by"], "version": r["version"], "bundle_sha256": r["bundle_sha256"],
           "approved_path": None, "lock_entry": None}
    if out["reasons"]:
        return out
    lock = read_lock()
    prev = lock.get(name)
    if prev and prev.get("bundle_sha256") != r["bundle_sha256"]:
        out["error"] = "ALREADY_INSTALLED"
        out["reasons"] = [f"ALREADY_INSTALLED: {name} {prev.get('version') or ''} is installed with a different "
                          "bundle; use `skills update` so the drift check runs"]
        return out
    try:
        final = _copy_in(b, name)
    except IntakeError as e:
        return {**out, "error": e.code, "reasons": [f"{e.code}: {e.detail}"]}
    lock[name] = _entry(r, str(path), allow_suspicious)
    _write_lock(lock)
    out.update(ok=True, approved_path=str(final), lock_entry=lock[name],
               reasons=[f"installed {r['verdict']}" + (" (allowed suspicious)" if lock[name]["allowed_suspicious"]
                                                       else "")])
    return out


def _baseline(b: Bundle) -> tuple[dict, list[dict]]:
    """Re-run the baseline sandbox suite; plugins merge their bundled skills like the validator does."""
    if b.kind != "plugin":
        runs = dynamic.suite(b) if b.code else []
        return behaviour_profile(runs), runs
    prof = {"call_profile": {}, "destinations": [], "resources": []}
    runs: list[dict] = []
    for c in b.children:
        p, r = _baseline(c)
        runs += r
        for k, v in p["call_profile"].items():
            prof["call_profile"][k] = max(prof["call_profile"].get(k, 0), v)
        prof["destinations"] = sorted(set(prof["destinations"]) | set(p["destinations"]))
        prof["resources"] = sorted(set(prof["resources"]) | set(p["resources"]))
    return prof, runs


def _verify_one(name: str, entry: dict, behaviour: bool) -> dict:
    item = {"name": name, "ok": False, "version": entry.get("version"), "bundle_sha256": entry.get("bundle_sha256"),
            "observed_sha256": None, "findings": [], "reasons": []}

    def fail(code: str, severity: str, detail: str, **extra):
        item["findings"].append({"stage": "verify", "code": code, "severity": severity, "detail": detail, **extra})
        item["reasons"].append(f"{code}: {detail}")
        return item

    try:
        safe_name(name)
    except IntakeError as e:
        return fail(e.code, "critical", e.detail)
    d = approved_dir() / name
    if not d.is_dir() or d.is_symlink():
        return fail("SKILL_RUG_PULL", "critical", f"approved copy approved/{name} is missing")
    try:
        _, h = _files(d)
    except IntakeError as e:
        return fail("SKILL_RUG_PULL", "critical", f"approved copy is unsafe: {e.detail}")
    item["observed_sha256"] = h
    if h != entry.get("bundle_sha256"):
        return fail("SKILL_RUG_PULL", "critical",
                    f"bundle hash changed: pinned {str(entry.get('bundle_sha256'))[:12]}, now {h[:12]}")
    if behaviour:
        try:
            observed, runs = _baseline(load(d))
        except IntakeError as e:
            return fail(e.code, "critical", e.detail)
        item["observed_profile"] = observed
        for f in compare_profiles(entry.get("profile") or {"call_profile": {}, "destinations": []}, observed, runs):
            fail(f["code"], f["severity"], f["detail"],
                 **{k: f[k] for k in ("new_targets", "grown", "new_destinations")})
        if item["findings"]:
            return item
    item["ok"] = True
    return item


def verify(behaviour: bool = True) -> dict:
    """Verify on load: every approved skill is re-hashed (a change gives SKILL_RUG_PULL, critical) and, when
    `behaviour`, its baseline suite is re-run against the pinned profile (BEHAVIOR_DRIFT). Returns
    {"ok": bool, "verdict": "PASS"|"FAIL", "checked": int, "reasons": ["<name>: <CODE>: <detail>"],
     "items": [{"name", "ok", "version", "bundle_sha256" (pinned), "observed_sha256",
                "findings": [{"stage", "code", "severity", "detail"}], "reasons": [str]}]}."""
    items = [_verify_one(n, e, behaviour) for n, e in sorted(read_lock().items())]
    ok = all(i["ok"] for i in items)
    return {"ok": ok, "verdict": "PASS" if ok else "FAIL", "checked": len(items),
            "reasons": [f"{i['name']}: {r}" for i in items for r in i["reasons"]], "items": items}


def update(name: str, new_path: str | Path, allow_suspicious: bool = False) -> dict:
    """Validate a new version of an installed skill plus a drift comparison against its pinned profile.
    Refused when CONTAMINATED, or SUSPICIOUS (BEHAVIOR_DRIFT is high) unless allow_suspicious; on success
    the approved copy and lock entry are replaced. Returns the install() shape plus
    {"action": "update", "pinned_version": str, "new_version": str, "drift": [BEHAVIOR_DRIFT finding],
     "pinned": profile, "observed": profile}."""
    extra = {"pinned_version": None, "new_version": None, "drift": [], "pinned": None, "observed": None}
    try:
        safe_name(name)
        lock = read_lock()
        entry = lock.get(name)
        if entry is None:
            raise IntakeError("NOT_INSTALLED", f"{name} is not in skills.lock.json; use `skills install` first")
        b = load(new_path)
        if b.name != name:
            raise IntakeError("NAME_MISMATCH", f"the new bundle is named {b.name!r}, not {name!r}")
        u = update_demo(name, b, write=True, pinned=entry)
    except IntakeError as e:
        return {**_error("update", name, e), **extra}
    r = u["result"]
    out = {"ok": False, "action": "update", "name": name, "verdict": r["verdict"], "error": None,
           "reasons": _gate(r["verdict"], r["findings"], allow_suspicious), "findings": _summary(r["findings"]),
           "caught_by": r["caught_by"], "version": r["version"], "bundle_sha256": r["bundle_sha256"],
           "approved_path": None, "lock_entry": None, "pinned_version": u["pinned_version"],
           "new_version": u["new_version"], "drift": u["drift"], "pinned": u["pinned"], "observed": u["observed"]}
    if out["reasons"]:
        return out
    try:
        final = _copy_in(b, name)
    except IntakeError as e:
        return {**out, "error": e.code, "reasons": [f"{e.code}: {e.detail}"]}
    lock = read_lock()
    lock[name] = _entry(r, str(new_path), allow_suspicious, previous=entry)
    _write_lock(lock)
    out.update(ok=True, approved_path=str(final), lock_entry=lock[name],
               reasons=[f"updated {u['pinned_version'] or '-'} -> {u['new_version'] or '-'} ({r['verdict']}"
                        + (", allowed suspicious)" if lock[name]["allowed_suspicious"] else ")")])
    return out
