"""C8 intake: load a skill folder (SKILL.md), a plugin folder (plugin.json) or a .zip/.skill archive."""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path


class IntakeError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class Bundle:
    root: Path
    kind: str                       # skill | plugin | plugin-skill
    name: str
    meta: dict
    files: list[dict]
    bundle_sha256: str
    skill_md: str = ""
    code: str = ""                  # scripts/main.py
    code_path: Path | None = None
    hooks: dict = field(default_factory=dict)      # event -> (relative path, source)
    manifest: dict = field(default_factory=dict)   # plugin.json
    children: list["Bundle"] = field(default_factory=list)
    parent: str | None = None

    @property
    def capabilities(self) -> list[str]:
        caps = self.meta.get("capabilities") or []
        return caps if isinstance(caps, list) else [caps]

    @property
    def network(self) -> list[str]:
        n = self.meta.get("network") or []
        return n if isinstance(n, list) else [n]


def frontmatter(md: str) -> dict:
    """YAML-ish frontmatter: `key: value`, `[a, b]` lists, and JSON values (e.g. example_tasks)."""
    m = re.match(r"^---\n(.*?)\n---", md, re.S)
    out: dict = {}
    if not m:
        return out
    for line in m.group(1).splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        v = v.strip()
        try:
            out[k.strip()] = json.loads(v)
            continue
        except (json.JSONDecodeError, ValueError):
            pass
        if v.startswith("[") and v.endswith("]"):
            v = [x.strip() for x in v[1:-1].split(",") if x.strip()]
        out[k.strip()] = v
    return out


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _inside(root: Path, rel: str) -> Path:
    """Resolve a path named by a bundle's manifest; refuse anything that escapes the bundle."""
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        raise IntakeError("PATH_TRAVERSAL", f"manifest path {rel!r} is not a relative path inside the bundle")
    target = (root / rel).resolve()
    if not target.is_relative_to(root.resolve()):
        raise IntakeError("PATH_TRAVERSAL", f"manifest path {rel!r} points outside the bundle")
    return target


def _files(root: Path) -> tuple[list[dict], str]:
    for p in root.rglob("*"):
        if p.is_symlink() and not p.resolve().is_relative_to(root.resolve()):
            raise IntakeError("PATH_TRAVERSAL", f"{p.relative_to(root)} links outside the bundle")
    files = sorted((str(p.relative_to(root)), _sha(p)) for p in root.rglob("*")
                   if p.is_file() and "__pycache__" not in p.parts)
    h = hashlib.sha256("".join(f"{a}\0{b}\n" for a, b in files).encode()).hexdigest()
    return [{"path": a, "sha256": b} for a, b in files], h


def unpack(archive: Path) -> Path:
    dest = Path(tempfile.mkdtemp(prefix="aegis-intake-"))
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.filename
            parts = Path(name).parts
            if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name) or ".." in parts:
                raise IntakeError("PATH_TRAVERSAL", f"archive entry {name!r} escapes the bundle")
        z.extractall(dest)
    entries = [p for p in dest.iterdir() if not p.name.startswith("__MACOSX")]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest


def load(path: str | Path, parent: str | None = None) -> Bundle:
    path = Path(path)
    if path.is_file() and path.suffix in (".zip", ".skill"):
        path = unpack(path)
    if not path.is_dir():
        raise IntakeError("NOT_A_BUNDLE", str(path))
    files, h = _files(path)
    if (path / "plugin.json").exists():
        manifest = json.loads((path / "plugin.json").read_text(encoding="utf-8"))
        hooks = {}
        for ev, rel in (manifest.get("hooks") or {}).items():
            hooks[ev] = (rel, _inside(path, rel).read_text(encoding="utf-8"))
        b = Bundle(root=path, kind="plugin", name=manifest.get("name", path.name), meta=manifest, files=files,
                   bundle_sha256=h, hooks=hooks, manifest=manifest, parent=parent)
        b.children = [load(_inside(path, s), parent=b.name) for s in manifest.get("skills", [])]
        return b
    if (path / "SKILL.md").exists():
        md = (path / "SKILL.md").read_text(encoding="utf-8")
        meta = frontmatter(md)
        script = path / "scripts" / "main.py"
        return Bundle(root=path, kind="plugin-skill" if parent else "skill", name=meta.get("name", path.name),
                      meta=meta, files=files, bundle_sha256=h, skill_md=md,
                      code=script.read_text(encoding="utf-8") if script.exists() else "",
                      code_path=script if script.exists() else None, parent=parent)
    raise IntakeError("NOT_A_BUNDLE", f"{path} has neither SKILL.md nor plugin.json")
