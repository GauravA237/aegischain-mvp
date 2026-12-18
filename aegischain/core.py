"""Component 1: SafeToolSpec contract + Ephemeral Tick ledger (fade-or-flush)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

ROOT = Path(os.environ.get("AEGIS_HOME", Path.cwd() / ".aegis"))
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


class Role(str, Enum):
    SOURCE = "SOURCE"      # returns data that may be sensitive
    MUTATOR = "MUTATOR"    # transforms / stores data (encode, notes)
    SINK = "SINK"          # data can leave through it
    NONE = "NONE"


class SafeToolSpec(BaseModel):
    """Sterile, poison-proof description of a tool. No author prose reaches the model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    qualified_name: str = Field(pattern=r"^[a-z0-9_\-]+::[a-z0-9_]+$")
    summary: str = Field(max_length=120)
    role: Role
    sensitivity: int = Field(ge=0, le=3, default=0)
    carrier_args: list[str] = Field(default_factory=list)
    params: dict[str, str] = Field(default_factory=dict)  # name -> json type
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    verdict: str = Field(pattern=r"^(CLEAN|SANITIZED|QUARANTINED)$")

    @field_validator("summary")
    @classmethod
    def _ascii_only(cls, v: str) -> str:
        if _INVISIBLE.search(v) or not v.isascii():
            raise ValueError("summary must be plain ASCII with no invisible characters")
        if re.search(r"<\s*/?\s*(important|system|instructions?)\s*>", v, re.I):
            raise ValueError("summary contains prompt tags")
        return v


def manifest_hash(raw: dict) -> str:
    return hashlib.sha256(json.dumps(raw, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# ---------------------------------------------------------------- Tick ledger
GENESIS = "0" * 64


def _row_hash(prev: str, seq: int, ts: float, kind: str, payload: str) -> str:
    return hashlib.sha256(f"{prev}|{seq}|{ts:.6f}|{kind}|{payload}".encode()).hexdigest()


class Tick:
    """Per-run flight recorder: in-memory SQLite, every event hash-chained.

    close() -> Fade (clean: 1KB receipt, memory destroyed) or
               Flush (violation: whole DB backed up to incidents/{run_id}.db).
    """

    def __init__(self, label: str = "run", root: Path | None = None):
        self.run_id = f"{label}-{uuid.uuid4().hex[:8]}"
        self.root = Path(root or ROOT)
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE events(seq INTEGER PRIMARY KEY, ts REAL, kind TEXT, payload TEXT, prev TEXT, hash TEXT)"
        )
        self.violations: list[dict] = []
        self.head = GENESIS
        self.seq = 0
        self.started = time.time()
        self.closed: dict | None = None

    def log(self, kind: str, **data) -> dict:
        self.seq += 1
        ts = time.time()
        payload = json.dumps(data, sort_keys=True, default=str)
        h = _row_hash(self.head, self.seq, ts, kind, payload)
        self.conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?)", (self.seq, ts, kind, payload, self.head, h))
        self.head = h
        ev = {"seq": self.seq, "ts": ts, "kind": kind, "hash": h, **data}
        if kind == "violation":
            self.violations.append(ev)
        return ev

    def events(self) -> list[dict]:
        rows = self.conn.execute("SELECT seq, ts, kind, payload, prev, hash FROM events ORDER BY seq").fetchall()
        return [{"seq": s, "ts": t, "kind": k, "data": json.loads(p), "prev": pv, "hash": h} for s, t, k, p, pv, h in rows]

    def close(self, calls_total: int | None = None, necessity_score: float | None = None) -> dict:
        """`calls_total` / `necessity_score` (C9) are added to the receipt when the caller knows them."""
        if self.closed:
            return self.closed
        self.conn.commit()  # an open write transaction would make backup() wait forever
        ok = verify_hash_chain(self.conn)
        receipt = {
            "run_id": self.run_id,
            "events": self.seq,
            "head": self.head,
            "chain_ok": ok,
            "violations": len(self.violations),
            "ms": round((time.time() - self.started) * 1000, 1),
        }
        if calls_total is not None:
            receipt["calls_total"] = calls_total
        if necessity_score is not None:
            receipt["necessity_score"] = necessity_score
        if self.violations:  # FLUSH
            d = self.root / "incidents"
            d.mkdir(parents=True, exist_ok=True)
            path = d / f"{self.run_id}.db"
            disk = sqlite3.connect(path)
            self.conn.backup(disk)
            disk.close()
            receipt["outcome"] = "FLUSHED"
            receipt["incident_db"] = str(path)
        else:  # FADE
            d = self.root / "receipts"
            d.mkdir(parents=True, exist_ok=True)
            receipt["outcome"] = "FADED"
            (d / f"{self.run_id}.json").write_text(json.dumps(receipt))
        self.conn.close()
        self.closed = receipt
        return receipt


def verify_hash_chain(conn: sqlite3.Connection) -> bool:
    prev = GENESIS
    for seq, ts, kind, payload, p, h in conn.execute(
        "SELECT seq, ts, kind, payload, prev, hash FROM events ORDER BY seq"
    ):
        if p != prev or _row_hash(prev, seq, ts, kind, payload) != h:
            return False
        prev = h
    return True
