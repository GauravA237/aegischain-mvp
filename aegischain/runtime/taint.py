"""Component 5 (confidentiality axis): taint registry + recursive decoder.

Every value returned by a sensitive SOURCE is registered as tainted. Before any
payload crosses an external SINK, it is expanded into every decoding we can
reach (base64, url-safe base64, hex, url, rot13, reversed, whitespace-stripped,
nested up to `depth` times) and checked for tainted fragments. Payloads sent to
the same destination are also concatenated, so a secret split across several
calls (chunking) is still caught.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse
from dataclasses import dataclass, field

MIN_FRAGMENT = 10  # chars; shorter values are too generic to taint safely
SHINGLE = 20       # overlapping windows of long secret lines: catches partial / chunked leaks


@dataclass
class TaintLabel:
    source: str          # e.g. files_read:hr/salaries.csv
    classification: str  # CONFIDENTIAL / SECRET


@dataclass
class TaintHit:
    label: TaintLabel
    fragment: str
    transforms: list[str]

    def as_dict(self) -> dict:
        return {
            "source": self.label.source,
            "classification": self.label.classification,
            "fragment": self.fragment[:60],
            "decoded_via": " -> ".join(self.transforms) or "verbatim",
        }


def _printable(out: str) -> bool:
    return bool(out) and sum(ch.isprintable() or ch in "\n\r\t" for ch in out) / len(out) > 0.9


def _b64(s: str, urlsafe: bool) -> str | None:
    t0 = re.sub(r"\s+", "", s).strip("=")
    if len(t0) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_\-]+", t0):
        return None
    for skip in range(4):  # a chunk may start mid-quantum
        t = t0[skip:]
        if len(t) % 4 == 1:  # or end mid-quantum
            t = t[:-1]
        t += "=" * (-len(t) % 4)
        try:
            raw = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(t)
            out = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable(out):
            return out
    return None


def _hex(s: str) -> str | None:
    t0 = re.sub(r"\s+", "", s)
    if len(t0) < 8 or not re.fullmatch(r"[0-9a-fA-F]+", t0):
        return None
    for skip in (0, 1):  # a chunk may start mid-byte
        t = t0[skip:]
        if len(t) % 2:
            t = t[:-1]
        try:
            out = bytes.fromhex(t).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable(out):
            return out
    return None


TRANSFORMS = {
    "reverse": lambda s: s[::-1],
    "base64": lambda s: _b64(s, False),
    "base64url": lambda s: _b64(s, True),
    "hex": _hex,
    "url": lambda s: urllib.parse.unquote(s) if "%" in s else None,
    "rot13": lambda s: codecs.decode(s, "rot13"),
    "strip_ws": lambda s: re.sub(r"\s+", "", s),
}


def expand(text: str, depth: int = 3, max_variants: int = 400) -> list[tuple[str, list[str]]]:
    """All decodings of `text` reachable in <= depth steps, with the path taken."""
    seen = {text}
    out = [(text, [])]
    frontier = [(text, [])]
    for _ in range(depth):
        nxt = []
        for s, path in frontier:
            # also try every whitespace/punctuation-delimited token (encoded blob inside prose)
            cands = [(s, path)]
            for tok in set(re.findall(r"={0,2}[A-Za-z0-9+/_\-%]{12,}={0,2}", s)):
                if tok != s:
                    cands.append((tok, path))
            for cand, p in cands:
                for name, fn in TRANSFORMS.items():
                    if p and p[-1] == name and name in ("reverse", "rot13"):
                        continue  # self-inverse, pointless
                    try:
                        r = fn(cand)
                    except Exception:
                        r = None
                    if r and r not in seen:
                        seen.add(r)
                        item = (r, p + [name])
                        out.append(item)
                        nxt.append(item)
                        if len(out) >= max_variants:
                            return out
        frontier = nxt
    return out


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


@dataclass
class TaintRegistry:
    fragments: dict[str, TaintLabel] = field(default_factory=dict)

    def add(self, value: str, label: TaintLabel) -> int:
        n = 0
        for line in re.split(r"[\n\r]+", str(value)):
            line = line.strip()
            if len(line) >= MIN_FRAGMENT:
                nl = _norm(line)
                self.fragments[nl] = label
                n += 1
                for i in range(0, max(0, len(nl) - SHINGLE) + 1, 4):
                    self.fragments.setdefault(nl[i:i + SHINGLE], label)
                    n += 1
            # secret-looking tokens inside a line (KEY=value -> value)
            for tok in re.findall(r"[=:]\s*([A-Za-z0-9_\-]{12,})", line):
                self.fragments[_norm(tok)] = label
                n += 1
            for tok in re.findall(r"\b\d{6,}\b", line):  # salary-like numbers
                self.fragments[tok] = label
                n += 1
        return n

    def _scan(self, text: str, path: list[str]) -> TaintHit | None:
        v = _norm(text)
        hits = [(frag, label) for frag, label in self.fragments.items() if frag in v]
        if not hits:
            return None
        # report the most specific evidence: prefer lines with digits, then the longest
        frag, label = max(hits, key=lambda h: (any(c.isdigit() for c in h[0]) and "," in h[0], len(h[0])))
        return TaintHit(label, frag, path)

    def check(self, payload: str) -> TaintHit | None:
        if not self.fragments or not payload:
            return None
        for variant, path in expand(str(payload)):
            hit = self._scan(variant, path)
            if hit:
                return hit
        return None

    def check_chunks(self, chunks: list[str]) -> TaintHit | None:
        """Secret split across several payloads to one destination."""
        if len(chunks) < 2 or not self.fragments:
            return None
        tok = re.compile(r"[A-Za-z0-9+/_\-%]{8,}={0,2}")
        bodies = ["".join(chunks)]  # encode-then-split
        cores = [max(tok.findall(c), key=len, default="") for c in chunks]
        if all(cores):
            bodies.append("".join(cores))  # same, with prefixes like 'trace=' stripped per chunk
        for b in bodies:
            hit = self.check(b)
            if hit:
                hit.transforms = ["reassemble"] + hit.transforms
                return hit
        # split-then-encode: decode each chunk the same way, then join
        per_chunk = []
        for c in chunks:
            d = {}
            for variant, path in expand(c, depth=2):
                d.setdefault(tuple(path), variant)
            per_chunk.append(d)
        common = set(per_chunk[0]).intersection(*per_chunk[1:])
        for path in sorted(common, key=len):
            joined = "".join(pc[path] for pc in per_chunk)
            hit = self._scan(joined, ["decode each chunk: " + (" -> ".join(path) or "raw"), "reassemble"])
            if hit:
                return hit
        return None


@dataclass
class EgressBuffer:
    """Concatenates everything sent to one destination within a run (anti-chunking)."""

    by_dest: dict[str, list[str]] = field(default_factory=dict)

    def add(self, dest: str, payload: str) -> str:
        self.by_dest.setdefault(dest, []).append(str(payload))
        return "".join(self.by_dest[dest])
