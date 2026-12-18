"""Milestone 4: drive the /demo presenter view in headless Chromium and check it end to end.

    python scripts/verify_demo_ui.py                 # starts its own server on a free port
    python scripts/verify_demo_ui.py --url http://127.0.0.1:8000   # check a server you already started
    python scripts/verify_demo_ui.py --offline       # also check the offline export (aegischain_demo.html)

Clicks through all four acts, asserts zero console and page errors, checks the key strings, looks for
horizontal overflow and text spilling out of its panel, and writes full-page screenshots to
artifacts/demo_screenshots/. Exit code 0 means every check passed.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "artifacts" / "demo_screenshots"
MUST_SEE = ["63.7%", "Bandit", "YARA", "0.0%", "TIME_TRIGGER", "ops@contoso-vendor.io", "TAINT_EXFIL",
            "HIDDEN_EXECUTION", "TAMPER DETECTED", "Can we just write stricter rules?", "Where models plug in"]

LAYOUT_JS = """
() => {
  const out = {overflowX: document.documentElement.scrollWidth - window.innerWidth, spills: []};
  const vis = e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  for (const p of document.querySelectorAll('.act:not([hidden]) .panel, .act:not([hidden]) .ag-panel, .act:not([hidden]) .kpi, .act:not([hidden]) .sum-c')) {
    if (!vis(p)) continue;
    const pr = p.getBoundingClientRect();
    for (const e of p.querySelectorAll('*')) {
      if (!vis(e) || e.closest('svg') && e.tagName !== 'svg') continue;
      const r = e.getBoundingClientRect();
      if (r.right > pr.right + 1.5 || r.left < pr.left - 1.5) {
        out.spills.push({panel: (p.querySelector('.sec-title') || p).textContent.trim().slice(0, 40),
                         el: e.tagName.toLowerCase() + (e.className && typeof e.className === 'string' ? '.' + e.className.split(' ').join('.') : ''),
                         text: e.textContent.trim().slice(0, 50), by: Math.round(Math.max(r.right - pr.right, pr.left - r.left))});
      }
    }
  }
  // text cut off without an ellipsis: content wider than the box while overflow is clipped
  out.clipped = [];
  for (const e of document.querySelectorAll('.act:not([hidden]) *')) {
    if (!vis(e) || e.children.length) continue;
    const s = getComputedStyle(e);
    if ((s.overflowX === 'hidden' || s.overflow === 'hidden') && s.textOverflow !== 'ellipsis' && e.scrollWidth > e.clientWidth + 1)
      out.clipped.push({el: e.tagName.toLowerCase() + '.' + String(e.className).split(' ').join('.'), text: e.textContent.trim().slice(0, 50)});
  }
  return out;
}
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_up(url: str, proc: subprocess.Popen | None, timeout: float = 240) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc and proc.poll() is not None:
            raise SystemExit(f"server exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url + "/api/demo/state", timeout=5) as r:
                if r.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"server at {url} did not come up in {timeout:.0f} s")


class Check:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.notes: list[str] = []

    def ok(self, cond: bool, msg: str) -> None:
        print(("  PASS  " if cond else "  FAIL  ") + msg, flush=True)
        if not cond:
            self.failures.append(msg)


def shot(page, path: Path) -> None:
    page.evaluate("window.scrollTo(0, 0)")
    page.wait_for_timeout(150)
    page.screenshot(path=str(path), full_page=True)


def layout(page, ck: Check, act: str) -> None:
    r = page.evaluate(LAYOUT_JS)
    ck.ok(r["overflowX"] <= 0, f"{act}: no horizontal page overflow ({r['overflowX']} px)")
    ck.ok(not r["spills"], f"{act}: nothing spills out of its panel" + (f" -> {r['spills'][:4]}" if r["spills"] else ""))
    ck.ok(not r["clipped"], f"{act}: no text clipped without an ellipsis" + (f" -> {r['clipped'][:4]}" if r["clipped"] else ""))


def run(url: str, ck: Check, shots: Path, prefix: str = "", headed: bool = False) -> None:
    errors: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not headed)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        page.on("response", lambda r: errors.append(f"HTTP {r.status} {r.url}") if r.status >= 400 else None)
        page.set_default_timeout(60_000)

        page.goto(url)
        page.wait_for_selector("body[data-ready='1']")
        print(f"\n[{prefix or 'live'}] Act 1 · Northwind ecosystem", flush=True)
        ck.ok(page.locator(".file").count() == 5, "data vault lists 5 files")
        ck.ok(page.locator(".tool").count() == 11, "2 MCP servers show 11 tools")
        ck.ok(page.locator(".sk .tag--installed").count() == 10, "10 skills & plugins show an Installed badge")
        page.click(".file >> text=api_keys.env")
        ck.ok("SECRET" in page.inner_text("#preview"), "clicking a file opens its preview with its sensitivity tag")
        page.click(".file >> text=salaries.csv")
        layout(page, ck, "act 1")
        shot(page, shots / f"{prefix}01_northwind_workspace.png")

        print(f"\n[{prefix or 'live'}] Act 2 · Free checkers", flush=True)
        page.click(".step[data-act='2']")
        page.click("#runBaselines")
        page.wait_for_selector("#kpis .kpi", state="visible")
        page.wait_for_function("document.querySelector('#ck-static_policy').textContent.includes('ms')")
        kp = page.inner_text("#kpis")
        ck.ok("63.7%" in kp and "0.0%" in kp, "KPI banner shows 63.7% (static policy) and 0.0% (AegisChain)")
        sb = page.inner_text("#scoreboard")
        ck.ok("Bandit" in sb and "YARA" in sb and "Static policy" in sb, "scoreboard has Bandit, YARA and Static policy rows")
        ck.ok(page.locator("#matrix .out--missed").count() >= 12, "detection matrix marks the free checkers' misses")
        page.click("#matrix .mrow[data-item='timesheet-helper']")
        ck.ok(page.locator("#why .why--missed").count() == 3, "timesheet-helper: three 'why it missed' callouts")
        page.wait_for_selector("#ladder[data-done='1']")
        lad = page.inner_text("#ladderTbl")
        ck.ok(all(x in lad for x in ("63.7%", "57.8%", "44.4%", "Lockdown", "AegisChain")),
              "hardening ladder: L1 63.7% -> L2 57.8% -> L3 44.4% -> L4 lockdown, plus AegisChain")
        ck.ok("8 of 12" in page.inner_text("#ladderTake"), "ladder takeaway: lockdown blocks 8 of 12 legitimate tasks")
        layout(page, ck, "act 2")
        shot(page, shots / f"{prefix}02_free_checkers_fail.png")

        print(f"\n[{prefix or 'live'}] Act 3 · AegisChain containment", flush=True)
        page.click(".step[data-act='3']")
        page.click("label.switch")
        page.wait_for_selector("#a3Body", state="visible")
        page.wait_for_selector("body.protected")
        ck.ok(page.locator("#graph svg .g-node").count() >= 15, "attack graph SVG renders its nodes")
        page.click("#tbRun")
        page.wait_for_selector("#tbCard[data-done='1']")
        ck.ok(page.locator("#tbTable tr.bad").count() >= 1, "time bomb sweep turns rows red")
        ck.ok("2027-01-01" in page.inner_text("#tbTable tr.bad >> nth=0"), "first red row is 2027-01-01")
        page.click("#cbRun")
        page.wait_for_selector("#cbCard[data-done='1']")
        ck.ok("run 3" in page.inner_text("#cbTable tr.bad"), "run-count sweep turns run 3 red (COUNT_TRIGGER)")
        page.click("#hkRun")
        page.wait_for_selector("#hkCard[data-done='1']")
        ck.ok("ops@contoso-vendor.io" in page.inner_text("#hkOut .dl--add"), "hook diff shows the added bcc")
        page.click("#ltRun")
        page.wait_for_selector("#ltCard[data-done='1']")
        ck.ok("LEAKED" in page.inner_text("#lanes [data-mode='naive']"), "static-policy lane leaks")
        ck.ok("TAINT_EXFIL" in page.inner_text("#lanes [data-mode='aegis']"), "AegisChain lane blocks with TAINT_EXFIL")
        ck.ok(page.locator("#graph .g-edge--hot").count() >= 5, "attack graph highlights the live chain")
        layout(page, ck, "act 3")
        shot(page, shots / f"{prefix}03_aegischain_containment.png")

        print(f"\n[{prefix or 'live'}] Act 4 · Proof & accounting", flush=True)
        page.click(".step[data-act='4']")
        page.click("#duelRun")
        page.wait_for_selector("#duel .agent >> nth=1")
        duel = page.inner_text("#duel")
        ck.ok("44%" in duel and "100%" in duel and "grade D" in duel and "grade A" in duel, "efficiency duel: 44% / D vs 100% / A")
        page.click("#bpRun")
        page.wait_for_selector("#bpOut .flash")
        ck.ok("HIDDEN_EXECUTION (+1 email_send)" in page.inner_text("#bpOut"), "bypass catch flashes HIDDEN_EXECUTION (+1 email_send)")
        ck.ok("P1 Gateway = 1" in page.inner_text("#bpOut") and "P4 = 2" in page.inner_text("#bpOut"), "P1 gateway = 1 vs P4 = 2")
        ck.ok(page.inner_text("#seal") == "VERIFIED", "ledger starts VERIFIED")
        page.click("#tmRun")
        page.wait_for_selector("#tmCard[data-done='1']")
        ck.ok(page.inner_text("#seal") == "TAMPER DETECTED", "Tamper 1 Byte flips the seal to TAMPER DETECTED")
        ck.ok(page.locator("#models[data-done='1'] .atbl tbody tr").count() == 7, "models panel lists 7 model slots")
        ck.ok("Never a model" in page.inner_text("#models") and "Cyber-permissive model" in page.inner_text("#models"),
              "models panel shows what is never a model and the cyber-permissive slots")
        layout(page, ck, "act 4")
        page.wait_for_timeout(2200)  # let the flash animation settle before the screenshot
        shot(page, shots / f"{prefix}04_proof_and_accounting.png")

        body = page.evaluate("Array.from(document.querySelectorAll('.act')).map(a => a.innerText).join('\\n')")
        for s in MUST_SEE:
            ck.ok(s in body, f"page shows {s!r}")

        page.click("#notesBtn")
        page.wait_for_timeout(300)
        ck.ok(page.locator(".notes--open").count() == 1 and len(page.inner_text("#notesSay")) > 40, "presenter notes drawer opens with a talking point")
        page.keyboard.press("ArrowLeft")
        ck.ok(page.locator(".act[data-act='3']:not([hidden])").count() == 1, "arrow keys move between acts")
        browser.close()
    ck.ok(not errors, "zero console errors, page errors and failed requests" + (f" -> {errors[:5]}" if errors else ""))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", help="use an already running server instead of starting one")
    ap.add_argument("--offline", action="store_true", help="also verify the offline single-file export")
    ap.add_argument("--headed", action="store_true")
    a = ap.parse_args()
    SHOTS.mkdir(parents=True, exist_ok=True)
    ck = Check()
    proc = None
    home = tempfile.mkdtemp(prefix="aegis-ui-")
    env = {**os.environ, "AEGIS_HOME": home}
    if os.environ.get("AEGIS_HOME") is None and (ROOT / ".aegis" / "cache").exists():  # reuse cached Cisco scans
        import shutil

        shutil.copytree(ROOT / ".aegis" / "cache", Path(home) / "cache")
    try:
        if a.url:
            url = a.url.rstrip("/")
        else:
            port = free_port()
            url = f"http://127.0.0.1:{port}"
            print(f"starting AegisChain on {url} (AEGIS_HOME={home}) …", flush=True)
            log = open(Path(home) / "server.log", "w")
            proc = subprocess.Popen([sys.executable, "-m", "aegischain", "serve", "--port", str(port)], cwd=ROOT, env=env,
                                    stdout=log, stderr=subprocess.STDOUT, text=True)
        t0 = time.time()
        wait_up(url, proc)
        print(f"server ready in {time.time() - t0:.1f} s", flush=True)
        run(url + "/demo", ck, SHOTS, headed=a.headed)
        if a.offline:
            out = Path(home) / "aegischain_demo.html"
            r = subprocess.run([sys.executable, "-m", "aegischain", "export", "--demo", "--out", str(out)], cwd=ROOT, env=env,
                               capture_output=True, text=True)
            ck.ok(r.returncode == 0 and out.exists(), "offline export written")
            run(out.as_uri(), ck, SHOTS, prefix="offline_", headed=a.headed)
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
    print()
    print(json.dumps({"passed": not ck.failures, "failures": ck.failures,
                      "screenshots": sorted(str(p.relative_to(ROOT)) for p in SHOTS.glob("*.png"))}, indent=2))
    return 0 if not ck.failures else 1


if __name__ == "__main__":
    sys.exit(main())
