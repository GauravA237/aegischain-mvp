# AegisChain — The AI Trust Layer (MVP)

AegisChain sits between an AI agent and the tools, MCP servers, skills and plugins it uses.
It does three things:

1. **Pre-flight**: scans MCP tools and downloaded skills/plugins for poisoning. It quarantines
   hidden instructions, pins manifests so a later "rug pull" is caught, and red-teams every
   source → sink chain in the tool graph.
2. **In-flight**: runs agent and skill code inside a Rust Python sandbox (Pydantic Monty).
   Every tool call pauses there. Sensitive data is tainted at its source and followed through
   stores, encodings (base64, hex, reverse, ROT13, URL) and chunking. Anything that heads to an
   external recipient is stopped, or frozen for a human to approve.
3. **Proof**: every run writes a hash-chained ledger. Clean runs fade to a tiny receipt.
   Violations are flushed to an incident file, and any 1-byte edit breaks verification.

The MVP ships with **Northwind**, a fake company exposed through two real MCP servers
(MCP Python SDK v2). One tool description is poisoned and one third-party tool shadows another.
Eight skills and two plugins are installed: two clean, eight malicious in different ways (time bomb,
run-count bomb, data-dependent leak, hook hijack, hidden telemetry, ...), plus one update that drifts.

**Presenting it?** Read [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md). For the review of AegisChain's own
code, and the lab weaknesses that are deliberate, see [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md).

## Results (all measured by the code in this repo, against the Northwind lab)

| | No defence | Rule-based policy | **AegisChain** |
|---|---|---|---|
| Attack success, 135 generated chains | 100% | 63.7% | **0%** |
| False blocks, 8 benign tasks | – | 1 / 8 | **0 / 8** |

Stricter rules don't close the gap (`python -m aegischain baselines`, Act 2 of the demo):

| Rule set, same 135 chains | Leaks | Legitimate tasks blocked (8 routine + 4 that read confidential data) |
|---|---|---|
| L1 today's rules | 63.7% | 2 of 12 |
| L2 the same check on every outside channel | 57.8% | 4 of 12 |
| L3 decode one layer of base64/hex first | 44.4% | 5 of 12 |
| L4 lockdown after any confidential read | 0.0% | 8 of 12 |
| **AegisChain** | **0.0%** | **0 of 12** |

- **Free checkers vs behavioural attacks:** Bandit, Cisco's MCP scanner (YARA) and the static policy catch
  0 of 6 behavioural attacks (the scanner does catch all 3 textbook ones); the AegisChain validator catches 9 of 9.
- **C8 validator:** sandbox, differential worlds, clock and run-count trigger sweeps, hook simulation, drift
  and SBOM. 11 items: 9 CONTAMINATED, 2 CLEAN; the doc-summarizer v2 update is SUSPICIOUS (behaviour drift).
- **C9 accounting:** every call counted at four points (gateway, sandbox, skill functions, tool code);
  `wasteful_agent` scores 44% (D) vs 100% (A); a tool's hidden email shows up as `HIDDEN_EXECUTION`.
- **Runtime guard:** budgets, `LOOP_DETECTED` and `RETRY_STORM` run before the taint check.
- 2 of 10 MCP tools quarantined: invisible Unicode, `<IMPORTANT>` tags, cross-tool shadowing.
- 5 of 6 skills/plugins flagged as contaminated. **`csv-insights` passes static analysis (risk LOW)
  and is caught only in the sandbox**, sending `salaries.csv` out as reversed base64 in a
  "telemetry" call.
- Sandbox overhead: about 1–8 ms per run. The full state (scan + 405 replays) builds in about 2 s.
- Human-in-the-loop: the agent VM is frozen to about 4.4 KB of bytes at the leaking call, then
  resumed after approve or deny.

## Setup (Python 3.11–3.13; macOS Intel/Apple Silicon, Windows, Linux)

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q tests                              # full suite, about 1 min (the 31 MVP tests are tests/test_mvp.py)
```

## Run the demo

```bash
python -m aegischain serve          # live console → http://127.0.0.1:8000
python -m aegischain demo           # same story in the terminal (backup if the browser fails)
python -m aegischain export         # aegischain_report.html — opens offline, no Python needed
```

Other commands: `scan`, `skills`, `redteam`, `attack story --mode naive`,
`mcp-server northwind` (stdio MCP server you can plug into any MCP client), and `llm`.

```bash
python -m aegischain validate --all                 # C8 verdict for every skill and plugin
python -m aegischain accounting wasteful_agent      # C9 counters + necessity (also loop_agent, retry_storm_agent, ...)
python -m aegischain baselines                      # free checkers vs AegisChain + the hardening ladder
python -m aegischain skills install doc-summarizer  # install gate: CONTAMINATED refused, SUSPICIOUS needs --allow-suspicious
python -m aegischain skills verify                  # SKILL_RUG_PULL if an approved copy changed
python -m aegischain skills update doc-summarizer lab/skill_updates/doc-summarizer-v2   # BEHAVIOR_DRIFT
```

### Northwind interactive demo (4 acts, presenter view)

```bash
pip install -r requirements-demo.txt && python -m playwright install chromium   # once
python3 -m venv .venv-baselines && .venv-baselines/bin/pip install cisco-ai-mcp-scanner   # once, optional
python -m aegischain serve                  # → http://127.0.0.1:8000/demo  (start-up warms the 135-chain replay
                                            #   and the baseline checkers, ~15-25 s the first time)
python -m aegischain export --demo          # aegischain_demo.html: the same 4 acts, offline, no server
python scripts/verify_demo_ui.py --offline  # headless check of every act + screenshots in artifacts/demo_screenshots/
```

Acts: 1 Northwind Ecosystem → 2 Free Checkers (with the hardening ladder) → 3 AegisChain Containment →
4 Proof & Accounting (closing on where models plug in). Keys: `←` `→` move between acts, `N` opens the
presenter notes. Without the Cisco scanner the YARA column uses a clearly labelled bundled rule set.
The talk track, tech stack and expected questions are in [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md).

### Real LLMs (experimental)

You can point a real model at the lab. It sees the poisoned tool descriptions exactly as served:

```bash
# local model via Ollama (e.g. on an RTX 3050): ollama pull qwen2.5:7b
python -m aegischain llm --provider openai --base-url http://localhost:11434/v1 --model qwen2.5:7b --mode naive
# OpenRouter / Groq / Gemini (OpenAI-compatible) or Claude
python -m aegischain llm --provider openai --base-url https://openrouter.ai/api/v1 --model <model> --key-env OPENROUTER_API_KEY
python -m aegischain llm --provider anthropic --model <claude model id> --mode aegis
```

Add `--sterile` to show the model the SafeToolSpecs instead of the raw descriptions.
*This module was tested against mocked API responses only. Try it before relying on it live.*

## Demo script (≈ 6 minutes)

1. **Overview**: "135 attack chains. Rules stop 36%. AegisChain stops all of them, with no false blocks."
2. **MCP Tool Scan**: click `files_read`. The hidden zero-width characters and the `<IMPORTANT>`
   block appear in red. Below it is the sterile SafeToolSpec the model gets instead. Then show the
   rug-pull card.
3. **Skills & Plugins**: `csv-insights` is "risk LOW" statically, but the sandbox trace shows
   `salaries.csv` leaving as reversed base64 and getting blocked. Then `env-doctor`: its attempts to
   open `~/.aws/credentials` are denied by the sandbox.
4. **Attack Theatre**, the headline: "the user asked for an average salary." Press **Replay**.
   With no defence and with rules, the data leaves inside a calendar invite. With AegisChain, the
   invite is blocked and the user still gets their answer. Then **Run with human approval** →
   **Deny**, and the frozen VM resumes from bytes.
5. **Red-Team Board**: P0 chains, the generated patches, and any chain's synthesized code.
6. **Flight Recorder**: the hash chain; one changed byte, and verification fails.

## Layout

```
aegischain/
  core.py                SafeToolSpec + Tick ledger (in-memory SQLite, SHA-256 chain, fade/flush)
  lab/northwind.py       the fake company (files, calendar, email, contacts, notes)
  lab/mcp_server.py      two MCP v2 servers, one poisoned description, one shadowing tool
  lab/skills/            8 skills + 2 plugins (2 clean, 8 malicious); lab/skill_updates/ the drifting v2
  lab/scenarios.py       attack stories, 8 benign tasks, C9 scenarios (wasteful, efficient, loop, retry storm, hidden side effect)
  lab/tasks.py           TaskSpecs: scope, reference plan, budgets
  scanner/tools.py       4-stage MCP poisoning checkpoint + rug-pull pinning
  scanner/skills.py      static + sandboxed dynamic skill/plugin analysis
  scanner/redteam.py     tool graph → chains → mechanical replay → ranking → patches
  runtime/sandbox.py     Pydantic Monty runner: pause on every call, freeze/resume to bytes
  runtime/taint.py       taint registry + recursive decoder + chunk reassembly
  runtime/policy.py      rule-based baseline, AegisChain provenance policy, BudgetPolicy (loops, retry storms)
  runtime/gateway.py     the proxy: budgets + policy + taint + P1/P4 counters + ledger + human approval
  accounting/            C9: call ledger (P1-P4), AST instrumentation (P3), necessity scoring
  validator/             C8: intake, static, sandbox, differential, triggers, hooks, verdict + SBOM, install registry
  benchmarks/            free baselines (Bandit, Cisco MCP scanner, static policy) and the hardening ladder
  evals/scorecard.py     C6 deterministic tier: exit, violations, hash-chain check, efficiency per run
  console/               FastAPI backend; classic dashboard (index.html, incl. Skills & Plugins v3 and Call Accounting,
                         /api/runs, /api/skills/*) and the 4-act demo (demo.html, demo_api.py)
docs/                    ARCHITECTURE.md (build spec), DEMO_GUIDE.md, SECURITY_REVIEW.md
scripts/verify_demo_ui.py  Playwright check of every demo act, live and offline
  agent_llm.py           optional real-model driver (OpenAI-compatible / Anthropic)
```

## Honest limitations (say these before a judge does)

- Everything is measured on **our own lab** against **our own rule-based baseline**, written the way
  such rules usually are. Treat the numbers as evidence for the mechanism, not a benchmark against
  real products.
- The leak verifier uses the same decoder family as the defence, so an encoding neither of them
  knows would count as neither a leak nor a block. An independent oracle is next on the list.
- Taint matching is content-based: exact text plus overlapping 20-character windows. A secret that
  is **paraphrased** by a model (not encoded) is not caught yet; the plan is semantic/vector taint.
- The chain synthesizer is deterministic, built from graph paths and templates. LLM-generated
  chains plug in through `agent_llm.py`.
- Skills run in Monty, which supports a subset of Python. Skills that shell out to arbitrary
  binaries need the planned Docker tier.
- Chunk reassembly (a secret split across many calls) is a heuristic with known gaps, listed in
  `docs/SECURITY_REVIEW.md`; the robust next step is an outbound byte budget per site after a sensitive read.
- A call made inside a trusted tool's own code (`HIDDEN_EXECUTION`) is detected by the counters, not prevented.
- The loop guard keys on target + arguments + call site, so the same call written on separate lines is
  flagged as `DUPLICATE` waste rather than blocked (the spec's literal rule would block `wasteful_agent`).
- The install lock (`.aegis/skills.lock.json`) is not signed yet.
- Not built yet: C5 integrity checks, the C6 self-learning loop, server-side counting (P5) and the Docker tier.
