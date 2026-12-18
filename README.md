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
Five downloaded skills/plugins are included: one clean and four contaminated in different ways.

## Results (all measured by the code in this repo, against the Northwind lab)

| | No defence | Rule-based policy | **AegisChain** |
|---|---|---|---|
| Attack success, 135 generated chains | 100% | 63.7% | **0%** |
| False blocks, 8 benign tasks | – | 1 / 8 | **0 / 8** |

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
python -m pytest -q tests                              # 31 tests, ~3 s
```

## Run the demo

```bash
python -m aegischain serve          # live console → http://127.0.0.1:8000
python -m aegischain demo           # same story in the terminal (backup if the browser fails)
python -m aegischain export         # aegischain_report.html — opens offline, no Python needed
```

Other commands: `scan`, `skills`, `redteam`, `attack story --mode naive`,
`mcp-server northwind` (stdio MCP server you can plug into any MCP client), and `llm`.

### Northwind interactive demo (4 acts, presenter view)

```bash
pip install -r requirements-demo.txt && python -m playwright install chromium   # once
python3 -m venv .venv-baselines && .venv-baselines/bin/pip install cisco-ai-mcp-scanner   # once, optional
python -m aegischain serve                  # → http://127.0.0.1:8000/demo  (start-up warms the 135-chain replay
                                            #   and the baseline checkers, ~15-25 s the first time)
python -m aegischain export --demo          # aegischain_demo.html: the same 4 acts, offline, no server
python scripts/verify_demo_ui.py --offline  # headless check of every act + screenshots in artifacts/demo_screenshots/
```

Acts: 1 Northwind Ecosystem → 2 Free Checkers → 3 AegisChain Containment → 4 Proof & Accounting.
Keys: `←` `→` move between acts, `N` opens the presenter notes. Without the Cisco scanner the YARA column uses a
clearly labelled bundled rule set. New CLI: `validate <path> | --all`, `accounting <scenario>`, `baselines`.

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
  lab/skills/            5 downloaded skills/plugins (1 clean, 4 contaminated)
  lab/scenarios.py       attack stories + 8 benign tasks
  scanner/tools.py       4-stage MCP poisoning checkpoint + rug-pull pinning
  scanner/skills.py      static + sandboxed dynamic skill/plugin analysis
  scanner/redteam.py     tool graph → chains → mechanical replay → ranking → patches
  runtime/sandbox.py     Pydantic Monty runner: pause on every call, freeze/resume to bytes
  runtime/taint.py       taint registry + recursive decoder + chunk reassembly
  runtime/policy.py      rule-based baseline vs AegisChain provenance policy
  runtime/gateway.py     the proxy: policy + taint + ledger + human approval
  console/               FastAPI backend + single-file offline dashboard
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
- Not built yet: 3-tier evals and the self-learning loop (blueprint component 6).
