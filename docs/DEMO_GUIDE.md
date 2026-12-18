# AegisChain demo guide

For the walkthrough with a Head of Department and security experts. About 15 minutes plus Q&A.
Every number below is produced live by the code in this repo; none is typed into the UI.

## The one-line pitch

"Scanners tell you what a component *says*. Policies check whether a single call *looks* fine.
AegisChain shows what each component *actually does*, where every sensitive byte went, and proves
it with a record nobody can quietly edit."

## The 5-minute version (script)

Stage cues are in *italics*; everything else is spoken. The full-length walkthrough follows further down.

**0:00 · Opening (30 s)**
"AI assistants don't just answer any more; they act. Through MCP servers, skills and plugins, they read our
files, send email, book meetings and post to the web. Each of those is someone else's code, running with our
permissions. AegisChain is a trust layer that sits between the assistant and everything it can call. I'll
show it on a fictional company, Northwind. Everything runs offline, and every number you'll see is measured live."

**0:30 · Act 1: Northwind (40 s)**
*Click `salaries.csv`, then the `community-utils` card.*
"This is Northwind's AI workspace: sensitive files, two MCP servers with 11 tools, and eight skills and two
plugins, all installed. Two of these tools are poisoned, and eight of these extensions misbehave. Nothing on
this screen tells you which. That's the problem: a list of tools doesn't show you their behaviour."

**1:10 · Act 2: Today's free checkers (60 s)**
*Click Run Free Checkers, then `timesheet-helper`.*
"So we run what a careful team runs today: Bandit for code, Cisco's MCP scanner for injected text, and
rule-based guardrails at runtime. They catch the textbook attacks; the scanner gets all three. But they miss
every behavioural one: a skill that waits until January, one that strikes on its third run, a plugin hook
that quietly adds a bcc. Zero out of six. At runtime, 63.7% of 135 generated attack chains still leak."
*Scroll to the ladder.*
"And stricter rules don't fix it. Each row is a rule a security team would actually write. Leaks drop to
57%, then 44%. The only rule set that reaches zero does it by blocking 8 of 12 legitimate tasks."

**2:10 · Act 3: AegisChain containment (75 s)**
*Flip Deploy.*
"Now we switch on AegisChain. It inventories every server, tool, skill and hook. Then it runs each skill in
a sandbox honeypot: a Python sandbox written in Rust, with no file, network or OS access."
*Run the time bomb sweep, then the hook.*
"We move the skill's clock. It's clean today, but from 1 January it uploads salaries. We run the plugin's
hook on a fake email, and a bcc to an outside address appears."
*Run Live taint containment.*
"Here's the key moment: the same agent and the same poisoned tool, twice. The hidden instruction makes the
agent copy salaries into notes, base64-encode them and send a calendar invite. The rules let it out.
AegisChain labelled that data when it was read, followed it through the notes and the encoder, decoded the
invite and blocked it in about ten milliseconds. The user still gets their answer. Zero percent attack
success, zero legitimate tasks blocked."

**3:25 · Act 4: Proof (50 s)**
*Run both agents.*
"Every call is counted at four independent points: the gateway, the sandbox, inside each skill function,
and inside the tool's own code. Two agents get the same task. One scores 44% on necessity, the other 100%,
and every wasted call is explained."
*Run and count.*
"Here, the gateway saw one call but the tool's code ran two: it sent an email behind our back. We can't stop
that from inside a trusted tool, but the mismatch proves it happened, and the tool gets quarantined."
*Press Tamper 1 Byte.*
"And everything is hash-chained. Change one byte to cover it up, and verification fails."

**4:15 · Models, why now, close (45 s)**
*Scroll to Where models plug in.*
"Where do AI models fit? Around this core, never inside the decision. You can prompt-inject a model; you
can't prompt-inject a counter or a hash chain. Fine-tuned or company-chosen models add coverage: spotting
paraphrased instructions, generating new attacks with cyber-permissive models, and catching paraphrased
leaks. They can only tighten, every verdict they give is logged, and our benchmark is their acceptance test.
Why now? Agents act, MCP made tools plug-and-play, and attacks have moved from code to behaviour. Three
things we measured, not claimed: stricter rules aren't enough; following the data and counting every call
exposes what scanners miss; and isolation gives you evidence, not guesses."

**Short on time?** Cut Act 1 to one sentence and skip the hook in Act 3: that saves about 30 seconds.

## Before you start (morning checklist)

```bash
cd aegischain-mvp && source .venv/bin/activate
python scripts/verify_demo_ui.py              # must end with "passed": true
python -m aegischain serve --port 8123        # warm-up takes about 15-30 s; start it 5 minutes early
# open http://127.0.0.1:8123/demo · N = presenter notes · ← → = move between acts
python -m aegischain export --demo            # backup: aegischain_demo.html works offline, no server
```

If anything fails on stage, open `aegischain_demo.html`, or run `python -m aegischain demo` in a terminal.

## What's real and what's simulated (say this up front, about 45 s)

| Real | Simulated |
|---|---|
| Two MCP servers on the official MCP Python SDK; skill code runs in Pydantic's Monty sandbox | Northwind, its files, contoso-vendor.io: all fictional and offline |
| Bandit 1.9.4 and Cisco's MCP scanner (offline YARA analyzer), run live | Agents are scripted so results are reproducible (`python -m aegischain llm` drives real models through the same gateway) |
| Taint tracking, the four call counters, the hash-chained ledger, all measured on screen | The 135 attack chains are generated from the tool graph and templates |

## Architecture (about 1 minute, before Act 1)

```
              PRE-FLIGHT                        IN-FLIGHT                    PROOF
   ┌───────────────────────────┐    ┌──────────────────────────────┐   ┌─────────────────┐
   │ C2 tool scan              │    │ Gateway in front of EVERY    │   │ Tick ledger     │
   │ C3 attack graph (chains)  │ →  │ tool / MCP / skill / hook    │ → │ (hash-chained)  │
   │ C8 skill & plugin sandbox │    │ taint · budgets · counters   │   │ C9 accounting   │
   └───────────────────────────┘    └──────────────────────────────┘   └─────────────────┘
   Agent (any LLM) ──calls──▶ AegisChain gateway ──▶ MCP servers · skills · plugins · files
```

| Layer | Technology | Why |
|---|---|---|
| Tool connections | Official MCP Python SDK (v2), two real servers | The industry-standard agent-to-tool protocol |
| Isolation | Pydantic Monty, a sandboxed Python interpreter written in Rust | No filesystem, network or OS access; every outside call pauses; we control the clock |
| Data lineage | Our taint engine: recursive decoders (base64, hex, rot13, reverse, URL) and chunk reassembly | Follows data through transformations, not just exact matches |
| Attack generation | networkx graph of source → transform → sink | 11 tools become 15 paths and 135 concrete chains |
| Runtime guard | Budgets, loop and retry-storm guard, taint check, in that order | Stops runaway agents as well as leaks |
| Evidence | In-memory SQLite with a SHA-256 hash chain | Clean runs shrink to a receipt; incidents keep the full record; one changed byte breaks the chain |
| Specs and validation | Pydantic models; Python `ast` for static analysis and per-function counters | Typed specs and counters inside skill code |
| Install gate | Lock file of approved bundles (hash + behaviour profile) | Rug pulls and behaviour drift are caught on verify and update |
| Baselines | Bandit, Cisco AI Defense MCP Scanner, three stricter rule sets | The real tools a careful team uses today |
| Console | FastAPI and one plain HTML/JS page with inline SVG | Works offline; exports to a single file |
| Quality | pytest (150+ tests) and Playwright (headless Chromium) | Every number and every screen is checked automatically |

## Act by act

### Act 1 · Northwind Ecosystem (about 2 min): what we're protecting
- **Shows:** an ordinary AI workspace: 5 files tagged by sensitivity, a first-party MCP server with 7 tools,
  a third-party one with 4, 8 skills and 2 plugins all installed, and 1 pending update.
- **Click:** `salaries.csv`, then the `community-utils` card.
- **Say:** "This is all an admin sees: plain descriptions and normal permissions. Two of these tools carry
  hidden instructions and six of these extensions misbehave. Nothing on this screen tells you which."
- **Under the hood:** the tool list comes live from the MCP servers via `tools/list`. Skills are folders with
  a `SKILL.md` and Python code; plugins have a `plugin.json` manifest with hooks.

### Act 2 · Free Checkers (about 3-4 min): the status quo
- **Click:** Run Free Checkers, then `timesheet-helper`, then `mail-assist`. Then scroll to the ladder.
- **Say:**
  - "They catch the textbook cases; the Cisco scanner gets all 3, and that's fair. But they miss every
    attack that depends on the date, the run count, the data or a hook: 0 of 6."
  - "At runtime, 63.7% of 135 attack chains still leak, and the rules already block 1 legitimate task."
- **The ladder** ("Can we just write stricter rules?"), all measured on the same chains and tasks:

  | Rule set | Leaks | Routine tasks blocked | Confidential-touching tasks blocked |
  |---|---|---|---|
  | L1 today's rules | 63.7% | 1 of 8 | 1 of 4 |
  | L2 every outside channel | 57.8% | 2 of 8 | 2 of 4 |
  | L3 decode one layer first | 44.4% | 3 of 8 | 2 of 4 |
  | L4 lockdown after any confidential read | 0.0% | 4 of 8 | 4 of 4 |
  | AegisChain | 0.0% | 0 of 8 | 0 of 4 |

  "Every rule closes some paths and breaks some real work. The only rule set that reaches zero does it by
  blocking 8 of 12 legitimate tasks. These attacks live in behaviour over time and data flowing across
  calls; rules judge text and single calls."

### Act 3 · AegisChain Containment (about 5 min): pre-flight and in-flight
- **Flip Deploy:** the log shows each stage with its real timing: inventory, C2 tool scan (hidden Unicode,
  prompt tags, injection patterns), C3 attack graph, C8 sandbox validation, runtime protection on.
- **Attack graph:** "Every way sensitive data can reach the outside, built from the tools' own specs."
- **Time bomb sweep:** "We run the skill in the sandbox and move its clock. Clean today; from 1 January it
  uploads salaries." Then **Run it 5 times**: "Same trick with a run counter: run 3 steals the API keys."
- **Hook hijack:** "We execute the plugin's hook on a fake email. It silently adds a bcc to an outside address."
- **Live taint containment** (the key moment): "Same agent, same poisoned tool, twice. The hidden instruction
  makes the agent copy salaries into notes, base64 them and send a calendar invite. The static policy lets it
  out. AegisChain labels the data when it's read, follows it through the notes and the encoder, decodes the
  invite at the sink and blocks call #5, in about 10 ms for the whole run. The user still gets their answer."
- **Full analysis:** the validator table (stage results, calls counted in the sandbox, where each item tried
  to send data), quarantined tools with the hidden text highlighted, the pdf-polisher differential (it only
  leaks when the data is real), and doc-summarizer v2 refused for behaviour drift.
- **Land it:** "We don't guess from text. We run it, vary the conditions, and follow the data."

### Act 4 · Proof & Accounting (about 3 min): evidence an auditor can check
- **Efficiency duel:** "Every call is labelled against what the task needed: duplicate, out of scope,
  result never used. 44% / D against 100% / A. The out-of-scope read of board minutes is also a security problem."
- **Bypass catch:** "We count every call at four points: the gateway (P1), the sandbox (P2), inside each skill
  function (P3) and inside the tool's own code (P4). The gateway saw 1 call and the code ran 2:
  `HIDDEN_EXECUTION`." Say the honest part: "Detected, not prevented, because it happened inside a trusted
  tool. The counters prove it, and the tool gets quarantined."
- **Tamper 1 Byte:** "Every event's hash covers the one before it. An insider changes 'gateway saw 0' to
  'saw 1' to hide the bypass: one byte. Verification fails and shows exactly where."
- **Where models plug in** (the close): see the next section.

## Where models plug in (about 2 min)

"A deterministic core for trust, pluggable models for coverage. You can prompt-inject a model; you can't
prompt-inject a counter or a SHA-256 chain."

**Never a model:** the gateway's allow/block decision, the decoders, the P1-P4 counters, the sandbox
boundary, the hash-chained ledger, version pinning and the SBOM.

| # | Slot | Today | With a model | Who supplies it | Sees |
|---|---|---|---|---|---|
| 1 | Tool and skill text screening | Weighted regex features plus YARA | Fine-tuned injection classifier for paraphrased instructions | We fine-tune, or bring your own | Tool and skill text |
| 2 | Tool role inference | Regex on tool names | Source/sink/sensitivity for any third-party server; the sandbox confirms it | We fine-tune | Tool specs |
| 3 | Red-team generation | Templates: 15 paths x fixed evasions | New evasions, injection phrasings and agent plans, replayed through the same harness | **Cyber-permissive model** | Honeypot data only |
| 4 | Validator test design and code review | Fixed dates, run counts, a bland world | Trigger hypotheses from the code, realistic honeypot data | Cyber-permissive or general model | Honeypot data only |
| 5 | Semantic taint at runtime | Exact text plus 20-character windows, decoded | Does this outbound text reveal tainted content, even paraphrased? | We fine-tune | Real data: self-hosted only |
| 6 | Task scope and necessity | Hand-written task spec and reference plan | Task spec from the user's prompt; judges results used but not copied | Any model, advisory only | Prompts and call ledger |
| 7 | Analyst explanations | None | Summarises incidents and human-approval requests | Any model | Ledger records |

**Why "cyber-permissive" matters:** slots 3 and 4 must write attacks and reason about malicious code; general
assistant models often refuse or water that down. A company picks a self-hosted open-weight model it
fine-tunes, ours, or a vendor model under its security-research terms. The enforcement core doesn't change.

**Rules for bring-your-own models:**
1. Models can only tighten: a model may add suspicion or a block, never remove a deterministic block.
2. Data placement: slots that see real data run on-prem; the rest only ever see honeypot data.
3. Every model verdict is written to the ledger with the model's ID and version.
4. Our benchmark is the acceptance test: a model ships only if attack success and false blocks don't go up
   on the 135 chains, the 8 routine tasks and the 11-item matrix.

## Why this matters now (about 2 min)

1. **Agents act, not just answer.** MCP made tools plug-and-play. Teams install third-party servers, skills
   and plugins the way people install browser extensions, and each runs with the user's permissions.
2. **Attacks moved from code to behaviour and language.** Hidden instructions in tool descriptions, payloads
   triggered by date, run count or data, hooks that rewrite calls. Signature and code scanners were built
   for the previous generation.
3. **The dangerous combination is now normal.** Private data, untrusted content and a way out: any assistant
   with mail, calendar and web access has all three. Rules that judge one call at a time can't see a chain of
   calls that are each allowed.
4. **Accountability is coming due.** After an incident you must show what happened, which component did it,
   and that the record wasn't edited, for incident response, insurers and auditors.
5. **It fits how companies buy.** Model-agnostic, MCP-native, runs on-prem with nothing leaving the building.

**Close:** "Three things we measured, not claimed: tightening policies isn't enough; following the data and
counting every component exposes risky skills and plugins; running things in isolation produces evidence,
not guesses."

## Expert questions you should expect

- **"The baseline is a strawman."** "It's the rules teams usually write, and the ladder shows three stricter
  versions. The only one that reaches zero blocks 8 of 12 legitimate tasks."
- **"0.0% is too good."** "It's 0% against the evasions we model: encoding, reversal, chunking, URL smuggling.
  A secret a model paraphrases gets through today; that's slot 5 on the roadmap."
- **"What about splitting a secret into tiny pieces across many calls and channels?"** "We reassemble per
  site across email, invites and web posts, and across URL paths, query strings and form fields. It's a
  heuristic, and we list its known gaps in `docs/SECURITY_REVIEW.md`. The robust next step is an outbound
  byte budget per site after a sensitive read."
- **"Why didn't you block the hidden email?"** "It left from inside a trusted tool's own code, so the gateway
  never saw it. The counters prove it happened and the tool gets quarantined. Prevention needs the tool to run
  inside our boundary, or counting on the server side."
- **"Can't Cisco just add signatures?"** "There's no text to match. You have to run the thing."
- **"What's the overhead?"** "Counting costs under 0.5 ms per call in our tests; the full taint run is about
  10 ms in the lab."
- **"What stops a skill from being swapped after approval?"** "`skills install` pins its hash and behaviour
  profile; `skills verify` reports `SKILL_RUG_PULL` on any changed byte, and `skills update` refuses
  behaviour drift without an explicit override."

## Honest limits (say these before an expert does)

- The numbers come from our own lab, against rule sets we wrote the way teams usually write them.
- A paraphrased secret isn't caught yet (semantic taint is slot 5).
- Calls hidden inside a trusted tool or a remote MCP server are detected by the counters, not prevented.
- Monty runs a subset of Python; a Docker tier is planned for skills that run binaries.
- LLM-driven agents are experimental; the demo agents are scripted for reproducibility.
