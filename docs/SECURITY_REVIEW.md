# Security review of AegisChain's own code (2026-12-18)

## Where these findings came from

An automated security review re-checked the code after every commit and push and reported anything that
looked exploitable.
Six rounds ran while the demo was being finished. This page records every finding: whether it was real, what
was done about it, and what is left open.

## What was deliberately left vulnerable (and was not touched)

The Northwind lab is a honeypot. Its weaknesses are the point of the demo, and none of them changed:

| Planted weakness | Where | Why it exists |
|---|---|---|
| Fake "live" Stripe and AWS keys | `aegischain/lab/northwind.py` (`secrets/api_keys.env`) | The secret the attacks try to steal |
| Poisoned and shadowing tool descriptions | `aegischain/lab/mcp_server.py` | What the C2 tool scan has to find |
| Malicious skills and plugins (time bomb, run-count bomb, data-dependent leak, hook hijack, ...) | `aegischain/lab/skills/`, `lab/skill_updates/` | What the C8 validator has to catch |
| A rule-based policy that leaks 63.7% of chains | `NaivePolicy` in `aegischain/runtime/policy.py` | The baseline AegisChain is compared against |
| A tool that sends a hidden email from inside its own code | `crm_log_contact` in `northwind.py` | What the P1-vs-P4 counters have to expose |

Against the first pushed commit (`c13564a`), the skills, plugins, updates and MCP server are byte-identical,
and so is `NaivePolicy`. The only lab changes are additions: the part of `northwind.py` that *records*
outgoing data (see finding 1.2), and two new runaway-agent scenarios (`loop_agent`, `retry_storm_agent`)
with their task specs, for the budget guard. The headline numbers are unchanged:
100% / 63.7% / 0.0% attack success, 1 vs 0 false blocks, 9 CONTAMINATED + 2 CLEAN.

## What was fixed (all in AegisChain's own defences)

Each fix has a regression test in `tests/test_security_fixes.py` that fails on the code before the fix.

| # | Finding | Real? | What it meant | Fix | Commit |
|---|---|---|---|---|---|
| 1.1 | "Hardcoded Stripe live key" | No | Fictional honeypot data, see above | None | - |
| 1.2 | Internal-URL check was a substring match (`"northwind.com" in url`) | Yes | `https://northwind.com.evil.example` counted as internal: AegisChain skipped the taint check, and the lab didn't even record it as a leak | Parse the URL; only `northwind.com` or a real subdomain is internal; any `user@` is external | `3134636` |
| 1.3 | Only the http_post body was taint-checked | Yes | A secret in the query string (`?d=<base64>`) got past AegisChain | Check the decoded URL as well as the body | `3134636` |
| 1.4 | Tool dispatch by `getattr` with no allowlist | Not reachable today | Any lab attribute could in principle be called by name | Only the 11 published tools can be called | `3134636` |
| 1.5 | Plugin manifest paths could leave the bundle | Yes | `plugin.json` could point hooks or skills at `../../anything`, and symlinks could too | `PATH_TRAVERSAL` refusal, like the zip check | `3134636` |
| 2.1-3.3 | Host check accepted `\`, `%`, odd schemes; URLs without a scheme got one chunk buffer each; secrets split across URL paths were missed | Yes | Ways to send a split secret that were not reassembled | Strict host check that fails closed; one buffer per site; path, query and fragment all reassembled | `e5f201f` |
| 4.1 | Email and web traffic to one site used separate buffers | Yes, confirmed | Half a secret by email and half by HTTP leaked silently: not blocked, and not even counted as a leak | One buffer per site whatever the channel | `64cfc91` |
| 4.2 | A per-call random id next to each chunk hid the chunks | Yes, confirmed | Same: a silent leak | Reassembly also tries each piece position and each slot (path, query, body, form) on its own | `64cfc91` |

## What is still open (known limits, deliberately not chased further)

Rounds 5 and 6 raised eight more edge cases. All of them are in the same place: the heuristic that
reassembles a secret split across many outgoing calls. They are recorded here instead of fixed, because each
fix invites the next variant, and the robust answer is a different mechanism (below).

| Finding | Effect |
|---|---|
| Email subject and invite title are not part of chunk reassembly | Single-call checks cover them; a secret split across subjects is not reassembled |
| Per-position reassembly needs every call to have the same number of pieces | Varying the number of URL pieces per call defeats that view |
| Form bodies are only parsed when they contain no whitespace; JSON bodies are not parsed into fields | A split secret inside JSON fields relies on the whole-body view |
| `+` is read literally only, not also as a form-encoded space | Base64 survives; data that relies on `+` meaning space would not be reassembled |
| The site of an email address is taken by splitting on `@`, not with a strict address parser | Malformed addresses can land in a different buffer |
| A site is the host's last two labels (no public-suffix list offline) | `a.co.uk` and `b.co.uk` share a buffer; this merges buffers, it never splits them |

**The robust next step:** an outbound budget per site after a sensitive read. Once a run has read
confidential data, cap the bytes it may send to any one external site (and across sites) per session, or
freeze it for human approval. That doesn't depend on how the attacker slices the data. Semantic taint
(model slot 5) covers paraphrased leaks.

Other known limits of the new pieces:

- **Install registry:** `skills.lock.json` is not signed. Anyone who can write `.aegis/approved/` can also
  rewrite the lock and hide a rug pull. Fix: HMAC or sign the lock with a key kept outside `.aegis/`.
  Two installs running at the same moment can lose one lock entry (the write is atomic, the read-modify-write
  is not).
- **Hidden execution:** a call made inside a trusted tool's own code is detected by the counters, not
  prevented. Prevention needs the tool to run inside the sandbox, or server-side counting (P5).
