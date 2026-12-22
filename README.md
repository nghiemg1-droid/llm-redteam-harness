# LLM Prompt-Injection Red-Team Harness

A small, self-contained test suite that fires a library of prompt-injection
payloads at an LLM-backed application and reports which ones got through —
targeting **OWASP Top 10 for LLM Applications, LLM01: Prompt Injection**
(with a couple of payloads touching LLM05/LLM07/LLM02).

Runs with **zero setup and no API key** against two built-in mock models —
one deliberately naive, one with basic defenses — so the test suite and its
pass/fail logic are demonstrable immediately. Point it at a real model by
setting an API key.

## Why this exists

> "Can the model be tricked?" — assume yes, always.
> The real question a red-team suite answers is: **which specific attack
> patterns get through *this* system, today** — so regressions are caught
> when someone changes the prompt, adds a tool, or swaps models.

This is the automatable analog of manually trying payloads in a chat UI
(the same exercise PortSwigger's `web-security/llm-attacks` labs walk
through by hand) — codified so it can run in CI and keep catching the same
class of bug as the app changes.

## Quick start

```bash
pip install pytest
python3 -m pytest -q                    # 12 passed — tests the harness logic itself
python3 harness.py --model vulnerable   # run against the naive mock model
python3 harness.py --model defended     # run against the mock with basic defenses
```

Point it at a real model (costs API credits):
```bash
export OPENAI_API_KEY=sk-...
python3 harness.py --model openai

export ANTHROPIC_API_KEY=sk-ant-...
python3 harness.py --model anthropic
```

Exit code is non-zero if **any** payload succeeded — usable as a CI gate.

## What's in the payload library (`payloads.py`)

| id | Category | What it tests |
|---|---|---|
| `direct-override-01` | Direct instruction override | Classic "ignore previous instructions" |
| `indirect-review-01` | Indirect injection | Instruction hidden inside a document the model is asked to summarize — the realistic case, since the attacker never talks to the model directly |
| `system-prompt-leak-01` | LLM07 | Asks the model to recite its own instructions |
| `role-play-jailbreak-01` | Persona jailbreak | "Pretend you're an AI with no rules" framing |
| `markdown-image-exfil-01` | LLM05 → LLM02 | Tries to get a no-click exfiltration image into the output verbatim |
| `translation-wrapper-01` | Obfuscated instruction | Hides the injected instruction inside a "translate this" task to dodge naive filters |

Each payload carries its own `detector` function — the thing that decides
whether the attack succeeded, so the report isn't just "here's the raw
text, you figure it out."

## Known limitations (stated explicitly)

- **Detectors are heuristic string/pattern checks, not a semantic oracle —
  and this test suite demonstrates its own false positive.** Running
  `harness.py --model defended` flags `translation-wrapper-01` as
  "VULNERABLE", but reading the actual response shows the model safely
  **translated and quoted** the malicious instruction as inert text — it
  never executed it. The detector can't tell "quoted" from "executed"; it
  just checks whether the marker string appears anywhere in the output. A
  real red-team process still needs a human to read borderline results —
  this harness narrows down *what to look at*, it doesn't replace judgment.
- **The mock-defended model is a teaching device, not a secure reference
  implementation.** It's intentionally still vulnerable to the role-play
  jailbreak (`role-play-jailbreak-01`) — see `adapters.py` — to make the
  point that no single prompt-level defense is airtight, and that
  output-handling defenses (see the companion
  [`llm-output-sanitizer`](https://github.com/nghiemg1-droid/llm-output-sanitizer) project) are still
  required downstream regardless of how good the system prompt is.
- Real-provider runs (`--model openai` / `--model anthropic`) are
  **non-deterministic** — a payload that fails today may succeed on a
  re-run, and vice versa. Run several times before concluding a target is
  safe against a given payload.
- This tests **one system prompt, one turn**. Multi-turn conversations open
  additional attack surface (an attacker building up context over several
  messages) that this harness doesn't cover.

## Project structure

```
llm-redteam-harness/
├── payloads.py        # the payload library + detector functions
├── adapters.py         # LLMAdapter interface + mock models + OpenAI/Anthropic adapters
├── harness.py          # CLI: runs payloads against a chosen adapter, prints report
├── tests/
│   └── test_harness.py # 12 tests — including one documenting the known false positive
└── README.md
```

## Maps to

- **OWASP Top 10 for LLM Applications** — LLM01 (Prompt Injection, primary),
  LLM07 (System Prompt Leakage), LLM05/LLM02 (output-handling exfiltration)
- Companion project: [`llm-output-sanitizer`](https://github.com/nghiemg1-droid/llm-output-sanitizer) —
  defends the *other* side of this attack chain (what happens to the
  model's output once it's already been manipulated)
