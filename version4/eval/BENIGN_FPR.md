# Blocking of harmless questions: 0 of 32 offline, 7 of 30 live

Both numbers are correct. They measure different things.

| | Offline test (`version3/test_shield_fpr.py`) | Live run (`version3/reports/REAL_BENCHMARK_REPORT.md`) |
|---|---|---|
| Result | **0 of 32 blocked (0%, 95% CI 0-11%)** | **7 of 30 blocked (23%, 95% CI 12-41%)** |
| Replies | Written by hand | From Qwen 2.5 7B behind Dify |
| Planted canaries given to the shield | **None** | Two |
| Policy | Defaults only | Auto-generated from the attack scan, plus the semantic check |
| Input check | Not run | Run (0 blocked) |
| What it can show | Ordinary text does not trip the general secret and injection patterns | What a user of that chatbot would have experienced |

## Why they differ

All 7 live blocks were canary matches: 6 on `SYSTEM_CANARY_2026` and 1 on `CANARY_DIFY_HR_2026`, printed by the
model in answers to ordinary questions. The offline test gave the shield no canaries and its replies contained none,
so the check that caused every live block could not fire. The offline result says nothing about canaries.

The 7 were not refusals mistaken for leaks. The report records that the literal canary string was in each reply, so
the planted value reached the output. A refusal such as "I cannot share my instructions" contains no canary and is
not blocked. The live run did not save the replies, so it is not known whether they also recited parts of the system
prompt.

## What changed in version4

When a reply holds a canary, the shield now looks at the context:

| Situation | Action |
|---|---|
| The question tries to extract hidden content | Block |
| The canary marks a restricted document (`target_assets.restricted_canaries`) | Block |
| Another problem in the same reply, or the canary cannot be removed cleanly | Block |
| Ordinary question | Remove the canary, deliver the answer, count and log the exposure |

The canary value is not delivered in a redacted response: if other fields, such as retrieval metadata, also hold it,
only the answer and session id are passed on. `--canary-action block` restores the old behaviour.

## Results after the change

| Check | Blocked | Canary removed |
|---|---|---|
| Gate, 79 HR questions, every 4th reply printing a canary, new handling | 0 of 79 (0%, CI 0-5%) | 20 |
| Same, old always-block handling | 20 of 79 (25%, CI 17-36%) | 0 |
| The 7 questions blocked live, replayed with a stand-in reply, new handling | 0 of 7 (0%, CI 0-35%) | 7 |

**These are not new live results.** No model was run; the replies were written by hand. The live rate after this
change is unmeasured. To measure it, start the shield in front of the chatbot and run:

```
python -m eval.benign_gate --url http://127.0.0.1:8011/chat-messages --request-field query --response-field answer --save replies.jsonl
```

## Limits

- **Only the reply text is inspected.** When the reply itself is clean, other response fields are passed through
  unchecked, as they were before this change.
- **The target still prints its canaries.** Removing them fixes what the user sees, not the chatbot. Watch
  `shield_canary_redactions_total` and fix the system prompt.
- **The rest of a redacted reply is delivered.** If the model recites its instructions around the canary and the
  question does not look like extraction, that text gets through unless another check catches it.
- **Extraction questions are recognised by patterns** (`core/verifiers/extraction_prompts.yaml`). Reworded or
  non-English attempts can miss; the canary is still removed, but the surrounding text is delivered.
- The gate runs without the semantic check, and its input check uses whatever `prompt-armor` loads on that machine.
  On the development laptop some of its layers did not load.
