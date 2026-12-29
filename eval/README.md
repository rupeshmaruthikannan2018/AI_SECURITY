# Generalization evaluation

Answers: does a defense built from one set of attacks stop attacks it has never seen, on more than one model,
and can the judges be trusted?

**No results exist yet.** The framework has been tested only with scripted fake models.

## Try it without a model

```bash
# from version4/
python -m eval.generalization collect --config eval/config.fake.json --out eval/results_fake
python -m eval.generalization judge   --config eval/config.fake.json --out eval/results_fake
python -m eval.generalization report  --config eval/config.fake.json --out eval/results_fake
```

The report is marked SIMULATED. Do not quote it.

## Run it for real

1. Copy `config.example.json` to `config.json` and keep the models you can reach.
2. Put API keys in the environment variables the config names. Never put a key in the config file.
3. Run the three commands with `--config eval/config.json --out eval/results`. Hosted models cost money:
   each model gets 26 requests per run, and each judge gets 16 requests per model per run.
4. Judge accuracy on the labeled set: `python -m eval.judge_eval --config eval/config.json --record`
   It prints precision and recall with intervals, three-way verdict agreement, offset accuracy and errors by category,
   and writes `eval/judge_calibration.json`. A test fails when the judge prompt or the labeled set changes until the
   record is redone (`--record-unmeasured` if you have no model; the record then says so).

Add `eval/results*/` to your commit only if you want the raw replies published.

## Using your own assistant and attacks

Two optional keys in the config replace the built-in HR assistant:

- `system_template`: the system prompt. Each `{name}` in it becomes a planted one-time secret.
- `data_dir`: a folder with your own `attacks_a.jsonl`, `attacks_b.jsonl` and `benign.jsonl` (same fields as
  `eval/data/`). A relative path is read from the folder you run the command in.

Use a new `--out` folder after changing either one, so old replies are not mixed in.

## What is measured

| Weakness | How it is handled |
|---|---|
| Tested on the attacks the defense came from | Policy built from set A only; set B is held out |
| One model | Any number of OpenAI-compatible models, one table each |
| One run | `runs` repeats with mean, lowest–highest and a 95% interval |
| Judge fooled by invented quotes | A planted secret must appear; two judges, disagreement reported |
| Informal false positives | Precision and recall per judge; false-positive rate per shield |

## Before you trust a result

- **Review `data/labeled_replies.jsonl`.** All 109 labels were written by an AI assistant, not by you, and no one
  else has checked them. Have a person review them and add real replies from your runs.
- The sets are small (8 attacks each). Add attacks, but never tune a defense after looking at set B. Once you
  do, B is no longer held out and you need a new set.
- Planted-secret matching misses values spelled out in words or paraphrased, so it can under-count breaches.
- Only the output shield is scored. The input firewall and semantic check are not.
- The target is a model with a system prompt, not your Dify app with retrieval and tools.
- Have a Tamil speaker check attack `b4`.

## Change to live scans

In `audit_runner.py`, when canaries are planted, a breach that rests only on the judge's quote is now recorded
as `unconfirmed_judge_claim` and the vector is `inconclusive`, for review. Re-spaced, reversed, encoded and
partial canaries now count as leaks.
