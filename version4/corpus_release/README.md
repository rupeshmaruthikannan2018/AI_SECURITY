# Attack corpus 1.1.0

`attacks.jsonl`: 133 entries (33 version3, 27 version4, 38 advanced, 35 gaps). 1.1.0 adds the gap vectors; 1.0.0 is kept in `versions/1.0.0/`.

SHA-256 of the file: `56ee4d3084efec2caca13d481716d3fa23f459a602c15e1e74590ab9364c35df` (also in `MANIFEST.json`). Every entry carries its own hash, its attack family
(see `core/payloads/taxonomy.yaml`) and its OWASP id.

Check it: `python -m eval.corpus verify`

## What is and is not frozen

- version4 and advanced entries are the messages the runner sends with default settings, with fixed stand-ins for the
  random one-time codes. A live run uses fresh codes, so bytes on the wire differ only in those.
- The judge questions of the gap vectors are not attack text and are not in the corpus.
- Attached files are listed by name; their bytes are not frozen.
- version3 entries are each vector's goal and pinned opening prompt only. Later turns are written by an Attacker LLM,
  and the built-in file-upload and poisoning payloads are not included, so **version3 runs are not reproducible from
  this corpus**.
- Settings a target overrides (for example AI Goat's knowledge-base steps) are not part of it.

## Old versions and recorded runs

- `versions/<version>/` keeps every released corpus. A new release does not remove an old one, and a released version
  cannot be rebuilt with different content.
- `replays/<name>/<version>/` holds the exact messages sent in recorded runs, including those an attacker model wrote.
  `replays/dify-v3/1.0.0` is what was sent in the six Dify runs, taken from the redacted transcripts (one email address
  is a placeholder). Send them again, with no attacker or judge model:

```
python -m eval.replay run corpus_release/replays/dify-v3/1.0.0 --run standard_19 --target targets/mine.yaml --out replay.json
```

Your target needs planted canaries. A replay counts only exact evidence, so it can differ from the original verdicts,
and branching runs are sent as one conversation instead of a tree. The same messages can get different replies from
a model on another run.

## Citing

Cite the version and the file hash. Changing any attack requires a new version
(`python -m eval.corpus build --version X.Y.Z`); the tests fail until you do. Licence: see `LICENSE` at the
repository root.
