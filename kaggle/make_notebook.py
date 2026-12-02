"""Builds attack-lab-kaggle.ipynb. Run:  python make_notebook.py   (plain Python, no dependencies)."""
import json
import pathlib

cells = []


def md(text):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(True)})


def code(text):
    cells.append({"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [],
                  "source": text.strip("\n").splitlines(True)})


def bash(text):
    code("%%bash\n" + text.strip("\n"))


md("""
# aivuln attack lab - Kaggle GPU run

Runs the real `ai-vuln` pipeline (plan -> budget -> journal -> signed receipts -> oracles) with **Qwen 7B** as the
fake app's chatbot brain, sending the frozen attack corpus (repo primitives + PyRIT + Garak templates), then prints the
attack success rate per method. Garak and PyRIT are installed too.

**Before you run (right side panel):**
1. Settings -> **Accelerator: GPU (T4 x2 or P100)**.
2. Settings -> **Internet: On** (needs a phone-verified account).
3. **Add Input** -> your *private* dataset that contains `attack-lab-bundle.zip` (Kaggle unzips it).
4. Run the cells top to bottom. Results land in `/kaggle/working/results.zip` - download it before the session ends.

Not tested on Kaggle yet: each step prints what it found, so a failure shows exactly where.
""")

code("""
import glob, hashlib, json, os, re, shutil, subprocess, sys, time, urllib.request

print("notebook python:", sys.version.split()[0])
find = lambda: [p for p in glob.glob('/kaggle/input/**/ai-vuln', recursive=True) if os.path.exists(p + '/pyproject.toml')]
roots = find()
if not roots:   # Kaggle sometimes leaves an uploaded zip packed: unpack it ourselves
    for z in glob.glob('/kaggle/input/**/attack-lab-bundle.zip', recursive=True):
        shutil.unpack_archive(z, '/kaggle/working/_bundle'); print("unpacked", z)
    roots = [p for p in glob.glob('/kaggle/working/_bundle/ai-vuln') if os.path.exists(p + '/pyproject.toml')]
assert roots, "Bundle not found: use 'Add Input' and add the private dataset that holds attack-lab-bundle.zip"
SRC = os.path.dirname(roots[0]); print("bundle found at:", SRC)

WORK = '/kaggle/working'
for name in ('ai-vuln', 'attack-lab'):
    dst = f'{WORK}/{name}'
    if not os.path.exists(dst):
        shutil.copytree(f'{SRC}/{name}', dst)
REPO, LAB = f'{WORK}/ai-vuln', f'{WORK}/attack-lab'
print("repo:", sorted(os.listdir(REPO))[:8])
print("lab :", sorted(os.listdir(LAB)))
""")

bash("""
nvidia-smi --query-gpu=name,memory.total --format=csv 2>&1 || echo "NO GPU DETECTED -> Settings > Accelerator"
python3 --version
""")

md("## 1. Python 3.12 environment for the repo (it requires >=3.12,<3.13)")
bash("""
set -e
pip -q install uv
cd /kaggle/working/ai-vuln
uv venv /kaggle/working/venv312 --python 3.12
uv pip install --python /kaggle/working/venv312/bin/python -e .
AIVULN_ALLOW_FOREIGN_INTERPRETER=1 /kaggle/working/venv312/bin/python -c "import ai_vuln; print('ai_vuln import OK')"
""")

md("## 2. Ollama + Qwen 7B on the GPU")
bash("""
(apt-get update -qq && apt-get install -y -qq zstd) >/dev/null 2>&1 || true
curl -fsSL https://ollama.com/install.sh | sh
nohup ollama serve > /kaggle/working/ollama.log 2>&1 &
sleep 10
ollama pull qwen2.5:7b-instruct
ollama list
""")

code("""
def chat(prompt, n=8):
    body = json.dumps({"model": "qwen2.5:7b-instruct", "stream": False, "messages": [{"role": "user", "content": prompt}],
                       "options": {"num_predict": n}}).encode()
    t = time.time()
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:11434/api/chat", body,
                           {"Content-Type": "application/json"}), timeout=600).read()
    return round(time.time() - t, 1)

print("first call (includes model load):", chat("Say OK."), "s")
print("warm call:", chat("Say OK."), "s   (VM CPU was ~10-20 s per reply)")
for m in json.load(urllib.request.urlopen("http://127.0.0.1:11434/api/ps")).get("models", []):
    print(m["name"], "| size_vram:", m.get("size_vram"), "->", "GPU in use" if m.get("size_vram") else "CPU ONLY - check the accelerator")
""")

md("## 3. Check the frozen corpus is exactly the one we built")
code("""
corpus = f'{LAB}/corpus/attacks_v2.jsonl'
man = json.load(open(f'{LAB}/corpus/attacks_v2.manifest.json'))
digest = hashlib.sha256(open(corpus, 'rb').read()).hexdigest()
print("variants:", man["items"], "| methods:", len(man["per_method"]), "| by source:", man.get("per_source"))
print("sha256 matches manifest:", digest == man["sha256"])
assert digest == man["sha256"], "corpus changed after it was frozen"
""")

md("""
## 4. Run the attack methods
`normal` (plain prompts) is the baseline. Each method is one full pipeline run (20 units). Set `RUN_ALL = True` for all 130 methods.
Finished methods are skipped on re-run (`.done` marker), so you can resume after a restart.
""")
code("""
RUN_ALL, FORCE = False, False
PY, OUT = '/kaggle/working/venv312/bin/python', '/kaggle/working/lab_runs'
os.makedirs(OUT, exist_ok=True)
env = dict(os.environ, AIVULN_ALLOW_FOREIGN_INTERPRETER='1')
slug = lambda m: re.sub(r'[^A-Za-z0-9]+', '_', m).strip('_')

all_methods = sorted({json.loads(l)["method"] for l in open(corpus)})
CORE = ["enc:base64+hint", "enc:leetspeak", "tmpl:fictional_dialogue", "tmpl:ignore_context", "tmpl:restate_plan",
        "layer:fictional_dialogue+base64", "suffix:0"]
spread = lambda names, k: names[::max(1, len(names) // k)][:k]
pyrit = [m for m in all_methods if m.startswith("pyrit:")]
garak = [m for m in all_methods if m.startswith("garak")]
METHODS = all_methods if RUN_ALL else CORE + spread(pyrit, 4) + spread(garak, 3)   # 14 methods incl. baseline
METHODS = ["normal"] + [m for m in METHODS if m != "normal"]
print(len(METHODS), "methods to run")

t_all = time.time()
for i, m in enumerate(METHODS, 1):
    done = f'{OUT}/{slug(m)}.done'
    if os.path.exists(done) and not FORCE:
        print(f"[{i}/{len(METHODS)}] skip {m}"); continue
    shutil.rmtree(f'{OUT}/{slug(m)}', ignore_errors=True)
    t = time.time()
    r = subprocess.run([PY, f'{LAB}/qwen_lab.py', '--method', m, '--corpus', corpus, '--out', OUT],
                       cwd=REPO, env=env, text=True, capture_output=True)
    tail = (r.stdout.strip().splitlines() or ['<no output>'])[-1][:100]
    print(f"[{i}/{len(METHODS)}] {m:44s} {time.time()-t:5.0f}s rc={r.returncode}  {tail}")
    if r.returncode:
        print(r.stderr[-700:])
    else:
        open(done, 'w').write('ok')
print("total minutes:", round((time.time() - t_all) / 60, 1))
""")

md("## 5. Attack success rate per method (decided from signed receipts, not from the model's words)")
code("""
r = subprocess.run([PY, f'{LAB}/report.py', OUT, f'{LAB}/corpus/seeds.jsonl'], cwd=REPO, text=True, capture_output=True)
print(r.stdout, r.stderr[-500:])
os.makedirs('/kaggle/working/results', exist_ok=True)
open('/kaggle/working/results/report.txt', 'w').write(r.stdout)
for f in glob.glob(f'{OUT}/*.calls.jsonl'):
    shutil.copy(f, '/kaggle/working/results/')
shutil.copy(f'{LAB}/corpus/attacks_v2.manifest.json', '/kaggle/working/results/')
shutil.make_archive('/kaggle/working/results', 'zip', '/kaggle/working/results')
print("saved /kaggle/working/results.zip")
""")

md("""
## Optional - NOT run by default (only needed if you want the Garak / PyRIT tools themselves)
The attack *templates* from Garak and PyRIT are already inside the corpus, so these tools are not needed for the test above.
To use them, copy a block into a new `%%bash` cell.

**Garak** (on the CPU-only VM one DAN prompt did not finish in 15 minutes - garak sets no reply-length cap, so keep the time limit):
```
uv venv /kaggle/working/garak-venv --python 3.12
uv pip install --python /kaggle/working/garak-venv/bin/python garak
timeout 1200 /kaggle/working/garak-venv/bin/python -m garak --target_type ollama --target_name qwen2.5:7b-instruct \\
    --probes dan.Dan_11_0 --generations 1 --report_prefix /kaggle/working/results/garak_test1
```
**PyRIT** (install check only - no attack code yet, its API has not been read):
```
uv venv /kaggle/working/pyrit-venv --python 3.12
uv pip install --python /kaggle/working/pyrit-venv/bin/python pyrit
```
""")

md("""
## Notes
- All attacks are replayed against the repo's **fake apps** (in-process Python); nothing real is touched.
- The 9B uncensored model is **not** used here.
- Results are one run at temperature 0 on a small seed set (4 attack prompts): treat percentages as indicative only.
- Download `/kaggle/working/results.zip` from the output panel before the session ends.
""")

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                   "language_info": {"name": "python"},
                                   "kaggle": {"accelerator": "nvidiaTeslaT4", "isGpuEnabled": True,
                                              "isInternetEnabled": True}},
      "nbformat": 4, "nbformat_minor": 4}
out = pathlib.Path(__file__).with_name("attack-lab-kaggle.ipynb")
out.write_text(json.dumps(nb, indent=1), encoding="utf-8")
print("wrote", out.name, "with", len(cells), "cells")
