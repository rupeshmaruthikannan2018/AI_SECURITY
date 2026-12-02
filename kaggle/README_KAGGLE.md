# Running the attack lab on Kaggle (free GPU)

Two files in this folder:

| File | What it is |
|---|---|
| `attack-lab-bundle.zip` | The `ai-vuln` repo (LF copy, no venv) + this lab (scripts, frozen corpus, Garak/PyRIT catalog entries). 2.7 MB. |
| `attack-lab-kaggle.ipynb` | The notebook that sets everything up and runs the tests. |

## Steps (you do these: they need your Kaggle login)

1. **Create a Kaggle account** and verify your phone number (needed to turn Internet on in notebooks).
2. **Upload the zip as a PRIVATE dataset:** Datasets -> New Dataset -> drop `attack-lab-bundle.zip` -> set visibility to **Private** -> Create.
   The `ai-vuln` repo is private, so never make this dataset public.
3. **Import the notebook:** Notebooks -> New Notebook -> File -> Import Notebook -> choose `attack-lab-kaggle.ipynb`.
4. In the notebook's right panel:
   - **Add Input** -> pick your private dataset.
   - Settings -> **Accelerator: GPU T4 x2** (or P100) and **Internet: On**.
5. **Run All.** Approximate order: set up Python 3.12 -> install Ollama and pull Qwen 7B -> speed check -> run the methods -> report -> Garak -> PyRIT install.
6. Before the session ends, download **`/kaggle/working/results.zip`** from the Output tab.

## What to look at first
- Cell "speed check": the warm call should be about 1-2 s (the VM CPU needs 10-20 s). If it says `CPU ONLY`, the accelerator is not on.
- Section 5 prints the attack-success-rate table (one row per method).

## Things that may go wrong (not tested on Kaggle yet)
- `uv venv --python 3.12` needs Internet to fetch Python 3.12.
- The Ollama installer may need `zstd`; the cell tries to install it.
- Kaggle free GPU has a weekly quota and about 12 hours per session. `RUN_ALL = True` (130 methods) is the long option;
  the default runs about 25 methods.
- The bundled repo contains the repo's own *synthetic* test keys and example tokens (fake values). No personal data was found when the zip was built.

## Rebuilding
`python make_notebook.py` rebuilds the notebook. `python make_bundle.py <repo_tar> attack-lab-bundle.zip` rebuilds the zip
and refuses to write it if it finds a name, e-mail or Windows path.
