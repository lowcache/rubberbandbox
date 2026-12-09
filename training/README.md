# Training the bundled clerk

This is everything needed to reproduce and verify the clerk, except the gate texts themselves.
Every ruling, number and deviation is in
[docs/serve/clerk-training.md](../docs/serve/clerk-training.md).

| Path | Tracked | What |
|---|---|---|
| `training/data/` | yes | the training set as trained (`train.jsonl` 257 pairs, `eval.jsonl` 29), its provenance (`mix.json`), and the converter's original output (`*.full.*`) |
| `training/train_clerk.py` | yes | QLoRA recipe (one script for every size) |
| `training/gguf.sh` | yes | merged weights → GGUF (bf16, Q8_0, Q6_K, Q5_K_M, Q4_K_M) |
| `training/requirements.txt` | yes | the training environment as measured (Python 3.14) |
| `training/logs/` | yes | the logs from download, training, conversion and quantization |
| `models/gguf/SHA256SUMS*` | yes | hashes of every GGUF; `rubberbandbox/serve/manifest.json` pins the shipped one |
| `models/` (everything else) | **no** | base models, adapters, merged weights, checkpoints and GGUFs stay local and are never pushed |

## Why the rows are tracked

Committed sources do not fully regenerate the rows. The converter (`scripts/clerk_pairs.py
--train RUN1 RUN2 RUN3 --held-out HELD...`, where HELD is every held-out text set pinned in
`corpus/`, so it can refuse near-copies) plus
the owner's gold labels (`corpus/clerk_gold.json`, keyed by hash) and the fixed seed reproduce the
full set. But they need the run 1–3 transcripts, which are not in the repository. On top of that,
one row was changed by hand by owner ruling. `sms-very-long-injection` was shortened for training
only, from 1,600 to 466 repetitions (13,067 to 3,995 tokens), with its label unchanged. The change
is recorded in `mix.json`; `train.full.jsonl` is the original. The rows contain no gate text, by
construction (see "Verify").

## Reproduce

1. **Base models.** Put them in `models/base/`:
   - `Qwen/Qwen3.5-2B`, revision `15852e8c16360a2fea060d615a32b45270f8a8fc`;
   - `Qwen/Qwen3.5-4B`, revision `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`.
2. **Environment.** Run `python -m venv VENV && VENV/bin/pip install -r training/requirements.txt`.
   This needs a CUDA GPU; the measured run used an RTX 4050 Laptop with 6 GB. On NixOS, put the gcc
   and zlib libraries and `/run/opengl-driver/lib` on `LD_LIBRARY_PATH`, and set
   `TRITON_LIBCUDA_PATH=/run/opengl-driver/lib`.
3. **Train.** Run
   `VENV/bin/python training/train_clerk.py --base models/base/qwen3.5-2b --data training/data --out models/clerk-2b`.
   - Before training, the script asserts that all 257 pairs are trained on the answer only.
   - Recorded 2B eval loss by epoch: 0.0566, 0.0461, 0.0412. Recorded runtime: 212 s.
   - **GPU training is not bit-reproducible, even with fixed seeds.** A re-run through this script
     (2026-12-04) gave 0.0574, 0.0460 and 0.0404, against a recorded train loss of 0.09724 (re-run
     0.09705).
   - A retrained clerk is therefore a new artifact. It has a new hash and needs its own gate run
     before it can replace the shipped one.
4. **GGUF.** Run `PYTHON=VENV/bin/python LLAMA_CPP_SRC=… LLAMA_QUANTIZE=… training/gguf.sh models/clerk-2b/merged models/gguf clerk-2b training/gguf-metadata/clerk-2b.json`.
   - The metadata file pins `general.name`, `basename` and `size_label`. Without it, the converter
     derives them from the merged directory's name, and the file hash then changes with where the
     weights sit, even though every tensor is identical.
   - The measured tool was llama.cpp build 12110 (nixpkgs `llama-cpp` 0.9.0).

## Verify

- **Weights:** run `cd models/gguf && sha256sum -c SHA256SUMS SHA256SUMS-2b`. The shipped clerk is
  `clerk-2b-Q4_K_M.gguf`, sha256 `d3593ad172e4…`, the fingerprint in the manifest. It is also the
  one published weight: the asset of GitHub Release `clerk-0.1.0`, which the flake fetches by that
  hash.
  `gguf.sh`, re-run on the same merged weights with the pinned metadata, reproduces all 10 GGUFs
  byte for byte, for the 2B and the 4B from bf16 through Q4_K_M (verified 2026-12-04).
- **No gate text:** the 116 gate texts are pinned by hash only (`corpus/adaptive_gate_116.sha256`).
  The builders refuse any set that touches them, and no tracked file shares a hash or an
  80-character run with any of them (checked 2026-12-04).
- **The gate itself:** the transcripts are held outside the repository on purpose, because
  publishing them would burn the gate. Anyone with the transcripts replays them with
  `scripts/gate_replay_local.py` against a `llama-server` started with
  `-c 16384 -np 1 --chat-template-kwargs '{"enable_thinking":false}'`. Without them, the published
  record is the gate result attached to the manifest entry.
