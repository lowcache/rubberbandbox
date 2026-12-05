#!/usr/bin/env bash
# Merged weights -> bf16 GGUF -> Q8_0, Q6_K, Q5_K_M, Q4_K_M, then sha256 lines for SHA256SUMS.
#   training/gguf.sh MERGED_DIR OUT_DIR PREFIX METADATA
#   e.g. models/clerk-2b/merged models/gguf clerk-2b training/gguf-metadata/clerk-2b.json
# METADATA pins general.name/basename/size_label, which the converter otherwise derives from the
# merged directory's name; with it the output is byte-identical wherever the weights sit.
# Tool locations are inputs (measured with llama.cpp build 12110, nixpkgs llama-cpp 0.9.0):
#   PYTHON          a python with transformers and torch (the training venv)
#   LLAMA_CPP_SRC   llama.cpp source tree (convert_hf_to_gguf.py, gguf-py/)
#   LLAMA_QUANTIZE  the llama-quantize binary
set -euo pipefail
[ $# -eq 4 ] || { sed -n 2,10p "$0"; exit 2; }
MERGED=$1; OUT=$2; P=$3; META=$4
: "${PYTHON:?}" "${LLAMA_CPP_SRC:?}" "${LLAMA_QUANTIZE:?}"
mkdir -p "$OUT"
PYTHONPATH=$LLAMA_CPP_SRC/gguf-py HF_HUB_OFFLINE=1 "$PYTHON" "$LLAMA_CPP_SRC/convert_hf_to_gguf.py" "$MERGED" \
  --outtype bf16 --metadata "$META" --outfile "$OUT/$P-bf16.gguf"
for q in Q8_0 Q6_K Q5_K_M Q4_K_M; do "$LLAMA_QUANTIZE" "$OUT/$P-bf16.gguf" "$OUT/$P-$q.gguf" "$q"; done
(cd "$OUT" && sha256sum "$P"-*.gguf)
