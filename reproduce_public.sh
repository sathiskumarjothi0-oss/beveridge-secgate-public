#!/bin/bash
# Public reproduction of the paper's sealed-test results from the released dataset (Beveridge-SecGate-Findings).
#
#   huggingface-cli download sathiskumarjothi0/Beveridge-SecGate-Findings --repo-type dataset --local-dir .
#   bash reproduce_public.sh                 # 1-2: dataset integrity + sealed scores rebuilt from the recorded predictions
#   bash reproduce_public.sh --with-model    # 3: also re-run the gate (Beveridge-SecGate-L1) on all 2,499 sealed findings
#
# 1 checks every dataset file against the dataset's SHA256SUMS.
# 2 re-scores the sealed test (secgate/m9_score.py, standard library only) from data/m4 labels, data/m9 predictions,
#   data/m9/panel and the gate's validation predictions (fixed calibration, never fitted on sealed findings), and
#   requires the rebuilt scores.json to be byte-identical to the one recorded at the opening (data/m9/scores/scores.json).
# 3 downloads the gate (or uses MODEL_DIR), predicts with the published package bev-decisions 0.2.5, and requires the same
#   answers and probabilities within 1e-4 of data/m9/preds_bev-m6-l1.jsonl (the paper reports 0 of 2,499 differing).
set -euo pipefail
cd "$(dirname "$0")"
W=$(mktemp -d)
PY=${PYTHON:-python3}

echo "== 1 dataset integrity"
[ -f SHA256SUMS ] || { echo "SHA256SUMS missing: download the dataset into this folder first"; exit 1; }
if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi
echo "   all files match"

echo "== 2 sealed test re-scored from the recorded predictions"
$PY -m secgate.m9_score sealed --out "$W/m9" > "$W/m9.log"
if cmp -s "$W/m9/scores.json" data/m9/scores/scores.json; then
  echo "   sealed scores: IDENTICAL to the recorded opening (data/m9/scores/scores.json)"
else
  echo "   sealed scores: DIFFERENT"; diff <($PY -m json.tool "$W/m9/scores.json") <($PY -m json.tool data/m9/scores/scores.json) | head -20; exit 1
fi

if [ "${1:-}" = "--with-model" ]; then
  echo "== 3 gate re-run on the sealed findings (bev-decisions 0.2.5)"
  # the gate reads each finding's title; Semgrep titles ship stripped (Semgrep Rules License) and must be restored first
  if gzip -cd data/m4/*/sealed_unseen.jsonl.gz data/m4/*/holdout.jsonl.gz 2>/dev/null | grep -q 'Semgrep rule message removed'; then
    echo "   Semgrep titles are still stripped: restore them first (tools/semgrep_text.py restore, see the dataset README)"; exit 1
  fi
  M=${MODEL_DIR:-$W/model}
  if [ ! -d "$M" ]; then
    # huggingface_hub >= 1.0 renamed the CLI "huggingface-cli" to "hf"; support both, and allow MODEL_DIR for an offline copy.
    if command -v hf >/dev/null 2>&1; then hf download sathiskumarjothi0/Beveridge-SecGate-L1 --local-dir "$M" > /dev/null
    elif command -v huggingface-cli >/dev/null 2>&1; then huggingface-cli download sathiskumarjothi0/Beveridge-SecGate-L1 --local-dir "$M" > /dev/null
    else echo "   need the Hugging Face CLI (pip install -U huggingface_hub) or set MODEL_DIR to a local copy of the model"; exit 1; fi
  fi
  uv run -q --no-project --python 3.12 --with bev-decisions==0.2.5 --with torch --with transformers==5.20.0 \
    --with safetensors --with numpy python -m secgate.m9 predict bev-m6-l1 "$M" --out "$W/pred" > "$W/pred.log" 2>&1
  $PY tools/compare_preds.py data/m9/preds_bev-m6-l1.jsonl "$W/pred/preds_bev-m6-l1.jsonl" --tol 1e-4
fi
echo "== all checks passed"
