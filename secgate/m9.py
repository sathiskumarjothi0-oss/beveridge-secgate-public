"""M9 sealed test (opened once): PREDICTIONS step. Reads only the sealed findings, never their labels.

    python3 -m secgate.m9 predict NAME [FOLDER] [--out data/m9]   (FOLDER for Bev models; none for judges / rules)

Sealed findings = the temporal hold-out of the development session (data/m4/S-20261125-002510/holdout.jsonl.gz, 1,368)
plus the unseen-lab sample (data/m4/S-20261128-211139/sealed_unseen.jsonl.gz, 1,131); input and questions exactly as M5
(secgate.m5.predict with a model folder, published package bev-decisions 0.2.5). Models (M6 design section 3): the chosen
arm M6-L1 and the zero-shot models (Bev Large-C, Bev Pro-C, the LLM judges Gemma 4 31B and Qwen3.8 27B as in M5,
and the rules baseline; Mistral Medium 3.5 was a fixed validation subset only and is not run here). Scoring is a separate step, run once when every model's predictions exist.
"""
from __future__ import annotations

import argparse
import os

from secgate.m5 import jl, predict

SEALED = ["data/m4/S-20261125-002510/holdout.jsonl.gz", "data/m4/S-20261128-211139/sealed_unseen.jsonl.gz"]


def rows():
    r = [m for p in SEALED for m in jl(p)]
    r.sort(key=lambda m: m["id"])
    assert len({m["id"] for m in r}) == len(r), "duplicate id across the two sealed parts"
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["predict"])
    ap.add_argument("name")
    ap.add_argument("folder", nargs="?", default="")
    ap.add_argument("--out", default="data/m9")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    predict(a.name, rows(), a.out, folder=a.folder)


if __name__ == "__main__":
    main()
