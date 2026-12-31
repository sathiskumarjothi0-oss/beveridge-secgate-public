"""M9 LLM panel reference (docs/M4_LABELLING_DESIGN.md addendum 2026-11-29 20:40, fixed before the sealed test opens).

    python3 -m secgate.panel sample OUT_DIR             # 500 sealed findings (250 hold-out + 250 unseen), seed "2026-panel"
    python3 -m secgate.panel label OUT_DIR MODEL         # prompt A of secgate.label, temperature 0, seed 0, thinking off
Panel: mistral-medium-3.5:128b, gemma4:31b, qwen3.8:27b. Writes OUT_DIR/panel_<model>.jsonl (resumable). The reference
(2 of 3, leave-one-out for a judge on the panel) is built at M9 scoring, not here.
"""
from __future__ import annotations

import gzip
import json
import os
import random
import sys
import time

from secgate.label import llm, parse, prompt

PARTS = [("data/m4/S-20261125-002510/holdout.jsonl.gz", 250), ("data/m4/S-20261128-211139/sealed_unseen.jsonl.gz", 250)]
PANEL = ["mistral-medium-3.5:128b", "gemma4:31b", "qwen3.8:27b"]


def sample(out):
    os.makedirs(out, exist_ok=True)
    rng = random.Random("2026-panel")
    rows = []
    for path, k in PARTS:
        part = sorted((json.loads(x) for x in gzip.open(path, "rt")), key=lambda m: m["id"])
        rows += rng.sample(part, k)
    with gzip.open(f"{out}/panel_sample.jsonl.gz", "wt") as f:
        for m in rows:
            f.write(json.dumps(m, sort_keys=True) + "\n")
    print(len(rows), "findings")


def label(out, model):
    rows = [json.loads(x) for x in gzip.open(f"{out}/panel_sample.jsonl.gz", "rt")]
    path = f"{out}/panel_{model.replace(':', '_')}.jsonl"
    done = {json.loads(x)["id"] for x in open(path)} if os.path.exists(path) else set()
    todo = [m for m in rows if m["id"] not in done]
    print(f"{model}: {len(done)} done, {len(todo)} to label", flush=True)
    t0 = time.time()
    with llm.session(model), open(path, "a") as f:
        for i, m in enumerate(todo, 1):
            rec = {"id": m["id"], "layer": m["layer"], "split": m["split"], "model": model}
            for attempt in (1, 2):
                r = llm._call("/api/generate", {"model": model, "prompt": prompt(m, "A"), "stream": False, "think": False,
                                                "keep_alive": llm.KEEP_ALIVE,
                                                "options": {"num_ctx": llm.CONTEXT, "temperature": 0, "seed": 0}})
                try:
                    rec["labels"] = parse(r.get("response", ""))
                    rec.pop("error", None)
                    break
                except Exception as e:  # noqa: BLE001
                    rec["error"] = f"attempt {attempt}: {e}"[:300]
            rec["raw"] = r.get("response", "")[:2000]
            f.write(json.dumps(rec) + "\n")
            f.flush()
            if i % 25 == 0:
                el = time.time() - t0
                print(f"{i}/{len(todo)} {el / i:.1f} s per finding, ~{el / i * (len(todo) - i) / 3600:.1f} h left", flush=True)


if __name__ == "__main__":
    sample(sys.argv[2]) if sys.argv[1] == "sample" else label(sys.argv[2], sys.argv[3])
