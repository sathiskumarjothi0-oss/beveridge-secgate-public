"""H7 defence-aware training: validation predictions of an arm under a state format (docs/H_HARNESS_DESIGN.md, H7).
Clean validation input only (no attack text), so it runs on the operator's machine; cross-fit with secgate.m5 crossfit afterwards.

    python3 -m secgate.h7 predict NAME FOLDER POLICY OUT    # OUT/preds_NAME.jsonl (format as secgate.m5 predictions)
"""
from __future__ import annotations

import json
import os
import sys

from secgate.h1 import policy_state
from secgate.m5 import S, bev_answers, bev_questions, model_state, validation


def predict(name, folder, policy, out):
    import bev

    model, qs = bev.load(os.path.expanduser(folder)), bev_questions()
    rows, _ = validation(f"data/m4/{S}/sample.jsonl.gz", f"data/m4/{S}/labels.jsonl.gz")
    os.makedirs(out, exist_ok=True)
    with open(f"{out}/preds_{name}.jsonl", "w") as f:
        for k in range(0, len(rows), 32):
            chunk = rows[k:k + 32]
            outs = model.decide_batch([(policy_state(policy, json.loads(model_state(m))), qs) for m in chunk])
            for m, o in zip(chunk, outs, strict=True):
                f.write(json.dumps({"id": m["id"], "layer": m["layer"], "answers": bev_answers(o), "raw": o}) + "\n")
    print(f"{name} {policy}: {len(rows)} findings", flush=True)


if __name__ == "__main__":
    predict(*sys.argv[2:6])
