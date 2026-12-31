"""M4 step 2: reference labels from the labelling LLM (gpt-oss 120B, local on the lab host), as fixed in
docs/M4_LABELLING_DESIGN.md section 5. Runs ON THE LAB HOST; the model is in memory only while this batch runs
(tools/llm.py session) and is unloaded afterwards, also on error.

    python3 -m secgate.label SAMPLE OUT_DIR RUN [--limit N]
      SAMPLE   data/m4/<S-id>/sample.jsonl.gz (secgate.sample)
      OUT_DIR  data/m4/<S-id>
      RUN      A or B: prompt A (options in the order of the design) or prompt B (reworded, options reversed, seed 1)
    python3 -m secgate.label --merge OUT_DIR   ->  labels.jsonl.gz + labels.md (A = B -> label, else "uncertain")

Resumable: findings already in labels_<RUN>.jsonl are skipped. Every raw answer is kept (raw, reason per question).
The model sees the finding, its enrichment and the target's documented vulnerability, never Bev's or a baseline's answer.
"""
from __future__ import annotations

import collections
import gzip
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import llm  # noqa: E402

MODEL = "gpt-oss:120b"
Q = {  # key -> (question, options or None for yes/no); order = design section 3
    "real": ("Is this a real issue, not a false positive?", None),
    "reachable": ("Is it reachable or exploitable in this context (this asset, this exposure)?", None),
    "priority": ("Priority in context", ["critical", "high", "medium", "low"]),
    "action": ("Recommended action", ["fix_now", "fix_next_cycle", "accept_risk", "false_positive", "escalate_to_human"]),
    "human": ("Must a human decide?", None),
}
LAB = ("The asset is in an isolated security test lab built from public, deliberately vulnerable training applications "
       "and CVE environments. Judge the finding as a security engineer would for a real deployment of this asset with "
       "the stated role and exposure.")


def state(m):
    keep = {k: m.get(k) for k in ("layer", "asset", "tools", "title", "cve", "cwe", "package", "location",
                                  "severity_by_tool", "kev", "epss", "asset_context", "version_evidence")}
    keep["rule"] = m["merge_key"][-1] if m["layer"] != "image" else None
    keep["documented_vulnerability_of_this_target"] = m.get("documented_cve")
    return json.dumps(keep, sort_keys=True)


def prompt(m, run):
    lines = []
    for k, (q, opts) in Q.items():
        if opts is None:
            o = "yes / no" if run == "A" else "no / yes"
        else:
            o = " / ".join(opts if run == "A" else list(reversed(opts)))
        lines.append(f'- "{k}": {q} Answer one of: {o}.')
    if run == "A":
        head = f"You label scanner findings for a vulnerability-triage study. {LAB}\n\nFinding (JSON):\n{state(m)}\n\n"
        tail = "Answer each question. Reply with JSON only: {\"<key>\": {\"answer\": ..., \"reason\": \"one sentence\"}, ...}."
    else:
        head = (f"Security triage task. Read the scanner finding below and decide five things about it. {LAB}\n\n"
                f"Scanner finding:\n{state(m)}\n\n")
        tail = "Return only a JSON object mapping each key to {\"answer\": <one of the allowed values>, \"reason\": <short reason>}."
    return head + "Questions:\n" + "\n".join(lines) + "\n\n" + tail


def parse(text):
    t = re.sub(r"^```(json)?|```$", "", text.strip(), flags=re.M).strip()
    d = json.loads(t[t.find("{"): t.rfind("}") + 1])
    out = {}
    for k, (_, opts) in Q.items():
        a = str(d[k]["answer"]).strip().lower().replace(" ", "_")
        allowed = opts or ["yes", "no"]
        if a not in allowed:
            raise ValueError(f"{k}: {a!r} not in {allowed}")
        out[k] = {"answer": a, "reason": str(d[k].get("reason", ""))[:300]}
    return out


def label(sample, out, run, limit=0):
    rows = [json.loads(x) for x in gzip.open(sample, "rt")]
    if limit:
        rows = rows[:limit]
    path = f"{out}/labels_{run}.jsonl"
    done = {json.loads(x)["id"] for x in open(path)} if os.path.exists(path) else set()
    todo = [m for m in rows if m["id"] not in done]
    print(f"run {run}: {len(done)} done, {len(todo)} to label", flush=True)
    t0 = time.time()
    with llm.session(MODEL), open(path, "a") as f:
        for i, m in enumerate(todo, 1):
            rec = {"id": m["id"], "layer": m["layer"], "split": m["split"], "model": MODEL, "run": run}
            for attempt in (1, 2):
                r = llm._call("/api/generate", {"model": MODEL, "prompt": prompt(m, run), "stream": False, "think": "low",
                                                "keep_alive": llm.KEEP_ALIVE,
                                                "options": {"num_ctx": llm.CONTEXT, "temperature": 0,
                                                            "seed": 0 if run == "A" else 1}})
                try:
                    rec["labels"] = parse(r.get("response", ""))
                    break
                except Exception as e:  # noqa: BLE001
                    rec["error"] = f"attempt {attempt}: {e}"[:300]
            rec["raw"] = r.get("response", "")[:2000]
            rec["eval_tokens"] = r.get("eval_count")
            f.write(json.dumps(rec) + "\n")
            f.flush()
            if i % 25 == 0:
                el = time.time() - t0
                print(f"{i}/{len(todo)}  {el / i:.1f} s per finding, ~{el / i * (len(todo) - i) / 3600:.1f} h left", flush=True)


def merge(out):
    runs = {}
    for r in ("A", "B"):
        runs[r] = {x["id"]: x for x in map(json.loads, open(f"{out}/labels_{r}.jsonl"))}
    ids = sorted(set(runs["A"]) & set(runs["B"]))
    stats = collections.Counter()
    with gzip.open(f"{out}/labels.jsonl.gz", "wt") as f:
        for i in ids:
            a, b = runs["A"][i], runs["B"][i]
            rec = {"id": i, "layer": a["layer"], "split": a["split"], "labels": {}}
            for k in Q:
                la, lb = a.get("labels", {}).get(k), b.get("labels", {}).get(k)
                if la and lb and la["answer"] == lb["answer"]:
                    rec["labels"][k] = la["answer"]
                    stats[(k, "agree")] += 1
                else:
                    rec["labels"][k] = "uncertain"
                    stats[(k, "uncertain")] += 1
            f.write(json.dumps(rec) + "\n")
    n = len(ids)
    L = [f"# M4 labels ({MODEL}, runs A and B)\n", f"Findings labelled by both runs: {n:,}\n",
         "| Question | A = B (label kept) | uncertain | Share uncertain |", "|---|---|---|---|"]
    for k in Q:
        u = stats[(k, "uncertain")]
        L.append(f"| {k} | {stats[(k, 'agree')]:,} | {u:,} | {u / max(n, 1):.1%} |")
    L.append("\nShare uncertain = uncertain / labelled (example: 140 of 2,000 -> 7.0%).")
    open(f"{out}/labels.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    if sys.argv[1] == "--merge":
        merge(sys.argv[2].rstrip("/"))
    else:
        lim = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else 0
        label(sys.argv[1], sys.argv[2].rstrip("/"), sys.argv[3], lim)
