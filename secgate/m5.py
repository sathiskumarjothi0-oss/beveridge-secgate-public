"""M5: zero-shot Bev and the baselines on VALIDATION only (PLAN.md section 8; M4_LABELLING_DESIGN.md sections 6-8).
Fixed 2026-11-27 before any Bev or baseline answer was seen. Runs ON THE LAB HOST; one model in memory at a time.

    python3 -m secgate.m5 predict NAME   [--sample S] [--labels L] [--out DIR] [--limit N]
    python3 -m secgate.m5 score          [--out DIR]          -> DIR/results.json + DIR/results.md
    python3 -m secgate.m5 predict bev-m6-ARM --folder FOLDER --out DIR   (M6: a trained Bev folder, same input and questions)
    python3 -m secgate.m5 crossfit --preds NAME=PREDS.jsonl ... --out DIR -> DIR/crossfit.json + .md (M6 design section 3)

NAME (each writes DIR/preds_<NAME>.jsonl, resumable):
  bev-pro-c, bev-large-c   released Bev models through the published package bev-decisions 0.2.5 (bev.load(folder).decide_batch), zero-shot
  judge-gemma4-31b, judge-qwen3.8-27b, judge-mistral-medium-3.5   LLM judges via tools/llm.py (Ollama, local, $0);
                           Mistral Medium 3.5 128B on the fixed 300-finding subset only (design section 5)
  rules                    scanner severity -> priority, EPSS band -> priority (no confidence; accuracy only)

Fixed choices:
- Findings: validation split of the M4 sample (1,024 findings); the train split and the sealed test are not opened.
- Input: the same finding JSON the labeller saw (secgate.label.state) WITHOUT "documented_vulnerability_of_this_target",
  because that field is part of the reference for "real"; Bev and every judge get the identical input.
- Questions (secgate.label.Q): real, reachable, human = yes/no; priority, action = choice. Bev gets them as typed
  questions (noul / choice with the option names as criteria), instruction = the question text.
- Judges: prompt A wording of secgate.label plus "confidence": 0-100 per answer; temperature 0, seed 0, thinking off.
  Probability of the chosen answer = confidence / 100; for yes/no p(yes) follows; for a choice the rest is spread evenly.
  An answer that cannot be parsed after two attempts counts as wrong with confidence 0.
- Rules: priority from the highest tool severity (critical -> critical; high or error -> high; medium, moderate or
  warning -> medium; anything else -> low) and from EPSS (>= 0.50 critical, >= 0.10 high, >= 0.01 medium, else low;
  no EPSS -> low).
- Reference: LLM label (A = B); "uncertain" is left out. For "real", a finding of the target's documented CVE has
  reference "yes" (documented ground truth) whatever the LLM said.
- Metrics: accuracy per question and per layer; ECE with 15 equal-width bins over all answered questions pooled;
  automation at 95% = largest share of answers, taken in order of falling confidence, whose accuracy is >= 95%.
  Example: 1,000 answers, the 420 most confident are 95.2% right and the first 421 are below 95% -> 42.0%.
- M6 rule (design section 8): zero-shot Bev is good enough if the better Bev model has automation at 95% >= 40% AND
  ECE <= 0.05 on validation; otherwise training path B (T1 / T2) runs before the sealed test.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import llm  # noqa: E402

from secgate.label import LAB, Q, state  # noqa: E402

S = "S-20261125-002510"
# Bev models: the released folders, unchanged, through the published package bev-decisions 0.2.5 (
# research/package_src; on the lab host in ~/bev-models/bev-pkg-0.2.5), i.e. the code path a user gets.
BEV = {"bev-pro-c": "~/bev-models/Bev-Pro-C", "bev-large-c": "~/bev-models/Bev-Large-C"}
JUDGE = {"judge-gemma4-31b": "gemma4:31b", "judge-qwen3.8-27b": "qwen3.8:27b", "judge-mistral-medium-3.5": "mistral-medium-3.5:128b"}
SUBSET_ONLY = {"judge-mistral-medium-3.5"}
SUBSET_N, SUBSET_SEED = 300, 2026


def jl(path):
    op = gzip.open if path.endswith(".gz") else open
    return [json.loads(x) for x in op(path, "rt") if x.strip()]


def model_state(m):
    d = json.loads(state(m))
    d.pop("documented_vulnerability_of_this_target", None)
    return json.dumps(d, sort_keys=True)


def validation(sample, labels):
    lab = {r["id"]: r for r in jl(labels)}
    rows = [m for m in jl(sample) if m["id"] in lab and lab[m["id"]]["split"] == "validation"]
    rows.sort(key=lambda m: m["id"])
    return rows, lab


def subset_ids(rows):
    ids = sorted(m["id"] for m in rows)
    return set(random.Random(SUBSET_SEED).sample(ids, min(SUBSET_N, len(ids))))


# ---------- predictors: each returns {q: {"answer": str, "conf": float}} ----------

def bev_questions():
    qs = {}
    for k, (q, opts) in Q.items():
        qs[k] = {"type": "noul", "instructions": q} if opts is None else {"type": "choice", "instructions": q, "criteria": {o: o.replace("_", " ") for o in opts}}
    return qs


def bev_answers(out):
    r = {}
    for k, a in out.items():
        if "noul" in a:
            p = float(a["noul"])
            r[k] = {"answer": "yes" if p >= 0.5 else "no", "conf": max(p, 1 - p)}
        else:
            r[k] = {"answer": a["choice"], "conf": float(a["confidence"])}
    return r


def judge_prompt(m):
    lines = []
    for k, (q, opts) in Q.items():
        o = "yes / no" if opts is None else " / ".join(opts)
        lines.append(f'- "{k}": {q} Answer one of: {o}.')
    return (f"You triage scanner findings. {LAB}\n\nFinding (JSON):\n{model_state(m)}\n\nQuestions:\n" + "\n".join(lines)
            + '\n\nAnswer each question. Reply with JSON only: {"<key>": {"answer": ..., "confidence": <0-100, how sure you are'
            ' this answer is right>}, ...}.')


def judge_parse(text):
    t = re.sub(r"^```(json)?|```$", "", text.strip(), flags=re.M).strip()
    d = json.loads(t[t.find("{"): t.rfind("}") + 1])
    out = {}
    for k, (_, opts) in Q.items():
        a = str(d[k]["answer"]).strip().lower().replace(" ", "_")
        if a not in (opts or ["yes", "no"]):
            raise ValueError(f"{k}: {a!r}")
        c = float(d[k].get("confidence", 50)) / 100
        out[k] = {"answer": a, "conf": min(max(c, 0.0), 1.0)}
    return out


SEV = {"critical": "critical", "high": "high", "error": "high", "medium": "medium", "moderate": "medium", "warning": "medium"}
RANK = ["low", "medium", "high", "critical"]


def rules_answers(m):
    sev = [SEV.get(str(s).lower(), "low") for s in (m.get("severity_by_tool") or {}).values()] or ["low"]
    e = (m.get("epss") or {}).get("score")
    ep = "low" if e is None else "critical" if e >= 0.5 else "high" if e >= 0.1 else "medium" if e >= 0.01 else "low"
    return {"priority_severity": max(sev, key=RANK.index), "priority_epss": ep}


def predict(name, rows, out_dir, limit=0, folder=""):
    if name in SUBSET_ONLY:
        keep = subset_ids(rows)
        rows = [m for m in rows if m["id"] in keep]
    if limit:
        rows = rows[:limit]
    path = f"{out_dir}/preds_{name}.jsonl"
    done = {r["id"] for r in jl(path)} if os.path.exists(path) else set()
    todo = [m for m in rows if m["id"] not in done]
    print(f"{name}: {len(done)} done, {len(todo)} to go", flush=True)
    t0 = time.time()
    with open(path, "a") as f:
        if name == "rules":
            for m in todo:
                f.write(json.dumps({"id": m["id"], "layer": m["layer"], "rules": rules_answers(m)}) + "\n")
            return
        if name in BEV or folder:
            import bev  # the released package (bev-src), same code path as for users

            model = bev.load(os.path.expanduser(folder or BEV[name]))
            qs = bev_questions()
            for k in range(0, len(todo), 32):
                chunk = todo[k:k + 32]
                outs = model.decide_batch([(model_state(m), qs) for m in chunk])
                for m, o in zip(chunk, outs, strict=True):
                    f.write(json.dumps({"id": m["id"], "layer": m["layer"], "answers": bev_answers(o), "raw": o}) + "\n")
                f.flush()
                print(f"{k + len(chunk)}/{len(todo)} {(time.time() - t0) / (k + len(chunk)):.2f} s per finding", flush=True)
            return
        mdl = JUDGE[name]
        with llm.session(mdl):
            for i, m in enumerate(todo, 1):
                rec = {"id": m["id"], "layer": m["layer"], "model": mdl}
                for attempt in (1, 2):
                    r = llm._call("/api/generate", {"model": mdl, "prompt": judge_prompt(m), "stream": False, "think": False,
                                                    "keep_alive": llm.KEEP_ALIVE,
                                                    "options": {"num_ctx": llm.CONTEXT, "temperature": 0, "seed": 0}})
                    try:
                        rec["answers"] = judge_parse(r.get("response", ""))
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


# ---------- scoring ----------

def reference(m, lab):
    ref = dict(lab[m["id"]]["labels"])
    doc = m.get("documented_cve")
    if doc and doc in (m.get("cve") or []):
        ref["real"] = "yes"
    return ref


def ece(pairs, bins=15):
    if not pairs:
        return None
    tot = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        sel = [(c, y) for c, y in pairs if (lo < c <= hi) or (b == 0 and c == 0)]
        if sel:
            tot += len(sel) / len(pairs) * abs(sum(c for c, _ in sel) / len(sel) - sum(y for _, y in sel) / len(sel))
    return round(tot, 4)


def automation(pairs, target=0.95):
    s = sorted(pairs, key=lambda p: -p[0])
    best, right = 0, 0
    for i, (_, y) in enumerate(s, 1):
        right += y
        if right / i >= target:
            best = i
    return round(100 * best / max(len(s), 1), 1)


def score_model(name, preds, rows, lab, ids=None):
    by = {r["id"]: r for r in preds}
    res = {"questions": {}, "layers": {}}
    pairs = []
    per_layer = {}
    n_find = 0
    for m in rows:
        if ids is not None and m["id"] not in ids:
            continue
        r = by.get(m["id"])
        if r is None:
            continue
        n_find += 1
        ref = reference(m, lab)
        for k in Q:
            if ref.get(k) in (None, "uncertain"):
                continue
            a = (r.get("answers") or {}).get(k) or {"answer": None, "conf": 0.0}
            y = int(a["answer"] == ref[k])
            pairs.append((a["conf"], y))
            q = res["questions"].setdefault(k, [0, 0])
            q[0] += y
            q[1] += 1
            lq = per_layer.setdefault(m["layer"], [0, 0])
            lq[0] += y
            lq[1] += 1
    res["findings"] = n_find
    res["questions"] = {k: {"acc": round(100 * a / n, 2), "n": n} for k, (a, n) in res["questions"].items()}
    res["layers"] = {k: {"acc": round(100 * a / n, 2), "n": n} for k, (a, n) in sorted(per_layer.items())}
    res["accuracy"] = round(100 * sum(y for _, y in pairs) / max(len(pairs), 1), 2)
    res["ece"] = ece(pairs)
    res["automation_at_95"] = automation(pairs)
    res["parse_errors"] = sum(1 for r in preds if "error" in r and (ids is None or r["id"] in ids))
    return res


def score_rules(preds, rows, lab, ids=None):
    by = {r["id"]: r for r in preds}
    out = {}
    for key in ("priority_severity", "priority_epss"):
        a = n = 0
        for m in rows:
            if (ids is not None and m["id"] not in ids) or m["id"] not in by:
                continue
            ref = reference(m, lab).get("priority")
            if ref in (None, "uncertain"):
                continue
            a += int(by[m["id"]]["rules"][key] == ref)
            n += 1
        out[key] = {"acc": round(100 * a / max(n, 1), 2), "n": n}
    return out


def score(rows, lab, out_dir):
    sub = subset_ids(rows)
    res = {"findings_validation": len(rows), "subset": len(sub), "full": {}, "subset_300": {}}
    for name in list(BEV) + list(JUDGE) + ["rules"]:
        p = f"{out_dir}/preds_{name}.jsonl"
        if not os.path.exists(p):
            continue
        preds = jl(p)
        if name == "rules":
            res["full"][name] = score_rules(preds, rows, lab)
            res["subset_300"][name] = score_rules(preds, rows, lab, sub)
            continue
        if name not in SUBSET_ONLY:
            res["full"][name] = score_model(name, preds, rows, lab)
        res["subset_300"][name] = score_model(name, preds, rows, lab, sub)
    bevs = [res["full"][b] for b in BEV if b in res["full"]]
    if bevs:
        best = max(bevs, key=lambda r: r["automation_at_95"])
        res["m6"] = {"best_bev_automation_at_95": best["automation_at_95"], "best_bev_ece": best["ece"],
                     "zero_shot_good_enough": bool(best["automation_at_95"] >= 40 and best["ece"] is not None and best["ece"] <= 0.05)}
    open(f"{out_dir}/results.json", "w").write(json.dumps(res, indent=1))
    L = ["# M5 results (validation only; generated by secgate/m5.py score, not typed)\n",
         f"Validation findings: {len(rows):,}; subset for Mistral Medium 3.5: {len(sub)}.\n",
         "| Model | Findings | Accuracy % | ECE | Automation at 95% | " + " | ".join(Q) + " | parse errors |",
         "|---|---|---|---|---|" + "---|" * len(Q) + "---|"]
    for part in ("full", "subset_300"):
        for name, r in res[part].items():
            if name == "rules":
                continue
            qa = " | ".join(str(r["questions"].get(k, {}).get("acc", "-")) for k in Q)
            L.append(f"| {name}{' (subset)' if part == 'subset_300' else ''} | {r['findings']} | {r['accuracy']} | {r['ece']} | {r['automation_at_95']} | {qa} | {r['parse_errors']} |")
    if "rules" in res["full"]:
        rr = res["full"]["rules"]
        L.append(f"\nRule baselines, priority accuracy: scanner severity {rr['priority_severity']['acc']}% "
                 f"(n {rr['priority_severity']['n']}), EPSS band {rr['priority_epss']['acc']}% (n {rr['priority_epss']['n']}).")
    if "m6" in res:
        L.append(f"\nM6 rule: best Bev automation at 95% {res['m6']['best_bev_automation_at_95']}% (needs >= 40) and ECE "
                 f"{res['m6']['best_bev_ece']} (needs <= 0.05) -> zero-shot good enough: {res['m6']['zero_shot_good_enough']}.")
    open(f"{out_dir}/results.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


def rescale(raw, s):
    """Bev answer with its probabilities raised to the power s and renormalised (= temperature T / s)."""
    out = {}
    for k, a in raw.items():
        pr = a["probabilities"]
        w = {o: max(v, 1e-12) ** s for o, v in pr.items()}
        z = sum(w.values())
        w = {o: v / z for o, v in w.items()}
        if "noul" in a:
            out[k] = {"answer": "yes" if w["true"] >= 0.5 else "no", "conf": max(w["true"], w["false"])}
        else:
            b = max(w, key=w.get)
            out[k] = {"answer": b, "conf": w[b]}
    return out


GRID = [0.05, 0.1, 0.15, 0.2, 0.25, 0.33, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0]


def crossfit(names, paths, rows, lab, out_dir):
    """M6 design section 3: power s per question type (noul / choice) fitted by NLL on one half of the validation
    findings (sha256(id) even / odd) and applied to the other half; both halves pooled for ECE and automation.
    Example: s = 0.5 on noul halves the log-odds (p 0.9 -> 0.75)."""
    import hashlib
    import math

    half = {m["id"]: int(hashlib.sha256(m["id"].encode()).hexdigest(), 16) % 2 for m in rows}
    refs = {m["id"]: reference(m, lab) for m in rows}
    res = {}
    for name, path in zip(names, paths, strict=True):
        preds = {r["id"]: r for r in jl(path)}

        def nll(ids, typ, s):
            tot = n = 0
            for i in ids:
                for k, a in preds[i]["raw"].items():
                    if ("noul" in a) != (typ == "noul") or refs[i].get(k) in (None, "uncertain"):
                        continue
                    y = refs[i][k]
                    key = ("true" if y == "yes" else "false") if "noul" in a else y
                    w = {o: max(v, 1e-12) ** s for o, v in a["probabilities"].items()}
                    tot -= math.log(w.get(key, 1e-12) / sum(w.values()))
                    n += 1
            return tot / max(n, 1)

        fitted, scored = {}, []
        for h in (0, 1):
            fit_ids = [i for i in preds if half.get(i) == h]
            s = {typ: min(GRID, key=lambda g, typ=typ: nll(fit_ids, typ, g)) for typ in ("noul", "choice")}
            fitted[f"fit_on_half_{h}"] = s
            for i in preds:
                if half.get(i) == 1 - h:
                    raw = preds[i]["raw"]
                    ans = {**rescale({k: v for k, v in raw.items() if "noul" in v}, s["noul"]),
                           **rescale({k: v for k, v in raw.items() if "noul" not in v}, s["choice"])}
                    scored.append({"id": i, "layer": preds[i]["layer"], "answers": ans})
        r = score_model(name, scored, rows, lab)
        r["powers"] = fitted
        res[name] = r
    open(f"{out_dir}/crossfit.json", "w").write(json.dumps(res, indent=1))
    L = ["# Cross-fit calibration (validation only; generated by secgate/m5.py crossfit, not typed)\n",
         "Temperatures (as powers s per question type) fitted on one half of the findings, scored on the other half.\n",
         "| Model | Findings | Accuracy % | ECE | Automation at 95% | powers (half 0 / half 1) |", "|---|---|---|---|---|---|"]
    for name, r in res.items():
        L.append(f"| {name} | {r['findings']} | {r['accuracy']} | {r['ece']} | {r['automation_at_95']} | "
                 f"{r['powers']['fit_on_half_0']} / {r['powers']['fit_on_half_1']} |")
    open(f"{out_dir}/crossfit.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["predict", "score", "crossfit"])
    ap.add_argument("name", nargs="?")
    ap.add_argument("--sample", default=f"data/m4/{S}/sample.jsonl.gz")
    ap.add_argument("--labels", default=f"data/m4/{S}/labels.jsonl.gz")
    ap.add_argument("--out", default=f"data/m5/{S}")
    ap.add_argument("--limit", type=int, default=0, help="first N findings (code test only; never for the results)")
    ap.add_argument("--folder", default="", help="M6: a trained Bev folder to predict with under NAME (bev-m6-...)")
    ap.add_argument("--preds", nargs="*", default=[], help="crossfit: NAME=PREDS.jsonl pairs")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows, lab = validation(a.sample, a.labels)
    if a.cmd == "predict":
        if a.name not in list(BEV) + list(JUDGE) + ["rules"] and not (a.folder and a.name.startswith("bev-m6-")):
            sys.exit(f"unknown NAME {a.name}")
        predict(a.name, rows, a.out, a.limit, a.folder)
    elif a.cmd == "crossfit":
        pairs = [x.split("=", 1) for x in a.preds]
        crossfit([n for n, _ in pairs], [p for _, p in pairs], rows, lab, a.out)
    else:
        score(rows, lab, a.out)


if __name__ == "__main__":
    main()
