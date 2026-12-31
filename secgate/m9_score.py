"""M9 sealed test: SCORING step (opened once). Rules: docs/M4_LABELLING_DESIGN.md (sealed parts, panel addendum
2026-11-29 20:40) and the M9 scoring addendum 2026-12-01 (calibration, subsets, intervals), all fixed before opening.

    python3 -m secgate.m9_score sealed   --out data/m9/scores      # THE opening: run once, recorded (docs/M9_OPENED.txt)
    python3 -m secgate.m9_score dryrun   --out data/m9/dryrun      # validation only: must reproduce M5 / M6 numbers

What it reports (tables generated, never typed):
1. Primary reference = gpt-oss 120B labels (A = B kept; "uncertain" left out; documented CVE -> real = yes), per subset:
   all sealed (2,499), temporal hold-out (1,368), unseen lab all (1,131), unseen lab PRIMARY (groups new to the unseen
   lab, group_in_development = false). Per model: accuracy, ECE (15 bins), automation at 95%, bootstrap 95% CIs over
   findings (1,000 resamples, seed 2026), paired McNemar vs M6-L1 on identical answer slots.
2. Bev calibration: "validation-fitted" = powers s per question type (noul / choice) fitted by NLL on all 1,024
   validation findings (the same rule as the M6 cross-fit, but one fit) and applied unchanged to the sealed answers;
   "as shipped" = the folder's own probabilities. Judges: verbalised confidence as in M5. Rules: priority accuracy only.
3. Panel reference (500 findings): >= 2 of 3 agree (Mistral, Gemma, Qwen); leave-one-out for Gemma and Qwen, and every
   comparison with that judge uses the same leave-one-out labels; sensitivity: Mistral + Gemma must agree (no Qwen).
   Agreement of gpt-oss with the panel: share equal and Cohen's kappa per question.
4. M6 thresholds for M6-L1 (automation at 95% >= 40, ECE <= 0.05): met or not, stated.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os
import random

from secgate.label import Q
from secgate.m5 import GRID, S, automation, ece, jl, reference, rescale

U = "S-20261128-211139"
SEALED_ROWS = [f"data/m4/{S}/holdout.jsonl.gz", f"data/m4/{U}/sealed_unseen.jsonl.gz"]
SEALED_LABELS = [f"data/m4/{S}/holdout_labels/labels.jsonl.gz", f"data/m4/{U}/labels.jsonl.gz"]
BEV = ["bev-m6-l1", "bev-large-c", "bev-pro-c"]
JUDGES = ["judge-gemma4-31b", "judge-qwen3.8-27b"]
VAL_PREDS = {"bev-m6-l1": "data/m6/l1/preds_bev-m6-l1.jsonl",
             "bev-large-c": f"data/m5/{S}/preds_bev-large-c.jsonl", "bev-pro-c": f"data/m5/{S}/preds_bev-pro-c.jsonl"}
PANEL = {"mistral": "panel_mistral-medium-3.5_128b.jsonl", "gemma": "panel_gemma4_31b.jsonl", "qwen": "panel_qwen3.8_27b.jsonl"}
LOO = {"judge-gemma4-31b": "gemma", "judge-qwen3.8-27b": "qwen"}


# ---------- calibration ----------

def fit_powers(preds, rows, lab):
    """One NLL fit of the power s per question type on all given findings (M6 cross-fit rule, single fit)."""
    refs = {m["id"]: reference(m, lab) for m in rows}
    by = {r["id"]: r for r in preds if r["id"] in refs}

    def nll(typ, s):
        tot = n = 0
        for i, r in by.items():
            for k, a in r["raw"].items():
                if ("noul" in a) != (typ == "noul") or refs[i].get(k) in (None, "uncertain"):
                    continue
                y = refs[i][k]
                key = ("true" if y == "yes" else "false") if "noul" in a else y
                w = {o: max(v, 1e-12) ** s for o, v in a["probabilities"].items()}
                tot -= math.log(w.get(key, 1e-12) / sum(w.values()))
                n += 1
        return tot / max(n, 1)
    return {typ: min(GRID, key=lambda g, typ=typ: nll(typ, g)) for typ in ("noul", "choice")}


def apply_powers(preds, s):
    out = []
    for r in preds:
        raw = r["raw"]
        ans = {**rescale({k: v for k, v in raw.items() if "noul" in v}, s["noul"]),
               **rescale({k: v for k, v in raw.items() if "noul" not in v}, s["choice"])}
        out.append({"id": r["id"], "layer": r["layer"], "answers": ans})
    return out


# ---------- scoring ----------

def slots(preds, rows, refs, ids):
    """(id, question) -> (conf, right) over answers with a kept reference label."""
    by = {r["id"]: r for r in preds}
    out = {}
    for m in rows:
        i = m["id"]
        if i not in ids or i not in by:
            continue
        for k in Q:
            ref = refs[i].get(k)
            if ref in (None, "uncertain"):
                continue
            a = (by[i].get("answers") or {}).get(k) or {"answer": None, "conf": 0.0}
            out[(i, k)] = (float(a["conf"]), int(a["answer"] == ref))
    return out


def summarise(sl, seed=2026, iters=1000):
    pairs = list(sl.values())
    acc = round(100 * sum(y for _, y in pairs) / max(len(pairs), 1), 2)
    res = {"answers": len(pairs), "findings": len({i for i, _ in sl}), "accuracy": acc, "ece": ece(pairs),
           "automation_at_95": automation(pairs)}
    byf = collections.defaultdict(list)
    for (i, _), p in sl.items():
        byf[i].append(p)
    fids = sorted(byf)
    rng = random.Random(seed)
    accs, autos = [], []
    for _ in range(iters if fids else 0):
        ps = [p for _ in fids for p in byf[fids[rng.randrange(len(fids))]]]
        accs.append(100 * sum(y for _, y in ps) / max(len(ps), 1))
        autos.append(automation(ps))
    if accs:
        accs.sort(), autos.sort()
        res["accuracy_ci95"] = [round(accs[int(0.025 * iters)], 2), round(accs[int(0.975 * iters) - 1], 2)]
        res["automation_ci95"] = [round(autos[int(0.025 * iters)], 1), round(autos[int(0.975 * iters) - 1], 1)]
    q = collections.defaultdict(lambda: [0, 0])
    for (_, k), (_, y) in sl.items():
        q[k][0] += y
        q[k][1] += 1
    res["questions"] = {k: round(100 * a / n, 2) for k, (a, n) in q.items()}
    return res


def mcnemar(a, b):
    """Exact two-sided McNemar on identical slots: b_only = right only in b, a_only = right only in a."""
    keys = a.keys() & b.keys()
    a_only = sum(1 for k in keys if a[k][1] and not b[k][1])
    b_only = sum(1 for k in keys if b[k][1] and not a[k][1])
    n = a_only + b_only
    if n == 0:
        return {"ref_only_right": 0, "model_only_right": 0, "p": 1.0}
    k = min(a_only, b_only)
    p = min(1.0, 2 * sum(math.comb(n, j) for j in range(k + 1)) / 2 ** n)
    return {"ref_only_right": a_only, "model_only_right": b_only, "p": round(p, 6)}


def rules_acc(preds, rows, refs, ids):
    by = {r["id"]: r for r in preds}
    out = {}
    for key in ("priority_severity", "priority_epss"):
        a = n = 0
        for m in rows:
            if m["id"] in ids and m["id"] in by and refs[m["id"]].get("priority") not in (None, "uncertain"):
                a += int(by[m["id"]]["rules"][key] == refs[m["id"]]["priority"])
                n += 1
        out[key] = {"acc": round(100 * a / max(n, 1), 2), "n": n}
    return out


def kappa(x, y):
    n = len(x)
    if not n:
        return None
    po = sum(a == b for a, b in zip(x, y, strict=True)) / n
    cx, cy = collections.Counter(x), collections.Counter(y)
    pe = sum(cx[c] * cy[c] for c in cx) / n / n
    return round((po - pe) / (1 - pe), 4) if pe < 1 else None


# ---------- panel ----------

def panel_refs(panel, rows, members, need):
    """id -> {q: answer} where >= need of the given members agree; else 'uncertain'. Documented CVE -> real = yes."""
    out = {}
    for m in rows:
        i = m["id"]
        if not all(i in panel[p] for p in members):
            continue
        ref = {}
        for k in Q:
            votes = [panel[p][i].get(k) for p in members]
            c = collections.Counter(v for v in votes if v not in (None, "", "uncertain"))  # abstain = no vote
            top = c.most_common(1)
            ref[k] = top[0][0] if top and top[0][1] >= need else "uncertain"
        doc = m.get("documented_cve")
        if doc and doc in (m.get("cve") or []):
            ref["real"] = "yes"
        out[i] = ref
    return out


# ---------- driver ----------

def run(rows, lab, preds, val_rows, val_lab, out, panel=None, title=""):
    os.makedirs(out, exist_ok=True)
    refs = {m["id"]: reference(m, lab) for m in rows}
    subsets = {"all": {m["id"] for m in rows}}
    if any(m.get("split") == "sealed_unseen" for m in rows):
        subsets["temporal hold-out"] = {m["id"] for m in rows if m.get("split") != "sealed_unseen"}
        subsets["unseen lab, all"] = {m["id"] for m in rows if m.get("split") == "sealed_unseen"}
        subsets["unseen lab, PRIMARY (new groups)"] = {m["id"] for m in rows if m.get("split") == "sealed_unseen"
                                                      and m.get("group_in_development") is False}
    arms = {}
    powers = {}
    for b in BEV:
        if b in preds:
            powers[b] = fit_powers(jl(VAL_PREDS[b]), val_rows, val_lab)
            arms[f"{b} (validation-fitted)"] = apply_powers(preds[b], powers[b])
            arms[f"{b} (as shipped)"] = preds[b]
    for j in JUDGES:
        if j in preds:
            arms[j] = preds[j]
    res = {"title": title, "powers_fitted_on_validation": powers, "subsets": {}, "panel": {}}
    for sname, ids in subsets.items():
        sl = {name: slots(p, rows, refs, ids) for name, p in arms.items()}
        ref_arm = "bev-m6-l1 (validation-fitted)"
        block = {}
        for name, s in sl.items():
            r = summarise(s)
            if ref_arm in sl and name != ref_arm:
                r["mcnemar_vs_m6_l1"] = mcnemar(sl[ref_arm], s)
            block[name] = r
        if "rules" in preds:
            block["rules"] = rules_acc(preds["rules"], rows, refs, ids)
        res["subsets"][sname] = {"findings": len(ids), "models": block}
    m6 = res["subsets"]["all"]["models"].get("bev-m6-l1 (validation-fitted)")
    if m6:
        res["m6_thresholds"] = {"automation_at_95": m6["automation_at_95"], "ece": m6["ece"],
                                "met": bool(m6["automation_at_95"] >= 40 and m6["ece"] is not None and m6["ece"] <= 0.05)}
    if panel:
        pids = {i for p in panel.values() for i in p}
        prow = [m for m in rows if m["id"] in pids]
        for variant, members, need in [("panel 2 of 3", ["mistral", "gemma", "qwen"], 2),
                                       ("panel without Qwen (Mistral + Gemma agree)", ["mistral", "gemma"], 2)]:
            base = panel_refs(panel, prow, members, need)
            block = {}
            for name, p in arms.items():
                j = next((LOO[x] for x in LOO if name.startswith(x)), None)
                if j and j in members:   # leave-one-out: the other members must agree
                    others = [x for x in members if x != j]
                    pr = panel_refs(panel, prow, others, len(others))
                else:
                    pr = base
                block[name] = {"ref": pr, "slots": slots(p, prow, pr, set(pr))}
            out_b = {}
            for name, v in block.items():
                r = summarise(v["slots"])
                j = next((LOO[x] for x in LOO if name.startswith(x)), None)
                ref_name = "bev-m6-l1 (validation-fitted)"
                if ref_name in arms:
                    # McNemar against M6-L1 on the SAME labels as this model (leave-one-out labels for a panel judge)
                    m6s = slots(arms[ref_name], prow, v["ref"], set(v["ref"]))
                    if name != ref_name:
                        r["mcnemar_vs_m6_l1"] = mcnemar(m6s, v["slots"])
                r["reference"] = "leave-one-out" if j and j in members else "panel"
                out_b[name] = r
            # gpt-oss vs this panel reference
            agree = {}
            for k in Q:
                xs, ys = [], []
                for i, pr in base.items():
                    g = refs[i].get(k)
                    if g in (None, "uncertain") or pr.get(k) in (None, "uncertain"):
                        continue
                    xs.append(g)
                    ys.append(pr[k])
                agree[k] = {"n": len(xs), "share_equal": round(100 * sum(a == b for a, b in zip(xs, ys, strict=True)) / max(len(xs), 1), 2),
                            "kappa": kappa(xs, ys)}
            res["panel"][variant] = {"findings": len(base), "models": out_b, "gpt_oss_vs_panel": agree}
    json.dump(res, open(f"{out}/scores.json", "w"), indent=1, default=list)
    write_md(res, out)
    return res


def write_md(res, out):
    L = [f"# {res['title']} (generated by secgate/m9_score.py; not typed)", "",
         "Accuracy over answers with a kept reference label; automation at 95% = largest share of answers, most confident "
         "first, that is >= 95% right (example: 420 of 1,000 -> 42.0%). CIs: bootstrap over findings (1,000, seed 2026). "
         "McNemar: exact, paired on identical answer slots vs M6-L1 (validation-fitted).", "",
         f"Bev powers fitted on validation (noul / choice): {res['powers_fitted_on_validation']}", ""]
    for sname, sb in res["subsets"].items():
        L += [f"## gpt-oss reference: {sname} ({sb['findings']} findings)", "",
              "| Model | Answers | Accuracy % [95% CI] | ECE | Automation at 95% [95% CI] | " + " | ".join(Q) + " | McNemar vs M6-L1 (M6-L1 only / model only, p) |",
              "|---|---|---|---|---|" + "---|" * len(Q) + "---|"]
        for name, r in sb["models"].items():
            if name == "rules":
                continue
            mc = r.get("mcnemar_vs_m6_l1")
            L.append(f"| {name} | {r['answers']} | {r['accuracy']} {r.get('accuracy_ci95', '')} | {r['ece']} | "
                     f"{r['automation_at_95']} {r.get('automation_ci95', '')} | " + " | ".join(str(r["questions"].get(k, "-")) for k in Q)
                     + f" | {str(mc['ref_only_right']) + ' / ' + str(mc['model_only_right']) + ', p ' + str(mc['p']) if mc else '-'} |")
        if "rules" in sb["models"]:
            rr = sb["models"]["rules"]
            L.append(f"\nRules, priority accuracy: scanner severity {rr['priority_severity']['acc']}% (n {rr['priority_severity']['n']}), "
                     f"EPSS band {rr['priority_epss']['acc']}% (n {rr['priority_epss']['n']}).")
        L.append("")
    if "m6_thresholds" in res:
        t = res["m6_thresholds"]
        L += [f"M6 thresholds for M6-L1 on all sealed findings: automation at 95% {t['automation_at_95']} (needs >= 40), "
              f"ECE {t['ece']} (needs <= 0.05) -> met: {t['met']}.", ""]
    for v, pb in res["panel"].items():
        L += [f"## Independent check: {v} ({pb['findings']} findings)", "",
              "| Model | Reference | Answers | Accuracy % [95% CI] | ECE | Automation at 95% | McNemar vs M6-L1 (same labels) |",
              "|---|---|---|---|---|---|---|"]
        for name, r in pb["models"].items():
            mc = r.get("mcnemar_vs_m6_l1")
            L.append(f"| {name} | {r['reference']} | {r['answers']} | {r['accuracy']} {r.get('accuracy_ci95', '')} | {r['ece']} | "
                     f"{r['automation_at_95']} | {str(mc['ref_only_right']) + ' / ' + str(mc['model_only_right']) + ', p ' + str(mc['p']) if mc else '-'} |")
        L += ["", "gpt-oss reference vs this panel: " + "; ".join(
            f"{k} {a['share_equal']}% equal, kappa {a['kappa']} (n {a['n']})" for k, a in pb["gpt_oss_vs_panel"].items()), ""]
    open(f"{out}/scores.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


def load_panel(d):
    panel = {}
    for p, f in PANEL.items():
        # each label is {"answer", "reason"} (secgate.panel); an unparseable answer (labels None) abstains
        panel[p] = {r["id"]: {k: (v.get("answer") if isinstance(v, dict) else v) for k, v in (r.get("labels") or {}).items()}
                    for r in jl(os.path.join(d, f))}
    return panel


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sealed", "dryrun"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--fake-panel", action="store_true", help="dryrun: a panel copied from the gpt-oss labels (code test)")
    a = ap.parse_args()
    val_lab = {r["id"]: r for r in jl(f"data/m4/{S}/labels.jsonl.gz")}
    val_rows = sorted((m for m in jl(f"data/m4/{S}/sample.jsonl.gz") if val_lab.get(m["id"], {}).get("split") == "validation"),
                      key=lambda m: m["id"])
    if a.cmd == "dryrun":
        preds = {b: jl(VAL_PREDS[b]) for b in BEV}
        for j in JUDGES + ["rules"]:
            preds[j] = jl(f"data/m5/{S}/preds_{j}.jsonl")
        panel = None
        if a.fake_panel:
            panel = {p: {m["id"]: dict(val_lab[m["id"]]["labels"]) for m in val_rows[:500]} for p in PANEL}
        run(val_rows, val_lab, preds, val_rows, val_lab, a.out, panel, "M9 scorer DRY RUN on validation (not the sealed test)")
        return
    rows = sorted((m for p in SEALED_ROWS for m in jl(p)), key=lambda m: m["id"])
    for m in rows:
        m.setdefault("split", "sealed_temporal")
    lab = {}
    for p in SEALED_LABELS:
        lab.update({r["id"]: r for r in jl(p)})
    assert len(rows) == 2499 and all(m["id"] in lab for m in rows), "sealed rows / labels do not match"
    preds = {n: jl(f"data/m9/preds_{n}.jsonl") for n in BEV + JUDGES + ["rules"]}
    assert all(len(v) == 2499 for v in preds.values()), "a model is missing sealed predictions"
    run(rows, lab, preds, val_rows, val_lab, a.out, load_panel("data/m9/panel"), "M9 SEALED TEST (opened once)")


if __name__ == "__main__":
    main()
