"""Four SECONDARY, post-hoc analyses for the the paper revision of 2026-12-31 (review items 1, 2, 3 and 5).

Everything is computed from records that already exist; no model is re-run, no label is added and the sealed set is
not re-opened (the sealed predictions were written and hashed before opening, docs/M9_OPENED.txt).

  1. Objective-evidence check. Findings whose truth does not depend on any LLM:
       documented : the finding's CVE is the documented CVE the lab target was built to reproduce (documented_cve)
       kev        : the CVE is in the CISA Known Exploited Vulnerabilities catalogue (kev.in_kev), with the scanner's
                    version match on the installed package
     For both, "real = yes" is the objectively correct answer. Reported per model: share answering real = yes, Wilson
     95% interval, and how many answers the gate AUTOMATED (confidence >= the rule-B threshold) that were wrong.
     Validation (1,024 findings, never trained on) and sealed findings are pooled; the gate never saw either in training.
  2. Exclusion sensitivity. A reference label is kept only when the labeller's two runs agree (A = B); the rest are
     "uncertain" and left out. Here the gate is ALSO scored on the left-out answers, against run A and against run B
     separately, so the effect of the exclusion on accuracy and on the accuracy of automated answers is visible.
     Runs A and B: data/m4/*/runs_AB.jsonl.gz, extracted from the lab host run files labels_A/B.jsonl (answers only) and
     checked here to reproduce the committed merged labels exactly.
  3. Clustered intervals. The paper's intervals resample whole findings. Findings of the same vulnerability group (CVE
     or rule) or the same asset are also correlated, so the same bootstrap (1,000 resamples, seed 2026) is repeated
     resampling whole groups and whole assets; wider intervals = the finding-level ones were optimistic.
  5. Calibration measures beyond pooled ECE, per question: negative log-likelihood (NLL), adaptive ECE (15 equal-mass
     bins) and class-wise ECE (mean over classes of the ECE of that class's probability).

    python3 tools/make_review_analyses.py [--out data/m9/review]
      -> review.json, evidence_table.md, exclusion_table.md, cluster_table.md, calib_table.md

Gate = M6-L1 with the validation-fitted calibration (secgate.m9_score.fit_powers), exactly as in Section 7.
Threshold = the rule-B cutoff of SecGate v0.1 recorded in data/m9/routing_risk.json.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secgate.label import Q  # noqa: E402
from secgate.m5 import S, ece, jl, reference  # noqa: E402
from secgate.m9_score import SEALED_LABELS, SEALED_ROWS, U, VAL_PREDS, apply_powers, fit_powers  # noqa: E402

SEED, ITERS = 2026, 1000
QS = list(Q)
QNAME = {"real": "real", "reachable": "reachable", "priority": "priority", "action": "action", "human": "escalation flag"}
RUNS = {S: f"data/m4/{S}/runs_AB.jsonl.gz", "holdout": f"data/m4/{S}/holdout_labels/runs_AB.jsonl.gz",
        U: f"data/m4/{U}/runs_AB.jsonl.gz"}
MERGED = {S: f"data/m4/{S}/labels.jsonl.gz", "holdout": f"data/m4/{S}/holdout_labels/labels.jsonl.gz",
          U: f"data/m4/{U}/labels.jsonl.gz"}
MODELS = [("bev-m6-l1", "SecGate (trained gate)"), ("bev-pro-c", "Bev-Pro-C (zero-shot)"),
          ("judge-gemma4-31b", "Gemma 4 31B (judge)"), ("judge-qwen3.8-27b", "Qwen3.8 27B (judge)")]
VAL_JUDGE = {"judge-gemma4-31b": f"data/m5/{S}/preds_judge-gemma4-31b.jsonl",
             "judge-qwen3.8-27b": f"data/m5/{S}/preds_judge-qwen3.8-27b.jsonl"}


def wilson(k, n, z=1.96):
    if not n:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 1), round(100 * min(1.0, c + h), 1)]


def pct(a, b):
    return round(100 * a / b, 2) if b else None


def load_runs():
    """Runs A/B per finding id, after checking that A = B reproduces every committed merged label."""
    out = {}
    for key, path in RUNS.items():
        merged = {r["id"]: r["labels"] for r in jl(MERGED[key])}
        bad = 0
        for r in jl(path):
            out[r["id"]] = (r["A"], r["B"])
            if r["id"] in merged:
                for k in QS:
                    a, b = r["A"].get(k), r["B"].get(k)
                    bad += (a if (a and a == b) else "uncertain") != merged[r["id"]][k]
        if bad:
            sys.exit(f"{path}: runs A/B do not reproduce the merged labels ({bad} answers differ)")
    return out


def calib_dists(pred_rows, s):
    """id -> question -> (calibrated distribution, answer, confidence), the m5.rescale rule with the fitted powers."""
    out = {}
    for r in pred_rows:
        d = {}
        for k, a in r["raw"].items():
            w = {o: max(v, 1e-12) ** (s["noul"] if "noul" in a else s["choice"]) for o, v in a["probabilities"].items()}
            z = sum(w.values())
            w = {o: v / z for o, v in w.items()}
            if "noul" in a:
                dist = {"yes": w["true"], "no": w["false"]}
            else:
                dist = w
            b = max(dist, key=dist.get)
            d[k] = (dist, b, dist[b])
        out[r["id"]] = d
    return out


def boot(units, stat, iters=ITERS, seed=SEED):
    """Percentile 95% interval of stat over resampled units (each unit = a list of items)."""
    rng = random.Random(seed)
    keys = sorted(units)
    vals = []
    for _ in range(iters):
        items = [x for _ in keys for x in units[keys[rng.randrange(len(keys))]]]
        v = stat(items)
        if v is not None:
            vals.append(v)
    vals.sort()
    if not vals:
        return [None, None]
    return [round(vals[int(0.025 * len(vals))], 2), round(vals[int(0.975 * len(vals)) - 1], 2)]


def adaptive_ece(pairs, bins=15):
    if not pairs:
        return None
    s = sorted(pairs)
    n = len(s)
    tot = 0.0
    for b in range(bins):
        sel = s[b * n // bins:(b + 1) * n // bins]
        if sel:
            tot += len(sel) / n * abs(sum(c for c, _ in sel) / len(sel) - sum(y for _, y in sel) / len(sel))
    return round(tot, 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/m9/review")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    rr = json.load(open("data/m9/routing_risk.json"))
    thr = rr["threshold"]

    val_lab = {r["id"]: r for r in jl(f"data/m4/{S}/labels.jsonl.gz")}
    val_rows = sorted((m for m in jl(f"data/m4/{S}/sample.jsonl.gz")
                       if val_lab.get(m["id"], {}).get("split") == "validation"), key=lambda m: m["id"])
    rows = sorted((m for p in SEALED_ROWS for m in jl(p)), key=lambda m: m["id"])
    for m in rows:
        m.setdefault("split", "sealed_temporal")
    lab = {}
    for p in SEALED_LABELS:
        lab.update({r["id"]: r for r in jl(p)})
    refs = {m["id"]: reference(m, lab) for m in rows}
    runs = load_runs()

    powers = {b: fit_powers(jl(VAL_PREDS[b]), val_rows, val_lab) for b in ("bev-m6-l1", "bev-pro-c")}
    if powers["bev-m6-l1"] != rr["powers"]:
        sys.exit(f"fitted powers {powers['bev-m6-l1']} differ from the routing record {rr['powers']}")
    sealed_d = calib_dists(jl("data/m9/preds_bev-m6-l1.jsonl"), powers["bev-m6-l1"])
    res = {"note": "Secondary, post-hoc analyses on recorded predictions; sealed set not re-opened.",
           "threshold": thr, "powers": powers}

    # ---------------- 1. objective-evidence check ----------------
    def answers_for(name, pool_rows, sealed):
        """id -> {question: (answer, conf)} for one model on validation or sealed findings."""
        if name.startswith("bev-"):
            src = f"data/m9/preds_{name}.jsonl" if sealed else VAL_PREDS[name]
            cal = apply_powers(jl(src), powers[name])
            return {r["id"]: {k: (v["answer"], v["conf"]) for k, v in r["answers"].items()} for r in cal}
        src = f"data/m9/preds_{name}.jsonl" if sealed else VAL_JUDGE[name]
        return {r["id"]: {k: (v.get("answer"), float(v.get("conf") or 0)) for k, v in (r.get("answers") or {}).items()}
                for r in jl(src)}

    def is_doc(m):
        return bool(m.get("documented_cve")) and m["documented_cve"] in (m.get("cve") or [])

    def is_kev(m):
        return bool((m.get("kev") or {}).get("in_kev"))

    pools = [(val_rows, False), (rows, True)]
    ev = {}
    for ename, test in (("documented CVE", is_doc), ("KEV-listed CVE", is_kev), ("either", lambda m: is_doc(m) or is_kev(m))):
        members = [(m, sealed) for pool, sealed in pools for m in pool if test(m)]
        block = {"findings": len(members), "validation": sum(1 for _, s in members if not s),
                 "sealed": sum(1 for _, s in members if s), "models": {}}
        for name, label in MODELS:
            ans = {**answers_for(name, val_rows, False), **answers_for(name, rows, True)}
            yes = tot = auto = auto_wrong = pri_hc = 0
            for m, _ in members:
                a = ans.get(m["id"], {})
                r = a.get("real")
                if not r or r[0] is None:
                    continue
                tot += 1
                yes += r[0] == "yes"
                pri_hc += (a.get("priority") or (None,))[0] in ("high", "critical")
                if name == "bev-m6-l1" and r[1] >= thr:
                    auto += 1
                    auto_wrong += r[0] != "yes"
            block["models"][label] = {"n": tot, "real_yes_pct": pct(yes, tot), "real_yes_ci95": wilson(yes, tot),
                                      "priority_high_critical_pct": pct(pri_hc, tot)}
            if name == "bev-m6-l1":
                block["models"][label].update({"automated_real": auto, "automated_wrong": auto_wrong})
        # the labeller's two runs (the reference itself overrides documented CVEs to real = yes, so use the raw runs)
        la = lb = n = 0
        for m, _ in members:
            if m["id"] in runs:
                a, b = runs[m["id"]]
                n += 1
                la += a.get("real") == "yes"
                lb += b.get("real") == "yes"
        block["labeller"] = {"n": n, "run_A_real_yes_pct": pct(la, n), "run_B_real_yes_pct": pct(lb, n),
                             "run_A_ci95": wilson(la, n), "run_B_ci95": wilson(lb, n)}
        ev[ename] = block
    res["evidence"] = ev

    # ---------------- subsets of the sealed set ----------------
    subsets = {"all": [m for m in rows],
               "unseen lab, PRIMARY": [m for m in rows if m.get("split") == "sealed_unseen"
                                       and m.get("group_in_development") is False]}

    # ---------------- 2. exclusion sensitivity ----------------
    exc = {}
    for sname, srows in subsets.items():
        per = {}
        for k in QS:
            kept = kept_r = 0
            ex = ex_a = ex_b = 0
            auto_kept = auto_kept_r = auto_ex = auto_ex_a = auto_ex_b = 0
            for m in srows:
                i = m["id"]
                if i not in sealed_d or k not in sealed_d[i]:
                    continue
                _, ans, conf = sealed_d[i][k]
                ref = refs[i].get(k)
                a, b = runs[i][0].get(k), runs[i][1].get(k)
                au = conf >= thr
                if ref not in (None, "uncertain"):
                    kept += 1
                    kept_r += ans == ref
                    auto_kept += au
                    auto_kept_r += au and ans == ref
                else:
                    ex += 1
                    ex_a += ans == a
                    ex_b += ans == b
                    auto_ex += au
                    auto_ex_a += au and ans == a
                    auto_ex_b += au and ans == b
            n = kept + ex
            per[k] = {"answers": n, "excluded": ex, "excluded_pct": pct(ex, n),
                      "acc_kept": pct(kept_r, kept), "acc_excluded_vs_A": pct(ex_a, ex), "acc_excluded_vs_B": pct(ex_b, ex),
                      "acc_all_vs_A": pct(kept_r + ex_a, n), "acc_all_vs_B": pct(kept_r + ex_b, n),
                      "automated_kept": auto_kept, "automated_excluded": auto_ex,
                      "auto_acc_kept": pct(auto_kept_r, auto_kept),
                      "auto_acc_all_vs_A": pct(auto_kept_r + auto_ex_a, auto_kept + auto_ex),
                      "auto_acc_all_vs_B": pct(auto_kept_r + auto_ex_b, auto_kept + auto_ex)}
        tot = {f: sum(per[k][f] for k in QS) for f in ("answers", "excluded")}
        kr = sum(per[k]["acc_kept"] / 100 * (per[k]["answers"] - per[k]["excluded"]) for k in QS if per[k]["acc_kept"] is not None)
        ka = sum(per[k]["acc_all_vs_A"] / 100 * per[k]["answers"] for k in QS)
        kb = sum(per[k]["acc_all_vs_B"] / 100 * per[k]["answers"] for k in QS)
        per["pooled"] = {"answers": tot["answers"], "excluded": tot["excluded"], "excluded_pct": pct(tot["excluded"], tot["answers"]),
                         "acc_kept": pct(kr, tot["answers"] - tot["excluded"]), "acc_all_vs_A": pct(ka, tot["answers"]),
                         "acc_all_vs_B": pct(kb, tot["answers"])}
        exc[sname] = per
    res["exclusion"] = exc

    # ---------------- 3. clustered intervals ----------------
    clu = {}
    for sname, srows in subsets.items():
        items = collections.defaultdict(list)   # finding id -> [(conf, right)]
        meta = {}
        for m in srows:
            i = m["id"]
            meta[i] = (m.get("group") or i, m.get("asset") or i)
            for k in QS:
                ref = refs[i].get(k)
                if ref in (None, "uncertain") or k not in sealed_d.get(i, {}):
                    continue
                _, ans, conf = sealed_d[i][k]
                items[i].append((conf, int(ans == ref)))

        def acc(ps):
            return 100 * sum(y for _, y in ps) / len(ps) if ps else None

        def dep_acc(ps):
            sel = [y for c, y in ps if c >= thr]
            return 100 * sum(sel) / len(sel) if sel else None

        def dep_cov(ps):
            return 100 * sum(1 for c, _ in ps if c >= thr) / len(ps) if ps else None

        allp = [p for v in items.values() for p in v]
        block = {"answers": len(allp), "accuracy": round(acc(allp), 2), "deployable_coverage": round(dep_cov(allp), 2),
                 "deployable_accuracy": round(dep_acc(allp), 2), "levels": {}}
        for level, key in (("finding", lambda i: i), ("vulnerability group", lambda i: meta[i][0]),
                           ("asset", lambda i: meta[i][1])):
            units = collections.defaultdict(list)
            for i, ps in items.items():
                units[key(i)].extend(ps)
            block["levels"][level] = {"clusters": len(units), "accuracy_ci95": boot(units, acc),
                                      "deployable_coverage_ci95": boot(units, dep_cov),
                                      "deployable_accuracy_ci95": boot(units, dep_acc)}
        clu[sname] = block
    res["clustered"] = clu

    # ---------------- 5. calibration measures ----------------
    cal = {}
    for sname, srows in subsets.items():
        per = {}
        for k in QS:
            pairs, nll, cls = [], [], collections.defaultdict(list)
            for m in srows:
                i = m["id"]
                ref = refs[i].get(k)
                if ref in (None, "uncertain") or k not in sealed_d.get(i, {}):
                    continue
                dist, ans, conf = sealed_d[i][k]
                pairs.append((conf, int(ans == ref)))
                nll.append(-math.log(max(dist.get(ref, 1e-12), 1e-12)))
                for c, p in dist.items():
                    cls[c].append((p, int(c == ref)))
            cw = [ece(v) for v in cls.values() if v]
            per[k] = {"n": len(pairs), "ece": ece(pairs), "adaptive_ece": adaptive_ece(pairs),
                      "classwise_ece": round(sum(cw) / len(cw), 4) if cw else None,
                      "nll": round(sum(nll) / len(nll), 4) if nll else None}
        cal[sname] = per
    res["calibration"] = cal

    json.dump(res, open(os.path.join(args.out, "review.json"), "w"), indent=1)

    # ---------------- tables (first line = caption, as build_journal's <!-- FILE --> expects) ----------------
    def ci(v):
        return "—" if v[0] is None else f"[{v[0]}, {v[1]}]"

    def c(v):
        return "—" if v is None else str(v)

    t = ["# Objective-evidence check (post-hoc): findings whose answer to \"is it real?\" does not depend on any language "
         "model, pooled over validation and sealed findings (none used in training). Documented CVE = the CVE the lab "
         "target was built to reproduce; KEV-listed = CVE in the CISA Known Exploited Vulnerabilities catalogue with the "
         "scanner's version match. The correct answer is real = yes. Automated = gate answers at or above the rule-B "
         f"threshold ({thr:.3f}); wrong = automated real = no. Brackets: Wilson 95% intervals.", "",
         "| Evidence | Findings (val + sealed) | Model | Real = yes % [95% CI] | Priority high/critical % | Automated (wrong) |",
         "|---|---|---|---|---|---|"]
    for ename, b in ev.items():
        if ename == "either":   # in this lab every documented CVE is also KEV-listed, so the union equals the KEV rows
            continue
        nm = ename
        fc = f"{b['findings']} ({b['validation']} + {b['sealed']})"
        for label, v in b["models"].items():
            au = f"{v['automated_real']} ({v['automated_wrong']})" if "automated_real" in v else "—"
            t.append(f"| {nm} | {fc} | {label} | {c(v['real_yes_pct'])} {ci(v['real_yes_ci95'])} | "
                     f"{c(v['priority_high_critical_pct'])} | {au} |")
        lb = b["labeller"]
        t.append(f"| {nm} | {fc} | labeller run A / run B | {c(lb['run_A_real_yes_pct'])} / {c(lb['run_B_real_yes_pct'])} | — | — |")
    open(os.path.join(args.out, "evidence_table.md"), "w").write("\n".join(t) + "\n")

    t = ["# Exclusion sensitivity on the sealed set (post-hoc). A reference label is kept only when the labeller's two "
         "runs agree; here the gate is also scored on the excluded answers, against run A and against run B. \"Kept\" is "
         "the accuracy reported in Section 7; \"all vs A/B\" includes every answer. The last two columns repeat this for "
         "the gate's automated answers (confidence at or above the rule-B threshold).", "",
         "| Subset | Question | Answers | Excluded % | Accuracy kept % | All vs A % | All vs B % | Automated: kept % | Automated: all vs A / B % |",
         "|---|---|---|---|---|---|---|---|---|"]
    for sname, per in exc.items():
        for k in QS + ["pooled"]:
            v = per[k]
            auto = (f"{c(v.get('auto_acc_kept'))}" if k != "pooled" else "—")
            auto2 = (f"{c(v.get('auto_acc_all_vs_A'))} / {c(v.get('auto_acc_all_vs_B'))}" if k != "pooled" else "—")
            t.append(f"| {sname} | {QNAME.get(k, k)} | {v['answers']} | {c(v['excluded_pct'])} | {c(v['acc_kept'])} | "
                     f"{c(v['acc_all_vs_A'])} | {c(v['acc_all_vs_B'])} | {auto} | {auto2} |")
    open(os.path.join(args.out, "exclusion_table.md"), "w").write("\n".join(t) + "\n")

    t = ["# Clustered 95% intervals on the sealed set (post-hoc): the same percentile bootstrap (1,000 resamples, seed "
         "2026) resampling whole findings (as in Section 7), whole vulnerability groups (CVE or rule) and whole assets. "
         "Deployable = answers at or above the rule-B threshold fixed on validation.", "",
         "| Subset | Resampled unit | Clusters | Accuracy % [95% CI] | Deployable coverage % [95% CI] | Deployable accuracy % [95% CI] |",
         "|---|---|---|---|---|---|"]
    for sname, b in clu.items():
        for level, v in b["levels"].items():
            t.append(f"| {sname} | {level} | {v['clusters']} | {b['accuracy']} {ci(v['accuracy_ci95'])} | "
                     f"{b['deployable_coverage']} {ci(v['deployable_coverage_ci95'])} | "
                     f"{b['deployable_accuracy']} {ci(v['deployable_accuracy_ci95'])} |")
    open(os.path.join(args.out, "cluster_table.md"), "w").write("\n".join(t) + "\n")

    t = ["# Calibration per question on the sealed set (post-hoc): expected calibration error with 15 equal-width bins "
         "(ECE, as in Section 7), adaptive ECE (15 equal-mass bins), class-wise ECE (mean over answer classes) and mean "
         "negative log-likelihood of the reference answer (NLL, natural log). Lower is better for all four.", "",
         "| Subset | Question | n | ECE | Adaptive ECE | Class-wise ECE | NLL |", "|---|---|---|---|---|---|---|"]
    for sname, per in cal.items():
        for k in QS:
            v = per[k]
            t.append(f"| {sname} | {QNAME[k]} | {v['n']} | {c(v['ece'])} | {c(v['adaptive_ece'])} | "
                     f"{c(v['classwise_ece'])} | {c(v['nll'])} |")
    open(os.path.join(args.out, "calib_table.md"), "w").write("\n".join(t) + "\n")
    print(f"wrote {args.out}/review.json + evidence_table.md, exclusion_table.md, cluster_table.md, calib_table.md")


if __name__ == "__main__":
    main()
