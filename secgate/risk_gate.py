"""QW3: deployable automation at 95% (docs/QW_DESIGN_2026-12-11.md, fixed before this ran).

The paper's "automation at 95%" (secgate.m5.automation) picks the confidence cutoff on the set it scores, using that
set's labels: an oracle coverage. Here the cutoff is chosen on VALIDATION only and applied unchanged to the sealed set.

    python3 -m secgate.risk_gate selftest
    python3 -m secgate.risk_gate sealed --out data/qw3      # secondary analysis after the M9 opening (labelled so)

Rules (validation -> sealed):
  P  point:   t = confidence of the last answer in the largest most-confident share that is >= 95% correct.
  B  bounded: smallest t whose one-sided 95% Clopper-Pearson upper bound on the error of {conf >= t} is <= 5%.
  Q  bounded per question: B per question with alpha 0.05/5 (Bonferroni).
Example: validation answers sorted by confidence; the top 600 of 1,000 are 95.2% correct and the 600th has conf 0.91
-> t_P = 0.91. On the sealed set every answer with conf >= 0.91 is automated, whatever its accuracy turns out to be.
Standard library only (Clopper-Pearson by bisection on the exact binomial tail).
"""
from __future__ import annotations

import argparse
import json
import math
import os

from secgate.label import Q
from secgate.m5 import automation, jl, reference
from secgate.m9_score import BEV, S, SEALED_LABELS, SEALED_ROWS, VAL_PREDS, apply_powers, fit_powers, slots

TARGET = 0.95


# ---------- exact binomial bounds ----------

def _log_binom_cdf(k, n, p):
    """log P(X <= k), X ~ Bin(n, p)."""
    if p <= 0:
        return 0.0
    if p >= 1:
        return 0.0 if k >= n else -math.inf
    terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p)
             for i in range(0, k + 1)]
    m = max(terms)
    return m + math.log(sum(math.exp(t - m) for t in terms))


def cp_upper(k, n, alpha=0.05):
    """One-sided (1-alpha) Clopper-Pearson upper bound on a rate with k events in n trials."""
    if n == 0:
        return 1.0
    if k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if _log_binom_cdf(k, n, mid) > math.log(alpha):
            lo = mid
        else:
            hi = mid
    return hi


def cp_interval(k, n, alpha=0.05):
    """Two-sided (1-alpha) Clopper-Pearson interval for a proportion k/n."""
    if n == 0:
        return (0.0, 1.0)
    up = 1 - cp_upper(n - k, n, alpha / 2) if k > 0 else 0.0   # lower bound via the complement
    lo_ = up
    hi_ = cp_upper(k, n, alpha / 2)
    return (lo_, hi_)


# ---------- thresholds ----------

def t_point(pairs, target=TARGET):
    s = sorted(pairs, key=lambda p: -p[0])
    right, t = 0, math.inf
    for i, (c, y) in enumerate(s, 1):
        right += y
        if right / i >= target:
            t = c
    return t


def t_bounded(pairs, target=TARGET, alpha=0.05):
    s = sorted(pairs, key=lambda p: -p[0])
    wrong, best = 0, math.inf
    i = 0
    while i < len(s):                      # step over ties so a threshold never splits equal confidences
        j = i
        while j < len(s) and s[j][0] == s[i][0]:
            wrong += 1 - s[j][1]
            j += 1
        if cp_upper(wrong, j, alpha) <= 1 - target:
            best = s[j - 1][0]
        i = j
    return best


def apply(pairs, t):
    sel = [y for c, y in pairs if c >= t]
    n, k = len(sel), sum(sel)
    lo, hi = cp_interval(k, n)
    return {"automated_pct": round(100 * n / max(len(pairs), 1), 1), "automated": n, "answers": len(pairs),
            "accuracy_on_automated": round(100 * k / n, 2) if n else None,
            "accuracy_ci95": [round(100 * lo, 2), round(100 * hi, 2)] if n else None,
            "meets_95": (k / n >= TARGET) if n else None}


def per_question(sl):
    out = {}
    for (i, k), p in sl.items():
        out.setdefault(k, []).append(p)
    return out


# ---------- runs ----------

def evaluate(val_sl, test_subsets):
    vp = list(val_sl.values())
    th = {"P": t_point(vp), "B": t_bounded(vp)}
    vq = per_question(val_sl)
    thq = {k: t_bounded(v, alpha=0.05 / len(Q)) for k, v in vq.items()}
    res = {"thresholds": {"P": th["P"], "B": th["B"], "Q": thq}, "validation_oracle_automation": automation(vp),
           "subsets": {}}
    for name, sl in test_subsets.items():
        pairs = list(sl.values())
        row = {"oracle_automation_at_95 (in-sample, as in the paper)": automation(pairs),
               "P": apply(pairs, th["P"]), "B": apply(pairs, th["B"])}
        q_sel = [y for (i, k), (c, y) in sl.items() if c >= thq.get(k, math.inf)]
        n, kk = len(q_sel), sum(q_sel)
        lo, hi = cp_interval(kk, n)
        row["Q"] = {"automated_pct": round(100 * n / max(len(pairs), 1), 1), "automated": n, "answers": len(pairs),
                    "accuracy_on_automated": round(100 * kk / n, 2) if n else None,
                    "accuracy_ci95": [round(100 * lo, 2), round(100 * hi, 2)] if n else None,
                    "meets_95": (kk / n >= TARGET) if n else None}
        res["subsets"][name] = row
    return res


def sealed(out):
    val_lab = {r["id"]: r for r in jl(f"data/m4/{S}/labels.jsonl.gz")}
    val_rows = sorted((m for m in jl(f"data/m4/{S}/sample.jsonl.gz") if val_lab.get(m["id"], {}).get("split") == "validation"),
                      key=lambda m: m["id"])
    rows = sorted((m for p in SEALED_ROWS for m in jl(p)), key=lambda m: m["id"])
    for m in rows:
        m.setdefault("split", "sealed_temporal")
    lab = {}
    for p in SEALED_LABELS:
        lab.update({r["id"]: r for r in jl(p)})
    assert len(rows) == 2499 and all(m["id"] in lab for m in rows)
    refs = {m["id"]: reference(m, lab) for m in rows}
    vrefs = {m["id"]: reference(m, val_lab) for m in val_rows}
    subsets = {"all": {m["id"] for m in rows},
               "temporal hold-out": {m["id"] for m in rows if m["split"] != "sealed_unseen"},
               "unseen lab, all": {m["id"] for m in rows if m["split"] == "sealed_unseen"},
               "unseen lab, PRIMARY (new groups)": {m["id"] for m in rows if m["split"] == "sealed_unseen"
                                                    and m.get("group_in_development") is False}}
    res = {"note": "Secondary analysis added after the M9 opening (2026-12-01); predictions unchanged; "
                   "thresholds from validation only. Design: docs/QW_DESIGN_2026-12-11.md", "models": {}}
    for b in BEV:
        s = fit_powers(jl(VAL_PREDS[b]), val_rows, val_lab)
        vpred = apply_powers(jl(VAL_PREDS[b]), s)
        tpred = apply_powers(jl(f"data/m9/preds_{b}.jsonl"), s)
        val_sl = slots(vpred, val_rows, vrefs, {m["id"] for m in val_rows})
        test = {n: slots(tpred, rows, refs, ids) for n, ids in subsets.items()}
        res["models"][f"{b} (validation-fitted)"] = evaluate(val_sl, test)
    os.makedirs(out, exist_ok=True)
    json.dump(res, open(f"{out}/qw3.json", "w"), indent=1)
    write_md(res, out)


def write_md(res, out):
    L = ["# QW3 deployable automation at 95% (generated by secgate/risk_gate.py; not typed)", "",
         res["note"], "",
         "Oracle = the paper's metric (cutoff chosen on the scored set). P / B / Q = cutoff from validation, applied unchanged.", ""]
    for m, r in res["models"].items():
        t = r["thresholds"]
        L += [f"## {m}", "", f"Validation thresholds: P {t['P']:.4f}, B {t['B']:.4f}; "
              f"Q per question: " + ", ".join(f"{k} {v:.4f}" for k, v in sorted(t["Q"].items())), "",
              "| Subset | Oracle automation % | P automated % | P accuracy % [95% CI] | B automated % | B accuracy % [95% CI] | Q automated % | Q accuracy % [95% CI] |",
              "|---|---|---|---|---|---|---|---|"]
        for sname, row in r["subsets"].items():
            def c(x):
                if not x["automated"]:
                    return f"{x['automated_pct']} | -"
                return f"{x['automated_pct']} | {x['accuracy_on_automated']} [{x['accuracy_ci95'][0]}, {x['accuracy_ci95'][1]}]"
            L.append(f"| {sname} | {row['oracle_automation_at_95 (in-sample, as in the paper)']} | {c(row['P'])} | {c(row['B'])} | {c(row['Q'])} |")
        L.append("")
    open(f"{out}/qw3.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))
    # one table for the manuscript (docs/journal FILE marker: first line = caption)
    T = ["# Deployable automation at 95% on the sealed set: cutoffs fixed on validation (P point, B Clopper-Pearson "
         "bounded) and applied unchanged, beside the oracle coverage (cutoff chosen on the scored set). Secondary "
         "analysis added after the opening; predictions unchanged.",
         "| Model | Subset | Oracle automation % | P automated % | P accuracy % [95% CI] | B automated % | B accuracy % [95% CI] |",
         "|---|---|---|---|---|---|---|"]
    for m, r in res["models"].items():
        for sname, row in r["subsets"].items():
            def c(x):
                return (f"{x['automated_pct']} | {x['accuracy_on_automated']} [{x['accuracy_ci95'][0]}, "
                        f"{x['accuracy_ci95'][1]}]") if x["automated"] else f"{x['automated_pct']} | -"
            T.append(f"| {m.replace(' (validation-fitted)', '')} | {sname} | "
                     f"{row['oracle_automation_at_95 (in-sample, as in the paper)']} | {c(row['P'])} | {c(row['B'])} |")
    open(f"{out}/paper_table.md", "w").write("\n".join(T) + "\n")


def selftest():
    bad = 0
    # Clopper-Pearson against known values: 0/100 -> one-sided 95% upper ~0.0295; 5/100 two-sided ~[0.0164, 0.1128]
    u = cp_upper(0, 100)
    if abs(u - 0.0295) > 0.001:
        print("FAIL cp_upper(0,100)", u); bad += 1
    lo, hi = cp_interval(5, 100)
    if abs(lo - 0.0164) > 0.001 or abs(hi - 0.1128) > 0.001:
        print("FAIL cp_interval(5,100)", lo, hi); bad += 1
    # thresholds: 100 answers conf 1..0.01; top 60 correct, rest alternate -> P must cover >= 60, B fewer than P
    pairs = [(1 - i / 100, 1 if i < 60 else i % 2) for i in range(100)]
    tp, tb = t_point(pairs), t_bounded(pairs)
    if not (sum(1 for c, _ in pairs if c >= tp) >= 60):
        print("FAIL t_point coverage"); bad += 1
    if not (tb >= tp):
        print("FAIL t_bounded must be at least as strict as t_point", tb, tp); bad += 1
    if t_bounded([(0.9, 0)] * 10) != math.inf:
        print("FAIL all-wrong set must automate nothing"); bad += 1
    print("selftest", "PASSED" if not bad else f"{bad} FAILED")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["selftest", "sealed"])
    ap.add_argument("--out", default="data/qw3")
    a = ap.parse_args()
    if a.cmd == "selftest":
        raise SystemExit(1 if selftest() else 0)
    sealed(a.out)


if __name__ == "__main__":
    main()
