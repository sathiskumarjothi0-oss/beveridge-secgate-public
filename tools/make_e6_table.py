"""E6 table: training representation x input policy on clean validation (docs/E6_FACTORIAL_2026-12-20.md).

Reads the recorded cross-fit results (secgate.m5 crossfit) of all 27 cells (3 training rows x 3 input columns x 3
seeds) and writes mean [min, max] of accuracy, ECE and automation at 95%, plus the pre-registered non-inferiority
reading against each row's own diagonal cell: "no accuracy cost" only if the mean accuracy difference is within 1.0 point
AND the lowest seed is within 2.0 points of the diagonal mean.

    python3 tools/make_e6_table.py  -> data/e6/e6_table.md, data/e6/e6.json   (generated, not typed)
"""
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(HERE)

CELLS = {  # (train, input) -> crossfit dirs for seeds 1, 2, 3
    ("full", "none"): ["data/e6/full_on_none-s1", "data/h7/n-s2", "data/h7/n-s3"],
    ("full", "strip"): ["data/e6/full_on_strip-s1", "data/e6/full_on_strip-s2", "data/e6/full_on_strip-s3"],
    ("full", "typed"): ["data/h8/m6-l1-typed", "data/e6/full_on_typed-s2", "data/e6/full_on_typed-s3"],
    ("strip", "none"): ["data/e6/strip_on_none-s1", "data/e6/strip_on_none-s2", "data/e6/strip_on_none-s3"],
    ("strip", "strip"): ["data/h7/s", "data/h7/s-s2", "data/h7/s-s3"],
    ("strip", "typed"): ["data/h8/h7-l1-s-typed", "data/e6/strip_on_typed-s2", "data/e6/strip_on_typed-s3"],
    ("typed", "none"): ["data/e6/typed_on_none-s1", "data/e6/typed_on_none-s2", "data/e6/typed_on_none-s3"],
    ("typed", "strip"): ["data/e6/typed_on_strip-s1", "data/e6/typed_on_strip-s2", "data/e6/typed_on_strip-s3"],
    ("typed", "typed"): ["data/h8/t", "data/h8/t-s2", "data/h8/t-s3"],
}
DIAG = {"full": "none", "strip": "strip", "typed": "typed"}
ROW = {"full": "full state (M6-L1 recipe)", "strip": "strip (H7)", "typed": "typed (H8)"}
COL = {"none": "full state", "strip": "strip", "typed": "typed"}


def load(d):
    j = json.load(open(os.path.join(d, "crossfit.json")))
    r = next(iter(j.values()))
    return {"accuracy": r["accuracy"], "ece": r["ece"], "automation": r["automation_at_95"]}


def agg(vals, nd=2):
    return {"mean": round(sum(vals) / len(vals), nd), "min": min(vals), "max": max(vals)}


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/e6")
    outd = ap.parse_args().out
    os.makedirs(outd, exist_ok=True)
    res = {}
    for (tr, inp), dirs in CELLS.items():
        seeds = [load(d) for d in dirs]
        res[f"{tr}|{inp}"] = {k: agg([s[k] for s in seeds], 4 if k == "ece" else 2) for k in ("accuracy", "ece", "automation")}
        res[f"{tr}|{inp}"]["seeds"] = seeds
    for (tr, inp) in CELLS:
        d, c = res[f"{tr}|{DIAG[tr]}"]["accuracy"], res[f"{tr}|{inp}"]["accuracy"]
        diff = round(c["mean"] - d["mean"], 2)
        res[f"{tr}|{inp}"]["vs_diagonal"] = {"mean_diff": diff,
                                            "no_accuracy_cost": diff >= -1.0 and c["min"] >= d["mean"] - 2.0}
    json.dump(res, open(os.path.join(outd, "e6.json"), "w"), indent=1)
    L = ["# E6: gates trained on each input format (rows) reading each format (columns), clean validation (1,024 "
         "findings), three seeds per cell: mean [min, max] of accuracy %, ECE and automation at 95% (cross-fit). "
         "'No cost' = pre-registered non-inferiority vs the row's own format: mean accuracy within 1.0 point and the "
         "lowest seed within 2.0 points.", "",
         "| Trained on | Reads | Accuracy % | ECE | Automation at 95% | Accuracy vs own format | No cost? |",
         "|---|---|---|---|---|---|---|"]
    for (tr, inp) in CELLS:
        r = res[f"{tr}|{inp}"]
        a, e, u = r["accuracy"], r["ece"], r["automation"]
        own = "(own format)" if inp == DIAG[tr] else f"{r['vs_diagonal']['mean_diff']:+.2f}"
        ok = "—" if inp == DIAG[tr] else ("yes" if r["vs_diagonal"]["no_accuracy_cost"] else "no")
        L.append(f"| {ROW[tr]} | {COL[inp]} | {a['mean']} [{a['min']}, {a['max']}] | {e['mean']} [{e['min']}, {e['max']}] | "
                 f"{u['mean']} [{u['min']}, {u['max']}] | {own} | {ok} |")
    # each defended gate on its own format vs the full-state gate on full state (the abstract's "no accuracy cost")
    base = res["full|none"]["accuracy"]
    L += ["", "| Own format vs full state on full state | Accuracy difference (mean) | Lowest seed vs full-state mean | "
          "No cost? |", "|---|---|---|---|"]
    for tr in ("strip", "typed"):
        c = res[f"{tr}|{DIAG[tr]}"]["accuracy"]
        diff = round(c["mean"] - base["mean"], 2)
        ok = diff >= -1.0 and c["min"] >= base["mean"] - 2.0
        res[f"{tr}|own_vs_full"] = {"mean_diff": diff, "no_accuracy_cost": ok}
        L.append(f"| {ROW[tr]} on {COL[DIAG[tr]]} | {diff:+.2f} | {round(c['min'] - base['mean'], 2):+.2f} | "
                 f"{'yes' if ok else 'no'} |")
    json.dump(res, open(os.path.join(outd, "e6.json"), "w"), indent=1)
    open(os.path.join(outd, "e6_table.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
