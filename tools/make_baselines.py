"""Structured-data baselines for the gate . Secondary, post-hoc.

Question the reviewer asks: is a 0.4B transformer needed, or do standard classifiers on the SAME trusted, typed fields do
as well? Each baseline sees only typed fields (layer, tools, per-tool severity, EPSS, KEV, CVE/CWE, asset role and
exposure, counts of version evidence and package) - never the target-writable text (title, location), i.e. the
"typed" input policy of Section 8.5. Trained per question on the TRAIN split (976 findings, labeller labels, "uncertain"
left out), probabilities calibrated with the paper's own rule (secgate.m9_score.fit_powers on VALIDATION), then scored on
the sealed set with the paper's own code: accuracy, ECE, oracle automation at 95% (secgate.m9_score.summarise) and the
validation-fixed rule-B cutoff (secgate.risk_gate). The sealed set was opened once on 2026-12-01; this is a post-hoc
secondary analysis of its recorded labels, labelled as such. Reference = labeller, not verified ground truth.

Models (fixed before any score): logistic regression (L2, balanced classes), random forest (500 trees), LightGBM
(300 rounds, 31 leaves, learning rate 0.05), all seed 2026. Deterministic priority policies (no training):
  sev+EPSS+KEV : critical if KEV; else high if max tool severity >= high and EPSS >= 0.1; else high if severity critical;
                 else medium if severity >= medium or EPSS >= 0.1; else low.
  SSVC-style   : an approximation of CISA SSVC with the fields we have - exploitation = active (KEV) / poc (EPSS >= 0.1) /
                 none; automatable = network-exposed asset; technical impact = total if severity >= high else partial.
                 Act -> critical, Attend -> high, Track* -> medium, Track -> low. Approximate, not the official tree.

    uv run --no-project --python 3.12 --with numpy --with scikit-learn --with lightgbm python tools/make_baselines.py
        -> data/m9/baselines.json, data/m9/baselines_table.md (generated, not typed)
"""
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.chdir(HERE)

import numpy as np  # noqa: E402

from secgate.label import Q  # noqa: E402
from secgate.m5 import S, jl, reference  # noqa: E402
from secgate.m9_score import SEALED_LABELS, SEALED_ROWS, apply_powers, fit_powers, slots, summarise  # noqa: E402
from secgate import risk_gate  # noqa: E402

SEED = 2026
SEV = {"info": 0, "informational": 0, "unknown": 0, "negligible": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3,
       "critical": 4}
SUBSETS = ["all", "temporal hold-out", "unseen lab, all", "unseen lab, PRIMARY (new groups)"]


def sev_list(m):
    return [SEV.get(str(v).lower(), 0) for v in (m.get("severity_by_tool") or {}).values()] or [0]


def epss(m):
    s = (m.get("epss") or {}).get("score")
    return float(s) if s is not None else None


class Featurizer:
    """Typed fields only; vocabularies are fitted on the train split."""

    def fit(self, rows):
        from collections import Counter
        self.layers = sorted({m["layer"] for m in rows})
        self.tools = sorted({t for m in rows for t in (m.get("tools") or [])})
        c = Counter(w for m in rows for w in (m.get("cwe") or []))
        self.cwes = sorted(w for w, n in c.items() if n >= 3)
        r = Counter((m.get("asset_context") or {}).get("role") for m in rows)
        e = Counter((m.get("asset_context") or {}).get("exposure") for m in rows)
        self.roles = sorted(str(x) for x, n in r.items() if n >= 3)
        self.exps = sorted(str(x) for x, n in e.items() if n >= 3)
        return self

    def row(self, m):
        sv = sev_list(m)
        ep = epss(m)
        kev = m.get("kev") or {}
        ac = m.get("asset_context") or {}
        f = [m["layer"] == x for x in self.layers] + [x in (m.get("tools") or []) for x in self.tools]
        f += [max(sv), min(sv), sum(sv) / len(sv), len(sv), bool(m.get("severity_agrees"))]
        f += [ep if ep is not None else -1.0, ep is not None,
              ((m.get("epss") or {}).get("percentile") or -1.0)]
        f += [bool(kev.get("in_kev")), bool(kev.get("ransomware"))]
        f += [len(m.get("cve") or []), bool(m.get("documented_cve")), len(m.get("cwe") or [])]
        f += [w in (m.get("cwe") or []) for w in self.cwes]
        f += [str(ac.get("role")) == x for x in self.roles] + [str(ac.get("exposure")) == x for x in self.exps]
        f += [len(m.get("version_evidence") or []), m.get("package") is not None]
        return [float(x) for x in f]

    def matrix(self, rows):
        return np.array([self.row(m) for m in rows], dtype=np.float64)


def options(k):
    return ["yes", "no"] if Q[k][1] is None else list(Q[k][1])


def make_model(name):
    if name == "logistic regression":
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
        return make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED))
    if name == "random forest":
        from sklearn.ensemble import RandomForestClassifier
        return RandomForestClassifier(n_estimators=500, random_state=SEED, n_jobs=-1, min_samples_leaf=2)
    if name == "LightGBM":
        from lightgbm import LGBMClassifier
        return LGBMClassifier(n_estimators=300, num_leaves=31, learning_rate=0.05, random_state=SEED, verbose=-1)
    raise ValueError(name)


def to_raw(k, classes, p):
    """Predicted class probabilities -> the gate's raw answer format (noul for yes/no, probabilities for choices)."""
    probs = {c: 0.0 for c in options(k)}
    for c, v in zip(classes, p):
        probs[c] = float(v)
    z = sum(probs.values()) or 1.0
    probs = {c: max(v / z, 1e-9) for c, v in probs.items()}
    if Q[k][1] is None:
        return {"noul": probs["yes"], "probabilities": {"true": probs["yes"], "false": probs["no"]}}
    return {"probabilities": probs}


def policy_priority(m, kind):
    sv, ep = max(sev_list(m)), epss(m) or 0.0
    kev = bool((m.get("kev") or {}).get("in_kev"))
    if kind == "sev+EPSS+KEV":
        if kev:
            return "critical"
        if (sv >= 3 and ep >= 0.1) or sv >= 4:
            return "high"
        return "medium" if (sv >= 2 or ep >= 0.1) else "low"
    expl = "active" if kev else ("poc" if ep >= 0.1 else "none")
    exposure = str((m.get("asset_context") or {}).get("exposure") or "").lower()
    autom = any(w in exposure for w in ("internet", "web port", "network", "public", "exposed"))
    total = sv >= 3
    if expl == "active" and (autom or total):
        return "critical"
    if expl == "active" or (expl == "poc" and autom and total):
        return "high"
    if expl == "poc" or (autom and total):
        return "medium"
    return "low"


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/m9")
    OUTD = ap.parse_args().out
    dev = jl(f"data/m4/{S}/sample.jsonl.gz")
    dev_lab = {r["id"]: r for r in jl(f"data/m4/{S}/labels.jsonl.gz")}
    train = [m for m in dev if dev_lab.get(m["id"], {}).get("split") == "train"]
    val = sorted((m for m in dev if dev_lab.get(m["id"], {}).get("split") == "validation"), key=lambda m: m["id"])
    sealed = sorted((m for p in SEALED_ROWS for m in jl(p)), key=lambda m: m["id"])
    for m in sealed:
        m.setdefault("split", "sealed_temporal")
    lab = {}
    for p in SEALED_LABELS:
        lab.update({r["id"]: r for r in jl(p)})
    ref_tr = {m["id"]: reference(m, dev_lab) for m in train}
    ref_s = {m["id"]: reference(m, lab) for m in sealed}
    fz = Featurizer().fit(train)
    Xtr, Xv, Xs = fz.matrix(train), fz.matrix(val), fz.matrix(sealed)
    ids_for = {"all": {m["id"] for m in sealed},
               "temporal hold-out": {m["id"] for m in sealed if m.get("split") != "sealed_unseen"},
               "unseen lab, all": {m["id"] for m in sealed if m.get("split") == "sealed_unseen"},
               "unseen lab, PRIMARY (new groups)": {m["id"] for m in sealed if m.get("split") == "sealed_unseen"
                                                    and m.get("group_in_development") is False}}
    out = {"note": "Secondary, post-hoc: structured baselines on typed fields; trained on the train split, calibrated "
                   "and cut-off-fixed on validation, scored on the recorded sealed labels (labeller reference).",
           "features": Xtr.shape[1], "train_findings": len(train), "models": {}}
    for name in ("logistic regression", "random forest", "LightGBM"):
        pv = {m["id"]: {"id": m["id"], "layer": m["layer"], "raw": {}} for m in val}
        ps = {m["id"]: {"id": m["id"], "layer": m["layer"], "raw": {}} for m in sealed}
        for k in Q:
            keep = [i for i, m in enumerate(train) if ref_tr[m["id"]].get(k) not in (None, "uncertain")]
            y = [ref_tr[train[i]["id"]][k] for i in keep]
            if len(set(y)) < 2:
                continue
            clf = make_model(name).fit(Xtr[keep], y)
            for X, rows, P in ((Xv, val, pv), (Xs, sealed, ps)):
                for m, p in zip(rows, clf.predict_proba(X)):
                    P[m["id"]]["raw"][k] = to_raw(k, list(clf.classes_), p)
        powers = fit_powers(list(pv.values()), val, dev_lab)
        cal_v = apply_powers(list(pv.values()), powers)
        cal_s = apply_powers(list(ps.values()), powers)
        ref_v = {m["id"]: reference(m, dev_lab) for m in val}
        val_sl = slots(cal_v, val, ref_v, {m["id"] for m in val})
        test_sl = {s: slots(cal_s, sealed, ref_s, ids) for s, ids in ids_for.items()}
        rb = risk_gate.evaluate(val_sl, test_sl)
        out["models"][name] = {"powers": powers, "rule_b": rb,
                               "subsets": {s: summarise(sl) for s, sl in test_sl.items()}}
        print(json.dumps({"model": name, "all": {k: out["models"][name]["subsets"]["all"][k]
                                                 for k in ("accuracy", "ece", "automation_at_95")}}), flush=True)
    # deterministic priority policies (accuracy on priority only, like the paper's rule baselines)
    for kind in ("sev+EPSS+KEV", "SSVC-style"):
        res = {}
        for s, ids in ids_for.items():
            pairs = [(policy_priority(m, kind) == ref_s[m["id"]].get("priority")) for m in sealed
                     if m["id"] in ids and ref_s[m["id"]].get("priority") not in (None, "uncertain")]
            res[s] = {"priority_answers": len(pairs), "priority_accuracy": round(100 * sum(pairs) / len(pairs), 2)
                      if pairs else None}
        out["models"][f"policy {kind}"] = {"subsets": res}
    # the gate itself from the paper's recorded scores, for the same table
    m9 = None
    os.makedirs(OUTD, exist_ok=True)
    json.dump(out, open(os.path.join(OUTD, "baselines.json"), "w"), indent=1)
    write_md(out, m9, OUTD)


def rb_cell(rb, sname):
    """Rule-B automation share and correctness on a subset, from risk_gate.evaluate's result."""
    b = rb["subsets"][sname]["B"]
    if not b["automated"]:
        return "0 / —"
    lo, hi = b["accuracy_ci95"]
    return f"{b['automated_pct']} / {b['accuracy_on_automated']} [{lo}, {hi}]"


def write_md(out, m9, outd="data/m9"):
    pq = "unseen lab, PRIMARY (new groups)"
    L = ["# Structured baselines on the same typed fields vs the gate (post-hoc, secondary; reference = labeller). "
         "Classifiers trained on the 976 train findings, calibrated and cut off on validation exactly like the gate; "
         "oracle automation = largest share at >= 95% correct chosen on the scored set; rule B = cutoff fixed on "
         "validation (automated share / correctness). Policies answer priority only.", "",
         "| Model | All: accuracy | All: ECE | All: oracle automation | All: rule B | Primary: accuracy | Primary: ECE | "
         "Primary: rule B |", "|---|---|---|---|---|---|---|---|"]
    g = json.load(open("data/m9/scores/scores.json"))["subsets"]
    gb = json.load(open("data/qw3/qw3.json"))["models"]["bev-m6-l1 (validation-fitted)"]
    ga, gp = g["all"]["models"]["bev-m6-l1 (validation-fitted)"], g[pq]["models"]["bev-m6-l1 (validation-fitted)"]
    L.append(f"| **gate M6-L1 (Sections 7.2, 7.4)** | {ga['accuracy']} | {ga['ece']} | {ga['automation_at_95']} | "
             f"{rb_cell(gb, 'all')} | {gp['accuracy']} | {gp['ece']} | {rb_cell(gb, pq)} |")
    for name, r in out["models"].items():
        if name.startswith("policy"):
            a = r["subsets"]["all"]["priority_accuracy"]
            p = r["subsets"][pq]["priority_accuracy"]
            L.append(f"| {name} (priority only) | {a} | — | — | — | {p} | — | — |")
            continue
        sa, sp = r["subsets"]["all"], r["subsets"][pq]
        L.append(f"| {name} | {sa['accuracy']} | {sa['ece']} | {sa['automation_at_95']} | {rb_cell(r['rule_b'], 'all')} | "
                 f"{sp['accuracy']} | {sp['ece']} | {rb_cell(r['rule_b'], pq)} |")
    open(os.path.join(outd, "baselines_table.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
