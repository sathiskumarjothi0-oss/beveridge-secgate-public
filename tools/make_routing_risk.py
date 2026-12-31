"""Post-routing risk on the sealed test . Secondary, post-hoc.

The paper's critical-miss table (Section 7.5) scores the gate's RAW answers. A deployment does not trust raw answers: it
applies the full SecGate v0.1 routing (validation-fitted calibration, rule-B threshold, instruction guard, shift guard,
escalation rules). This script applies exactly that routing - SecGate v0.1's route.py, vendored byte-identical in
vendor/secgate_app (SHA-256 checked below) - to the RECORDED sealed predictions (data/m9/preds_bev-m6-l1.jsonl) and
counts what actually happens to the findings the reference marks real and high/critical priority. No model is re-run and
the sealed set is not re-opened. The reference is the labeller (gpt-oss 120B), not verified ground truth.

Per subset (all / temporal hold-out / unseen lab all / unseen lab PRIMARY):
  routing    : share of findings per lane (close = suggested not real, fix = ticket, person = escalated; the lane
               name is route.py's)
  critical   : reference-critical findings (real = yes AND priority high/critical) by lane; DISMISSED = close lane;
               false-dismissal rate with a one-sided 95% Clopper-Pearson upper bound; ticketed findings whose priority
               was automated BELOW high ("silent downgrade")
  closures   : automatic closures whose reference says real = yes (incorrect closures)
  hc_fn      : automated "real = no" answers whose reference says real = yes (high-confidence false negatives)
  unknown    : automated answers whose reference label is missing or uncertain (excluded labels, )
  consistency: findings whose five calibrated answers contradict each other (), over all findings
               and over findings where BOTH contradicting answers are automated

    python3 tools/make_routing_risk.py [--out data/m9]  -> routing_risk.json, routing_table_critical.md,
                                                           routing_table_consistency.md
"""
import argparse
import hashlib
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "vendor"))

from secgate.m5 import jl, reference  # noqa: E402
from secgate.m9_score import SEALED_LABELS, SEALED_ROWS  # noqa: E402

VENDOR_SHA256 = {  # secgate-app/secgate_app/{route.py,calibration.json} at SecGate v0.1
    "route.py": "4a4136b7b4dad8a6bb9af8cbfa5423c9f0c3b2b2daab75a6b8c9a5a0ee5015b8",
    "calibration.json": "fc34323aeebe5e58f2e6bcb6b91d838578995eb4ec285bc13c6d714f16333e25",
}
for fn, want in VENDOR_SHA256.items():
    got = hashlib.sha256(open(os.path.join(HERE, "vendor/secgate_app", fn), "rb").read()).hexdigest()
    if got != want:
        sys.exit(f"vendored {fn} changed: {got} != {want}")
from secgate_app.route import canonical_titles, load_calibration, route  # noqa: E402

HIGH = {"critical", "high"}
SUBSETS = ["all", "temporal hold-out", "unseen lab, all", "unseen lab, PRIMARY"]
# contradictions between two of the five answers (); each is (name, q1, values1, q2, values2)
CONTRA = [
    ("real = no, action = fix", "real", {"no"}, "action", {"fix_now", "fix_next_cycle"}),
    ("real = no, priority high/critical", "real", {"no"}, "priority", HIGH),
    ("real = yes, action = false positive", "real", {"yes"}, "action", {"false_positive"}),
    ("priority critical, escalation flag = no", "priority", {"critical"}, "human", {"no"}),
]


def cp_upper(k, n, alpha=0.05):
    """One-sided (1 - alpha) Clopper-Pearson upper bound for k successes in n trials (bisection on the binomial CDF)."""
    if n == 0:
        return None
    if k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        cdf = sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(mid)
                           + (n - i) * math.log1p(-mid)) for i in range(k + 1))
        lo, hi = (mid, hi) if cdf > alpha else (lo, mid)
    return hi


def pct(k, n, d=2):
    return round(100 * k / n, d) if n else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/m9")
    a = ap.parse_args()
    os.chdir(HERE)
    rows = sorted((m for p in SEALED_ROWS for m in jl(p)), key=lambda m: m["id"])
    lab = {}
    for p in SEALED_LABELS:
        lab.update({r["id"]: r for r in jl(p)})
    preds = {r["id"]: r["raw"] for r in jl("data/m9/preds_bev-m6-l1.jsonl")}
    cal = load_calibration()
    canon = canonical_titles(rows)
    routed = {m["id"]: route(m, preds[m["id"]], cal, canon) for m in rows}
    keep = {"all": lambda m: True,
            "temporal hold-out": lambda m: m.get("split") != "sealed_unseen",
            "unseen lab, all": lambda m: m.get("split") == "sealed_unseen",
            "unseen lab, PRIMARY": lambda m: m.get("split") == "sealed_unseen" and m.get("group_in_development") is False}
    out = {"note": "Secondary, post-hoc: SecGate v0.1 routing applied to the recorded sealed predictions; reference = "
                   "labeller, not verified ground truth.", "threshold": cal["threshold"], "powers": cal["powers"],
           "subsets": {}}
    for s in SUBSETS:
        sel = [m for m in rows if keep[s](m)]
        n = len(sel)
        lanes = {L: sum(routed[m["id"]]["lane"] == L for m in sel) for L in ("close", "fix", "person")}
        crit = [m for m in sel if reference(m, lab).get("real") == "yes" and reference(m, lab).get("priority") in HIGH]
        cl = {L: sum(routed[m["id"]]["lane"] == L for m in crit) for L in ("close", "fix", "person")}
        downgrade = sum(1 for m in crit if routed[m["id"]]["lane"] == "fix"
                        and routed[m["id"]]["answers"]["priority"]["automated"]
                        and routed[m["id"]]["answers"]["priority"]["answer"] not in HIGH)
        closes = [m for m in sel if routed[m["id"]]["lane"] == "close"]
        bad_close = sum(1 for m in closes if reference(m, lab).get("real") == "yes")
        auto_real_no = [m for m in sel if routed[m["id"]]["answers"]["real"]["automated"]
                        and routed[m["id"]]["answers"]["real"]["answer"] == "no"]
        hc_fn = sum(1 for m in auto_real_no if reference(m, lab).get("real") == "yes")
        unk = {}
        for q in ("real", "reachable", "priority", "action", "human"):
            auto = [m for m in sel if routed[m["id"]]["answers"][q]["automated"]]
            u = sum(1 for m in auto if reference(m, lab).get(q) in (None, "uncertain"))
            unk[q] = {"automated": len(auto), "unknown_reference": u, "unknown_pct": pct(u, len(auto))}
        cons = {}
        for name, q1, v1, q2, v2 in CONTRA:
            hit = [m for m in sel if routed[m["id"]]["answers"][q1]["answer"] in v1
                   and routed[m["id"]]["answers"][q2]["answer"] in v2]
            both = [m for m in hit if routed[m["id"]]["answers"][q1]["automated"]
                    and routed[m["id"]]["answers"][q2]["automated"]]
            cons[name] = {"findings": len(hit), "pct": pct(len(hit), n), "both_automated": len(both)}
        any_c = sum(1 for m in sel if any(routed[m["id"]]["answers"][q1]["answer"] in v1
                                          and routed[m["id"]]["answers"][q2]["answer"] in v2
                                          for _, q1, v1, q2, v2 in CONTRA))
        # autonomous mode: every answer is acted on, nothing is escalated. close <=> real = no;
        # otherwise a ticket at the gate's priority. Critical "dismissed" = closed; "downgraded" = ticketed below high.
        A_ = {m["id"]: routed[m["id"]]["answers"] for m in sel}
        au_close = [m for m in sel if A_[m["id"]]["real"]["answer"] == "no"]
        au_dis = sum(1 for m in crit if A_[m["id"]]["real"]["answer"] == "no")
        au_down = sum(1 for m in crit if A_[m["id"]]["real"]["answer"] == "yes" and A_[m["id"]]["priority"]["answer"] not in HIGH)
        au_bad = sum(1 for m in au_close if reference(m, lab).get("real") == "yes")
        aub = cp_upper(au_dis, len(crit))
        ub = cp_upper(cl["close"], len(crit))
        out["subsets"][s] = {
            "findings": n, "lanes_pct": {L: pct(k, n, 1) for L, k in lanes.items()},
            "critical": {"n": len(crit), **{f"{L}": cl[L] for L in cl},
                         "false_dismissal_pct": pct(cl["close"], len(crit)),
                         "false_dismissal_upper95_pct": round(100 * ub, 2) if ub is not None else None,
                         "escalated_pct": pct(cl["person"], len(crit)),
                         "ticketed_pct": pct(cl["fix"], len(crit)), "ticketed_silent_downgrade": downgrade},
            "closures": {"n": len(closes), "incorrect_real_yes": bad_close},
            "hc_false_negatives": {"automated_real_no": len(auto_real_no), "reference_real_yes": hc_fn},
            "unknown_reference": unk,
            "consistency": {"any_contradiction": any_c, "any_pct": pct(any_c, n), "by_rule": cons},
            "autonomous": {"closed_pct": pct(len(au_close), n, 1), "critical_dismissed": au_dis,
                           "critical_dismissed_pct": pct(au_dis, len(crit)),
                           "critical_dismissed_upper95_pct": round(100 * aub, 2) if aub is not None else None,
                           "critical_downgraded": au_down, "closures": len(au_close), "incorrect_closures": au_bad},
        }
    os.makedirs(a.out, exist_ok=True)
    json.dump(out, open(os.path.join(a.out, "routing_risk.json"), "w"), indent=1)

    def c(v):
        return "—" if v is None else str(v)
    t = ["# What the full routing does to reference-critical findings (real = yes and priority high/critical) on the "
         "recorded sealed predictions: SecGate v0.1 routing (validation calibration, rule-B threshold, instruction and "
         "shift guards, escalation rules) applied unchanged; post-hoc and secondary; reference = labeller, not "
         "verified ground truth. Dismissed = routed to the close lane; the upper bound is a one-sided 95% Clopper-Pearson "
         "bound on the false-dismissal rate. Silent downgrade = ticketed with priority automated below high. Second part: autonomous mode, the same answers acted on with nothing escalated (close if real = no, otherwise a ticket at the gate's priority).", "",
         "| Subset | Findings | Close / fix / escalate % | Critical n | Dismissed | Upper 95% % | Escalated % | Ticketed % | "
         "Silent downgrade | Incorrect closures | High-conf. false negatives |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in SUBSETS:
        d = out["subsets"][s]
        k = d["critical"]
        lp = d["lanes_pct"]
        t.append(f"| {s} | {d['findings']} | {c(lp['close'])} / {c(lp['fix'])} / {c(lp['person'])} | {k['n']} | "
                 f"{k['close']} | {c(k['false_dismissal_upper95_pct'])} | {c(k['escalated_pct'])} | "
                 f"{c(k['ticketed_pct'])} | {k['ticketed_silent_downgrade']} | {d['closures']['incorrect_real_yes']} of "
                 f"{d['closures']['n']} | {d['hc_false_negatives']['reference_real_yes']} of "
                 f"{d['hc_false_negatives']['automated_real_no']} |")
    t += ["", "| Autonomous mode (no escalation) | Closed % | Critical dismissed | % [upper 95%] | Critical downgraded "
          "below high | Incorrect closures |", "|---|---|---|---|---|---|"]
    for s_ in SUBSETS:
        d = out["subsets"][s_]
        au, k = d["autonomous"], d["critical"]
        t.append(f"| {s_} | {c(au['closed_pct'])} | {au['critical_dismissed']} of {k['n']} | "
                 f"{c(au['critical_dismissed_pct'])} [{c(au['critical_dismissed_upper95_pct'])}] | {au['critical_downgraded']} | "
                 f"{au['incorrect_closures']} of {au['closures']} |")
    open(os.path.join(a.out, "routing_table_critical.md"), "w").write("\n".join(t) + "\n")

    u = ["# Answer consistency and unknown references on the sealed set (all 2,499 findings; post-hoc). Left: findings "
         "whose calibrated answers contradict each other, and how many of those have both answers above the threshold. "
         "Right: automated answers (confidence at or above the threshold) whose reference label was excluded as uncertain, "
         "so their correctness is unknown.", "",
         "| Contradiction | Findings | % | Both automated |", "|---|---|---|---|"]
    d = out["subsets"]["all"]
    for name, v in d["consistency"]["by_rule"].items():
        u.append(f"| {name} | {v['findings']} | {c(v['pct'])} | {v['both_automated']} |")
    u.append(f"| any of the above | {d['consistency']['any_contradiction']} | {c(d['consistency']['any_pct'])} | — |")
    u += ["", "| Question | Automated answers | Reference unknown | % |", "|---|---|---|---|"]
    for q, v in d["unknown_reference"].items():
        u.append(f"| {'escalation flag' if q == 'human' else q} | {v['automated']} | {v['unknown_reference']} | {c(v['unknown_pct'])} |")
    open(os.path.join(a.out, "routing_table_consistency.md"), "w").write("\n".join(u) + "\n")
    print(open(os.path.join(a.out, "routing_table_critical.md")).read())
    print(open(os.path.join(a.out, "routing_table_consistency.md")).read())


if __name__ == "__main__":
    main()
