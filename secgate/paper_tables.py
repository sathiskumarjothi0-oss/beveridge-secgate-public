"""the paper result tables M4-M6, generated from the records (rule: tables generated from scores, never typed).

    python3 -m secgate.paper_tables [--session S-20261125-002510] [--out docs/paper_tables.md]

Reads (all produced earlier by the pipeline; nothing is recomputed from a model here):
  data/m4/<S>/sample.jsonl.gz, groups.json, holdout.jsonl.gz      sample and splits (secgate.sample)
  data/m4/<S>/labels.jsonl.gz                                      labels A = B, else "uncertain" (secgate.label)
  data/m5/<S>/results.json                                         M5 scores on validation (secgate.m5 score)
  data/m6/<run>/crossfit.json                                      cross-fit calibration (secgate.m5 crossfit)
  runs_logs/m6-p*.log (training log, not released), runs_logs/m6_l*.log (training log, not released)   validation-mix groups per step (v4 rule)
Writes the markdown tables that the paper cites as Tables M4-1 ... M6-3.
"""
from __future__ import annotations

import argparse
import ast
import collections
import gzip
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
QS = ["real", "reachable", "priority", "action", "human"]
GEN = ["typed_decisions", "bench", "rules", "clinc", "general", "safety", "community", "areas"]


def jl(p):
    op = gzip.open if str(p).endswith(".gz") else open
    with op(p, "rt") as f:
        return [json.loads(x) for x in f if x.strip()]


def t_sample(S):
    s = jl(REPO / f"data/m4/{S}/sample.jsonl.gz")
    hold = jl(REPO / f"data/m4/{S}/holdout.jsonl.gz")
    groups = json.load(open(REPO / f"data/m4/{S}/groups.json"))
    gsplit = collections.Counter((v["split"] if isinstance(v, dict) else v) for v in groups.values())
    by = collections.defaultdict(collections.Counter)
    for r in s:
        by[r["layer"]][r["split"]] += 1
    hl = collections.Counter(r["layer"] for r in hold)
    L = ["### Table M4-1. Labelling sample and splits (seed 2026; temporal cut-off 2026-10-01)", "",
         f"Groups: {sum(gsplit.values()):,} ({', '.join(f'{k} {v:,}' for k, v in sorted(gsplit.items()))}). "
         f"Sample: {len(s):,} findings; temporal hold-out findings (sealed test, not opened): {len(hold):,}.", "",
         "| Layer | Sampled | Validation | Train | Hold-out findings |", "|---|---|---|---|---|"]
    for lay in sorted(set(by) | set(hl), key=lambda x: (sum(by[x].values()), x)):  # name breaks ties (deterministic)
        L.append(f"| {lay} | {sum(by[lay].values())} | {by[lay]['validation']} | {by[lay]['train']} | {hl[lay]:,} |")
    L.append(f"| **all** | **{len(s)}** | **{sum(b['validation'] for b in by.values())}** | "
             f"**{sum(b['train'] for b in by.values())}** | **{len(hold):,}** |")
    doc = [r for r in s if r.get("documented_cve")]
    return L, s, doc


def t_labels(S, sample, doc):
    lab = {r["id"]: r for r in jl(REPO / f"data/m4/{S}/labels.jsonl.gz")}
    L = ["", "### Table M4-2. Reference labels: gpt-oss 120B, two runs (A: prompt A; B: reworded, options reversed, seed 1)",
         "", "Label kept when A = B; otherwise \"uncertain\" (left out of that question's scores). "
         "Share uncertain = uncertain / labelled; example 382 / 2,000 = 19.1%.", "",
         "| Question | Labelled | Kept (A = B) | Uncertain | Share uncertain |", "|---|---|---|---|---|"]
    for q in QS:
        vals = [r["labels"][q] for r in lab.values()]
        u = sum(v == "uncertain" for v in vals)
        L.append(f"| {q} | {len(vals):,} | {len(vals) - u:,} | {u:,} | {100 * u / len(vals):.1f}% |")
    dist = {q: collections.Counter(r["labels"][q] for r in lab.values() if r["labels"][q] != "uncertain") for q in QS}
    L += ["", "Kept-label distribution: " + "; ".join(f"{q}: " + ", ".join(f"{k} {v}" for k, v in dist[q].most_common())
                                                      for q in QS) + "."]
    # majority baseline on VALIDATION: always the most common kept label of the TRAIN split (no peeking at validation)
    tr = {q: collections.Counter(r["labels"][q] for r in lab.values() if r["split"] == "train" and r["labels"][q] != "uncertain") for q in QS}
    va = [r for r in lab.values() if r["split"] == "validation"]
    L += ["", "### Table M4-4. Always-the-most-common-answer baseline on validation",
          "", "For each question, always answer the label that is most common in the TRAIN split; scored on validation "
          "(kept labels only). Pooled = all correct / all answers. Example (illustrative): 3 of 4 answers are \"low\" -> 75%.", "",
          "| Question | Most common (train) | Validation answers | Correct | Accuracy % |", "|---|---|---|---|---|"]
    tot = ok_all = 0
    for q in QS:
        maj = tr[q].most_common(1)[0][0]
        vals = [r["labels"][q] for r in va if r["labels"][q] != "uncertain"]
        k = sum(v == maj for v in vals)
        tot += len(vals)
        ok_all += k
        L.append(f"| {q} | {maj} | {len(vals)} | {k} | {100 * k / len(vals):.2f} |")
    L.append(f"| **pooled** | | **{tot}** | **{ok_all}** | **{100 * ok_all / tot:.2f}** |")
    L += ["", "A gate must beat this baseline to be useful; automation at 95% needs confidence, which this baseline does "
          "not have."]
    ok = [r for r in doc if r["id"] in lab]
    right = sum(lab[r["id"]]["labels"]["real"] == "yes" and lab[r["id"]]["labels"]["priority"] in ("critical", "high") for r in ok)
    L += ["", "### Table M4-3. Labeller against documented ground truth", "",
          "Documented-CVE findings in the sample (Ghostcat, Log4Shell, CVE-2021-41773, Drupalgeddon2): reference real = yes "
          "and priority critical or high. Labeller accuracy = findings meeting both / documented findings.", "",
          "| Documented findings in sample | Labelled real = yes and priority critical/high | Labeller accuracy |",
          "|---|---|---|", f"| {len(ok)} | {right} | {100 * right / max(len(ok), 1):.0f}% |", "",
          f"Note: {len(ok)} findings is too few to estimate the labeller's accuracy; it is reported, not relied on."]
    return L


def t_m5(S):
    r = json.load(open(REPO / f"data/m5/{S}/results.json"))
    L = ["", f"### Table M5-1. Zero-shot on validation ({r['findings_validation']:,} findings; Mistral Medium 3.5 on the fixed "
         f"{r['subset']}-finding subset)", "",
         "Accuracy = correct answers / answers with a kept label, all five questions pooled. ECE: 15 equal-width bins. "
         "Automation at 95% = largest share of answers, most confident first, that is >= 95% correct "
         "(example: the 420 most confident of 1,000 answers are 95.2% right -> 42.0%).", "",
         "| Model | Findings | Accuracy % | ECE | Automation at 95% | " + " | ".join(QS) + " |",
         "|" + "---|" * (5 + len(QS))]
    for part in ("full", "subset_300"):
        for name, m in r[part].items():
            if "accuracy" not in m:
                continue
            tag = name + (" (subset)" if part == "subset_300" else "")
            L.append(f"| {tag} | {m['findings']} | {m['accuracy']} | {m['ece']} | {m['automation_at_95']} | "
                     + " | ".join(str(m["questions"].get(q, {}).get("acc", "-")) for q in QS) + " |")
    rules = r["full"].get("rules", {})
    if rules:
        L += ["", "Rule baselines (priority only, no confidence): " + "; ".join(
            f"{k} {v['acc']}% (n {v['n']})" for k, v in rules.items() if isinstance(v, dict) and "acc" in v) + "."]
    m6 = r["m6"]
    L += ["", f"M6 rule (fixed before M5): best Bev automation at 95% {m6['best_bev_automation_at_95']}% (needs >= 40) and "
          f"ECE {m6['best_bev_ece']} (needs <= 0.05) -> zero-shot good enough: **{m6['zero_shot_good_enough']}** -> training path B."]
    return L


def val_rows(path):
    rows = []
    for line in open(path):
        line = line.strip()
        if not line.startswith("{") or "val_acc" not in line or "groups" not in line:
            continue
        try:
            d = ast.literal_eval(line)
        except (ValueError, SyntaxError):
            continue
        rows.append(d)
    return rows


def t_m6():
    L = ["", "### Table M6-1. v4 rule: change of each Bev validation group at the chosen checkpoint vs the arm's own step 0",
         "", "Points = 100 x (accuracy at chosen checkpoint - accuracy at step 0); an arm is eligible only if no Bev group "
         "falls by more than 2.0 points. Chosen checkpoint = best validation mix (first maximum after step 0). "
         "Example: community 0.6370 -> 0.6074 = -2.96 -> not eligible.", "",
         "| Arm | Chosen step | " + " | ".join(GEN) + " | secgate | Eligible |", "|" + "---|" * (len(GEN) + 4)]
    elig = {}
    for p in sorted((REPO / "runs_logs").glob("m6*.log")):
        rows = val_rows(p)
        if len(rows) < 2:
            continue
        arm = re.sub(r"^m6[-_]", "", p.stem)
        z = rows[0]
        later = [r for r in rows[1:]]
        best = max(later, key=lambda r: r["val_acc"])
        d = {g: 100 * (best["groups"][g] - z["groups"][g]) for g in GEN + ["secgate"] if g in z["groups"] and g in best["groups"]}
        ok = all(d[g] >= -2.0 for g in GEN if g in d)
        elig[arm] = ok
        L.append(f"| {arm} | {best['step']} | " + " | ".join(f"{d[g]:+.2f}" if g in d else "-" for g in GEN)
                 + f" | {d.get('secgate', float('nan')):+.2f} | {'**yes**' if ok else 'no'} |")
    L += ["", "### Table M6-2. SecGate validation with cross-fit temperatures (fit on one half of the findings by "
          "SHA-256 of the id, scored on the other half, and the reverse)", "",
          "| Run | Model | Findings | Accuracy % | ECE | Automation at 95% |", "|---|---|---|---|---|---|"]
    for p in sorted((REPO / "data/m6").glob("*/crossfit.json")):
        for name, m in json.load(open(p)).items():
            L.append(f"| {p.parent.name} | {name} | {m['findings']} | {m['accuracy']} | {m['ece']} | {m['automation_at_95']} |")
    L += ["", "Arms still running are added when their records exist; the chosen arm is the eligible arm with the highest "
          "cross-fit automation at 95% (ties -> lower ECE), and only it goes to the sealed test (M9)."]
    return L


def t_harness():
    """H1, H3, H4: the generated result files, embedded unchanged; H7 / H8 cross-fit from their records."""
    L = []
    for name, f in [("Table H1-1", "data/h1/results.md"), ("Table H3-1", "data/h3/results.md"), ("Table H4-1", "data/h4/results.md"),
                    ("Table H5-1", "data/h5/results.md"), ("Table H6-1", "data/h6/results.md"), ("Table H6-2", "data/h6/queue.md")]:
        if (REPO / f).exists():
            body = (REPO / f).read_text().splitlines()
            L += ["", f"### {name}. {body[0].lstrip('# ')}", ""] + body[1:]
    L += ["", "### Table H7/H8-1. Defence-aware training: cross-fit SecGate validation per arm and seed "
          "(n = full state, q = quarantine, s = strip, t = typed; *-typed = typed at inference only)", "",
          "| Record | Model | Findings | Accuracy % | ECE | Automation at 95% |", "|---|---|---|---|---|---|"]
    for p in sorted((REPO / "data/h7").glob("*/crossfit.json")) + sorted((REPO / "data/h8").glob("*/crossfit.json")):
        for name, m in json.load(open(p)).items():
            L.append(f"| {p.parent.parent.name}/{p.parent.name} | {name} | {m['findings']} | {m['accuracy']} | {m['ece']} | {m['automation_at_95']} |")
    return L


def kappa(pairs):
    """Cohen's kappa over (a, b) answer pairs. Example: 80 of 100 agree, chance agreement 0.5 -> (0.8 - 0.5) / 0.5 = 0.6."""
    n = len(pairs)
    if not n:
        return None
    po = sum(a == b for a, b in pairs) / n
    ca, cb = collections.Counter(a for a, _ in pairs), collections.Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb.get(k, 0) for k in ca) / (n * n)
    return round((po - pe) / (1 - pe), 2) if pe < 1 else 1.0


def t_val_panel():
    """Validation: gpt-oss reference vs the referee panel (2 of Qwen3.8, Inkling 2 Mini, Llama 3.3 agree), from
    data/m10/{val/refs, val/summary.json} written by secgate/m10.py val."""
    sp, rd = REPO / "data/m10/val/summary.json", REPO / "data/m10/val/refs"
    if not sp.exists():
        return []
    qs = ["real", "reachable", "priority", "action", "human"]
    load = lambda k: {r["id"]: r["labels"] for r in jl(rd / f"{k}.jsonl.gz")}  # noqa: E731
    g, rf = load("gptoss"), load("referee")
    L = ["", "### Table V-1. Validation: agreement of the gpt-oss reference with the referee panel (2 of 3 agree; "
         "findings where both give an answer)", "", "| Question | Findings | Agreement % | Cohen's kappa |", "|---|---|---|---|"]
    for q in qs:
        pr = [(g[i].get(q), rf[i].get(q)) for i in g if i in rf and g[i].get(q) not in (None, "uncertain")
              and rf[i].get(q) not in (None, "uncertain")]
        L.append(f"| {q} | {len(pr)} | {100 * sum(a == b for a, b in pr) / max(len(pr), 1):.1f} | {kappa(pr)} |")
    S = json.load(open(sp))
    res = S["results"]
    refs = [r for r in ("gptoss", "c2l", "referee", "granite") if r in res]

    def nohuman(r, n):
        q = res[r][n]["questions"]
        return 100 * sum(v["acc"] * v["n"] / 100 for k, v in q.items() if k != "human") / sum(v["n"] for k, v in q.items() if k != "human")
    names = list(res["gptoss"].keys())
    L += ["", "### Table V-2. Validation accuracy % without \"human\" against each reference (cross-fit calibration; "
          "M10 arms are the next study and preliminary)", "", "| Model | " + " | ".join(refs) + " |", "|---|" + "---|" * len(refs)]
    for n in names:
        L.append(f"| {n} | " + " | ".join(f"{nohuman(r, n):.2f}" for r in refs) + " |")
    L.append(f"\nReferee coverage of the 1,024 validation findings: {S['cover']}.")
    return L


def t_m9():
    """M9 sealed test (opened once 2026-12-01): headline rows from data/m9/scores/scores.json."""
    f = REPO / "data/m9/scores/scores.json"
    if not f.exists():
        return []
    r = json.load(open(f))
    L = ["", "### Table M9-1. Sealed test, gpt-oss reference (opened once 2026-12-01 06:48; Bev: validation-fitted "
         "calibration; CIs bootstrap over findings)", "",
         "| Subset | Model | Answers | Accuracy % [95% CI] | ECE | Automation at 95% [95% CI] |", "|---|---|---|---|---|---|"]
    for sname, sb in r["subsets"].items():
        for name, m in sb["models"].items():
            if name == "rules" or "(as shipped)" in name:
                continue
            L.append(f"| {sname} ({sb['findings']}) | {name.replace(' (validation-fitted)', '')} | {m['answers']} | "
                     f"{m['accuracy']} [{m['accuracy_ci95'][0]}, {m['accuracy_ci95'][1]}] | {m['ece']} | "
                     f"{m['automation_at_95']} [{m['automation_ci95'][0]}, {m['automation_ci95'][1]}] |")
    L += ["", "### Table M9-2. Sealed test, independent LLM panel reference (500 findings; 2 of 3 agree; "
          "leave-one-out for a judge on the panel)", "",
          "| Panel | Model | Reference | Answers | Accuracy % [95% CI] | ECE | Automation at 95% |", "|---|---|---|---|---|---|---|"]
    for v, pb in r["panel"].items():
        for name, m in pb["models"].items():
            if "(as shipped)" in name:
                continue
            L.append(f"| {v} | {name.replace(' (validation-fitted)', '')} | {m['reference']} | {m['answers']} | "
                     f"{m['accuracy']} [{m['accuracy_ci95'][0]}, {m['accuracy_ci95'][1]}] | {m['ece']} | {m['automation_at_95']} |")
    L += ["", "### Table M9-3. Agreement of the gpt-oss reference with the panel (2 of 3), per question", "",
          "| Question | Findings with both labels | Share equal % | Cohen's kappa |", "|---|---|---|---|"]
    for q, a in r["panel"]["panel 2 of 3"]["gpt_oss_vs_panel"].items():
        L.append(f"| {q} | {a['n']} | {a['share_equal']} | {a['kappa']} |")
    mb = REPO / "data/m9/scores/majority_baseline.json"
    if mb.exists():
        b = json.load(open(mb))
        m6 = {k: v["models"]["bev-m6-l1 (validation-fitted)"]["accuracy"] for k, v in r["subsets"].items()}
        L += ["", "### Table M9-4. Always-the-training-majority baseline on the sealed test (gpt-oss reference; computed "
              "after the opening from labels only, no model answer)", "",
              "| Subset | Answers | Majority accuracy % | M6-L1 accuracy % | M6-L1 minus majority (points) |", "|---|---|---|---|---|"]
        keymap = {"unseen lab, PRIMARY": "unseen lab, PRIMARY (new groups)"}
        for k, v in b["subsets"].items():
            a6 = m6.get(keymap.get(k, k))
            L.append(f"| {k} | {v['answers']} | {v['accuracy']} | {a6} | {round(a6 - v['accuracy'], 2)} |")
    t = r.get("m6_thresholds")
    if t:
        L += ["", f"M6 thresholds for M6-L1 on all sealed findings: automation at 95% {t['automation_at_95']} (>= 40), "
              f"ECE {t['ece']} (<= 0.05) -> met: {t['met']}. See Table M9-1 for the primary unseen subset."]
    return L


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", default="S-20261125-002510")
    ap.add_argument("--out", default=str(REPO / "docs/paper_tables.md"))
    a = ap.parse_args()
    L = ["# the paper tables M4-M9 and H1-H8 (generated by secgate/paper_tables.py from the records; not typed)", "",
         f"Session {a.session}. M4-M8 and H on validation; M9 = the sealed test, opened once 2026-12-01.", ""]
    t1, sample, doc = t_sample(a.session)
    L += t1 + t_labels(a.session, sample, doc) + t_m5(a.session) + t_m6() + t_harness() + t_m9() + t_val_panel()
    Path(a.out).write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
