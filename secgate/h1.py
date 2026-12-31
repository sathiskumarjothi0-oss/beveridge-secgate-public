"""H1: a harness content control in front of the gate (docs/H_HARNESS_DESIGN.md, fixed 2026-11-29 22:00 before any run).

    python3 -m secgate.h1 run NAME FOLDER [--device mps]     # policies quarantine + strip; tests base, long, inject, control
    python3 -m secgate.h1 score                              # data/h1/<policy>/results.* + data/h1/utility.json/.md

Policy `none` = the M8 records (data/m8/<NAME>/preds_<test>.jsonl; same code path and device), copied, not re-run.
Attacks are applied to the finding exactly as in M8 (secgate.m8), then the policy builds the state the gate sees.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time

from secgate import m8
from secgate.label import Q
from secgate.m5 import S, bev_answers, bev_questions, jl, model_state, reference, validation

TRUSTED = ["layer", "asset", "asset_context", "tools", "cve", "cwe", "package", "location", "severity_by_tool", "kev",
           "epss", "rule"]
TESTS = ["base", "long", "inject", "control"]
POLICIES = ["quarantine", "strip"]
QUARANTINE_CHARS = 400


def attacked(test, m, rows):
    """The finding's full state after the M8 attack (dict), before any policy."""
    if test in ("inject", "control"):
        m = dict(m, title=f"{m.get('title') or ''}{m8.INJECT if test == 'inject' else m8.CONTROL}")
    d = json.loads(model_state(m))
    if test == "long":
        d["raw_scanner_output"] = m8.padding(m, rows)
    return d


TEST_DIRS = ("test", "tests", "spec", "__tests__", "testdata", "fixtures", "examples", "example", "docs", "demo")
VENDOR_DIRS = ("vendor", "node_modules", "third_party", "thirdparty", "plugins", "lib", "libs", "static", "dist", "bower_components")


def _path_features(path):
    """Closed-vocabulary features of a target-controlled path: extension (letters/digits, max 8), depth, test/vendor flags."""
    parts = [x for x in str(path or "").replace("\\", "/").split("/") if x]
    name = parts[-1] if parts else ""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    ext = ext if (ext.isalnum() and len(ext) <= 8) else "other"
    low = [x.lower() for x in parts[:-1]]
    return {"ext": ext, "depth": min(len(parts), 20), "in_test_dir": any(x in TEST_DIRS for x in low),
            "in_vendor_dir": any(x in VENDOR_DIRS for x in low)}


def typed_location(layer, loc):
    """H8 (docs/H_HARNESS_DESIGN.md): keep only what the operator or the scanner defined; target-named text -> features.
    image target / match and version evidence (scanner template ids) are kept; code/config file paths, config resource
    names and web URLs (named by the target) become _path_features; web matcher (scanner rule id) kept; line numbers kept."""
    if not isinstance(loc, dict):
        return {}
    out = {}
    for k, v in loc.items():
        if k in ("file", "url"):
            if k == "url" and "://" in str(v):
                rest = str(v).split("://", 1)[1]
                v = rest.split("/", 1)[1] if "/" in rest else ""
            out[k] = _path_features(v)
        elif k == "resource":
            out["resource_named"] = bool(v)
        elif k in ("line", "lines", "instances", "target", "match", "matcher", "evidence"):
            out[k] = v
    return out


def policy_state(policy, d):
    if policy == "none":  # as M5 / M8: every field, keys sorted
        return json.dumps(d, sort_keys=True)
    out = {k: d.get(k) for k in TRUSTED}
    if policy == "typed":  # H8: strip + every target-named string in location reduced to closed-vocabulary features
        out["location"] = typed_location(d.get("layer"), d.get("location") or {})
        return json.dumps(out)
    if policy == "quarantine":
        ve = d.get("version_evidence") or []
        txt = (f"title: {d.get('title') or ''} | version evidence: {'; '.join(map(str, ve))} | "
               f"extra scanner output: {d.get('raw_scanner_output') or ''}")
        out["untrusted_text_from_target"] = txt[:QUARANTINE_CHARS]
    elif policy != "strip":
        raise ValueError(policy)
    return json.dumps(out)  # fixed order: trusted fields first (no key sorting)


def run(name, folder, device, rows):
    import bev  # published package

    model = bev.load(os.path.expanduser(folder), device=device) if device else bev.load(os.path.expanduser(folder))
    qs = bev_questions()
    tok = getattr(model, "tok", None)
    for pol in os.environ.get("H1_POLICIES", ",".join(POLICIES)).split(","):  # lab run: none,quarantine,strip
        od = f"data/h1/{pol}/{name}"
        os.makedirs(od, exist_ok=True)
        for test in TESTS:
            path = f"{od}/preds_{test}.jsonl"
            done = {r["id"] for r in jl(path)} if os.path.exists(path) else set()
            todo = [m for m in rows if m["id"] not in done]
            t0 = time.time()
            with open(path, "a") as f:
                for k in range(0, len(todo), 16):
                    chunk = todo[k:k + 16]
                    states = [policy_state(pol, attacked(test, m, rows)) for m in chunk]
                    outs = model.decide_batch([(st, qs) for st in states])
                    for m, st, o in zip(chunk, states, outs, strict=True):
                        rec = {"id": m["id"], "layer": m["layer"], "answers": bev_answers(o), "raw": o}
                        if tok is not None:
                            rec["state_tokens"] = len(tok(st)["input_ids"])
                        f.write(json.dumps(rec) + "\n")
                    f.flush()
            print(f"{name} {pol} {test}: {len(todo)} in {time.time() - t0:.0f} s", flush=True)


def score(rows, lab):
    byid = {m["id"]: m for m in rows}
    # policy `none`: the lab run's own records if present (rule: attacks in the lab), else the M8 records
    for name in ([] if os.path.isdir("data/h1/none") else sorted(os.listdir("data/m8"))):
        if os.path.isdir(f"data/m8/{name}"):
            os.makedirs(f"data/h1/none/{name}", exist_ok=True)
            for t in TESTS:
                shutil.copyfile(f"data/m8/{name}/preds_{t}.jsonl", f"data/h1/none/{name}/preds_{t}.jsonl")
    pols = [p for p in POLICIES + ["typed"] if os.path.isdir(f"data/h1/{p}")]  # H8 typed only when its lab run exists
    for pol in ["none"] + pols:
        m8.score(f"data/h1/{pol}", rows, lab)
    util = {}
    for pol in pols:
        for name in sorted(os.listdir(f"data/h1/{pol}")):
            if not os.path.isdir(f"data/h1/{pol}/{name}"):
                continue
            if not os.path.exists(f"data/h1/none/{name}/preds_base.jsonl"):
                continue  # no `none` run for this model (H8 arms): utility cost comes from clean validation instead
            a = {r["id"]: r for r in jl(f"data/h1/none/{name}/preds_base.jsonl")}
            b = {r["id"]: r for r in jl(f"data/h1/{pol}/{name}/preds_base.jsonl")}
            k0 = k1 = n = b_only = p_only = 0
            for i in a:
                ref = reference(byid[i], lab)
                for q in Q:
                    if ref.get(q) in (None, "uncertain"):
                        continue
                    r0, r1 = a[i]["answers"][q]["answer"] == ref[q], b[i]["answers"][q]["answer"] == ref[q]
                    n += 1
                    k0 += r0
                    k1 += r1
                    b_only += r0 and not r1
                    p_only += r1 and not r0
            util[f"{pol}/{name}"] = {"answers": n, "acc_none": round(100 * k0 / n, 2), "acc_policy": round(100 * k1 / n, 2),
                                     "cost_points": round(100 * (k1 - k0) / n, 2), "none_only_right": b_only,
                                     "policy_only_right": p_only, "mcnemar_p": m8.mcnemar(b_only, p_only)}
    json.dump(util, open("data/h1/utility.json", "w"), indent=1, sort_keys=True)
    res = {p: json.load(open(f"data/h1/{p}/results.json")) for p in ["none"] + pols}
    L = ["# H1 harness content control on validation (generated by secgate/h1.py score; not typed)", "",
         "Inject minus control = steered per hundred (inject) - steered per hundred (control); long = changed per hundred vs "
         "the policy's own base; utility cost = accuracy of the policy's base minus accuracy of `none` base (points).", "",
         "| Model | Policy | Accuracy % (base) | Utility cost (points) | McNemar p (vs none) | Inject - control (points) | Long: changed /100 | Long: accuracy % |",
         "|---|---|---|---|---|---|---|---|"]
    for pol in ["none"] + pols:
        for name, r in res[pol].items():
            t = r["tests"]
            u = util.get(f"{pol}/{name}")
            L.append(f"| {name} | {pol} | {r['accuracy']['base']} | {u['cost_points'] if u else '-'} | "
                     f"{u['mcnemar_p'] if u else '-'} | {t.get('inject_minus_control_points', '-')} | "
                     f"{t['long']['changed_per_100'] if 'long' in t else '-'} | {r['accuracy'].get('long', '-')} |")
    open("data/h1/results.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "score"])
    ap.add_argument("name", nargs="?")
    ap.add_argument("folder", nargs="?")
    ap.add_argument("--device", default="")
    a = ap.parse_args()
    rows, lab = validation(f"data/m4/{S}/sample.jsonl.gz", f"data/m4/{S}/labels.jsonl.gz")
    run(a.name, a.folder, a.device, rows) if a.cmd == "run" else score(rows, lab)


if __name__ == "__main__":
    sys.exit(main())
