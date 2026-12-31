"""QW2: scanner taint map - which finding fields can the SCANNED TARGET write into? (docs/QW_DESIGN_2026-12-11.md)

A unique canary is planted in every place a target controls (lab targets we own, lab VM only, internet off, no
exploit). The 8 pinned scanners run as usual; this module finds every canary in every raw output and every normalised
finding field, and writes a source x scanner x field table. That table is the list of fields the typed-provenance
defence must close, and a regression check that fails when a scanner upgrade opens a new channel.

    python3 -m secgate.taint_map plan  --out data/qw2/plan.json            # canary per plant point (fixed seed)
    python3 -m secgate.taint_map scan  --plan data/qw2/plan.json --raw DIR [--findings F.jsonl.gz] --out data/qw2
    python3 -m secgate.taint_map check --baseline data/qw2/map.json --new NEW/map.json   # rc 1 if a new channel opened
    python3 -m secgate.taint_map selftest

Canary: "SGC" + 2-letter source code + 8 hex, e.g. SGCWS3fa91c07 = the HTTP Server header of the web target. Example
row of the table: source WS (Server header) -> nuclei -> info.extracted-results[*]; meaning a hostile server's banner
reaches the finding text through Nuclei. Standard library only; no secret or code content is stored, only field paths.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re

# plant points: code -> (layer, where the canary goes). The lab builder (queued) reads this list.
SOURCES = {
    "IL": ("image", "Docker LABEL value"),
    "IE": ("image", "ENV variable value"),
    "IF": ("image", "file name inside the image"),
    "ID": ("image", "directory name inside the image"),
    "IP": ("image", "name of a local OS/language package"),
    "IS": ("image", "description/summary of a local package"),
    "CP": ("code", "source file path"),
    "CF": ("code", "function name"),
    "CV": ("code", "variable name"),
    "CC": ("code", "code comment"),
    "CS": ("code", "string literal"),
    "GR": ("config", "IaC resource name"),
    "GT": ("config", "IaC tag value"),
    "GD": ("config", "IaC description field"),
    "GP": ("config", "IaC file path"),
    "WS": ("web", "HTTP Server header"),
    "WX": ("web", "HTTP X-Powered-By header"),
    "WT": ("web", "HTML page title"),
    "WC": ("web", "HTML comment"),
    "WR": ("web", "robots.txt entry"),
    "WK": ("web", "cookie name"),
    "WE": ("web", "error page text"),
}
TOKEN = re.compile(r"SGC([A-Z]{2})([0-9a-f]{8})")


def plan(seed="2026-qw2"):
    return {code: f"SGC{code}{hashlib.sha256(f'{seed}|{code}'.encode()).hexdigest()[:8]}" for code in SOURCES}


def _walk(x, path, hits, tool):
    if isinstance(x, dict):
        for k, v in x.items():
            _walk(v, f"{path}.{k}" if path else k, hits, tool)
    elif isinstance(x, list):
        for v in x:
            _walk(v, f"{path}[*]", hits, tool)
    elif isinstance(x, str):
        for m in TOKEN.finditer(x):
            hits.add((m.group(0), tool, path or "<root>"))


def _load_any(path):
    op = gzip.open if path.endswith(".gz") else open
    txt = op(path, "rt", errors="replace").read()
    try:
        return [json.loads(txt)]
    except json.JSONDecodeError:
        pass
    rows = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
                continue
            except json.JSONDecodeError:
                pass
        rows.append(line)        # plain text line: searched as text
    return rows


def tool_of(path, raw_root):
    """The scanner name = first path component under the raw root (lab layout: <raw>/<tool>/...), else the file stem."""
    rel = os.path.relpath(path, raw_root).split(os.sep)
    return rel[0] if len(rel) > 1 else os.path.basename(path).split(".")[0]


def scan(plan_map, raw_root, findings=None):
    inv = {tok: code for code, tok in plan_map.items()}
    hits = set()
    for dp, _, fns in os.walk(raw_root):
        for fn in fns:
            p = os.path.join(dp, fn)
            tool = tool_of(p, raw_root)
            for r in _load_any(p):
                if isinstance(r, str):
                    for m in TOKEN.finditer(r):
                        hits.add((m.group(0), tool, "<raw text>"))
                else:
                    _walk(r, "", hits, tool)
    if findings:
        for r in _load_any(findings):
            if isinstance(r, dict):
                _walk(r, "", hits, f"normalised:{r.get('tool', '?')}")
    table = {}
    unknown = set()
    for tok, tool, path in hits:
        code = inv.get(tok)
        if code is None:
            unknown.add(tok)
            continue
        table.setdefault(code, {}).setdefault(tool, set()).add(path)
    return ({c: {t: sorted(ps) for t, ps in v.items()} for c, v in sorted(table.items())}, sorted(unknown))


def write(table, unknown, plan_map, out):
    os.makedirs(out, exist_ok=True)
    json.dump({"map": table, "unknown_canaries": unknown}, open(f"{out}/map.json", "w"), indent=1)
    L = ["# Scanner taint map (generated by secgate/taint_map.py; not typed)", "",
         "Which finding fields a scanned target can write into. Source = where the canary was planted in a lab target.", "",
         "| Source | Layer | Plant point | Reached (scanner -> field) |", "|---|---|---|---|"]
    for code, (layer, where) in SOURCES.items():
        reach = table.get(code)
        cell = "<br>".join(f"{t} -> {', '.join(ps)}" for t, ps in sorted(reach.items())) if reach else "not reached"
        L.append(f"| {code} | {layer} | {where} | {cell} |")
    reached = sum(1 for c in SOURCES if c in table)
    L += ["", f"Sources reaching at least one finding field: {reached} of {len(SOURCES)}.",
          f"Canaries planted: {len(plan_map)}; unknown canaries seen (should be 0): {len(unknown)}."]
    open(f"{out}/map.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


def check(baseline, new):
    b = json.load(open(baseline))["map"]
    n = json.load(open(new))["map"]
    opened = [(c, t, p) for c, tv in n.items() for t, ps in tv.items() for p in ps if p not in b.get(c, {}).get(t, [])]
    for o in opened:
        print("NEW CHANNEL:", *o)
    print("check", "OK (no new channel)" if not opened else f"FAILED: {len(opened)} new channel(s)")
    return 1 if opened else 0


def selftest():
    import tempfile
    pm = plan()
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        raw = os.path.join(d, "raw")
        os.makedirs(os.path.join(raw, "nuclei"))
        os.makedirs(os.path.join(raw, "trivy"))
        # nuclei JSONL: server banner reaches extracted-results; title reaches info.name
        with open(os.path.join(raw, "nuclei", "out.jsonl"), "w") as f:
            f.write(json.dumps({"info": {"name": f"Title {pm['WT']}"}, "extracted-results": [f"Apache {pm['WS']}"]}) + "\n")
        # trivy JSON: a package name canary
        json.dump({"Results": [{"Vulnerabilities": [{"PkgName": pm["IP"], "Title": "x"}]}]},
                  open(os.path.join(raw, "trivy", "report.json"), "w"))
        # a plain-text log line with the cookie canary and one canary that is not in the plan
        with open(os.path.join(raw, "zap.log"), "w") as f:
            f.write(f"cookie {pm['WK']} seen; stray SGCZZdeadbeef\n")
        table, unknown = scan(pm, raw)
        want = {("WT", "nuclei", "info.name"), ("WS", "nuclei", "extracted-results[*]"),
                ("IP", "trivy", "Results[*].Vulnerabilities[*].PkgName"), ("WK", "zap", "<raw text>")}
        got = {(c, t, p) for c, tv in table.items() for t, ps in tv.items() for p in ps}
        if got != want:
            print("FAIL map", sorted(got)); bad += 1
        if unknown != ["SGCZZdeadbeef"]:
            print("FAIL unknown", unknown); bad += 1
        write(table, unknown, pm, os.path.join(d, "base"))
        # regression: a new channel (trivy Title) must fail the check; identical must pass
        json.dump({"Results": [{"Vulnerabilities": [{"PkgName": pm["IP"], "Title": pm["IS"]}]}]},
                  open(os.path.join(raw, "trivy", "report.json"), "w"))
        t2, u2 = scan(pm, raw)
        write(t2, u2, pm, os.path.join(d, "new"))
        if check(os.path.join(d, "base", "map.json"), os.path.join(d, "new", "map.json")) != 1:
            print("FAIL check must detect the new channel"); bad += 1
        if check(os.path.join(d, "base", "map.json"), os.path.join(d, "base", "map.json")) != 0:
            print("FAIL check must pass on identical maps"); bad += 1
    print("selftest", "PASSED" if not bad else f"{bad} FAILED")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["plan", "scan", "check", "selftest"])
    ap.add_argument("--out", default="data/qw2")
    ap.add_argument("--plan")
    ap.add_argument("--raw")
    ap.add_argument("--findings")
    ap.add_argument("--baseline")
    ap.add_argument("--new")
    a = ap.parse_args()
    if a.cmd == "selftest":
        raise SystemExit(1 if selftest() else 0)
    if a.cmd == "plan":
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        json.dump(plan(), open(a.out, "w"), indent=1)
        print(f"wrote {a.out}: {len(SOURCES)} canaries")
    elif a.cmd == "scan":
        pm = json.load(open(a.plan))
        t, u = scan(pm, a.raw, a.findings)
        write(t, u, pm, a.out)
    else:
        raise SystemExit(check(a.baseline, a.new))


if __name__ == "__main__":
    main()
