"""Keep Semgrep rule text out of the released dataset, and let a user put it back from their own copy.

Why: the lab scanned with the semgrep/semgrep-rules repository, whose rules are under the Semgrep Rules License v1.0
(use for your own internal purposes; no redistribution). A Semgrep finding's `title` is the rule's message
(`extra.message[:200]`, secgate/normalise.py), so shipping it would redistribute rule text. The release therefore
replaces each Semgrep title with a placeholder and its SHA-256; the text is restored locally from the user's own
checkout of semgrep-rules at the commit the lab used, and every restored title is checked against its hash.

    python3 tools/semgrep_text.py strip   DATASET_DIR          # in place; rewrites SHA256SUMS (release build step)
    uv run --with pyyaml python3 tools/semgrep_text.py restore DATASET_DIR --rules PATH/TO/semgrep-rules
    python3 tools/semgrep_text.py check   DATASET_DIR          # rc 1 if any Semgrep rule text is still present
    python3 tools/semgrep_text.py selftest

Lab commit: semgrep-rules a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 (records/lock/sources.lock, 2026-11-24).
A Semgrep row is recognised by tool == "semgrep" (tool findings) or a rule_id / tool list naming semgrep (merged and
sample rows; Semgrep findings are never merged with another tool). Example rule_id: semgrep-rules.php.lang.security.
weak-crypto -> file php/lang/security/*.yaml, rule id "weak-crypto".
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys

PLACEHOLDER = "[Semgrep rule message removed (Semgrep Rules License); restore: tools/semgrep_text.py restore]"
LAB_COMMIT = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"


def _h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def is_semgrep(r):
    if r.get("tool") == "semgrep":
        return True
    if (r.get("tools") or []) == ["semgrep"]:
        return True
    return str(r.get("rule_id", "")).startswith("semgrep-rules.")


def _files(root):
    for dp, _, fns in os.walk(root):
        for fn in fns:
            if fn.endswith((".jsonl.gz", ".jsonl")):
                yield os.path.join(dp, fn)


def _rewrite(path, fn):
    op = gzip.open if path.endswith(".gz") else open
    lines = op(path, "rt").read().splitlines()
    out, changed = [], 0
    for x in lines:
        if not x.strip().startswith("{"):
            out.append(x)
            continue
        r = json.loads(x)
        r2, c = fn(r)
        changed += c
        out.append(json.dumps(r2) if c else x)
    if changed:
        if path.endswith(".gz"):
            with gzip.GzipFile(path, "wb", mtime=0) as g:      # mtime 0: byte-stable output
                g.write(("\n".join(out) + "\n").encode())
        else:
            open(path, "w").write("\n".join(out) + "\n")
    return changed


def _strip_row(r):
    if is_semgrep(r) and r.get("title") and r["title"] != PLACEHOLDER:
        r["title_sha256"] = _h(r["title"])
        r["title"] = PLACEHOLDER
        return r, 1
    return r, 0


def write_sums(root):
    lines = []
    for dp, _, fns in os.walk(root):
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, root)
            if rel == "SHA256SUMS" or rel.startswith("."):
                continue
            lines.append(f"{hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {rel}")
    open(os.path.join(root, "SHA256SUMS"), "w").write("\n".join(sorted(lines, key=lambda s: s.split('  ', 1)[1])) + "\n")


def strip(root):
    n = sum(_rewrite(p, _strip_row) for p in _files(root))
    write_sums(root)
    print(f"stripped {n} Semgrep titles; SHA256SUMS rewritten")
    return n


def rule_messages(rules_dir):
    import yaml  # only needed for restore (uv run --with pyyaml)
    msgs = {}
    for dp, _, fns in os.walk(rules_dir):
        for fn in fns:
            if not fn.endswith((".yaml", ".yml")) or fn.endswith((".test.yaml", ".fixed.yaml")):
                continue
            p = os.path.join(dp, fn)
            try:
                doc = yaml.safe_load(open(p))
            except Exception:
                continue
            rel = os.path.relpath(dp, rules_dir).replace(os.sep, ".")
            for rule in (doc or {}).get("rules", []) if isinstance(doc, dict) else []:
                if isinstance(rule, dict) and "id" in rule and "message" in rule:
                    rid = f"semgrep-rules.{rel}.{rule['id']}" if rel != "." else f"semgrep-rules.{rule['id']}"
                    msgs[rid] = str(rule["message"])
    return msgs


def restore(root, rules_dir):
    msgs = rule_messages(rules_dir)
    by_hash = {}                     # sha256(title) -> title, from every candidate message form
    for m in msgs.values():
        for t in (m[:200], m.strip()[:200]):
            by_hash[_h(t)] = t
    stats = {"restored": 0, "not_found": 0}

    def fix(r):
        # Every stripped row carries title_sha256, so tool findings, merged rows and sample rows (no rule_id) are all
        # restored by hash; a title is only put back when its exact text is found in the user's own rules copy.
        if r.get("title") != PLACEHOLDER:
            return r, 0
        t = by_hash.get(r.get("title_sha256"))
        if t is None:
            stats["not_found"] += 1
            return r, 0
        r["title"] = t
        r.pop("title_sha256", None)
        stats["restored"] += 1
        return r, 1

    for p in _files(root):
        _rewrite(p, fix)
    write_sums(root)
    print(json.dumps(stats), f"(lab commit {LAB_COMMIT}; not_found > 0 means a different semgrep-rules commit)")
    return stats


def check(root):
    bad = 0
    for p in _files(root):
        op = gzip.open if p.endswith(".gz") else open
        for x in op(p, "rt"):
            if x.strip().startswith("{"):
                r = json.loads(x)
                if is_semgrep(r) and r.get("title") and r["title"] != PLACEHOLDER:
                    bad += 1
    print("check", "OK: no Semgrep rule text" if not bad else f"FAILED: {bad} rows still carry Semgrep rule text")
    return 1 if bad else 0


def selftest():
    import tempfile
    fails = 0
    with tempfile.TemporaryDirectory() as d:
        data = os.path.join(d, "ds", "data")
        os.makedirs(data)
        rows = [{"tool": "semgrep", "rule_id": "semgrep-rules.php.lang.security.weak-crypto", "title": "Weak crypto used"},
                {"tool": "trivy", "rule_id": "CVE-1", "title": "keep me"},
                {"tools": ["semgrep"], "title": "Weak crypto used"}]
        with gzip.open(os.path.join(data, "f.jsonl.gz"), "wt") as g:
            g.write("\n".join(json.dumps(r) for r in rows) + "\n")
        root = os.path.join(d, "ds")
        if check(root) != 1:
            print("FAIL check must flag rule text before strip"); fails += 1
        strip(root)
        if check(root) != 0:
            print("FAIL check after strip"); fails += 1
        got = [json.loads(x) for x in gzip.open(os.path.join(data, "f.jsonl.gz"), "rt")]
        if got[1]["title"] != "keep me" or got[0]["title"] != PLACEHOLDER:
            print("FAIL non-Semgrep rows must be untouched"); fails += 1
        if "SHA256SUMS" not in os.listdir(root):
            print("FAIL sums"); fails += 1
        try:
            import yaml  # noqa: F401
            rules = os.path.join(d, "rules", "php", "lang", "security")
            os.makedirs(rules)
            open(os.path.join(rules, "weak.yaml"), "w").write("rules:\n- id: weak-crypto\n  message: Weak crypto used\n")
            st = restore(root, os.path.join(d, "rules"))
            if st["restored"] != 2 or st["not_found"] != 0:
                print("FAIL restore", st); fails += 1
        except ImportError:
            print("(pyyaml not installed: restore path not tested here)")
    print("selftest", "PASSED" if not fails else f"{fails} FAILED")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["strip", "restore", "check", "selftest"])
    ap.add_argument("root", nargs="?")
    ap.add_argument("--rules")
    a = ap.parse_args()
    if a.cmd == "selftest":
        sys.exit(1 if selftest() else 0)
    if a.cmd == "strip":
        strip(a.root)
    elif a.cmd == "restore":
        restore(a.root, a.rules)
    else:
        sys.exit(check(a.root))


if __name__ == "__main__":
    main()
