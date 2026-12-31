"""M4 step 1: draw the labelling sample and the splits, exactly as fixed in docs/M4_LABELLING_DESIGN.md (2026-11-25).
Standard library only; deterministic (seed 2026).

    python3 -m secgate.sample NORMALISED_DIR SCANS_DIR OUT_DIR
      NORMALISED_DIR  data/normalised/<S-id> (enriched.jsonl.gz from secgate.enrich)
      SCANS_DIR       the session's raw scans/ (Trivy outputs give each CVE's published date)
      OUT_DIR         data/m4/<S-id>

Writes:
  groups.json          group id -> split (validation / train / sealed_temporal), with the reason
  sample.jsonl.gz      the 2,000 findings to label (each with its group, split and documented-CVE flag)
  holdout.jsonl.gz     every development finding in the temporal hold-out (sealed test; labelled later, opened once)
  sample.md            counts per layer and split
Group = sorted CVE ids of the finding, or (rule id = last part of the merge key, asset) without a CVE; one group never spans two splits.
Temporal hold-out = any CVE of the group published on or after 2026-10-01. Other groups: SHA-256 of the group id, first
byte even -> validation, odd -> train (about 50 / 50).
"""
from __future__ import annotations

import collections
import glob
import gzip
import hashlib
import json
import os
import random
import sys

CUTOFF = "2026-10-01"
QUOTA = {"web": 113, "version": 287, "code": 450, "config": 450, "image": 700}
SEED = 2026
# target / image -> its documented CVE (lab/vm/version_match.py DOCUMENTED, enrich.WEB_TO_IMAGE)
DOCUMENTED = {"tomcat-cve-2020-1938": "CVE-2020-1938", "tomcat_8.5.38": "CVE-2020-1938",
              "solr-cve-2021-44228": "CVE-2021-44228", "solr_8.11.0": "CVE-2021-44228",
              "httpd-cve-2021-41773": "CVE-2021-41773", "httpd_2.4.49": "CVE-2021-41773",
              "drupal-cve-2018-7600": "CVE-2018-7600", "drupal_8.5.0": "CVE-2018-7600",
              # unseen lab (sealed test only)
              "grafana-cve-2021-43798": "CVE-2021-43798", "grafana_grafana_8.2.6": "CVE-2021-43798",
              "jenkins-cve-2024-23897": "CVE-2024-23897", "jenkins_jenkins_2.441": "CVE-2024-23897",
              "activemq-cve-2023-46604": "CVE-2023-46604", "vulhub_activemq_5.17.3": "CVE-2023-46604"}


def published(scans):
    pub = {}
    for f in glob.glob(f"{scans}/trivy-*.json"):
        d = json.load(open(f))
        for r in d.get("Results", []) or []:
            for v in r.get("Vulnerabilities") or []:
                if v.get("PublishedDate"):
                    pub[v["VulnerabilityID"]] = v["PublishedDate"][:10]
    return pub


def group_of(m):
    return "|".join(sorted(m["cve"])) if m["cve"] else f"{m['merge_key'][-1]}@{m['asset']}"


def main():
    ndir, scans, out = (x.rstrip("/") for x in sys.argv[1:4])
    os.makedirs(out, exist_ok=True)
    pub = published(scans)
    rows = [json.loads(x) for x in gzip.open(f"{ndir}/enriched.jsonl.gz", "rt")]
    groups = {}
    for m in rows:
        g = group_of(m)
        if g in groups:
            continue
        dates = [pub[c] for c in m["cve"] if c in pub]
        if any(d >= CUTOFF for d in dates):
            groups[g] = {"split": "sealed_temporal", "why": f"CVE published {max(dates)} >= {CUTOFF}"}
        else:
            h = hashlib.sha256(g.encode()).digest()[0]
            groups[g] = {"split": "validation" if h % 2 == 0 else "train", "why": "hash of group id"}
    for m in rows:
        m["group"] = group_of(m)
        m["split"] = groups[m["group"]]["split"]
        doc = DOCUMENTED.get(m["asset"])
        m["documented_cve"] = doc if doc and doc in m["cve"] else None
    dev = [m for m in rows if m["split"] != "sealed_temporal"]
    hold = [m for m in rows if m["split"] == "sealed_temporal"]
    rng = random.Random(SEED)
    sample = []
    for layer, k in QUOTA.items():
        pool = [m for m in dev if m["layer"] == layer]
        first = [m for m in pool if m["documented_cve"] or m["kev"]["in_kev"]] if layer == "image" else []
        rest = [m for m in pool if m not in first]
        rng.shuffle(rest)
        sample += (first + rest)[: min(k, len(pool))]
    with gzip.open(f"{out}/sample.jsonl.gz", "wt") as f:
        for m in sample:
            f.write(json.dumps(m, sort_keys=True) + "\n")
    with gzip.open(f"{out}/holdout.jsonl.gz", "wt") as f:
        for m in hold:
            f.write(json.dumps(m, sort_keys=True) + "\n")
    json.dump(groups, open(f"{out}/groups.json", "w"), indent=0, sort_keys=True)
    c = collections.Counter((m["layer"], m["split"]) for m in sample)
    h = collections.Counter(m["layer"] for m in hold)
    L = [f"# M4 sample: {os.path.basename(ndir)} (seed {SEED}, temporal cut-off {CUTOFF})\n",
         f"Findings {len(rows):,}; groups {len(groups):,} "
         f"(validation {sum(g['split'] == 'validation' for g in groups.values()):,}, train "
         f"{sum(g['split'] == 'train' for g in groups.values()):,}, temporal hold-out "
         f"{sum(g['split'] == 'sealed_temporal' for g in groups.values()):,}); hold-out findings {len(hold):,}.\n",
         "| Layer | Sampled | validation | train | Hold-out findings (not sampled) |", "|---|---|---|---|---|"]
    for layer in QUOTA:
        L.append(f"| {layer} | {c[(layer, 'validation')] + c[(layer, 'train')]} | {c[(layer, 'validation')]} | "
                 f"{c[(layer, 'train')]} | {h[layer]:,} |")
    L.append(f"\nDocumented-CVE findings in the sample: {sum(bool(m['documented_cve']) for m in sample)}; "
             f"KEV findings in the sample: {sum(m['kev']['in_kev'] for m in sample)}.")
    open(f"{out}/sample.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
