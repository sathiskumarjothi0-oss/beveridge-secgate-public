"""M4 unseen lab: draw the sealed-test sample of the unseen-lab session (docs/M4_LABELLING_DESIGN.md addendum
2026-11-28 21:15). Standard library only; deterministic (seed 2026). Written before any unseen finding was labelled or
answered by a model.

    python3 -m secgate.sample_unseen UNSEEN_NORMALISED_DIR DEV_GROUPS_JSON OUT_DIR
      UNSEEN_NORMALISED_DIR  data/normalised/S-20261128-211139 (enriched.jsonl.gz)
      DEV_GROUPS_JSON        data/m4/S-20261125-002510/groups.json (every group of the development session)
      OUT_DIR                data/m4/S-20261128-211139

Rules (same as secgate.sample, so the two sealed parts are drawn alike):
  group = sorted CVE ids, or (rule id, asset) without a CVE (secgate.sample.group_of)
  every unseen finding belongs to the sealed test (split "sealed_unseen"); none is used for any choice
  group_in_development = the group also occurs in the development session (any split). The PRIMARY unseen numbers use
    only findings with group_in_development = false; numbers over all sampled findings are reported beside them.
  sample = the same layer quotas (secgate.sample.QUOTA, 2,000 in all) and seed; on the image layer documented-CVE and
    KEV findings first; a layer with fewer findings than its quota gives all it has and is NOT topped up from other
    layers (so the total can be below 2,000). Example: config has 258 findings, quota 450 -> all 258.
Writes sealed_unseen.jsonl.gz (the findings to label), sealed_unseen.md (counts).
"""
from __future__ import annotations

import collections
import gzip
import json
import os
import random
import sys

from secgate.sample import DOCUMENTED, QUOTA, SEED, group_of


def main():
    ndir, dev_groups, out = (x.rstrip("/") for x in sys.argv[1:4])
    os.makedirs(out, exist_ok=True)
    dev = set(json.load(open(dev_groups)))
    rows = [json.loads(x) for x in gzip.open(f"{ndir}/enriched.jsonl.gz", "rt")]
    for m in rows:
        m["group"] = group_of(m)
        m["split"] = "sealed_unseen"
        m["group_in_development"] = m["group"] in dev
        doc = DOCUMENTED.get(m["asset"])
        m["documented_cve"] = doc if doc and doc in m["cve"] else None
    rng = random.Random(SEED)
    sample = []
    for layer, k in QUOTA.items():
        pool = [m for m in rows if m["layer"] == layer]
        first = [m for m in pool if m["documented_cve"] or m["kev"]["in_kev"]] if layer == "image" else []
        rest = [m for m in pool if m not in first]
        rng.shuffle(rest)
        sample += (first + rest)[: min(k, len(pool))]
    with gzip.open(f"{out}/sealed_unseen.jsonl.gz", "wt") as f:
        for m in sample:
            f.write(json.dumps(m, sort_keys=True) + "\n")
    allc = collections.Counter(m["layer"] for m in rows)
    c = collections.Counter((m["layer"], m["group_in_development"]) for m in sample)
    L = [f"# M4 unseen-lab sealed sample: {os.path.basename(ndir)} (seed {SEED}; quotas as secgate.sample)\n",
         f"Unseen findings {len(rows):,}; groups {len({m['group'] for m in rows}):,}, of which also in development "
         f"{len({m['group'] for m in rows if m['group_in_development']}):,}. Sampled {len(sample):,}.\n",
         "| Layer | Findings | Quota | Sampled | new groups (primary) | group also in development |", "|---|---|---|---|---|---|"]
    for layer, k in QUOTA.items():
        L.append(f"| {layer} | {allc[layer]:,} | {k} | {c[(layer, False)] + c[(layer, True)]} | {c[(layer, False)]} | {c[(layer, True)]} |")
    L.append(f"| **all** | **{len(rows):,}** | **{sum(QUOTA.values())}** | **{len(sample)}** | "
             f"**{sum(v for (l, d), v in c.items() if not d)}** | **{sum(v for (l, d), v in c.items() if d)}** |")
    L.append(f"\nDocumented-CVE findings in the sample: {sum(bool(m['documented_cve']) for m in sample)}; "
             f"KEV findings in the sample: {sum(m['kev']['in_kev'] for m in sample)}.")
    open(f"{out}/sealed_unseen.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
