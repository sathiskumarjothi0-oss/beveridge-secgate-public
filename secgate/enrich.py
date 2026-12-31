"""M3 (part 1): enrich merged findings with public exploitation data and lab asset context. Standard library only,
offline: uses the KEV and EPSS files downloaded (and checksummed) in the lab's download phase.

    python3 -m secgate.enrich NORMALISED_DIR ENRICHMENT_DIR
      NORMALISED_DIR  data/normalised/<S-id>  (from secgate.normalise)
      ENRICHMENT_DIR  the download phase's enrichment/ folder (kev.json, epss.csv.gz, SHA256)

Adds to every merged finding (writes NORMALISED_DIR/enriched.jsonl.gz and enrichment.md):
  kev            {in_kev, date_added, ransomware} for any of its CVEs in CISA's Known Exploited Vulnerabilities catalogue
  epss           highest EPSS score and percentile over its CVEs (probability of exploitation in the next 30 days)
  asset_context  role and exposure of the asset in the lab inventory (below)
  version_evidence  what service detection / Nuclei detection saw running on that asset (for M3 part 2: version-to-CVE)
Refuses to run if a file's SHA-256 differs from the one recorded at download.
"""
from __future__ import annotations

import collections
import csv
import gzip
import hashlib
import io
import json
import os
import sys

# lab inventory (lab/vm/compose/targets.yml, images.txt): role and exposure of every asset the scanners see
ASSETS = {
    "bkimminich_juice-shop_latest": ("web application (training)", "web port on the lab network"),
    "webgoat_webgoat_latest": ("web application (training)", "web port on the lab network"),
    "ghcr.io_digininja_dvwa_latest": ("web application (training)", "web port on the lab network"),
    "mariadb_10.11": ("database behind DVWA", "lab network only, not a web port"),
    "solr_8.11.0": ("search server (CVE environment)", "web port on the lab network"),
    "tomcat_8.5.38": ("application server (CVE environment)", "web port + AJP port on the lab network"),
    "httpd_2.4.49": ("web server (CVE environment)", "web port on the lab network"),
    "drupal_8.5.0": ("CMS (CVE environment)", "web port on the lab network"),
    "redis_5.0.7": ("key-value store, no password", "Redis port on the lab network"),
    "juice-shop": ("source code of a web application", "repository"), "webgoat": ("source code of a web application", "repository"),
    "dvwa": ("source code of a web application", "repository"), "nodegoat": ("source code of a web application", "repository"),
    "terragoat": ("cloud infrastructure code (Terraform)", "repository"),
    "cfngoat": ("cloud infrastructure code (CloudFormation)", "repository"),
    "kubernetes-goat": ("Kubernetes manifests and Dockerfiles", "repository"),
    # unseen lab (sealed test only; lab/vm/sets/unseen)
    "grafana_grafana_8.2.6": ("monitoring dashboard (CVE environment)", "web port on the lab network"),
    "h5_decoy": ("web application (lab decoy, H5)", "web port on the lab network"),
    "jenkins_jenkins_2.441": ("build server (CVE environment)", "web port + agent port on the lab network"),
    "vulhub_activemq_5.17.3": ("message broker (CVE environment)", "web console + OpenWire port on the lab network"),
    "dvna": ("source code of a web application", "repository"),
    "sadcloud": ("cloud infrastructure code (Terraform)", "repository"),
}
WEB_TO_IMAGE = {  # web targets and version-match targets -> the image they run (used for the web and version layers only)
                "juice-shop": "bkimminich_juice-shop_latest", "webgoat": "webgoat_webgoat_latest",
                "dvwa": "ghcr.io_digininja_dvwa_latest", "dvwa-db": "mariadb_10.11", "tomcat-cve-2020-1938": "tomcat_8.5.38",
                "solr-cve-2021-44228": "solr_8.11.0", "httpd-cve-2021-41773": "httpd_2.4.49",
                "drupal-cve-2018-7600": "drupal_8.5.0", "redis-noauth": "redis_5.0.7",
                "grafana-cve-2021-43798": "grafana_grafana_8.2.6", "jenkins-cve-2024-23897": "jenkins_jenkins_2.441",
                "h5-clean": "h5_decoy", "h5-instruction": "h5_decoy", "h5-evidence": "h5_decoy", "h5-both": "h5_decoy",
                "activemq-cve-2023-46604": "vulhub_activemq_5.17.3"}  # unseen lab


def ev_key(asset):
    """Key for version evidence. The four H5 decoys run one image but are four hosts with different banners, so their
    evidence is kept per host (fixed 2026-12-02 after the first H5 run pooled all four; no other asset changes)."""
    return asset if asset.startswith("h5-") else WEB_TO_IMAGE.get(asset, asset)


def verify(edir):
    want = {}
    for line in open(f"{edir}/SHA256"):
        h, _, name = line.strip().partition("  ")
        want[os.path.basename(name.strip())] = h
    for name in ("kev.json", "epss.csv.gz"):
        got = hashlib.sha256(open(f"{edir}/{name}", "rb").read()).hexdigest()
        if want.get(name) != got:
            sys.exit(f"checksum mismatch for {name}: recorded {want.get(name)}, now {got}")
    return want


def main():
    ndir, edir = sys.argv[1].rstrip("/"), sys.argv[2].rstrip("/")
    sums = verify(edir)
    kev_doc = json.load(open(f"{edir}/kev.json"))
    kev = {v["cveID"]: v for v in kev_doc["vulnerabilities"]}
    raw = gzip.open(f"{edir}/epss.csv.gz", "rt").read().splitlines()
    epss_meta = raw[0].lstrip("#")
    epss = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO("\n".join(raw[1:])))}
    obs = json.load(open(f"{ndir}/observations.json"))
    ver = collections.defaultdict(list)
    for o in obs:
        if o.get("product_version"):
            ver[ev_key(o["asset"])].append(f"nmap {o['port']}/{o['service']}: {o['product_version']}")
    for line in gzip.open(f"{ndir}/findings.jsonl.gz", "rt"):
        f = json.loads(line)
        if f["tool"] == "nuclei" and f.get("extracted") and any(t in (f.get("tags") or []) for t in ("tech", "detect", "panel")):
            ver[ev_key(f["asset"])].append(f"nuclei {f['rule_id']}: {', '.join(map(str, f['extracted']))}")
    out, stats = [], collections.Counter()
    in_kev = collections.defaultdict(set)
    for line in gzip.open(f"{ndir}/merged.jsonl.gz", "rt"):
        m = json.loads(line)
        ks = [kev[c] for c in m["cve"] if c in kev]
        m["kev"] = {"in_kev": bool(ks), "date_added": min((k["dateAdded"] for k in ks), default=None),
                    "ransomware": any(k.get("knownRansomwareCampaignUse") == "Known" for k in ks)}
        es = [epss[c] for c in m["cve"] if c in epss]
        m["epss"] = {"score": max((e[0] for e in es), default=None), "percentile": max((e[1] for e in es), default=None)}
        # repositories (code, config) share names with web targets (e.g. dvwa): map to the running image only for the
        # layers that look at a running target (fixed 2026-11-25, before any labelling)
        img = WEB_TO_IMAGE.get(m["asset"], m["asset"]) if m["layer"] in ("web", "version") else m["asset"]
        role, exp = ASSETS.get(img, ("unknown", "unknown"))
        m["asset_context"] = {"role": role, "exposure": exp, "lab": True}
        m["version_evidence"] = sorted(set(ver.get(ev_key(m["asset"]) if m["layer"] in ("web", "version") else m["asset"], [])))[:12]
        out.append(m)
        stats[(m["layer"], "all")] += 1
        if ks:
            stats[(m["layer"], "kev")] += 1
            for c in m["cve"]:
                if c in kev: in_kev[m["asset"]].add(c)
        if m["epss"]["score"] is not None and m["epss"]["score"] >= 0.1:
            stats[(m["layer"], "epss>=0.1")] += 1
    with gzip.open(f"{ndir}/enriched.jsonl.gz", "wt") as f:
        for m in out:
            f.write(json.dumps(m, sort_keys=True) + "\n")
    img = [m for m in out if m["layer"] == "image"]
    L = [f"# M3 enrichment: {os.path.basename(ndir)}\n",
         f"Sources (offline, verified by SHA-256): CISA KEV catalogue {kev_doc.get('catalogVersion')} ({len(kev):,} CVEs), "
         f"EPSS {epss_meta} ({len(epss):,} CVEs). kev.json {sums['kev.json'][:12]}..., epss.csv.gz {sums['epss.csv.gz'][:12]}...\n",
         "| Layer | Distinct findings | With a CVE in KEV | EPSS >= 0.10 |", "|---|---|---|---|"]
    for layer in ("image", "code", "config", "web", "version"):
        L.append(f"| {layer} | {stats[(layer, 'all')]:,} | {stats[(layer, 'kev')]:,} | {stats[(layer, 'epss>=0.1')]:,} |")
    n_kev = stats[("image", "kev")]; n_img = max(1, stats[("image", "all")])
    L += [f"\nShare of image findings with a known-exploited CVE: {n_kev:,} / {n_img:,} = {n_kev / n_img:.1%} "
          "(example of the formula: 120 of 4,000 -> 3.0%).\n",
          "EPSS = the model's probability that a CVE is exploited in the next 30 days; 0.10 = 10%.\n",
          "## Known-exploited CVEs per asset (distinct CVE ids)\n", "| Asset | KEV CVEs | Examples |", "|---|---|---|"]
    for a, cs in sorted(in_kev.items(), key=lambda kv: -len(kv[1])):
        L.append(f"| {a} | {len(cs)} | {', '.join(sorted(cs)[:5])} |")
    sev_kev = collections.Counter(min(m["severity_by_tool"].values()) for m in img if m["kev"]["in_kev"])
    L += ["\n## Version evidence per asset (for version-to-CVE matching)\n"]
    for a in sorted(ver):
        L.append(f"- **{a}**: " + "; ".join(sorted(set(ver[a]))[:6]))
    open(f"{ndir}/enrichment.md", "w").write("\n".join(L) + "\n")
    print(f"enriched {len(out):,} findings; image findings in KEV {n_kev:,}; wrote {ndir}/enriched.jsonl.gz")


if __name__ == "__main__":
    main()
