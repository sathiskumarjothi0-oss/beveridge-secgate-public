"""Count scanner findings per layer for one recorded lab session (SecGate lab). Standard library only.

Usage:  python3 count_findings.py SESSION_DIR      (a session folder with scans/, or ~/seclab-records/<S-id> with vm/<S-id>/scans)
Writes  <scans>/findings_summary.md and findings_summary.json, and prints the Markdown.

Layers and what counts as one finding:
  image (container)   Trivy: one entry of Results[].Vulnerabilities; Grype: one entry of matches[]
  code                Semgrep: one entry of results[]; Gitleaks: one entry of the top-level list
  config (IaC)        Checkov: one failed check (results.failed_checks[]); Trivy config: one Misconfigurations[] entry
                      with Status FAIL
  network / web       Nuclei: one JSON line; ZAP baseline: one alert (site[].alerts[]); nmap: one open port
Scanner agreement (image layer, per image):  overlap = |T and G| / |T or G| over CVE ids (Jaccard); Grype advisory
  ids (GHSA-...) are mapped to their CVE first, Trivy reports CVE ids directly.
  Example: Trivy {A,B,C}, Grype {B,C,D} -> 2 / 4 = 0.50.
"""
import collections, glob, json, os, re, sys

# the documented CVE each CVE environment was chosen for (lab/vm/images.txt, compose/targets.yml)
HEADLINE = {"grafana_grafana_8.2.6": "CVE-2021-43798", "jenkins_jenkins_2.441": "CVE-2024-23897",  # unseen lab
            "vulhub_activemq_5.17.3": "CVE-2023-46604", "solr_8.11.0": "CVE-2021-44228", "httpd_2.4.49": "CVE-2021-41773", "tomcat_8.5.38": "CVE-2020-1938",
            "drupal_8.5.0": "CVE-2018-7600"}


def grype_cve(m):
    """Grype reports some findings under a GitHub advisory id (GHSA-...) with the CVE only in relatedVulnerabilities
    (e.g. Log4Shell in Solr). Compare by CVE id: use the related CVE when the primary id is not a CVE."""
    v = m["vulnerability"]["id"]
    if not v.startswith("CVE-"):
        v = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r.get("id", "").startswith("CVE-")), v)
    return v


def load(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


def main():
    ses = sys.argv[1].rstrip("/")
    cands = glob.glob(f"{ses}/vm/*/scans") + glob.glob(f"{ses}/scans")
    if not cands:
        sys.exit("no scans folder found")
    sc = cands[0]; out = {"image": {}, "code": {}, "config": {}, "network": {}}
    for p in sorted(glob.glob(f"{sc}/trivy-*.json")):
        img = os.path.basename(p)[6:-5]; d = load(p) or {}
        ids = [v["VulnerabilityID"] for r in d.get("Results", []) or [] for v in r.get("Vulnerabilities", []) or []]
        sev = collections.Counter(v.get("Severity", "?") for r in d.get("Results", []) or [] for v in r.get("Vulnerabilities", []) or [])
        g = load(f"{sc}/grype-{img}.json") or {}
        gids = [grype_cve(m) for m in g.get("matches", [])]
        gsev = collections.Counter(m["vulnerability"].get("severity", "?") for m in g.get("matches", []))
        t, gg = set(ids), set(gids)
        out["image"][img] = {"trivy": len(ids), "grype": len(gids), "trivy_critical": sev.get("CRITICAL", 0),
                             "trivy_high": sev.get("HIGH", 0), "unique_ids_trivy": len(t), "unique_ids_grype": len(gg),
                             "grype_critical": gsev.get("Critical", 0), "grype_high": gsev.get("High", 0),
                             "agreement_jaccard": round(len(t & gg) / len(t | gg), 3) if t | gg else None,
                             "both": len(t & gg), "trivy_only": len(t - gg), "grype_only": len(gg - t)}
        if img in HEADLINE:
            out["image"][img]["headline_cve"] = HEADLINE[img]
            out["image"][img]["headline_trivy"] = HEADLINE[img] in t
            out["image"][img]["headline_grype"] = HEADLINE[img] in gg
    for p in sorted(glob.glob(f"{sc}/semgrep-*.json")):
        d = load(p) or {}; out["code"].setdefault(os.path.basename(p)[8:-5], {})["semgrep"] = len(d.get("results", []))
    for p in sorted(glob.glob(f"{sc}/gitleaks-*.json")):
        d = load(p); out["code"].setdefault(os.path.basename(p)[9:-5], {})["gitleaks"] = len(d) if isinstance(d, list) else 0
    for p in sorted(glob.glob(f"{sc}/checkov-*")):
        n = 0
        for f in ([p] if os.path.isfile(p) else glob.glob(f"{p}/*.json")):
            d = load(f)
            for blk in (d if isinstance(d, list) else [d] if d else []):
                n += len((blk.get("results") or {}).get("failed_checks", []))
        out["config"].setdefault(os.path.basename(p)[8:].removesuffix(".json"), {})["checkov_failed"] = n
    for p in sorted(glob.glob(f"{sc}/trivyconfig-*.json")):
        d = load(p) or {}
        n = sum(1 for r in d.get("Results", []) or [] for m in r.get("Misconfigurations", []) or [] if m.get("Status") == "FAIL")
        out["config"].setdefault(os.path.basename(p)[12:-5], {})["trivy_config_failed"] = n
    nuc = [json.loads(l) for l in open(f"{sc}/nuclei.jsonl") if l.strip()] if os.path.exists(f"{sc}/nuclei.jsonl") else []
    out["network"]["nuclei"] = len(nuc)
    nids = {x.get("template-id", "").upper() for x in nuc}
    out["network"]["headline_nuclei"] = {c: c in nids for c in HEADLINE.values()}
    out["network"]["nuclei_by_host_severity"] = {}
    for x in nuc:
        h = re.sub(r"^https?://", "", x.get("host", "?")).split("/")[0].split(":")[0]
        d = out["network"]["nuclei_by_host_severity"].setdefault(h, {}); s = x.get("info", {}).get("severity", "?")
        d[s] = d.get(s, 0) + 1
    out["network"]["nuclei_by_severity"] = dict(collections.Counter(x.get("info", {}).get("severity", "?") for x in nuc))
    out["network"]["nuclei_by_host"] = dict(collections.Counter(re.sub(r"^https?://", "", x.get("host", "?")).split("/")[0] for x in nuc))
    z = next((load(p) for p in sorted(glob.glob(f"{sc}/zap-*.json"))), None) or {}   # one ZAP target per set
    out["network"]["zap_alerts"] = sum(len(s.get("alerts", [])) for s in z.get("site", []))
    nm = open(f"{sc}/nmap.txt").read() if os.path.exists(f"{sc}/nmap.txt") else ""
    out["network"]["nmap_open_ports"] = len(re.findall(r"^\d+/tcp\s+open", nm, re.M))
    hosts, cur = {}, None   # service detection: host -> ["port service version", ...]
    for line in nm.splitlines():
        m = re.match(r"Nmap scan report for (\S+)", line)
        if m: cur = m.group(1); hosts[cur] = []
        m = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line)
        if m and cur: hosts[cur].append(f"{m.group(1)} {m.group(2)} {m.group(3).strip()}".strip())
    out["network"]["nmap_services"] = hosts

    L = [f"# Findings per layer: {os.path.basename(ses)}\n", "## Image layer (container images)\n",
         "| Image | Trivy | Grype | Trivy critical | Trivy high | Agreement (Jaccard, CVE ids) |", "|---|---|---|---|---|---|"]
    for k, v in out["image"].items():
        L.append(f"| {k} | {v['trivy']} | {v['grype']} | {v['trivy_critical']} | {v['trivy_high']} | {v['agreement_jaccard']} |")
    L.append(f"| **total** | {sum(v['trivy'] for v in out['image'].values())} | {sum(v['grype'] for v in out['image'].values())} | "
             f"{sum(v['trivy_critical'] for v in out['image'].values())} | {sum(v['trivy_high'] for v in out['image'].values())} | |")
    L += ["\n## Code layer\n", "| Repository | Semgrep | Gitleaks |", "|---|---|---|"]
    L += [f"| {k} | {v.get('semgrep', '-')} | {v.get('gitleaks', '-')} |" for k, v in out["code"].items()]
    L += ["\n## Configuration layer (infrastructure as code)\n", "| Repository | Checkov failed checks | Trivy config failed |", "|---|---|---|"]
    L += [f"| {k} | {v.get('checkov_failed', '-')} | {v.get('trivy_config_failed', '-')} |" for k, v in out["config"].items()]
    n = out["network"]
    L += ["\n## Network / web layer\n", f"- Nuclei: {n['nuclei']} findings, by severity {n['nuclei_by_severity']}",
          f"- Nuclei by host: {n['nuclei_by_host']}", f"- ZAP baseline (Juice Shop): {n['zap_alerts']} alert types",
          f"- nmap open ports (all lab hosts): {n['nmap_open_ports']}", ""]
    md = "\n".join(L)
    open(f"{sc}/findings_summary.md", "w").write(md); json.dump(out, open(f"{sc}/findings_summary.json", "w"), indent=1)
    print(md)


if __name__ == "__main__":
    main()
