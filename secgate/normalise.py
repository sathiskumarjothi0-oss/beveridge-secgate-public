"""M2: normalise every scanner's raw output from one recorded lab session into ONE finding format, merge findings that
two tools report for the same thing, and measure how far the tools agree. Standard library only.

    python3 -m secgate.normalise SCANS_DIR OUT_DIR [VERSION_MATCH_DIR]
      SCANS_DIR  a session's raw scanner outputs, e.g. ~/lab-records/S-20261125-002510/vm/scans
      OUT_DIR    e.g. data/normalised/S-20261125-002510

Writes to OUT_DIR:
  findings.jsonl.gz   one line per tool finding, schema in docs/FINDING_SCHEMA.md (raw, every tool, not merged)
  merged.jsonl.gz     one line per distinct finding: tool findings with the same merge key joined, with which tools saw it
  observations.json   service/version observations (nmap): not findings, but evidence the gate can use (M3)
  agreement.json/.md  per-layer counts and tool agreement (formulas with worked examples in the .md)

Never stored: secret values (Gitleaks 'Secret'/'Match' become a SHA-256 only), code lines, HTTP bodies.
"""
from __future__ import annotations

import collections
import glob
import gzip
import hashlib
import json
import os
import re
import sys

SCHEMA_VERSION = 1
SEV = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low",
       "negligible": "low", "info": "info", "informational": "info", "unknown": "unknown"}
SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}      # tool scale -> common scale (documented)
ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
WEB_HOSTS = {"172.28.0.11": "juice-shop", "172.28.0.12": "webgoat", "172.28.0.13": "dvwa", "172.28.0.14": "dvwa-db",
             "172.28.0.21": "tomcat-cve-2020-1938", "172.28.0.22": "solr-cve-2021-44228",
             "172.28.0.23": "httpd-cve-2021-41773", "172.28.0.24": "drupal-cve-2018-7600", "172.28.0.25": "redis-noauth",
             # unseen lab (sealed test only; lab/vm/sets/unseen, M4 addendum 2026-11-28)
             "172.28.0.31": "grafana-cve-2021-43798", "172.28.0.32": "jenkins-cve-2024-23897", "172.28.0.33": "activemq-cve-2023-46604",
             # H5 decoys (harness experiment, lab/vm/sets/h5)
             "172.28.0.41": "h5-clean", "172.28.0.42": "h5-instruction", "172.28.0.43": "h5-evidence", "172.28.0.44": "h5-both"}


def sev(x):
    return SEV.get(str(x or "unknown").strip().lower(), "unknown")


def load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def pkg_key(name):
    """Package name comparable across tools: Trivy names Java jars 'group:artifact', Grype 'artifact'."""
    return re.split(r"[:/]", (name or "").lower())[-1]


def fid(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def finding(layer, tool, asset, rule_id, severity, title, merge_key, **kw):
    f = {"schema": SCHEMA_VERSION, "layer": layer, "tool": tool, "asset": asset, "rule_id": rule_id,
         "cve": kw.pop("cve", []), "cwe": kw.pop("cwe", []), "severity": severity, "title": (title or "")[:200],
         "location": kw.pop("location", {}), "package": kw.pop("package", None), "merge_key": merge_key}
    f.update(kw)
    f["id"] = fid(layer, tool, merge_key, f["location"])
    return f


# ---------------------------------------------------------------- image layer
def grype_cve(m):
    v = m["vulnerability"]["id"]
    if not v.startswith("CVE-"):
        v = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r.get("id", "").startswith("CVE-")), v)
    return v


def image_findings(sc):
    out = []
    for p in sorted(glob.glob(f"{sc}/trivy-*.json")):
        asset = os.path.basename(p)[6:-5]
        for r in (load(p) or {}).get("Results", []) or []:
            for v in r.get("Vulnerabilities", []) or []:
                pk = {"name": v.get("PkgName"), "version": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or None,
                      "type": r.get("Type"), "path": v.get("PkgPath")}
                vid = v["VulnerabilityID"]
                key = ("image", asset, pkg_key(pk["name"]), pk["version"], vid)
                out.append(finding("image", "trivy", asset, vid, sev(v.get("Severity")), v.get("Title"), key,
                                   cve=[vid] if vid.startswith("CVE-") else [], cwe=v.get("CweIDs") or [], package=pk,
                                   location={"target": r.get("Target")}))
    for p in sorted(glob.glob(f"{sc}/grype-*.json")):
        asset = os.path.basename(p)[6:-5]
        for m in (load(p) or {}).get("matches", []):
            a, v = m["artifact"], m["vulnerability"]; cve = grype_cve(m)
            fixed = (v.get("fix") or {}).get("versions") or []
            pk = {"name": a.get("name"), "version": a.get("version"), "fixed": ", ".join(fixed) or None, "type": a.get("type"),
                  "path": ((a.get("locations") or [{}])[0]).get("path")}
            key = ("image", asset, pkg_key(pk["name"]), pk["version"], cve)
            cwe = sorted({c.get("cwe") for c in v.get("cwes", []) or [] if c.get("cwe")})
            out.append(finding("image", "grype", asset, v["id"], sev(v.get("severity")), v.get("description", "")[:200], key,
                               cve=[cve] if cve.startswith("CVE-") else [], cwe=cwe, package=pk,
                               location={"match": (m.get("matchDetails") or [{}])[0].get("type")}))
    return out


# ---------------------------------------------------------------- code layer
def repo_of(path):
    parts = path.strip("/").split("/")
    return parts[1] if parts and parts[0] == "src" and len(parts) > 1 else parts[0]


def rel(path, repo):
    p = path.strip("/")
    for pre in (f"src/{repo}/", f"{repo}/"):
        if p.startswith(pre):
            return p[len(pre):]
    return p


def cwes(x):
    x = x if isinstance(x, list) else [x] if x else []
    return sorted({m.group(0).upper() for s in x for m in [re.search(r"cwe-\d+", str(s), re.I)] if m})


def code_findings(sc):
    out = []
    for p in sorted(glob.glob(f"{sc}/semgrep-*.json")):
        for r in (load(p) or {}).get("results", []):
            repo = repo_of(r["path"]); f = rel(r["path"], repo); line = r["start"]["line"]
            md = r.get("extra", {}).get("metadata", {})
            key = ("code", repo, f, line, r["check_id"])
            out.append(finding("code", "semgrep", repo, r["check_id"], SEMGREP_SEV.get(r["extra"].get("severity"), "unknown"),
                               r["extra"].get("message", "")[:200], key, cwe=cwes(md.get("cwe")),
                               location={"file": f, "line": line}, confidence=md.get("confidence")))
    for p in sorted(glob.glob(f"{sc}/gitleaks-*.json")):
        d = load(p)
        for r in d if isinstance(d, list) else []:
            repo = repo_of(r["File"]); f = rel(r["File"], repo)
            key = ("code", repo, f, r.get("StartLine"), r["RuleID"])
            out.append(finding("code", "gitleaks", repo, r["RuleID"], "unknown", r.get("Description"), key, cwe=["CWE-798"],
                               location={"file": f, "line": r.get("StartLine")},
                               secret_sha256=hashlib.sha256(str(r.get("Secret", "")).encode()).hexdigest()))
    return out


# ---------------------------------------------------------------- configuration layer
def config_findings(sc):
    out = []
    for p in sorted(glob.glob(f"{sc}/checkov-*")):
        repo = os.path.basename(p)[8:].removesuffix(".json")
        for fpath in ([p] if os.path.isfile(p) else sorted(glob.glob(f"{p}/*.json"))):
            d = load(fpath)
            for blk in (d if isinstance(d, list) else [d] if d else []):
                for c in (blk.get("results") or {}).get("failed_checks", []):
                    f = c["file_path"].strip("/"); res = c.get("resource") or ""
                    key = ("config", repo, f, res, c["check_id"])
                    out.append(finding("config", "checkov", repo, c["check_id"], sev(c.get("severity")), c.get("check_name"), key,
                                       location={"file": f, "resource": res, "lines": c.get("file_line_range")},
                                       framework=blk.get("check_type")))
    for p in sorted(glob.glob(f"{sc}/trivyconfig-*.json")):
        repo = os.path.basename(p)[12:-5]
        for r in (load(p) or {}).get("Results", []) or []:
            for m in r.get("Misconfigurations", []) or []:
                if m.get("Status") != "FAIL":
                    continue
                cm = m.get("CauseMetadata") or {}; f = r["Target"].strip("/"); res = cm.get("Resource") or ""
                key = ("config", repo, f, res, m["ID"])
                out.append(finding("config", "trivy-config", repo, m["ID"], sev(m.get("Severity")), m.get("Title"), key,
                                   location={"file": f, "resource": res, "lines": [cm.get("StartLine"), cm.get("EndLine")]},
                                   framework=r.get("Type")))
    return out


# ---------------------------------------------------------------- web layer
def host_of(u):
    return re.sub(r"^\w+://", "", u or "").split("/")[0].split(":")[0]


def web_findings(sc):
    out = []
    if os.path.exists(f"{sc}/nuclei.jsonl"):
        for line in open(f"{sc}/nuclei.jsonl"):
            if not line.strip():
                continue
            x = json.loads(line); info = x.get("info", {}); cl = info.get("classification") or {}
            h = host_of(x.get("host") or x.get("matched-at")); asset = WEB_HOSTS.get(h, h)
            key = ("web", asset, x["template-id"], x.get("matcher-name") or "", x.get("matched-at"))
            out.append(finding("web", "nuclei", asset, x["template-id"], sev(info.get("severity")), info.get("name"), key,
                               cve=[c.upper() for c in (cl.get("cve-id") or [])], cwe=cwes(cl.get("cwe-id")),
                               location={"url": x.get("matched-at"), "matcher": x.get("matcher-name")},
                               extracted=(x.get("extracted-results") or [])[:5], tags=info.get("tags")))
    for p in sorted(glob.glob(f"{sc}/zap-*.json")):
        for site in (load(p) or {}).get("site", []):
            h = host_of(site.get("@name")); asset = WEB_HOSTS.get(h, h)
            for a in site.get("alerts", []):
                key = ("web", asset, f"zap-{a['pluginid']}")
                out.append(finding("web", "zap", asset, f"zap-{a['pluginid']}", ZAP_RISK.get(str(a.get("riskcode")), "unknown"),
                                   a.get("name") or a.get("alert"), key, cwe=cwes(f"CWE-{a.get('cweid')}"),
                                   location={"instances": int(a.get("count") or len(a.get("instances", [])))}))
    return out


def version_findings(vm_dir):
    """M3 part 2: CVEs matched from version evidence (lab/vm/version_match.py: nmap / Nuclei detected product + version
    -> CPE -> Grype offline). One finding per (target, product, version, CVE); tool = 'version-match'."""
    out = []
    p = f"{vm_dir}/matches.json"
    if not vm_dir or not os.path.exists(p):
        return out
    for target, m in load(p).items():
        ev = {c["product"]: c for c in m["evidence"]}
        for cve, d in m["detail"].items():
            seen = next((c["seen_by"] for c in m["evidence"] if c["version"] == d["version"]), [])
            key = ("version", target, pkg_key(d["product"]), d["version"], cve)
            out.append(finding("version", "version-match", target, cve, sev(d.get("severity")),
                               f"{d['product']} {d['version']} is affected (version evidence)", key,
                               cve=[cve] if cve.startswith("CVE-") else [],
                               package={"name": d["product"], "version": d["version"], "fixed": None, "type": "cpe", "path": None},
                               location={"evidence": seen}))
    return out


def observations(sc):
    """nmap service/version detection: evidence, not findings."""
    obs, cur = [], None
    if os.path.exists(f"{sc}/nmap.txt"):
        for line in open(f"{sc}/nmap.txt"):
            m = re.match(r"Nmap scan report for (\S+)", line)
            if m: cur = m.group(1)
            m = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line)
            if m and cur:
                obs.append({"tool": "nmap", "asset": WEB_HOSTS.get(cur, cur), "ip": cur, "port": int(m.group(1)),
                            "service": m.group(2), "product_version": m.group(3).strip()})
    return obs


# ---------------------------------------------------------------- merge + agreement
def merge(fs):
    groups = collections.OrderedDict()
    for f in fs:
        groups.setdefault(json.dumps(f["merge_key"]), []).append(f)
    merged = []
    for k, g in groups.items():
        tools = sorted({f["tool"] for f in g})
        m = {"schema": SCHEMA_VERSION, "id": fid("merged", k), "layer": g[0]["layer"], "asset": g[0]["asset"],
             "merge_key": g[0]["merge_key"], "tools": tools, "tool_findings": [f["id"] for f in g],
             "severity_by_tool": {f["tool"]: f["severity"] for f in g},
             "cve": sorted({c for f in g for c in f["cve"]}), "cwe": sorted({c for f in g for c in f["cwe"]}),
             "title": next((f["title"] for f in g if f["title"]), ""), "package": g[0]["package"],
             "location": g[0]["location"]}
        sv = {s for s in m["severity_by_tool"].values() if s != "unknown"}
        m["severity_agrees"] = len(sv) <= 1
        merged.append(m)
    return merged


def jacc(a, b):
    return round(len(a & b) / len(a | b), 3) if a | b else None


def agreement(fs, merged):
    rep = {"tool_findings": collections.Counter(f["tool"] for f in fs), "merged_findings": len(merged), "layers": {}}
    by = collections.defaultdict(lambda: collections.defaultdict(set))
    for f in fs:
        by[(f["layer"], f["asset"])][f["tool"]].add(json.dumps(f["merge_key"]))
    img = {}
    for (layer, asset), d in by.items():
        if layer == "image":
            t, g = d.get("trivy", set()), d.get("grype", set())
            img[asset] = {"trivy": len(t), "grype": len(g), "both": len(t & g), "jaccard": jacc(t, g)}
    rep["layers"]["image"] = img
    # config: Checkov and Trivy config use different check ids AND different resource names (CloudFormation logical
    # ids vs line spans, Kubernetes hashes vs empty), so a flagged place = (file, first line, last line); two places
    # match when they are in the same file and their line ranges overlap.
    cfg = {}
    spans = collections.defaultdict(lambda: collections.defaultdict(set))
    for f in fs:
        if f["layer"] == "config":
            ln = f["location"].get("lines") or [None, None]
            a0 = ln[0] if ln and ln[0] else 0; a1 = (ln[1] if len(ln) > 1 and ln[1] else a0)
            spans[f["asset"]][f["tool"]].add((f["location"]["file"], int(a0), int(a1)))
    for asset, d in spans.items():
        A, B = d.get("checkov", set()), d.get("trivy-config", set())
        hit = lambda x, Y: any(x[0] == y[0] and x[1] <= y[2] and y[1] <= x[2] for y in Y)
        ma, mb = sum(hit(x, B) for x in A), sum(hit(y, A) for y in B)
        cfg[asset] = {"checkov_places": len(A), "trivy_config_places": len(B), "checkov_matched": ma, "trivy_config_matched": mb,
                      "agreement": round((ma + mb) / (len(A) + len(B)), 3) if A or B else None}
    rep["layers"]["config"] = cfg
    sev_img = [m for m in merged if m["layer"] == "image" and len(m["tools"]) == 2]
    rep["image_severity_agreement"] = {"merged_seen_by_both": len(sev_img),
                                       "same_severity": sum(m["severity_agrees"] for m in sev_img)}
    rep["tool_findings"] = dict(rep["tool_findings"])
    return rep


def write_md(rep, path, session):
    L = [f"# M2 normalisation and tool agreement: {session}\n",
         f"Tool findings (raw): {sum(rep['tool_findings'].values()):,} ({', '.join(f'{k} {v:,}' for k, v in sorted(rep['tool_findings'].items()))}); "
         f"distinct findings after merging: {rep['merged_findings']:,}.\n",
         "## Image layer: finding-level agreement\n",
         "A finding is (image, package, installed version, CVE). Agreement = |both| / |either| (Jaccard). "
         "Example: Trivy reports 10 such findings, Grype 12, 8 in common -> 8 / (10 + 12 - 8) = 8 / 14 = 0.57.\n",
         "| Image | Trivy | Grype | Both | Agreement |", "|---|---|---|---|---|"]
    for k, v in sorted(rep["layers"]["image"].items(), key=lambda kv: -(kv[1]["jaccard"] or 0)):
        L.append(f"| {k} | {v['trivy']:,} | {v['grype']:,} | {v['both']:,} | {v['jaccard']} |")
    s = rep["image_severity_agreement"]
    L += [f"\nSeverity agreement on findings both tools report: {s['same_severity']:,} of {s['merged_seen_by_both']:,} "
          f"({s['same_severity'] / max(1, s['merged_seen_by_both']):.1%}) have the same severity. "
          "Example: 900 same of 1,200 -> 75.0%.\n",
          "## Configuration layer: place-level agreement\n",
          "Checkov and Trivy config name checks and resources differently, so they are compared on WHERE they flag: a "
          "place is (file, line range); a place is matched if the other tool flags an overlapping range in the same file. "
          "Agreement = (matched Checkov places + matched Trivy config places) / (all places of both). Example: Checkov 40 "
          "places, 30 matched; Trivy config 20 places, 18 matched -> (30 + 18) / 60 = 0.80.\n",
          "| Repository | Checkov places (matched) | Trivy config places (matched) | Agreement |", "|---|---|---|---|"]
    for k, v in sorted(rep["layers"]["config"].items()):
        L.append(f"| {k} | {v['checkov_places']} ({v['checkov_matched']}) | {v['trivy_config_places']} ({v['trivy_config_matched']}) | {v['agreement']} |")
    open(path, "w").write("\n".join(L) + "\n")


def main():
    sc, out = sys.argv[1].rstrip("/"), sys.argv[2]
    vm_dir = sys.argv[3].rstrip("/") if len(sys.argv) > 3 else ""     # optional: a version_match/ output folder
    session = next((p for p in sc.split("/") if p.startswith("S-")), "session")
    os.makedirs(out, exist_ok=True)
    fs = image_findings(sc) + code_findings(sc) + config_findings(sc) + web_findings(sc) + version_findings(vm_dir)
    merged = merge(fs)
    for name, rows in (("findings", fs), ("merged", merged)):
        with gzip.open(f"{out}/{name}.jsonl.gz", "wt") as f:
            for r in rows:
                f.write(json.dumps(r, sort_keys=True) + "\n")
    json.dump(observations(sc), open(f"{out}/observations.json", "w"), indent=1)
    rep = agreement(fs, merged); rep["session"] = session
    json.dump(rep, open(f"{out}/agreement.json", "w"), indent=1)
    write_md(rep, f"{out}/agreement.md", session)
    print(f"{session}: {len(fs):,} tool findings -> {len(merged):,} merged; wrote {out}")


if __name__ == "__main__":
    main()
