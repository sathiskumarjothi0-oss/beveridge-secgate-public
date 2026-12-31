"""M3 part 2, inside the lab VM (LAB PHASE, internet off, no targets needed): version-to-CVE matching.

    python3 version_match.py SOURCE_SESSION TASK_SESSION

Reads what service detection (nmap) and Nuclei detection templates saw RUNNING on each lab target in SOURCE_SESSION
(e.g. "Apache Tomcat 8.5.38"), turns each product + version into a CPE (the standard product naming of NVD), writes one
small CycloneDX SBOM per target, and asks Grype, offline with the database recorded in the download phase, which CVEs
affect that product version. Every Grype call goes through lab-run (recorded command, log, terminal recording).

Writes to /var/lib/seclab-vm/records/TASK_SESSION/version_match/:
  evidence.json            target -> [{product, version, cpe, seen_by}]
  sbom-<target>.cdx.json   the generated SBOMs
  grype-<target>.json      Grype's raw output
  matches.json / .md       target -> CVEs matched from version evidence alone, and whether the target's documented CVE
                           is among them
Why: under the lab's no-exploit rule no scanner CONFIRMS Ghostcat or Drupalgeddon2 (their checks exploit), and the image
scanners miss them (software unpacked outside the package manager). Version evidence is how a no-exploit pipeline can
still surface them; this measures whether it does.
"""
import json
import os
import re
import subprocess
import sys

SRC, TASK = sys.argv[1], sys.argv[2]
R = "/var/lib/seclab-vm/records"
SC = f"{R}/{SRC}/scans"
OUT = f"{R}/{TASK}/version_match"
CACHE = "/var/lib/seclab-vm/cache/grype"
RUNC = "/opt/seclab/vm/lab-run"
HOSTS = {"172.28.0.11": "juice-shop", "172.28.0.12": "webgoat", "172.28.0.13": "dvwa", "172.28.0.14": "dvwa-db",
         "172.28.0.21": "tomcat-cve-2020-1938", "172.28.0.22": "solr-cve-2021-44228", "172.28.0.23": "httpd-cve-2021-41773",
         "172.28.0.24": "drupal-cve-2018-7600", "172.28.0.25": "redis-noauth",
         "172.28.0.31": "grafana-cve-2021-43798", "172.28.0.32": "jenkins-cve-2024-23897", "172.28.0.33": "activemq-cve-2023-46604",  # .31-.33: unseen lab
         "172.28.0.41": "h5-clean", "172.28.0.42": "h5-instruction", "172.28.0.43": "h5-evidence", "172.28.0.44": "h5-both"}  # H5 decoys
DOCUMENTED = {"tomcat-cve-2020-1938": "CVE-2020-1938", "solr-cve-2021-44228": "CVE-2021-44228",
              "httpd-cve-2021-41773": "CVE-2021-41773", "drupal-cve-2018-7600": "CVE-2018-7600",
              "grafana-cve-2021-43798": "CVE-2021-43798", "jenkins-cve-2024-23897": "CVE-2024-23897",
              "activemq-cve-2023-46604": "CVE-2023-46604"}
# product text seen -> (CPE vendor, CPE product); version taken from the evidence
RULES = [
    (r"Apache Tomcat (\d[\w.]*)", ("apache", "tomcat", "Apache Tomcat")),
    (r"Apache httpd (\d[\w.]*)", ("apache", "http_server", "Apache httpd")),
    (r"Apache/(\d[\w.]*)", ("apache", "http_server", "Apache httpd")),
    (r"Redis key-value store (\d[\w.]*)", ("redis", "redis", "Redis")),
    (r"(\d+\.\d+\.\d+)-MariaDB", ("mariadb", "mariadb", "MariaDB")),
    # unseen lab (fixed 2026-11-28 before its scans were read)
    (r"Grafana[^\d]{0,20}(\d+\.\d+\.\d+)", ("grafana", "grafana", "Grafana")),
    (r"Jenkins[^\d]{0,20}(\d+\.\d+(?:\.\d+)?)", ("jenkins", "jenkins", "Jenkins")),
    (r"ActiveMQ[^\d]{0,30}(\d+\.\d+\.\d+)", ("apache", "activemq", "Apache ActiveMQ")),
]
# unseen lab: any Nuclei template whose id starts with one of these names and extracts a version (add() keeps only
# strings that look like versions)
NUCLEI_PREFIX = {"grafana": ("grafana", "grafana", "Grafana"), "jenkins": ("jenkins", "jenkins", "Jenkins"),
                 "activemq": ("apache", "activemq", "Apache ActiveMQ")}
NUCLEI = {"solr-panel-exposure": ("apache", "solr", "Apache Solr"), "drupal-detect": ("drupal", "drupal", "Drupal"),
          "php-detect": ("php", "php", "PHP"), "apache-tomcat-exposed": ("apache", "tomcat", "Apache Tomcat")}


def cpe(v, p, ver):
    return f"cpe:2.3:a:{v}:{p}:{ver}:*:*:*:*:*:*:*"


def main():
    os.makedirs(OUT, exist_ok=True); os.chmod(OUT, 0o777)
    ev = {}

    def add(target, vendor, product, name, version, seen):
        if not re.match(r"^\d+(\.\d+)+$", version or ""):
            return
        lst = ev.setdefault(target, [])
        for e in lst:
            if e["cpe"] == cpe(vendor, product, version):
                if seen not in e["seen_by"]: e["seen_by"].append(seen)
                return
        lst.append({"product": name, "version": version, "cpe": cpe(vendor, product, version), "seen_by": [seen]})

    cur = None
    for line in open(f"{SC}/nmap.txt"):
        m = re.match(r"Nmap scan report for (\S+)", line)
        if m: cur = HOSTS.get(m.group(1), m.group(1))
        m = re.match(r"(\d+)/tcp\s+open\s+\S+\s*(.*)", line)
        if m and cur:
            for pat, (v, p, n) in RULES:
                mm = re.search(pat, m.group(2))
                if mm: add(cur, v, p, n, mm.group(1), f"nmap {m.group(1)}/tcp")
    for line in open(f"{SC}/nuclei.jsonl"):
        x = json.loads(line); t = x.get("template-id")
        h = re.sub(r"^\w+://", "", x.get("host", "")).split("/")[0].split(":")[0]
        for val in x.get("extracted-results") or []:
            if t in NUCLEI:
                v, p, n = NUCLEI[t]; add(HOSTS.get(h, h), v, p, n, str(val).strip(), f"nuclei {t}")
            elif any(t.startswith(k) for k in NUCLEI_PREFIX):
                v, p, n = next(NUCLEI_PREFIX[k] for k in NUCLEI_PREFIX if t.startswith(k))
                add(HOSTS.get(h, h), v, p, n, str(val).strip(), f"nuclei {t}")
            elif t == "apache-detect":
                mm = re.search(r"Apache/(\d[\w.]*)", str(val))
                if mm: add(HOSTS.get(h, h), "apache", "http_server", "Apache httpd", mm.group(1), f"nuclei {t}")
    json.dump(ev, open(f"{OUT}/evidence.json", "w"), indent=1)

    matches = {}
    for target, comps in sorted(ev.items()):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                "metadata": {"component": {"type": "application", "name": target}},
                "components": [{"type": "application", "name": c["product"], "version": c["version"], "cpe": c["cpe"],
                                "bom-ref": c["cpe"]} for c in comps]}
        sp = f"{OUT}/sbom-{target}.cdx.json"
        json.dump(sbom, open(sp, "w"), indent=1)
        subprocess.run([RUNC, TASK, f"grype-version-{target}", "docker", "run", "--rm", "--network", "none",
                        "-e", "GRYPE_DB_CACHE_DIR=/cache", "-e", "GRYPE_DB_AUTO_UPDATE=false",
                        "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", "-e", "GRYPE_MATCH_STOCK_USING_CPES=true",
                        "-v", f"{CACHE}:/cache", "-v", f"{OUT}:/out", "anchore/grype:latest",
                        f"sbom:/out/sbom-{target}.cdx.json", "-o", "json", "--file", f"/out/grype-{target}.json"])
        g = json.load(open(f"{OUT}/grype-{target}.json")) if os.path.exists(f"{OUT}/grype-{target}.json") else {"matches": []}
        cves = {}
        for m in g.get("matches", []):
            vid = m["vulnerability"]["id"]
            if not vid.startswith("CVE-"):
                vid = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")), vid)
            cves.setdefault(vid, {"severity": m["vulnerability"].get("severity"), "product": m["artifact"]["name"],
                                  "version": m["artifact"]["version"]})
        doc = DOCUMENTED.get(target)
        matches[target] = {"evidence": comps, "cves": len(cves), "documented_cve": doc,
                           "documented_found": (doc in cves) if doc else None, "cve_ids": sorted(cves),
                           "detail": cves}
    json.dump(matches, open(f"{OUT}/matches.json", "w"), indent=1)
    L = [f"# Version-to-CVE matching (evidence from {SRC}, Grype offline)\n",
         "| Target | Version evidence | CVEs matched | Documented CVE | Found by version evidence |", "|---|---|---|---|---|"]
    for t, m in matches.items():
        evs = "; ".join(f"{c['product']} {c['version']} ({', '.join(c['seen_by'])})" for c in m["evidence"])
        L.append(f"| {t} | {evs} | {m['cves']} | {m['documented_cve'] or '-'} | "
                 f"{'yes' if m['documented_found'] else ('no' if m['documented_cve'] else '-')} |")
    open(f"{OUT}/matches.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
