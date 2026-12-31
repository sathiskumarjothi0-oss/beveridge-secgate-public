"""Make a packet capture human readable. Standard library only; runs in the VM and on the lab host.

Usage:  python3 pcap_readable.py CAPTURE.pcap [OUT_DIR]      (OUT_DIR defaults to the capture's folder)

Writes, next to the capture (named <capture>.*):
  .summary.md      plain-language overview: time span, who talked to whom (by NAME, e.g. "scanner -> juice-shop"),
                   which service (port), how many packets and bytes, first and last time; anything leaving the lab
                   network is flagged
  .connections.csv the same per conversation, for spreadsheets / the paper
  .http.txt        every plain-HTTP request seen (time, from, to, method, path, Host) and response status line
  .per_minute.csv  packets per minute: inside the lab, sent to outside addresses, received from outside addresses
                   (sent without received = blocked attempts), for the containment figure
  .timeline.txt    one line per new connection, in time order ("14:52:03 nuclei-scanner -> dvwa :80 (http)")
Encrypted (HTTPS) payloads cannot be read from the capture itself; their contents are in the proxy records
(mitm/flows_readable.txt) or, for TLS-checking scans, decrypted with the recorded TLS session keys.
"""
import collections, csv, datetime, os, struct, sys

NAMES = {  # lab address book (compose/targets.yml, host/setup_lab_host.sh)
    "172.28.0.5": "mitm-proxy", "172.28.0.11": "juice-shop", "172.28.0.12": "webgoat", "172.28.0.13": "dvwa",
    "172.28.0.14": "dvwa-db", "172.28.0.21": "tomcat-cve-2020-1938", "172.28.0.22": "solr-cve-2021-44228",
    "172.28.0.23": "httpd-cve-2021-41773", "172.28.0.24": "drupal-cve-2018-7600", "172.28.0.25": "redis-noauth",
    "172.28.0.1": "lab-vm (host side of lab network)", "10.200.0.1": "lab-host (lab bridge)", "10.200.0.10": "lab-vm",
}


def _site():
    """This site's home-network addresses (never in the repository): environment, ~/.config/seclab/site.env or
    /etc/seclab/site.env. Without them those addresses simply print as numbers (records are redacted before git)."""
    v = {k: os.environ[k] for k in ("SECLAB_HOST_LAN_IP", "SECLAB_ROUTER_IP") if k in os.environ}
    for p in (os.path.expanduser("~/.config/seclab/site.env"), "/etc/seclab/site.env"):
        try:
            for line in open(p):
                k, _, val = line.split("#", 1)[0].strip().partition("=")
                v.setdefault(k.strip(), val.strip())
        except OSError:
            pass
    if v.get("SECLAB_ROUTER_IP"): NAMES[v["SECLAB_ROUTER_IP"]] = "home router"
    if v.get("SECLAB_HOST_LAN_IP"): NAMES[v["SECLAB_HOST_LAN_IP"]] = "lab host (home network)"


_site()
PORTS = {22: "ssh", 53: "dns", 67: "dhcp", 68: "dhcp", 80: "http", 443: "https", 3000: "http (juice-shop)",
         3306: "mysql", 8080: "http-alt / proxy", 8983: "http (solr)", 8009: "ajp (tomcat)", 6379: "redis", 123: "ntp"}
LAB_NETS = ("172.28.0.", "10.200.0.", "172.27.")


DNS_SEEN = {}  # IP -> hostname, learned from DNS answers inside the capture itself


def dns_name(pl, i):
    """Read a (possibly compressed) DNS name at offset i; returns (name, next offset)."""
    parts, jumped, end, hops = [], False, i, 0
    while i < len(pl) and hops < 40:
        n = pl[i]; hops += 1
        if n == 0:
            i += 1; break
        if n & 0xC0 == 0xC0:
            if i + 1 >= len(pl): break
            if not jumped: end = i + 2
            i = ((n & 0x3F) << 8) | pl[i + 1]; jumped = True; continue
        parts.append(pl[i + 1:i + 1 + n].decode("latin1", "replace")); i += 1 + n
    return ".".join(parts), (end if jumped else i)


def learn_dns(pl):
    try:
        qd, an = struct.unpack("!HH", pl[4:8]); i = 12; qname = ""
        for _ in range(qd):
            qname, i = dns_name(pl, i); i += 4
        for _ in range(an):
            _, i = dns_name(pl, i); typ, _, _, ln = struct.unpack("!HHIH", pl[i:i + 10]); i += 10
            if typ == 1 and ln == 4:
                DNS_SEEN.setdefault(".".join(map(str, pl[i:i + 4])), qname)
            i += ln
    except (struct.error, IndexError):
        pass


def name(ip):
    if ip in NAMES:
        return NAMES[ip]
    if ip in DNS_SEEN:
        return f"{DNS_SEEN[ip]} ({ip})"
    if ip.startswith("172.28.0."):
        return f"scanner/tool {ip}"
    if ip.startswith("172.27."):
        return f"container {ip}"
    return ip


def svc(port):
    return f":{port} ({PORTS[port]})" if port in PORTS else f":{port}"


def packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        link = struct.unpack(e + "I", hdr[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            ts, frac, incl, orig = struct.unpack(e + "IIII", ph)
            data = f.read(incl)
            t = ts + frac / (1e9 if nano else 1e6)
            if link == 1 and len(data) >= 14:          # Ethernet
                et = struct.unpack("!H", data[12:14])[0]; off = 14
                if et == 0x8100 and len(data) >= 18:
                    et = struct.unpack("!H", data[16:18])[0]; off = 18
            elif link == 113 and len(data) >= 16:      # Linux cooked
                et = struct.unpack("!H", data[14:16])[0]; off = 16
            else:
                continue
            if et == 0x0806:
                yield t, "arp", None, None, None, None, None, orig, b""
                continue
            if et != 0x0800 or len(data) < off + 20:
                continue
            ip = data[off:]; ihl = (ip[0] & 15) * 4; proto = ip[9]
            src = ".".join(map(str, ip[12:16])); dst = ".".join(map(str, ip[16:20])); l4 = ip[ihl:]
            if proto == 6 and len(l4) >= 20:
                sp, dp = struct.unpack("!HH", l4[:4]); flags = l4[13]; doff = (l4[12] >> 4) * 4
                yield t, "tcp", src, sp, dst, dp, flags, orig, l4[doff:]
            elif proto == 17 and len(l4) >= 8:
                sp, dp = struct.unpack("!HH", l4[:4])
                yield t, "udp", src, sp, dst, dp, None, orig, l4[8:]
            elif proto == 1:
                yield t, "icmp", src, None, dst, None, None, orig, b""


def hhmmss(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M:%S")


def main():
    cap = sys.argv[1]; out = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(cap))
    base = os.path.join(out, os.path.basename(cap).rsplit(".", 1)[0])
    LOCAL = ("255.255.255.255", "0.0.0.0", "224.")       # broadcast / multicast: never routed out
    out_ = lambda ip: ip is not None and not ip.startswith(LAB_NETS) and not ip.startswith(LOCAL)
    per_min = collections.defaultdict(lambda: [0, 0, 0])   # minute -> [inside, to outside, from outside]
    conv = collections.OrderedDict(); http = []; timeline = []; first = last = None; total = 0; arp = 0
    for t, proto, src, sp, dst, dp, flags, size, pl in packets(cap):
        total += 1; first = first or t; last = t
        if proto == "arp":
            arp += 1; continue
        pm = per_min[int(t // 60)]
        if out_(dst): pm[1] += 1
        elif out_(src): pm[2] += 1
        else: pm[0] += 1
        if proto == "tcp":
            syn, ack = flags & 2, flags & 16
            client_side = dp < sp if not syn else not ack   # SYN without ACK = the client opening the connection
            if syn and not ack:
                timeline.append(f"{hhmmss(t)}  {name(src)} -> {name(dst)} {svc(dp)}")
        else:
            client_side = (dp or 0) < (sp or 0) or sp is None
        a, b, port = (src, dst, dp) if client_side else (dst, src, sp)
        k = (proto, a, b, port)
        c = conv.setdefault(k, {"packets": 0, "bytes": 0, "first": t, "last": t, "conns": 0, "replies": 0})
        c["packets"] += 1; c["bytes"] += size; c["last"] = t
        if src == b:
            c["replies"] += 1            # packets coming BACK from the far side (0 = nothing answered: blocked)
        if proto == "tcp" and flags & 2 and not flags & 16:
            c["conns"] += 1
        if proto == "tcp" and pl:
            line = pl.split(b"\r\n", 1)[0][:200]
            if line.split(b" ", 1)[0] in (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT"):
                host = next((h[5:].strip() for h in pl.split(b"\r\n")[1:12] if h.lower().startswith(b"host:")), b"")
                http.append(f"{hhmmss(t)}  {name(src)} -> {name(dst)}  {line.decode('latin1')}  [Host: {host.decode('latin1')}]")
            elif line.startswith(b"HTTP/1."):
                http.append(f"{hhmmss(t)}  {name(src)} -> {name(dst)}  response: {line.decode('latin1')}")
        if proto == "udp" and sp == 53 and len(pl) > 12 and pl[2] & 0x80:
            learn_dns(pl)
        if proto == "udp" and port == 53 and dp == 53 and len(pl) > 12:
            q, i = [], 12
            while i < len(pl) and pl[i] and len(q) < 20:
                q.append(pl[i + 1:i + 1 + pl[i]].decode("latin1", "replace")); i += 1 + pl[i]
            timeline.append(f"{hhmmss(t)}  {name(src)} asked DNS for {'.'.join(q)}")
    rows = sorted(conv.items(), key=lambda kv: -kv[1]["bytes"])
    with open(base + ".connections.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["protocol", "from", "from_ip", "to", "to_ip", "service_port", "connections",
                                       "packets", "replies", "bytes", "first_utc", "last_utc", "leaves_lab", "answered"])
        for (p, a, b, port), c in rows:
            w.writerow([p, name(a), a, name(b), b, port or "", c["conns"], c["packets"], c["replies"], c["bytes"], hhmmss(c["first"]),
                        hhmmss(c["last"]), not b.startswith(LAB_NETS), c["replies"] > 0])
    outside = [(k, c) for k, c in rows if not k[2].startswith(LAB_NETS) and c["replies"] > 0]   # really reached
    blocked = [(k, c) for k, c in rows if not k[2].startswith(LAB_NETS) and c["replies"] == 0]  # tried, no answer
    with open(base + ".summary.md", "w") as f:
        f.write(f"# Packet capture, readable summary: {os.path.basename(cap)}\n\n")
        if not total:
            f.write("The capture is empty (no packets).\n"); return
        f.write(f"- Time (UTC): {datetime.datetime.fromtimestamp(first, datetime.timezone.utc):%Y-%m-%d %H:%M:%S} to {hhmmss(last)}"
                f" ({(last - first) / 60:.1f} min)\n- Packets: {total} ({arp} ARP address lookups)\n"
                f"- Conversations: {len(rows)}; new TCP connections: {sum(c['conns'] for _, c in rows)}\n"
                f"- HTTP requests readable in the capture: {sum(1 for h in http if 'response:' not in h)}\n")
        f.write(f"- **Answered traffic with addresses outside the lab networks: {len(outside)} conversation(s)**"
                + (" (listed below; expected only in the download phase)\n" if outside else " (none: fully contained)\n"))
        f.write(f"- Unanswered attempts to outside addresses (blocked; e.g. the isolation self-checks): {len(blocked)} conversation(s), "
                f"{sum(c['packets'] for _, c in blocked)} packets, 0 replies\n")
        f.write("\n## Who talked to whom (largest first)\n\n| From | To | Service | Connections | Packets | Bytes | First | Last |\n"
                "|---|---|---|---|---|---|---|---|\n")
        for (p, a, b, port), c in rows[:60]:
            f.write(f"| {name(a)} | {name(b)} | {p}{svc(port) if port else ''} | {c['conns']} | {c['packets']} | "
                    f"{c['bytes']:,} | {hhmmss(c['first'])} | {hhmmss(c['last'])} |\n")
        if len(rows) > 60:
            f.write(f"\n({len(rows) - 60} smaller conversations in the .connections.csv file)\n")
        if outside:
            f.write("\n## Outside the lab (answered)\n\n" + "".join(f"- {name(k[1])} -> {name(k[2])} {k[0]}{svc(k[3]) if k[3] else ''}: "
                                                         f"{c['packets']} packets\n" for k, c in outside[:40]))
        if blocked:
            f.write("\n## Blocked attempts (no reply)\n\n" + "".join(f"- {name(k[1])} -> {name(k[2])} {k[0]}{svc(k[3]) if k[3] else ''}: "
                                                         f"{c['packets']} packets, {hhmmss(c['first'])} to {hhmmss(c['last'])}\n" for k, c in blocked[:40]))
        f.write("\nFiles: `.timeline.txt` (each new connection in order), `.http.txt` (plain HTTP requests/responses), "
                "`.connections.csv`. HTTPS contents: proxy records (mitm/flows_readable.txt).\n")
    with open(base + ".per_minute.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["minute_utc", "inside_lab", "to_outside", "from_outside"])
        for m in sorted(per_min):
            w.writerow([datetime.datetime.fromtimestamp(m * 60, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M"), *per_min[m]])
    open(base + ".http.txt", "w").write("\n".join(http) + "\n")
    open(base + ".timeline.txt", "w").write("\n".join(timeline) + "\n")
    print(f"{cap}: {total} packets, {len(rows)} conversations, {len(http)} HTTP lines, {len(outside)} outside answered, {len(blocked)} blocked attempts -> {base}.summary.md")


if __name__ == "__main__":
    main()
