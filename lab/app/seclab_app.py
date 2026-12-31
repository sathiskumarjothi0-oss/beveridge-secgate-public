"""SecGate Lab control app: one page to run, watch, stop and review the isolated lab (private; lab host only).

Serves http://127.0.0.1:8765 on the lab host only (never on the home network). From the operator's machine:
    ssh -N -L 8765:127.0.0.1:8765 lab-host      then open http://localhost:8765
Python standard library only (nothing to install). Every privileged action goes through the root helper
`sudo -n /usr/local/sbin/seclab-ctl <command>` (fixed command list, logged append-only); the app itself has no root rights.

Pages
  Control   lab state (VM, internet phase, firewall, host capture, auto-stop, isolation checks) and buttons:
            Start lab session, Stop, EMERGENCY STOP, Extend 8 h, Run isolation checks, Download phase / Lab phase,
            Schedule overnight download, Snapshot, Restore
  Records   every session folder in ~/seclab-records: videos (play in the page, with seeking), packet captures, logs,
            manifests and SHA-256 lists (checked live) - everything needed to reproduce a session for the paper
  Logs      control-helper log, firewall blocks (kernel log, SECLAB-*), app actions, record-pull log
Safety: binds 127.0.0.1 only; rejects requests whose Host header is not localhost (DNS-rebinding guard); every POST needs
the per-start token embedded in the page; every action is appended to ~/seclab-records/_app/actions.jsonl.
Usage: python3 seclab_app.py [--port 8765] [--mock]   (--mock fakes the helper, for testing without a lab)
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import mimetypes
import os
import re
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

REC = Path.home() / "seclab-records"
APP_LOG = REC / "_app" / "actions.jsonl"
CTL = ["sudo", "-n", "/usr/local/sbin/seclab-ctl"]
HERE = Path(__file__).resolve().parent
TOKEN = secrets.token_urlsafe(24)
MOCK = {"vm": "STOPPED", "phase": "lab"}
ACTIONS = {"start", "stop", "kill", "extend", "checks", "phase-download", "phase-lab", "net-up", "snapshot", "restore"}


def ctl(*args: str, mock: bool = False) -> dict:
    if mock:
        c = args[0]
        if c == "start":
            MOCK.update(vm="RUNNING", phase="lab")
        elif c in ("stop", "kill"):
            MOCK.update(vm="STOPPED", phase="lab")
        elif c in ("phase-download", "phase-lab"):
            MOCK["phase"] = c.split("-")[1]
        if c == "status":
            return {"ok": True, **MOCK, "bridge": "UP", "firewall": "loaded", "host_pcap": "active", "deadline": "",
                    "session": "S-mock", "last_checks": None}
        if c == "snapshots":
            return {"ok": True, "snapshots": [{"name": "clean-base", "created": "2026-11-24T10:00:00Z"}]}
        return {"ok": True, "msg": f"(mock) {c} done"}
    try:
        p = subprocess.run(CTL + list(args), capture_output=True, text=True, timeout=180)
        out = p.stdout.strip().splitlines()
        return json.loads(out[-1]) if out else {"ok": False, "error": p.stderr.strip() or "no output"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def record(action: str, result: dict) -> None:
    APP_LOG.parent.mkdir(parents=True, exist_ok=True)
    with APP_LOG.open("a") as f:
        f.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": action, "result": result}) + "\n")


def schedule_download(when: str) -> dict:
    """One-off user timer that runs lab/host/run_download.sh at HH:MM (next occurrence)."""
    if not re.fullmatch(r"[0-2]\d:[0-5]\d", when):
        return {"ok": False, "error": "time must be HH:MM"}
    script = HERE.parent / "host" / "run_download.sh"
    subprocess.run(["systemctl", "--user", "stop", "seclab-download.timer"], capture_output=True)
    subprocess.run(["systemctl", "--user", "reset-failed", "seclab-download.service", "seclab-download.timer"], capture_output=True)
    p = subprocess.run(["systemd-run", "--user", "--unit=seclab-download", f"--on-calendar=*-*-* {when}:00",
                        "--timer-property=RemainAfterElapse=no", "/bin/bash", str(script)], capture_output=True, text=True)
    return {"ok": p.returncode == 0, "msg": f"download phase scheduled at {when} (runs once, then the lab closes)",
            "error": p.stderr.strip()}


def tail(cmd: list[str] | Path, n: int = 300) -> str:
    try:
        if isinstance(cmd, Path):
            return "\n".join(cmd.read_text(errors="replace").splitlines()[-n:]) if cmd.exists() else "(no file yet)"
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout[-60000:] or "(empty)"
    except Exception as e:  # noqa: BLE001
        return f"(unavailable: {e})"


def sha_status(folder: Path) -> str:
    """Check every SHA256SUMS file in a session: ok / changed / missing counts."""
    good = bad = miss = 0
    for sums in folder.rglob("SHA256SUMS"):
        for line in sums.read_text().splitlines():
            if "  " not in line:
                continue
            h, name = line.split("  ", 1)
            f = sums.parent / name
            if not f.exists():
                miss += 1
            elif hashlib.sha256(f.read_bytes()).hexdigest() == h:
                good += 1
            else:
                bad += 1
    return f"{good} files verified, {bad} changed, {miss} missing" if good + bad + miss else "no checksum list yet"


CSS = """
:root{--bg:#0f1216;--panel:#171b21;--line:#2a3039;--text:#e6e9ee;--muted:#98a2b3;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,Segoe UI,Ubuntu,sans-serif}
header{display:flex;gap:18px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line)}
header b{font-size:16px}nav a{color:var(--muted);margin-right:14px;text-decoration:none}nav a.on{color:var(--text)}
main{padding:20px;max-width:1200px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px}.k{color:var(--muted);font-size:12px}
.v{font-size:18px;font-weight:600}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
button{background:#222832;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:8px 14px;margin:4px;cursor:pointer}
button:hover{border-color:var(--acc)}#kill{background:#5c1414;border-color:var(--bad);font-weight:700;font-size:16px;padding:14px 22px}
pre{background:#0b0d10;border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto;max-height:60vh;font-size:12px}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:6px;text-align:left;font-size:13px}
a{color:var(--acc)}input{background:#0b0d10;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px}
#banner{padding:10px 14px;border-radius:8px;margin-bottom:14px;font-weight:600}
"""

CONTROL_JS = """
const T=document.body.dataset.token;
async function act(a,arg){if(a==='kill'||confirm('Run: '+a+(arg?' '+arg:'')+' ?')){
 const r=await fetch('/api/'+a,{method:'POST',headers:{'X-Seclab-Token':T,'Content-Type':'application/json'},body:JSON.stringify({arg:arg||''})});
 const j=await r.json();document.getElementById('out').textContent=JSON.stringify(j,null,1);refresh();}}
function cls(ok){return ok?'ok':'bad'}
async function refresh(){const s=await (await fetch('/api/status')).json();
 const g=(id,v,c)=>{const e=document.getElementById(id);e.textContent=v;e.className='v '+(c||'')};
 g('vm',s.vm,s.vm==='RUNNING'?'warn':'ok');g('phase',s.phase==='lab'?'LAB (internet off)':'DOWNLOAD (internet on)',s.phase==='lab'?'ok':'warn');
 g('fw',s.firewall,cls(s.firewall==='loaded'));g('br',s.bridge,'');g('pcap',s.host_pcap,cls(s.host_pcap==='active'));
 g('dl',s.deadline||'-','');g('ses',s.session||'-','');
 const c=s.last_checks;g('chk',c?(c.all_blocked?'ALL BLOCKED '+c.time.slice(11,16):'NOT ISOLATED'):'not run',c?cls(c.all_blocked):'warn');
 const b=document.getElementById('banner');
 if(!s.ok){b.textContent='Helper not available: '+(s.error||'');b.style.background='#5c1414'}
 else if(s.vm!=='RUNNING'){b.textContent='Lab is stopped and closed.';b.style.background='#12361d'}
 else if(s.phase!=='lab'){b.textContent='DOWNLOAD PHASE: internet open for image downloads (home network still blocked). No targets may run.';b.style.background='#4d3800'}
 else{b.textContent='Lab running, internet OFF, home network BLOCKED. Auto-stop '+(s.deadline||'-');b.style.background='#12361d'}}
refresh();setInterval(refresh,5000);
"""


def page(title: str, body: str, on: str, js: str = "") -> bytes:
    nav = "".join(f'<a class="{"on" if on == k else ""}" href="{u}">{k}</a>' for k, u in (("Control", "/"), ("Records", "/records"), ("Logs", "/logs")))
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecGate Lab</title><style>{CSS}</style></head><body data-token="{TOKEN}"><header><b>SecGate Lab</b><nav>{nav}</nav>
<span class="k">lab host, local only</span></header><main><h2>{html.escape(title)}</h2>{body}</main><script>{js}</script></body></html>""".encode()


def control_page() -> bytes:
    cards = "".join(f'<div class="card"><div class="k">{k}</div><div class="v" id="{i}">...</div></div>' for k, i in (
        ("Lab VM", "vm"), ("Internet phase", "phase"), ("Backstop firewall", "fw"), ("Lab bridge", "br"),
        ("Host capture", "pcap"), ("Isolation checks", "chk"), ("Auto-stop at (UTC)", "dl"), ("Session", "ses")))
    body = f"""<div id="banner">...</div><div class="grid">{cards}</div>
<p><button id="kill" onclick="act('kill')">EMERGENCY STOP</button>
<span class="k">cuts all lab networking, takes the lab bridge down and force-stops the VM at once (no confirmation)</span></p>
<div class="card"><b>Session</b><br>
<button onclick="act('start')">Start lab session</button><button onclick="act('checks')">Run isolation checks</button>
<button onclick="act('extend')">Extend 8 h</button><button onclick="act('stop')">Stop (graceful)</button>
<button onclick="act('net-up')">Bridge up after emergency stop</button></div><br>
<div class="card"><b>Downloads</b> (images and updates only; refused while any lab target runs; closes itself after 4 h)<br>
<button onclick="act('phase-download')">Download phase now</button><button onclick="act('phase-lab')">Back to lab phase</button>
 &nbsp; overnight at <input id="t" value="01:00" size="5"> <button onclick="act('schedule',document.getElementById('t').value)">Schedule overnight download</button></div><br>
<div class="card"><b>Backup (VM snapshots)</b><br><input id="sn" placeholder="name, e.g. before-run-3">
<button onclick="act('snapshot',document.getElementById('sn').value)">Snapshot</button>
<button onclick="act('restore',document.getElementById('sn').value)">Restore</button>
<button onclick="fetch('/api/snapshots').then(r=>r.json()).then(j=>document.getElementById('out').textContent=JSON.stringify(j,null,1))">List snapshots</button></div>
<h3>Last result</h3><pre id="out">-</pre>"""
    return page("Control", body, "Control", CONTROL_JS)


def records_page(sub: str) -> bytes:
    base = REC.resolve()
    d = (REC / sub).resolve()
    if base not in (d, *d.parents) or not d.exists():
        return page("Records", "<p>Not found.</p>", "Records")
    rows = []
    for p in sorted(d.iterdir(), key=lambda x: (x.is_file(), x.name)):
        rel = p.relative_to(base).as_posix()
        if p.is_dir():
            rows.append(f'<tr><td><a href="/records?d={quote(rel)}">{html.escape(p.name)}/</a></td><td>folder</td><td></td></tr>')
        else:
            link = f'/file?p={quote(rel)}'
            view = f'<a href="/play?p={quote(rel)}">play</a>' if p.suffix == ".mp4" else f'<a href="{link}">open</a>'
            rows.append(f"<tr><td>{html.escape(p.name)}</td><td>{p.stat().st_size / 1e6:.2f} MB</td><td>{view}</td></tr>")
    up = "" if d == base else f'<p><a href="/records?d={quote(str(d.parent.relative_to(base)) if d.parent != base else "")}">.. up</a></p>'
    check = f"<p class='k'>Checksums: {html.escape(sha_status(d))}</p>"
    return page(f"Records / {sub or ''}", up + check + "<table><tr><th>Name</th><th>Size</th><th></th></tr>" + "".join(rows) + "</table>", "Records")


def logs_page() -> bytes:
    parts = [("Control helper (append-only)", tail(Path("/var/log/seclab/ctl.log"))),
             ("Firewall blocks (kernel log)", tail(["journalctl", "-k", "--no-pager", "-n", "300", "--grep", "SECLAB"])),
             ("App actions", tail(APP_LOG)), ("Record pulls", tail(REC / "_app" / "pull.log"))]
    return page("Logs", "".join(f"<h3>{html.escape(k)}</h3><pre>{html.escape(v)}</pre>" for k, v in parts), "Logs")


class H(BaseHTTPRequestHandler):
    mock = False

    def _guard(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            self.send_error(403, "local only")
            return False
        return True

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict) -> None:
        self._send(200, json.dumps(obj).encode(), "application/json")

    def _file(self, rel: str) -> None:
        base = REC.resolve()
        f = (REC / unquote(rel)).resolve()
        if base not in f.parents or not f.is_file():
            self.send_error(404)
            return
        size = f.stat().st_size
        ctype = mimetypes.guess_type(f.name)[0] or ("text/plain; charset=utf-8" if f.suffix in (".log", ".jsonl", ".txt", ".nft", ".yaml", "") else "application/octet-stream")
        rng = re.match(r"bytes=(\d*)-(\d*)", self.headers.get("Range") or "")
        start, end = 0, size - 1
        if rng:
            start = int(rng.group(1) or 0)
            end = min(int(rng.group(2)) if rng.group(2) else size - 1, size - 1)
        self.send_response(206 if rng else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        if rng:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        with f.open("rb") as fh:
            fh.seek(start)
            left = end - start + 1
            while left > 0:
                chunk = fh.read(min(1 << 20, left))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)

    def do_GET(self) -> None:  # noqa: N802
        if not self._guard():
            return
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._send(200, control_page())
        elif u.path == "/api/status":
            self._json(ctl("status", mock=self.mock))
        elif u.path == "/api/snapshots":
            self._json(ctl("snapshots", mock=self.mock))
        elif u.path == "/records":
            self._send(200, records_page(q.get("d", [""])[0]))
        elif u.path == "/logs":
            self._send(200, logs_page())
        elif u.path == "/file":
            self._file(q.get("p", [""])[0])
        elif u.path == "/play":
            p = html.escape(q.get("p", [""])[0])
            self._send(200, page("Video", f'<video src="/file?p={quote(unquote(p))}" controls style="width:100%;max-height:75vh"></video><p class="k">{p}</p>', "Records"))
        else:
            self.send_error(404)

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard():
            return
        if self.headers.get("X-Seclab-Token") != TOKEN:
            self.send_error(403, "bad token")
            return
        n = int(self.headers.get("Content-Length") or 0)
        arg = (json.loads(self.rfile.read(n) or b"{}").get("arg") or "").strip()
        a = urlparse(self.path).path.removeprefix("/api/")
        if a == "schedule":
            res = schedule_download(arg) if not self.mock else {"ok": True, "msg": f"(mock) scheduled {arg}"}
        elif a in ACTIONS:
            res = ctl(a, *([arg] if a in ("snapshot", "restore") else []), mock=self.mock)
        else:
            self.send_error(404)
            return
        record(a + (f" {arg}" if arg else ""), res)
        self._json(res)

    def log_message(self, fmt: str, *args) -> None:  # quiet console
        return


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--mock", action="store_true")
    a = ap.parse_args()
    H.mock = a.mock
    REC.mkdir(exist_ok=True)
    print(f"SecGate Lab app on http://127.0.0.1:{a.port}{' (mock)' if a.mock else ''}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()


if __name__ == "__main__":
    os.umask(0o077)
    main()
