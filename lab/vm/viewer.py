"""SecGate lab app viewer (right half of the session video): a real Chromium window on display :99 that cycles through
the lab apps through the lab proxy (so its traffic is also recorded), and saves a screenshot of every app each cycle.
Usage: python viewer.py OUT_SCREENS_DIR [APPS.json]   (stopped with SIGINT by session.sh stop)."""
import sys, time, datetime, pathlib
from playwright.sync_api import sync_playwright

APPS = [("juice-shop", "http://172.28.0.11:3000/"), ("webgoat", "http://172.28.0.12:8080/WebGoat/login"),
        ("dvwa", "http://172.28.0.13/login.php"), ("tomcat-cve-2020-1938", "http://172.28.0.21:8080/"),
        ("solr-cve-2021-44228", "http://172.28.0.22:8983/solr/"), ("httpd-cve-2021-41773", "http://172.28.0.23/"),
        ("drupal-cve-2018-7600", "http://172.28.0.24/")]
if len(sys.argv) > 2:  # another target set (e.g. sets/unseen/viewer_apps.json): [[name, url], ...]
    import json
    APPS = [tuple(a) for a in json.load(open(sys.argv[2]))]
out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
with sync_playwright() as p:
    b = p.chromium.launch(headless=False, proxy={"server": "http://172.28.0.5:8080"},
                          args=["--window-position=960,0", "--window-size=960,1080", "--ignore-certificate-errors"])
    page = b.new_context(viewport={"width": 960, "height": 980}).new_page()
    try:
        while True:
            for name, url in APPS:
                try:
                    page.goto(url, timeout=20000, wait_until="domcontentloaded")
                except Exception as e:  # app still starting: show the error page, keep going
                    print(name, "not ready:", str(e).splitlines()[0], flush=True)
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%H%M%S")
                try:  # never stall: pages that wait for web fonts (no internet in the lab) time out quickly
                    page.screenshot(path=str(out / f"{name}-{ts}.png"), timeout=8000, animations="disabled")
                except Exception as e:
                    print(name, "screenshot failed:", str(e).splitlines()[0], flush=True)
                time.sleep(12)
    except KeyboardInterrupt:
        pass
    b.close()
