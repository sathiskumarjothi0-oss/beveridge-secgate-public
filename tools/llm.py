"""Local LLM chooser for the lab host: ONE model in memory at a time, every other model stays on disk.

Runs on the lab host (standard library only) against the user-space Ollama service (127.0.0.1:11434, cloud off).

    python3 tools/llm.py list                 models on disk, size, which one (if any) is in memory, free memory
    python3 tools/llm.py use MODEL            unload every other model, check memory, load MODEL (with a small context)
    python3 tools/llm.py stop                 unload whatever is in memory (back to disk only)
    python3 tools/llm.py ask MODEL "prompt"   load MODEL, answer one prompt, unload it at once, print the answer

From Python (labelling, baselines): a batch keeps the model in memory only while the batch runs:
    from llm import session
    with session("gpt-oss:120b") as ask:
        for item in items: text = ask(prompt(item))
    # here the model is back on disk, also if the batch failed

Rules it enforces:
  1 Before loading a model, every other loaded model is unloaded (keep_alive 0) and the unload is confirmed.
  2 A model loads only if available memory >= its size on disk x 1.15 + HEADROOM_GB (covers context and the OS);
    otherwise it refuses with the numbers, instead of filling memory (a 128B model once did, and the lab host stopped
    answering ssh).
  3 Context is capped at CONTEXT tokens (default 8192; the Ollama default reserved ~61 GB of cache for Mistral 128B).
  4 Default state: NO model in memory. A model comes into memory only for a job (one `ask`, or one `session`
    batch) and is unloaded the moment the job ends, also on error. KEEP_ALIVE (default 2m) is only a safety net in
    case this process dies mid-job; Ollama then unloads the model itself.
The Ollama service is also set to OLLAMA_MAX_LOADED_MODELS=1 and OLLAMA_NUM_PARALLEL=1 as a second guard.
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import time
import urllib.request

URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
CONTEXT = int(os.environ.get("SECGATE_LLM_CONTEXT", "8192"))
KEEP_ALIVE = os.environ.get("SECGATE_LLM_KEEP_ALIVE", "2m")
HEADROOM_GB = float(os.environ.get("SECGATE_LLM_HEADROOM_GB", "12"))
GB = 1024 ** 3


def _call(path, body=None, timeout=900):
    req = urllib.request.Request(URL + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def on_disk():
    return {m["name"]: m["size"] for m in _call("/api/tags").get("models", [])}


def loaded():
    return [m["name"] for m in _call("/api/ps").get("models", [])]


def available_bytes():
    if not os.path.exists("/proc/meminfo"):  # macOS (2026-11-29: Qwen panel labels on the operator's machine): free + inactive + speculative
        import re
        import subprocess
        out = subprocess.run(["vm_stat"], capture_output=True, text=True).stdout
        page = int(re.search(r"page size of (\d+)", out).group(1))
        pages = sum(int(re.search(rf"{k}:\s+(\d+)", out).group(1)) for k in ("Pages free", "Pages inactive", "Pages speculative"))
        return pages * page
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("MemAvailable not found")


def stop(keep=None):
    """Unload every loaded model except `keep`; wait until Ollama confirms."""
    for name in loaded():
        if name != keep:
            _call("/api/generate", {"model": name, "keep_alive": 0})
    for _ in range(60):
        if all(n == keep for n in loaded()):
            return
        time.sleep(1)
    raise RuntimeError(f"could not unload: {loaded()}")


# Every Ollama server on this host (2026-12-01: a second, newer server on 11435 serves only Inkling 2 Mini, because
# the pinned 0.40.17 cannot load it). Rule 1 holds across servers: a model loads only when no OTHER server has one.
ALL_URLS = os.environ.get("OLLAMA_ALL_URLS", "http://127.0.0.1:11434,http://127.0.0.1:11435").split(",")


def loaded_elsewhere():
    out = []
    for u in ALL_URLS:
        if u.rstrip("/") == URL.rstrip("/"):
            continue
        try:
            with urllib.request.urlopen(u + "/api/ps", timeout=10) as r:
                out += [f"{m['name']} @ {u}" for m in json.loads(r.read() or b"{}").get("models", [])]
        except OSError:
            pass   # that server is not running: nothing loaded there
    return out


def use(model, wait_s=float(os.environ.get("LLM_WAIT_S", 24 * 3600))):  # 24 h: Mistral may queue behind a referee run
    """Make `model` the only model in memory (on every server). Waits while another server has a model loaded
    (another job's model is never unloaded from here), then refuses if it would not fit."""
    t0 = time.time()
    while loaded_elsewhere():
        if time.time() - t0 > wait_s:
            raise SystemExit(f"refusing to load {model}: still loaded on another server: {loaded_elsewhere()}")
        time.sleep(60)
    disk = on_disk()
    if model not in disk:
        raise SystemExit(f"{model} is not on disk; on disk: {', '.join(sorted(disk))}")
    stop(keep=model)
    if model in loaded():
        return
    need = disk[model] * 1.15 + HEADROOM_GB * GB
    have = available_bytes()
    if have < need:
        raise SystemExit(f"refusing to load {model}: needs {need / GB:.0f} GB "
                         f"({disk[model] / GB:.0f} GB x 1.15 + {HEADROOM_GB:.0f} GB headroom), available {have / GB:.0f} GB")
    _call("/api/generate", {"model": model, "keep_alive": KEEP_ALIVE, "options": {"num_ctx": CONTEXT}})


def _generate(model, prompt, temperature=0.0, seed=0, **options):
    r = _call("/api/generate", {"model": model, "prompt": prompt, "stream": False, "keep_alive": KEEP_ALIVE,
                                "options": {"num_ctx": CONTEXT, "temperature": temperature, "seed": seed, **options}})
    return r.get("response", "")


def ask(model, prompt, **kw):
    """One prompt: load, answer, unload at once."""
    with session(model) as a:
        return a(prompt, **kw)


@contextlib.contextmanager
def session(model):
    """Keep `model` in memory only for the duration of a batch; always unloaded afterwards."""
    use(model)
    try:
        yield lambda prompt, **kw: _generate(model, prompt, **kw)
    finally:
        stop()


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "list":
        disk, mem = on_disk(), loaded()
        for n, s in sorted(disk.items()):
            print(f"{n:28s} {s / GB:6.1f} GB  {'IN MEMORY' if n in mem else 'disk'}")
        print(f"available memory {available_bytes() / GB:.0f} GB; context {CONTEXT}; idle unload {KEEP_ALIVE}")
    elif cmd == "use":
        use(sys.argv[2]); print(f"in memory: {loaded()}")
    elif cmd == "stop":
        stop(); print("in memory: none")
    elif cmd == "ask":
        print(ask(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
