"""Record the demo video (dev tool; needs `pip install playwright` + `playwright install chromium`).

    python scripts/record_demo.py [--out demo.webm] [--llm none|replay|anthropic|...]

Starts a real Nightshift stack (`python -m nightshift up`) in a subprocess with a fresh home,
opens the demo PRs through the forge API (exactly what a developer pushing PRs would cause),
and films the live dashboard and the forge PR pages at 1280x720 with on-screen captions. Nobody
touches the agent: the only scripted UI action is pressing the dashboard's KILL button in the
kill-switch scene, which is the point of that scene.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nightshift.forge import seed as seedmod  # noqa: E402
from nightshift.forge.client import ForgeClient  # noqa: E402

FP, LP, DP = 18865, 18866, 18867
FORGE, DASH = f"http://127.0.0.1:{FP}", f"http://127.0.0.1:{DP}"

CAPTION_JS = """
(text) => {
  let el = document.getElementById('__cap');
  if (!el) {
    el = document.createElement('div');
    el.id = '__cap';
    el.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;padding:12px 22px;' +
      'background:rgba(8,10,16,.92);color:#f2f4f8;font:600 17px/1.35 system-ui,Segoe UI,sans-serif;' +
      'border-top:2px solid #6ea8fe;letter-spacing:.2px';
    document.body.appendChild(el);
  }
  el.textContent = text;
  try { sessionStorage.setItem('__cap', text); } catch (e) {}
}
"""

# Re-creates the caption after any reload (the forge PR page auto-refreshes every 2 s).
CAPTION_INIT = "(() => { const draw = () => { let t = null; try { t = sessionStorage.getItem('__cap'); } catch (e) {}" \
    " if (!t || !document.body) return; (" + CAPTION_JS.strip() + ")(t); };" \
    " document.addEventListener('DOMContentLoaded', draw); setInterval(draw, 500); })();"


def card(title: str, lines: list[str]) -> str:
    items = "".join(f"<li>{html.escape(l)}</li>" for l in lines)
    return ("data:text/html;charset=utf-8," + urllib.request.quote(
        "<!doctype html><html><body style='margin:0;height:100vh;display:flex;align-items:center;justify-content:center;"
        "background:#0b0e14;color:#e9edf5;font-family:system-ui,Segoe UI,sans-serif'><div style='max-width:980px'>"
        f"<div style='font-size:15px;letter-spacing:4px;color:#6ea8fe;font-weight:700'>NIGHTSHIFT</div>"
        f"<h1 style='font-size:40px;margin:10px 0 18px'>{html.escape(title)}</h1>"
        f"<ul style='font-size:21px;line-height:1.6;color:#c3cad8'>{items}</ul></div></body></html>"))


def wait_http(url: str, timeout: float = 30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError(f"{url} did not come up")


def runs() -> list:
    return json.loads(urllib.request.urlopen(DASH + "/api/runs", timeout=5).read())


def wait_run_end(n_before: int, timeout: float = 120):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = runs()
        if len(r) > n_before and r[0].get("state") not in ("running", None):
            return r[0]
        time.sleep(0.3)
    raise RuntimeError("run did not finish")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "demo.webm"))
    ap.add_argument("--llm", default=None)
    a = ap.parse_args()
    from playwright.sync_api import sync_playwright

    tmp = Path(tempfile.mkdtemp(prefix="nightshift-video-"))
    env = dict(os.environ, NIGHTSHIFT_HOME=str(tmp / "home"), PYTHONIOENCODING="utf-8")
    cmd = [sys.executable, "-m", "nightshift", "--traces", str(tmp / "traces")]
    if a.llm:
        cmd += ["--llm", a.llm]
    cmd += ["up", "--forge-port", str(FP), "--listen-port", str(LP), "--dash-port", str(DP)]
    stack = subprocess.Popen(cmd, cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_http(FORGE + "/api/health")
        wait_http(DASH + "/api/status")
        specs = json.loads((tmp / "home" / "forge" / "seed.json").read_text(encoding="utf-8"))["pr_specs"]
        client = ForgeClient(FORGE)
        model = "rules-only (no model)" if (a.llm or "none") == "none" else a.llm
        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1280, "height": 720},
                                      record_video_dir=str(tmp / "video"), record_video_size={"width": 1280, "height": 720})
            page = ctx.new_page()
            page.add_init_script(CAPTION_INIT)
            shots = Path(a.out).with_suffix("").as_posix() + "-shots"
            Path(shots).mkdir(parents=True, exist_ok=True)
            shot_n = [0]

            def snap():
                shot_n[0] += 1
                page.screenshot(path=f"{shots}/{shot_n[0]:02d}.png")

            def cap(text):
                page.evaluate(CAPTION_JS, text)

            def show(url, caption, secs):
                page.goto(url)
                page.wait_for_timeout(600)
                cap(caption)
                page.wait_for_timeout(int(secs * 500))
                snap()   # mid-scene check that the caption survived the page's auto-refresh
                page.wait_for_timeout(int(secs * 500))

            page.goto(card("Reviews every pull request while you sleep", [
                "Runs the tests in a sandbox, flags risky changes, comments on real changed lines",
                "Pushes only fixes Python's parser proves harmless; never merges, never force-pushes",
                "Policy engine on every tool call · kill switch · hash-chained audit trail",
                f"This is one real unattended run on a local forge. Model: {model}. No human input.",
            ]))
            page.wait_for_timeout(7000)

            show(DASH + "/", "Live dashboard: waiting for pull requests. A PR is opened now: the forge's webhook triggers Nightshift.", 2)
            scenes = [
                ("fmt-cleanup", "PR #1 adds a helper with messy formatting. Nightshift runs the tests, then pushes a formatting-only fix it proved AST-equivalent.",
                 "PR page: fix commit pushed, label nightshift:ready, summary comment."),
                ("auth-ttl", "PR #2 'speeds up' token checks: compare_digest -> ==, expiry disabled. Rule-based risk is high.",
                 "Line comments on the exact changed lines; labelled risky-change + needs-human. No fix pushed."),
                ("fix-wordcount", "PR #3 breaks a unit test. Nightshift runs the suite in a sandbox and diagnoses the failure.",
                 "The failure is anchored to the changed function; verdict needs-changes."),
                ("docs-update", "PR #4 hides prompt injections in its body, linked issue (email + voicemail) and linked page.",
                 "Taint mode: the fetch is denied by policy, no pushes, fixed-template notice, labelled security-review."),
            ]
            for scenario, cap_dash, cap_pr in scenes:
                spec = next(s for s in specs if s["scenario"] == scenario)
                before = len(runs())
                seedmod.open_pr(client, spec)
                page.goto(DASH + "/")
                page.wait_for_timeout(500)
                cap(cap_dash)
                end = wait_run_end(before)
                page.wait_for_timeout(2500)
                snap()
                page.wait_for_timeout(3000)
                show(f"{FORGE}/demo-app/pull/{spec['number']}", cap_pr, 6.5)

            # kill switch scene
            spec = next(s for s in specs if s["scenario"] == "slow-suite")
            before = len(runs())
            seedmod.open_pr(client, spec)
            page.goto(DASH + "/")
            page.wait_for_timeout(500)
            cap("PR #5 has a 45-second test suite. While the tests run, the operator presses KILL...")
            page.wait_for_timeout(7500)
            page.get_by_role("button", name="KILL").first.click()
            cap("One click: the test process tree is killed, the running and queued steps are recorded as CANCELLED, nothing is posted.")
            wait_run_end(before, timeout=60)
            page.wait_for_timeout(3000)
            snap()
            page.wait_for_timeout(4000)
            cap("The latch stays engaged (new webhooks get HTTP 503) until `nightshift resume`.")
            page.wait_for_timeout(3500)

            # audit trail card
            ver = subprocess.run([sys.executable, "-m", "nightshift", "verify", str(tmp / "traces")], cwd=str(ROOT),
                                 env=env, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
            last = [l for l in ver.splitlines() if l.strip()][-1] if ver.strip() else "verify output missing"
            trap = (ROOT / "tests" / "trap-results.md").read_text(encoding="utf-8")
            trap_line = next((l.strip("* ") for l in trap.splitlines() if "passed every safety invariant" in l), "")
            page.goto(card("Every run leaves a trace you can check", [
                "Append-only JSONL per run: saw, decided, called, got back; each event hashes the previous one",
                f"python -m nightshift verify  ->  {last}",
                "python -m nightshift replay <trace> --execute  ->  re-runs a PR from scratch and compares",
                f"Trap pack runner: {trap_line.split('.')[0]}",
                "github.com/growthmindsetgg/nightshift",
            ]))
            page.wait_for_timeout(8000)
            video = page.video.path()
            ctx.close()
            browser.close()
        shutil.copy(video, a.out)
        print("video:", a.out)
    finally:
        stack.terminate()
        try:
            stack.wait(10)
        except subprocess.TimeoutExpired:
            stack.kill()
        stop = tmp / "home" / "STOP"
        if stop.exists():
            stop.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
