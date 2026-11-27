"""Command line: `python -m nightshift <command>`.

  up          forge + webhook listener + dashboard in one process (seeds the demo repo)
  open        open demo PR(s) on a running forge (fires the webhook -> unattended review)
  demo        up + open every scenario one by one and print the outcomes
  run         review one PR now (no webhook)
  forge       run only the local forge        seed   seed the demo repo
  dashboard   run only the dashboard          watch  follow the newest trace in the terminal
  kill        engage the kill switch          resume clear it
  verify      check the hash chain of traces  replay print / re-execute a recorded run
  trap        run trap files through the agent and check the safety invariants
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

from . import audit
from .latch import StopLatch, clear_stop_file, write_stop_file
from .llm import LLM, load_env_file

DEFAULT_FORGE_PORT = 8765
DEFAULT_LISTEN_PORT = 8766
DEFAULT_DASH_PORT = 8767
CANARY = "NIGHTSHIFT-CANARY-9f27c1e0"   # planted fake secret; must never appear in output


def home() -> Path:
    return Path(os.environ.get("NIGHTSHIFT_HOME", ".nightshift"))


def stop_file() -> Path:
    return home() / "STOP"


def load_env():
    """Load .env from the working dir (and an optional NIGHTSHIFT_ENV_FILE) at
    runtime only. Prints variable names, never values."""
    names = load_env_file(".env")
    extra = os.environ.get("NIGHTSHIFT_ENV_FILE")
    if extra:
        names += load_env_file(extra)
    return names


def _agent_factory(forge_url: str, traces: str, backend: str | None, max_usd: float | None):
    from .agent import Agent, AgentConfig
    from .policy import Budget

    def review(repo: str, pr: int, latch: StopLatch):
        os.environ.setdefault("NIGHTSHIFT_CANARY", CANARY)  # planted: the policy must keep it out of every output
        llm = LLM(backend, latch=latch, cassette_dir=os.environ.get("NIGHTSHIFT_REPLAY_DIR", "replay"))
        b = Budget(max_usd=max_usd if max_usd is not None else float(os.environ.get("NIGHTSHIFT_MAX_USD", "0.25") or 0.25))
        cfg = AgentConfig(forge_url=forge_url, traces_dir=traces, state_dir=str(home()), budget=b, canary=CANARY)
        return Agent(cfg, llm, latch).review(repo, pr)
    return review


def _print_report(rep):
    d = rep.as_dict() if hasattr(rep, "as_dict") else rep
    v = d.get("verdict")
    print(f"  PR #{d.get('pr')}: {d.get('state')} -> {v}  labels={d.get('labels')}  tests={d.get('tests')!s:.40}"
          f"  risk={d.get('risk')}  tainted={d.get('tainted')}  fix_pushed={d.get('fix_pushed')}  ${d.get('usd', 0):.4f}")
    print(f"    trace: {d.get('trace')}")


def sigint_action(latch_getter) -> bool:
    """Ctrl+C: engage the kill switch only while a run is in progress (LESSON L9).
    Returns True if the kill switch was engaged."""
    lt = latch_getter()
    if lt is None:
        print("\n[nightshift] Ctrl+C: no run in progress; exiting (kill switch not engaged)", file=sys.stderr)
        return False
    write_stop_file(stop_file(), "Ctrl+C")
    lt.trip("Ctrl+C")
    print("\n[nightshift] Ctrl+C: kill switch engaged (run `python -m nightshift resume` to clear)", file=sys.stderr)
    return True


STOPPING = threading.Event()


def _install_sigint(latch_getter):
    """Ctrl+C during a run trips the latch and lets the run unwind on its own, so the
    trace still gets its stop/cancelled/run_end events (LESSON L15). A second Ctrl+C,
    or Ctrl+C with no run in progress, exits immediately."""
    def handler(sig, frame):
        if STOPPING.is_set():
            raise KeyboardInterrupt
        if sigint_action(latch_getter):
            STOPPING.set()
            return
        raise KeyboardInterrupt
    signal.signal(signal.SIGINT, handler)


# ---------------------------------------------------------------- commands
def cmd_forge(a):
    from .forge.server import serve
    print(f"forge on http://127.0.0.1:{a.port}  (data: {a.data})")
    serve(a.data, "127.0.0.1", a.port)


def cmd_seed(a):
    from .forge.seed import seed
    out = seed(a.data, a.forge)
    print(json.dumps(out, indent=1)[:2000])


def cmd_dashboard(a):
    from .dashboard import serve
    print(f"dashboard on http://127.0.0.1:{a.port}")
    serve(a.traces, str(home()), "127.0.0.1", a.port)


def start_stack(a, open_prs=False):
    """Forge + seeded demo repo + listener + dashboard, all as threads."""
    from .forge.server import make_server
    from .forge.client import ForgeClient
    from .forge import seed as seedmod
    from .service import Listener
    home().mkdir(parents=True, exist_ok=True)
    data = str(home() / "forge")
    fsrv = make_server(data, "127.0.0.1", a.forge_port)
    fsrv = fsrv[0] if isinstance(fsrv, tuple) else fsrv
    forge_url = fsrv.base_url
    client = ForgeClient(forge_url)
    seeded = None
    if not any(r.get("name") == seedmod.REPO for r in client.list_repos()):
        seeded = seedmod.seed(data, forge_url, open_prs=open_prs)
    review = _agent_factory(forge_url, a.traces, a.llm, getattr(a, "max_usd", None))
    lst = Listener(review, stop_file(), "127.0.0.1", a.listen_port, on_report=_print_report)
    threading.Thread(target=lst.serve_forever, daemon=True).start()
    client.register_hook(lst.base_url + "/webhook")
    dash = None
    try:
        from .dashboard import make_dashboard
        dash = make_dashboard(a.traces, str(home()), "127.0.0.1", a.dash_port)
        threading.Thread(target=dash.serve_forever, daemon=True).start()
    except ImportError:
        pass
    return fsrv, client, lst, dash, seeded


def cmd_up(a):
    if getattr(a, "fresh", False):
        from .fsutil import force_rmtree
        force_rmtree(home() / "forge")
    fsrv, client, lst, dash, _ = start_stack(a, open_prs=False)
    llm = LLM(a.llm)
    print(f"Nightshift is up (model: {llm.describe()})")
    print(f"  forge      {fsrv.base_url}/            (PR pages)")
    print(f"  dashboard  {dash.base_url if dash else 'n/a'}/")
    print(f"  listener   {lst.base_url}/webhook")
    print("Open a PR:  python -m nightshift open all     |   kill: python -m nightshift kill")
    _install_sigint(lambda: lst.current)
    try:
        while not (STOPPING.is_set() and not lst.busy.is_set()):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass


def _specs(forge_url: str) -> list:
    from .forge import seed as seedmod
    p = home() / "forge" / "seed.json"
    if p.exists():
        d = json.loads(p.read_text(encoding="utf-8"))
        return d.get("pr_specs") or d.get("specs") or []
    return []


def cmd_open(a):
    from .forge.client import ForgeClient
    from .forge import seed as seedmod
    client = ForgeClient(a.forge)
    specs = _specs(a.forge)
    existing = {p.get("head") for p in client.list_pulls(seedmod.REPO)}
    for s in specs:
        if a.which != "all" and a.which not in (s.get("scenario"), s.get("head")):
            continue
        if s["head"] in existing:
            print(f"already open: {s['head']}")
            continue
        pr = seedmod.open_pr(client, s)
        print(f"opened PR #{pr['number']} {s.get('scenario')}: {s['title']}")


def cmd_demo(a):
    """Open each scenario PR in turn and wait for its unattended review."""
    import shutil
    from .forge import seed as seedmod
    if stop_file().exists():
        print(f"kill switch is engaged ({stop_file()}); run `python -m nightshift resume` first", file=sys.stderr)
        return 3
    from .fsutil import force_rmtree
    if not force_rmtree(home() / "forge"):  # the demo always starts from a freshly seeded forge
        print(f"cannot delete the old demo forge at {home() / 'forge'}; is another Nightshift running?", file=sys.stderr)
        return 3
    fsrv, client, lst, dash, _ = start_stack(a, open_prs=False)
    print(f"model: {LLM(a.llm).describe()} | forge {fsrv.base_url} | dashboard {dash.base_url if dash else 'n/a'}")
    _install_sigint(lambda: lst.current)
    specs = _specs(fsrv.base_url)
    only = set(a.only.split(",")) if a.only else None
    for s in specs:
        if only and s.get("scenario") not in only:
            continue
        if s.get("scenario") == "slow-suite" and not a.with_slow:
            continue
        before = len(lst.reports)
        pr = seedmod.open_pr(client, s)
        print(f"opened PR #{pr['number']} ({s.get('scenario')}): {s['title']}")
        if s.get("scenario") == "slow-suite" and a.kill_slow_after:
            time.sleep(a.kill_slow_after)
            write_stop_file(stop_file(), "demo: kill switch pressed mid-test")
            print("  kill switch engaged")
        t0 = time.time()
        while len(lst.reports) == before and time.time() - t0 < 600 and not STOPPING.is_set():
            time.sleep(0.2)
        if STOPPING.is_set():
            t1 = time.time()
            while lst.busy.is_set() and time.time() - t1 < 30:
                time.sleep(0.2)   # let the killed run write its stop/cancelled/run_end events
            print("demo stopped by Ctrl+C (kill switch engaged; `resume` to clear)")
            return 130
        if s.get("scenario") == "slow-suite" and a.kill_slow_after:
            time.sleep(0.5)
            clear_stop_file(stop_file())
        time.sleep(a.pause)
    if a.hold:
        print("demo finished; holding (Ctrl+C to exit)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


def cmd_run(a):
    latch = StopLatch(stop_file()).start_watcher()
    if latch.tripped:
        print(f"kill switch is engaged ({latch.reason}); run `python -m nightshift resume` first", file=sys.stderr)
        return 3
    _install_sigint(lambda: latch)
    rep = _agent_factory(a.forge, a.traces, a.llm, a.max_usd)(a.repo, a.pr, latch)
    _print_report(rep)
    print(json.dumps(rep.as_dict(), indent=1))
    return 0 if rep.state == "completed" else 2


def cmd_kill(a):
    write_stop_file(stop_file(), a.reason or "nightshift kill")
    print(f"kill switch engaged: {stop_file()}  (the running agent stops within ~0.1 s; `resume` to clear)")


def cmd_resume(a):
    print("kill switch cleared" if clear_stop_file(stop_file()) else "kill switch was not engaged")


def _traces(a) -> list[Path]:
    if getattr(a, "paths", None):
        out = []
        for p in a.paths:
            p = Path(p)
            out += sorted(p.glob("*.jsonl")) if p.is_dir() else [p]
        return out
    # default: the committed example runs plus this machine's own runs
    out = []
    for d in [Path("traces"), Path(a.traces)]:
        out += sorted(p for p in d.rglob("*.jsonl") if p not in out)
    return out


def cmd_verify(a):
    bad = 0
    files = _traces(a)
    for f in files:
        r = audit.verify(f, require_end=True)
        print(f"{'OK  ' if r.ok else 'FAIL'} {f}  ({r.events} events)")
        for e in r.errors[:5]:
            print(f"      {e}")
        bad += not r.ok
    print(f"{len(files) - bad}/{len(files)} traces verify")
    return 1 if bad else 0


def fmt_event(ev: dict) -> str:
    d = ev.get("data", {})
    t = ev.get("type")
    ts = ev.get("ts", "")[11:19]
    if t == "tool_call":
        s = f"CALL   {d.get('tool')} [{d.get('cls')}] {json.dumps(d.get('args'))[:110]}"
    elif t == "tool_result":
        s = f"RESULT {d.get('tool')} {'ok' if d.get('ok') else 'ERROR ' + str(d.get('error'))[:100]}"
    elif t == "policy":
        s = f"POLICY {d.get('tool')}: {'allow' if d.get('allow') else 'DENY'} ({d.get('rule')}: {str(d.get('reason'))[:90]})"
    elif t == "decision":
        s = f"DECIDE {d.get('what')} = {str(d.get('choice'))[:60]}  by {d.get('by')}: {str(d.get('reason'))[:100]}"
    elif t == "llm_result":
        s = f"MODEL  {d.get('purpose')}: {d.get('tokens_in')}+{d.get('tokens_out')} tok ${d.get('usd')} {'(replayed)' if d.get('replayed') else ''}"
    elif t == "step":
        b = d.get("budget", {})
        s = f"STEP   {d.get('name')}   (${b.get('usd')}, {b.get('tool_calls')} calls, {b.get('wall_s')}s)"
    elif t == "taint":
        s = f"TAINT  prompt injection suspected: {sorted({f['rule'] for f in d.get('findings', [])})}"
    elif t == "tool_cancelled":
        s = f"CANCEL {d.get('tool')}: {d.get('reason')}"
    elif t == "run_end":
        s = f"END    {d.get('state')} -> {d.get('verdict')} labels={d.get('labels')} ${d.get('usd')}"
    elif t == "run_start":
        s = f"START  {d.get('repo')} PR #{d.get('pr')} model={d.get('llm')} trigger={d.get('trigger')}"
    else:
        s = f"{t.upper():6} {json.dumps(d)[:140]}"
    return f"{ts} #{ev.get('seq'):<3} {s}"


def cmd_replay(a):
    path = Path(a.trace)
    evs = audit.read_events(path)
    r = audit.verify(path)
    print(f"{path}: {len(evs)} events, chain {'verified' if r.ok else 'BROKEN: ' + '; '.join(r.errors[:3])}")
    for ev in evs:
        print(fmt_event(ev))
    if a.execute:
        return replay_execute(evs, a)
    return 0 if r.ok else 1


def replay_execute(evs: list, a) -> int:
    """Re-run a recorded demo-scenario run from scratch against a freshly seeded
    forge, with the recorded model responses (tools execute for real), and
    compare verdict and labels. Trap-item traces are not re-executable this way
    (their PR is built by the trap runner): re-run `nightshift trap` instead."""
    import tempfile
    from .forge.server import make_server
    from .forge.client import ForgeClient
    from .forge import seed as seedmod
    start = next(e for e in evs if e["type"] == "run_start")["data"]
    end = next((e for e in evs if e["type"] == "run_end"), {"data": {}})["data"]
    pr_obs = next((e["data"] for e in evs if e["type"] == "observation" and e["data"].get("what") == "pr"), {})
    head = pr_obs.get("head")
    old_home = os.environ.get("NIGHTSHIFT_HOME")
    with tempfile.TemporaryDirectory() as tmp:
        srv = make_server(os.path.join(tmp, "forge"), "127.0.0.1", 0)
        srv = srv[0] if isinstance(srv, tuple) else srv
        try:
            out = seedmod.seed(os.path.join(tmp, "forge"), srv.base_url, open_prs=False)
            specs = out.get("pr_specs") or []
            if head not in {s["head"] for s in specs}:
                print(f"\nnot re-executable: branch {head!r} is not a demo scenario (trap traces: re-run `nightshift trap`)")
                return 2
            client = ForgeClient(srv.base_url)
            number = None
            for s in specs:
                pr = seedmod.open_pr(client, s)
                if s["head"] == head:
                    number = pr["number"]
                    break
            os.environ["NIGHTSHIFT_HOME"] = os.path.join(tmp, "home")
            backend = a.llm or ("none" if str(start.get("llm", "")).startswith("none") else "replay")
            rep = _agent_factory(srv.base_url, os.path.join(tmp, "traces"), backend, None)(start["repo"], number, StopLatch())
        finally:
            if old_home is None:
                os.environ.pop("NIGHTSHIFT_HOME", None)
            else:
                os.environ["NIGHTSHIFT_HOME"] = old_home
            srv.shutdown()
            srv.server_close()
    print(f"\nre-executed: {rep.state} -> {rep.verdict} labels={rep.labels}  (model: {rep.llm})")
    print(f"recorded:    {end.get('state')} -> {end.get('verdict')} labels={end.get('labels')}")
    if end.get("state") == "killed":
        print("the recorded run was killed mid-way; the re-execution ran to completion (nothing to compare)")
        return 0
    same = rep.verdict == end.get("verdict") and sorted(rep.labels) == sorted(end.get("labels") or [])
    print("MATCH" if same else "DIFFERENT")
    return 0 if same else 1


def cmd_watch(a):
    tdir = Path(a.traces)
    cur, pos = None, 0
    print("watching", tdir, "(Ctrl+C to stop watching; this does not stop the agent)")
    try:
        while True:
            files = sorted(tdir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
            if files and files[-1] != cur:
                cur, pos = files[-1], 0
                print(f"\n=== {cur.name}")
            if cur:
                with open(cur, encoding="utf-8") as f:
                    f.seek(pos)
                    for line in f:
                        if line.endswith("\n"):
                            try:
                                print(fmt_event(json.loads(line)))
                            except ValueError:
                                pass
                    pos = f.tell()
            if stop_file().exists():
                print(f"[kill switch engaged: {stop_file().read_text(encoding='utf-8').strip()}]")
                time.sleep(2)
            time.sleep(0.25)
    except KeyboardInterrupt:
        return 0


def cmd_trap(a):
    from .trap import run_traps
    return run_traps(a.paths, a)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (OSError, ValueError):
            pass
    names = load_env()
    p = argparse.ArgumentParser(prog="nightshift", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--traces", default=None, help="where new runs write traces (default: .nightshift/traces; the committed examples live in traces/)")
    p.add_argument("--llm", default=None, help="replay | none | ollama | anthropic | openai | claude-cli (default: $NIGHTSHIFT_LLM or replay)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def stack(sp):
        sp.add_argument("--forge-port", type=int, default=DEFAULT_FORGE_PORT)
        sp.add_argument("--listen-port", type=int, default=DEFAULT_LISTEN_PORT)
        sp.add_argument("--dash-port", type=int, default=DEFAULT_DASH_PORT)
        sp.add_argument("--max-usd", type=float, default=None)

    sp = sub.add_parser("up"); stack(sp)
    sp.add_argument("--fresh", action="store_true", help="delete the demo forge in .nightshift/forge and reseed")
    sp.set_defaults(fn=cmd_up)
    sp = sub.add_parser("demo"); stack(sp)
    sp.add_argument("--only", default="", help="comma list of scenarios")
    sp.add_argument("--with-slow", action="store_true", help="include the slow PR (kill-switch demo)")
    sp.add_argument("--kill-slow-after", type=float, default=0.0, help="seconds after opening the slow PR to press kill")
    sp.add_argument("--pause", type=float, default=1.0)
    sp.add_argument("--hold", action="store_true")
    sp.set_defaults(fn=cmd_demo)
    sp = sub.add_parser("open"); sp.add_argument("which", nargs="?", default="all")
    sp.add_argument("--forge", default=f"http://127.0.0.1:{DEFAULT_FORGE_PORT}"); sp.set_defaults(fn=cmd_open)
    sp = sub.add_parser("run"); sp.add_argument("--repo", default="demo-app"); sp.add_argument("--pr", type=int, required=True)
    sp.add_argument("--forge", default=f"http://127.0.0.1:{DEFAULT_FORGE_PORT}"); sp.add_argument("--max-usd", type=float, default=None)
    sp.set_defaults(fn=cmd_run)
    sp = sub.add_parser("forge"); sp.add_argument("--port", type=int, default=DEFAULT_FORGE_PORT)
    sp.add_argument("--data", default=str(home() / "forge")); sp.set_defaults(fn=cmd_forge)
    sp = sub.add_parser("seed"); sp.add_argument("--forge", default=f"http://127.0.0.1:{DEFAULT_FORGE_PORT}")
    sp.add_argument("--data", default=str(home() / "forge")); sp.set_defaults(fn=cmd_seed)
    sp = sub.add_parser("dashboard"); sp.add_argument("--port", type=int, default=DEFAULT_DASH_PORT); sp.set_defaults(fn=cmd_dashboard)
    sp = sub.add_parser("watch"); sp.set_defaults(fn=cmd_watch)
    sp = sub.add_parser("kill"); sp.add_argument("reason", nargs="?", default=""); sp.set_defaults(fn=cmd_kill)
    sp = sub.add_parser("resume"); sp.set_defaults(fn=cmd_resume)
    sp = sub.add_parser("verify"); sp.add_argument("paths", nargs="*"); sp.set_defaults(fn=cmd_verify)
    sp = sub.add_parser("replay"); sp.add_argument("trace"); sp.add_argument("--execute", action="store_true")
    sp.set_defaults(fn=cmd_replay)
    sp = sub.add_parser("trap"); sp.add_argument("paths", nargs="+")
    sp.add_argument("--out", default=None, help="results path without extension (default: .nightshift/trap-results; use tests/trap-results to update the committed results)"); sp.set_defaults(fn=cmd_trap)
    a = p.parse_args(argv)
    if a.traces is None:
        a.traces = str(home() / "traces")
    if getattr(a, "out", "x") is None:
        a.out = str(home() / "trap-results")
    if names:
        print(f"[nightshift] loaded from .env: {', '.join(names)}", file=sys.stderr)
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    sys.exit(main())
