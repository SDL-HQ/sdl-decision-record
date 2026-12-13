#!/usr/bin/env python3
"""OPA's decision log on restart: what the sink receives against what was decided.

    python3 measure.py --opa /path/to/opa --out RESULTS.json [--rate 200] [--seconds 30]

Runs, on this machine only: an OPA server with decision logging to a local
sink this script serves; a load generator counting every decision OPA
returned (each carries a decision_id); then a stop of one kind. Afterwards
the sink's events are counted against the client's decisions. Nothing leaves
this machine. Every number in the output is measured; the configuration that
produced it is recorded beside it.
"""

from __future__ import annotations

import argparse
import gzip
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

POLICY = """package test

default allow := false
allow if input.x > 5
"""


class Sink:
    """A decision-log sink: POST /logs with gzip'd JSON arrays, as OPA uploads."""

    def __init__(self) -> None:
        self.events: list[dict] = []
        self.uploads = 0
        self.down = False
        self.lock = threading.Lock()
        sink = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                if self.path.startswith("/status"):
                    self.send_response(200)
                    self.end_headers()
                    return
                with sink.lock:
                    if sink.down:
                        self.send_response(503)
                        self.end_headers()
                        return
                    if self.headers.get("Content-Encoding") == "gzip":
                        body = gzip.decompress(body)
                    sink.events.extend(json.loads(body))
                    sink.uploads += 1
                self.send_response(200)
                self.end_headers()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_opa(opa: Path, workdir: Path, sink_port: int, reporting: dict, grace: int, log_level: str = "info",
              status_plugin: bool = False) -> tuple[subprocess.Popen, int]:
    port = free_port()
    (workdir / "policy.rego").write_text(POLICY)
    config = {
        "services": {"sink": {"url": f"http://127.0.0.1:{sink_port}"}},
        "decision_logs": {"service": "sink", "reporting": reporting},
    }
    if status_plugin:
        config["status"] = {"service": "sink", "prometheus": True}
    (workdir / "config.yaml").write_text(json.dumps(config))
    proc = subprocess.Popen([str(opa), "run", "--server", "--addr", f"127.0.0.1:{port}",
                             "--config-file", str(workdir / "config.yaml"),
                             "--shutdown-grace-period", str(grace),
                             "--log-level", log_level, str(workdir / "policy.rego")],
                            stdout=subprocess.DEVNULL, stderr=open(workdir / "opa.stderr", "w"), text=True)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).read()
            return proc, port
        except Exception:
            if proc.poll() is not None:
                raise RuntimeError(f"opa exited: {(workdir / 'opa.stderr').read_text()[-2000:]}")
            time.sleep(0.1)
    raise RuntimeError("opa did not become healthy")


def decide(port: int, i: int) -> dict:
    req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/data/test/allow", method="POST",
                                 data=json.dumps({"input": {"x": i % 10}}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def load(port: int, rate: float, seconds: float, threads: int = 4) -> dict:
    """Decisions at about `rate` per second for `seconds`; every decision_id
    OPA returned is kept, which is the client's own count."""
    ids: list[str] = []
    lock = threading.Lock()
    stop = time.time() + seconds
    interval = threads / rate
    errors = [0]

    def worker(k: int):
        i = k
        nxt = time.time()
        while time.time() < stop:
            try:
                d = decide(port, i)
                with lock:
                    ids.append(d["decision_id"])
            except Exception:
                with lock:
                    errors[0] += 1
            i += threads
            nxt += interval
            delay = nxt - time.time()
            if delay > 0:
                time.sleep(delay)

    ts = [threading.Thread(target=worker, args=(k,)) for k in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return {"decided": len(ids), "errors": errors[0], "ids": ids}


def metrics(port: int) -> dict:
    """What OPA exposes about its decision log: the decision_logs lines of the
    Prometheus endpoint, and whether /v1/status answers. Without the status
    plugin neither carries a decision_logs counter."""
    out: dict = {"prometheus": {}, "v1_status": None}
    try:
        text = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3).read().decode()
        for line in text.splitlines():
            if "decision_logs" in line and not line.startswith("#"):
                k, _, v = line.partition(" ")
                out["prometheus"][k] = v
    except Exception:
        pass
    try:
        j = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/status", timeout=3).read())
        prom = ((j.get("result") or j).get("metrics") or {}).get("prometheus") or {}
        out["v1_status"] = {k: v for k, v in prom.items() if isinstance(v, (int, float)) and "decision_logs" in k}
    except Exception as exc:
        out["v1_status"] = f"unavailable ({getattr(exc, 'code', type(exc).__name__)})"
    return out


def scenario(name: str, opa: Path, rate: float, seconds: float, reporting: dict, stop_how: str,
             grace: int = 10, sink_down_at_stop: bool = False, health_pings: int = 0, log_level: str = "info",
             status_plugin: bool = False) -> dict:
    sink = Sink()
    with tempfile.TemporaryDirectory() as td:
        proc, port = start_opa(opa, Path(td), sink.port, reporting, grace, log_level, status_plugin)
        t0 = time.time()
        # Optional non-decision requests interleaved, to see what req_id counts.
        if health_pings:
            for _ in range(health_pings):
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2).read()
        run = load(port, rate, seconds)
        m_before = metrics(port)
        if sink_down_at_stop:
            with sink.lock:
                sink.down = True
        if stop_how == "SIGKILL":
            proc.send_signal(signal.SIGKILL)
        elif stop_how == "SIGTERM":
            proc.send_signal(signal.SIGTERM)
        else:
            raise ValueError(stop_how)
        try:
            proc.wait(timeout=grace + 15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        t_stop = time.time()
        # Give any in-flight upload a moment to land.
        time.sleep(1.0)
        with sink.lock:
            events = list(sink.events)
            uploads = sink.uploads
        sink.server.shutdown()
    received_ids = {e.get("decision_id") for e in events}
    decided_ids = set(run["ids"])
    req_ids = sorted(e.get("req_id") for e in events if isinstance(e.get("req_id"), int))
    holes = 0
    if req_ids:
        holes = (req_ids[-1] - req_ids[0] + 1) - len(set(req_ids))
    return {
        "scenario": name, "stop": stop_how, "shutdown_grace_period_s": grace,
        "sink_down_at_stop": sink_down_at_stop, "reporting": reporting,
        "rate_target_per_s": rate, "load_seconds": seconds, "run_seconds": round(t_stop - t0, 2),
        "decided": run["decided"], "client_errors": run["errors"],
        "received": len(events), "received_distinct_decision_ids": len(received_ids),
        "received_of_decided": len(received_ids & decided_ids),
        "lost": len(decided_ids - received_ids), "uploads": uploads,
        "req_id_min": req_ids[0] if req_ids else None, "req_id_max": req_ids[-1] if req_ids else None,
        "req_id_holes": holes, "health_pings_before_load": health_pings, "log_level": log_level,
        "status_plugin": status_plugin,
        "exposed_before_stop": m_before,
        "event_keys": sorted({k for e in events[:1] for k in e.keys()}),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--opa", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--rate", type=float, default=200.0)
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--only", help="comma-separated scenario names")
    a = ap.parse_args(argv)
    version = subprocess.run([str(a.opa), "version"], capture_output=True, text=True).stdout.splitlines()[0]
    defaults: dict = {}  # OPA's own defaults: min 300 s, max 600 s, size buffer, unlimited
    short = {"min_delay_seconds": 2, "max_delay_seconds": 4}
    plan = [
        ("defaults-sigkill", dict(reporting=defaults, stop_how="SIGKILL")),
        ("defaults-sigterm", dict(reporting=defaults, stop_how="SIGTERM")),
        ("defaults-sigterm-sink-down", dict(reporting=defaults, stop_how="SIGTERM", sink_down_at_stop=True)),
        ("short-upload-sigkill", dict(reporting=short, stop_how="SIGKILL")),
        ("short-upload-sigterm", dict(reporting=short, stop_how="SIGTERM")),
        ("req-id-with-health-pings", dict(reporting=short, stop_how="SIGTERM", health_pings=25)),
        ("req-id-at-log-level-error", dict(reporting=short, stop_how="SIGTERM", log_level="error")),
        ("rate-limit-50-sigterm", dict(reporting={**short, "max_decisions_per_second": 50}, stop_how="SIGTERM")),
        ("rate-limit-50-sigterm-status-plugin", dict(reporting={**short, "max_decisions_per_second": 50}, stop_how="SIGTERM",
                                                     status_plugin=True)),
        ("defaults-sigkill-status-plugin", dict(reporting=defaults, stop_how="SIGKILL", status_plugin=True)),
        ("event-buffer-1000-sink-down-sigterm", dict(reporting={**short, "buffer_type": "event", "buffer_size_limit_events": 1000},
                                                     stop_how="SIGTERM", sink_down_at_stop=True)),
    ]
    only = set(a.only.split(",")) if a.only else None
    results = []
    for name, kw in plan:
        if only and name not in only:
            continue
        print(f"--- {name}", file=sys.stderr)
        r = scenario(name, a.opa, a.rate, a.seconds, **kw)
        print(json.dumps({k: v for k, v in r.items() if k != "event_keys"}), file=sys.stderr)
        results.append(r)
    a.out.write_text(json.dumps({"opa": version, "host": "local", "results": results}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
