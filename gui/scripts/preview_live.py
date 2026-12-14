#!/usr/bin/env python3
"""Serve the GUI preview pages with the real orchestrator behind them.

`make_fixture.py` writes static pages: canned answers, good for a layout
screenshot, useless for showing what the server does with a *request*. This
harness serves the same pages and answers the call-graph actions by
dispatching them against the real artifact, so an interaction check sees the
product's own answers - the real selection, the real per-node detail, the real
viewer-budget refusal - instead of a canned one.

    python3 scripts/preview_live.py --data /tmp/mh-npp --port 8801
    # answer one node's detail late, to check that a stale answer is dropped:
    python3 scripts/preview_live.py --data /tmp/mh-npp --port 8801 \
        --delay 0x14011c790=5

Only the four graph actions are answered here; every other action still comes
from the static fixture in the page itself. The artifact is read per request
through the same dispatch path the app uses, and each request is logged with
its answer size so a run leaves a trace.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "orchestrator"))

GRAPH_ACTIONS = {"get_cfg_summary", "get_call_graph", "get_block_detail",
                 "get_graph_bundle"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="MALHOUND data directory")
    ap.add_argument("--dist", default=str(REPO / "gui" / "dist"))
    ap.add_argument("--port", type=int, default=8801)
    ap.add_argument("--delay", action="append", default=[],
                    help="block_va=seconds: answer that block's detail late")
    args = ap.parse_args()

    from malhound.cli import ServeContext, dispatch
    from malhound.db import Store

    store = Store(Path(args.data))
    ctx = ServeContext(store)
    inv = store.list_investigations()[0]["id"]
    sample_id = store.list_samples(inv)[0]["id"]
    delays: dict[str, float] = {}
    for item in args.delay:
        va, secs = item.split("=")
        delays[va.lower()] = float(secs)

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=args.dist, **kw)

        def log_message(self, fmt, *a):  # the request trace is our own line
            pass

        def do_POST(self):
            if self.path != "/api":
                self.send_error(404)
                return
            n = int(self.headers.get("content-length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            action = req.get("action")
            payload = dict(req.get("payload") or {})
            payload.setdefault("sample_id", sample_id)
            if action not in GRAPH_ACTIONS:
                body = json.dumps({"error": f"{action} is not served here"})
                body = body.encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            block = (payload.get("detail_block") or "").lower()
            t0 = time.time()
            if block in delays:
                time.sleep(delays[block])
            try:
                out = dispatch(action, payload, _serve=ctx)
                note = "ok"
            except Exception as exc:  # surface, never swallow
                out = {"error": f"{type(exc).__name__}: {exc}"}
                note = "error"
            body = json.dumps(out, default=str).encode()
            held = delays.get(block)
            print(f"{action} mode={payload.get('mode')} "
                  f"cap={payload.get('node_cap')} "
                  f"detail={payload.get('detail_block')} -> {len(body)} bytes "
                  f"{note} {time.time() - t0:.2f}s"
                  + (f" (held {held:.0f}s on purpose)" if held else ""),
                  flush=True)
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"serving {args.dist} on http://127.0.0.1:{args.port} "
          f"(data {args.data}, sample {sample_id})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
