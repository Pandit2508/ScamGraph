"""One command: python run.py   (also: pivot <seed> | case <seed> | kundli "<text>" | serve [port])"""
import json, os, subprocess, sys, time
ROOT = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, ROOT)
if not os.path.exists(f"{ROOT}/world/records.json"): subprocess.check_call([sys.executable, f"{ROOT}/gen_world.py"])
import engine, evaluate
os.makedirs(engine.OUT, exist_ok=True)
t = time.time(); G = engine.Graph(); K = engine.Kundli(G); print(f"graph built in {time.time() - t:.2f}s ({len(G.ents)} records)")
clean = lambda p: {k: v for k, v in p.items() if not k.startswith("_")}

def show_pivot(seed):
    p = clean(G.pivot(seed)); print(f"\n== PIVOT {seed}: {p.get('counts')} in {p.get('elapsed_ms')} ms, cluster {p.get('cluster')}")
    for r in p.get("indicators", [])[:6]: print(f"  {r['confidence']:.2f} {r['kind']:8s} {r['value']:34s} {r['reason'][:110]}")
    for w in p.get("weak_clues_not_followed", [])[:3]: print(f"  weak, NOT followed: {w['kind']} {w['value']} -> {w['not_followed']}")
    return p

def serve(port=8000, host=None):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs
    if host is None:
        host = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    static_index = os.path.join(ROOT, "static", "index.html")
    msgs = json.load(open(f"{ROOT}/world/messages.json"))
    cl_cache = G.clusters_out()
    kr_cache = {m["id"]: K.run(m["text"]) for m in msgs}
    eval_cache = evaluate.score(cl_cache, {k: v["verdict"] for k, v in kr_cache.items()})

    class H(BaseHTTPRequestHandler):
        def _send(s, code, body, ct, headers=None):
            s.send_response(code)
            s.send_header("Content-Type", ct)
            s.send_header("Content-Length", str(len(body)))
            if headers:
                for k, v in headers.items(): s.send_header(k, v)
            s.end_headers()
            try: s.wfile.write(body)
            except BrokenPipeError: pass

        def _json(s, code, obj, download=None):
            hdr = {"Content-Disposition": f'attachment; filename="{download}"'} if download else None
            s._send(code, json.dumps(obj, indent=1).encode("utf-8"), "application/json; charset=utf-8", hdr)

        def log_message(s, fmt, *args):
            pass

        def do_GET(s):
            u = urlparse(s.path); q = parse_qs(u.query).get("q", [""])[0]
            try:
                if u.path == "/" or u.path == "/index.html":
                    s._send(200, open(static_index, "rb").read(), "text/html; charset=utf-8")
                elif u.path == "/health":
                    s._json(200, {"ok": True, "records": len(G.ents), "clusters": len(cl_cache["clusters"])})
                elif u.path == "/api/overview":
                    ov = G.overview(); ov["messages"] = msgs; ov["businesses_count"] = len(K.biz)
                    s._json(200, ov)
                elif u.path == "/api/clusters":
                    s._json(200, cl_cache)
                elif u.path == "/api/businesses":
                    s._json(200, K.directory())
                elif u.path == "/api/evaluate":
                    s._json(200, eval_cache)
                elif u.path == "/api/pivot":
                    if not q.strip(): return s._json(400, {"found": False, "error": "Please enter a seed indicator."})
                    s._json(200, clean(G.pivot(q)))
                elif u.path == "/api/case":
                    if not q.strip(): return s._json(400, {"found": False, "error": "Please enter a seed indicator."})
                    s._json(200, clean(G.casefile(q)))
                elif u.path == "/api/case/pdf":
                    cf = clean(G.casefile(q))
                    if not cf.get("found"): return s._json(404, cf)
                    fname = os.path.basename(cf["pdf_path"])
                    s._send(200, open(cf["pdf_path"], "rb").read(), "application/pdf",
                            {"Content-Disposition": f'attachment; filename="{fname}"'})
                elif u.path == "/api/case/json":
                    cf = clean(G.casefile(q))
                    if not cf.get("found"): return s._json(404, cf)
                    fname = os.path.basename(cf["json_path"])
                    s._json(200, cf, download=fname)
                elif u.path == "/api/kundli":
                    if not q.strip(): return s._json(400, {"error": "Please paste a message or business name."})
                    s._json(200, K.run(q))
                else:
                    s._json(404, {"error": "Not found"})
            except Exception as exc:
                s._json(500, {"error": str(exc)})

        def do_POST(s):
            u = urlparse(s.path)
            if u.path != "/api/kundli": return s._json(404, {"error": "Not found"})
            try:
                ln = int(s.headers.get("Content-Length", "0"))
                raw = s.rfile.read(ln).decode("utf-8", "replace")
                payload = json.loads(raw) if raw.strip().startswith("{") else {"q": raw}
                q = str(payload.get("q", ""))
                if not q.strip(): return s._json(400, {"error": "Please paste a message or business name."})
                s._json(200, K.run(q))
            except Exception as exc:
                s._json(500, {"error": str(exc)})

    print(f"Scam Graph UI running at http://{host}:{port}")
    ThreadingHTTPServer((host, port), H).serve_forever()

a = sys.argv[1:]
if a[:1] == ["pivot"]: print(json.dumps(clean(G.pivot(a[1])), indent=1))
elif a[:1] == ["case"]: print(json.dumps(clean(G.casefile(a[1])), indent=1))
elif a[:1] == ["kundli"]: print(json.dumps(K.run(" ".join(a[1:])), indent=1))
elif a[:1] == ["serve"]:
    port = int(a[1]) if len(a) > 1 and a[1].isdigit() else int(os.environ.get("PORT", 8000))
    serve(port)
else:
    cl = G.clusters_out(); json.dump(cl, open(f"{engine.OUT}/clusters.json", "w"), indent=1)
    print(f"\n== Part B: {len(cl['clusters'])} clusters found")
    for c in cl["clusters"][:8]: print(f"  {c['id']} {c['theme']:24s} records={c['records']:3d} domains={c['domains']:2d} brands={c['brands']} conf={c['link_confidence_mean']}")
    msgs = json.load(open(f"{ROOT}/world/messages.json")); kr = {m["id"]: K.run(m["text"]) for m in msgs}
    json.dump(kr, open(f"{engine.OUT}/kundli_reports.json", "w"), indent=1)
    print("\n== Evaluation vs answer key (separate file, tool never read it)"); print(json.dumps(evaluate.score(cl, {k: v["verdict"] for k, v in kr.items()}), indent=1))
    latest = max(G.ents.values(), key=lambda e: (e["first_seen"], e["id"]) if "domain" in e["ind"] and e["theme"] not in ("parked", "small business") else ("", ""))
    seed = latest["ind"]["domain"][0]; show_pivot(seed)
    cf = G.casefile(seed); print("\n== Part C:", cf["files"]); print(cf["summary"]); [print("  -", x) for x in cf["top_3_actions"]]
    show_pivot(cf["actions"][0]["targets"][0])
    print("\n== Part D sample verdicts"); [print(f"  {k}: {v['verdict']} (trust {v.get('trust_score', v.get('score'))})") for k, v in kr.items()]
