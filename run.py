"""One command: python run.py   (also: pivot <seed> | case <seed> | kundli "<text>" | serve)"""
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
def serve():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import urlparse, parse_qs
    PAGE = """<meta charset=utf-8><title>Scam Graph</title><body style='font:14px system-ui;max-width:900px;margin:2em auto'><h2>Scam Graph (synthetic world)</h2>
<input id=q size=60 placeholder='seed (domain / UPI / phone) or pasted message'> <button onclick="go('pivot')">Pivot</button> <button onclick="go('case')">Case file</button> <button onclick="go('kundli')">Kundli</button><pre id=o style='white-space:pre-wrap'></pre>
<script>async function go(m){const q=document.getElementById('q').value;const r=await fetch('/api/'+m+'?q='+encodeURIComponent(q));document.getElementById('o').textContent=JSON.stringify(await r.json(),null,1)}</script>"""
    class H(BaseHTTPRequestHandler):
        def do_GET(s):
            u = urlparse(s.path); q = parse_qs(u.query).get("q", [""])[0]
            if u.path.startswith("/api/"):
                m = u.path[5:]; d = clean(G.pivot(q)) if m == "pivot" else clean(G.casefile(q)) if m == "case" else K.run(q); body = json.dumps(d).encode(); ct = "application/json"
            else: body = PAGE.encode(); ct = "text/html"
            s.send_response(200); s.send_header("Content-Type", ct); s.end_headers(); s.wfile.write(body)
    print("http://127.0.0.1:8000"); HTTPServer(("127.0.0.1", 8000), H).serve_forever()
a = sys.argv[1:]
if a[:1] == ["pivot"]: print(json.dumps(clean(G.pivot(a[1])), indent=1))
elif a[:1] == ["case"]: print(json.dumps(clean(G.casefile(a[1])), indent=1))
elif a[:1] == ["kundli"]: print(json.dumps(K.run(" ".join(a[1:])), indent=1))
elif a[:1] == ["serve"]: serve()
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
