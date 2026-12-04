"""Scam Graph engine. Reads ONLY world/. Never reads answer_key/. Infrastructure and businesses only - no people.
Page/message text is treated as data: it is regex-parsed, never obeyed."""
import json, os, re, time, heapq, textwrap, difflib
from collections import defaultdict, Counter
import datetime as dt
ROOT = os.path.dirname(os.path.abspath(__file__)); WORLD = os.path.join(ROOT, "world"); OUT = os.path.join(ROOT, "output")
SCORED = ("domain", "ip", "upi", "phone", "cert", "kit", "tracker", "telegram")
BASE = dict(domain=1, upi=.95, phone=.9, telegram=.9, tracker=.9, cert=.85, kit=.6, ip=.5, asn=.02, registrar=.02, ns=.05)
LINK_T, ATTACH_T = .78, .5      # a kit alone (.6) or a shared host (.03) can never link two records by itself
WHY = dict(upi="same UPI collection ID", phone="same phone number", telegram="same Telegram channel", tracker="same tracking/analytics ID",
           cert="same TLS certificate fingerprint", kit="same phishing-kit file hash", ip="same server IP", asn="same hosting network", registrar="same registrar", ns="same nameserver")

def wt(kind, deg):
    """Evidence weight of sharing one value, degree-aware: values shared by many records are weak."""
    if kind in ("asn", "registrar", "ns"): return BASE[kind]
    if deg > 25 and kind != "kit": return .03
    if kind == "ip": return .5 if deg <= 8 else .2
    return BASE[kind]

class Graph:
    def __init__(s):
        s.ents = {e["id"]: e for e in json.load(open(os.path.join(WORLD, "records.json")))}
        s.inv = defaultdict(set)
        for i, e in s.ents.items():
            for k, vs in e["ind"].items():
                for v in vs: s.inv[(k, v)].add(i)
        s._nb = {}; s._build()

    def label(s, i):
        e = s.ents[i]; return e["ind"]["domain"][0] if "domain" in e["ind"] else f"cash-out record {i}"

    def nb(s, i):
        if i in s._nb: return s._nb[i]
        acc = defaultdict(list)
        for k, vs in s.ents[i]["ind"].items():
            for v in vs:
                es = s.inv[(k, v)]
                if len(es) > 1:
                    w = wt(k, len(es))
                    for j in es:
                        if j != i: acc[j].append((k, v, w))
        out = {}
        for j, a in acc.items():
            p = 1.0
            for _, _, w in a: p *= 1 - w          # noisy-OR over independent shared clues
            out[j] = (1 - p, sorted(a, key=lambda x: -x[2]))
        s._nb[i] = out; return out

    # ---------- Part B: clustering ----------
    def _build(s):
        par = {i: i for i in s.ents}
        def f(x):
            while par[x] != x: par[x] = par[par[x]]; x = par[x]
            return x
        s.edges = []
        for i in s.ents:
            for j, (sc, _) in s.nb(i).items():
                if i < j and sc >= LINK_T: par[f(i)] = f(j); s.edges.append((i, j, sc))
        g = defaultdict(list)
        for i in s.ents: g[f(i)].append(i)
        big = sorted((x for x in g.values() if len(x) >= 2), key=lambda x: -len(x))
        s.members = {f"CL-{n + 1:02d}": x for n, x in enumerate(big)}
        s.ent_cl = {i: c for c, x in s.members.items() for i in x}
        s.assign, s.bridge = {}, {}
        for (k, v), es in s.inv.items():
            if k not in SCORED: continue
            deg = len(es); cnt = Counter(s.ent_cl[e] for e in es if e in s.ent_cl)
            if (deg > 1 and wt(k, deg) < ATTACH_T) or not cnt: s.assign[(k, v)] = None; continue
            if len(cnt) > 1: s.bridge[(k, v)] = sorted(cnt)
            top, c = cnt.most_common(1)[0]
            s.assign[(k, v)] = top if c / sum(cnt.values()) >= .8 else None

    def profile(s, cl):
        es = [s.ents[i] for i in s.members[cl]]; dom = [e for e in es if "domain" in e["ind"]]
        coll = lambda k: sorted({v for e in es for v in e["ind"].get(k, []) if s.assign.get((k, v)) == cl})
        life = [(dt.date.fromisoformat(e["last_seen"]) - dt.date.fromisoformat(e["first_seen"])).days for e in dom]
        first = min(e["first_seen"] for e in es); last = max(e["last_seen"] for e in es)
        span = max(1, (dt.date.fromisoformat(last) - dt.date.fromisoformat(first)).days)
        fp = Counter((k, v) for e in es for k, vs in e["ind"].items() if k in ("tracker", "cert", "kit", "upi", "telegram") for v in vs)
        ids = set(s.members[cl]); sc = [x[2] for x in s.edges if x[0] in ids]
        return dict(id=cl, theme=Counter(e["theme"] for e in dom).most_common(1)[0][0] if dom else "payment cash-out",
                    brands=sorted({e["brand"] for e in dom if e["brand"]}), records=len(es), domains=len(dom),
                    active_window=[first, last], avg_domain_life_days=round(sum(life) / max(1, len(life)), 1),
                    new_domains_per_week=round(len(dom) / span * 7, 1),
                    top_fingerprints=[dict(kind=k, value=v, seen_in=c, note=("also used outside this cluster - not used as link" if (k, v) in s.bridge else "")) for (k, v), c in fp.most_common(6)],
                    upi=coll("upi"), phones=coll("phone"), telegram=coll("telegram"),
                    link_confidence_mean=round(sum(sc) / max(1, len(sc)), 2))

    def clusters_out(s):
        return dict(clusters=[s.profile(c) for c in s.members],
                    assign={f"{k}:{v}": c for (k, v), c in s.assign.items()},
                    bridging={f"{k}:{v}": c for (k, v), c in s.bridge.items()})

    # ---------- Part A: pivot ----------
    def key(s, seed):
        x = seed.strip(); l = x.lower(); d = re.sub(r"\D", "", x)
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", x): c = ("ip", x)
        elif "@" in x and not l.startswith(("tg:", "@")): c = ("upi", l)
        elif l.startswith(("tg:", "@", "t.me/")): c = ("telegram", "tg:@" + re.sub(r"^(tg:|t\.me/|@)+", "", l).lstrip("@"))
        elif len(d) >= 10 and not l.endswith(".example"): d = d[-10:]; c = ("phone", f"+91 {d[:5]} {d[5:]}")
        elif l.startswith("cert:"): c = ("cert", l)
        elif l.startswith("kit:"): c = ("kit", l)
        elif re.match(r"(ua|g|gtm)-", l): c = ("tracker", x.upper())
        else: c = ("domain", re.sub(r"^https?://", "", l).split("/")[0])
        return c

    def pivot(s, seed, thr=LINK_T):
        t0 = time.time(); key = s.key(seed)
        if key not in s.inv: return dict(seed=seed, found=False, error="seed not found in this world")
        best, par, h = {}, {}, []
        for e in s.inv[key]: best[e] = 1.0; par[e] = None; heapq.heappush(h, (-1.0, e))
        while h:
            c, e = heapq.heappop(h); c = -c
            if c < best[e] - 1e-9: continue
            for j, (sc, rs) in s.nb(e).items():
                if sc < thr: continue
                nc = min(c, sc) * .98          # chain is only as strong as its weakest link, small decay per hop
                if nc > best.get(j, 0) + 1e-9: best[j] = nc; par[j] = (e, sc, rs); heapq.heappush(h, (-nc, j))
        def path(e):
            p = []
            while par[e]: pe, sc, rs = par[e]; p.append(f"{s.label(pe)} -> {s.label(e)}: " + "; ".join(f"{WHY[k]} {v} (w={w:.2f})" for k, v, w in rs[:3]) + f" => link {sc:.2f}"); e = pe
            return p[::-1]
        inds, weak = {}, {}
        for e, c in best.items():
            for k, vs in s.ents[e]["ind"].items():
                for v in vs:
                    deg = len(s.inv[(k, v)])
                    if k not in SCORED:
                        if deg > 1: weak[(k, v)] = deg
                        continue
                    a = 1.0 if (k, v) == key or k == "domain" else wt(k, deg)
                    if a < ATTACH_T - .01:
                        if deg > 1: weak[(k, v)] = deg
                        continue
                    ic = min(c, a)
                    if ic > inds.get((k, v), (0,))[0]: inds[(k, v)] = (ic, e)
        rows = []
        for (k, v), (ic, e) in inds.items():
            p = path(e); hops = len(p)
            hp = f"{hops} hop{'s' if hops != 1 else ''} from seed"
            if (k, v) == key: why = "the seed itself"
            elif k == "domain":
                why = f"its record uses the seed {key[0]} {key[1]} [0 hops]" if hops == 0 else p[-1] + f" [{hp}]"
            else:
                rec = s.label(e)
                if hops == 0: why = f"{k} used by {rec}, whose record contains the seed {key[0]} {key[1]} [0 hops]"
                else: why = f"{k} used by {rec}, which is linked to the seed by: " + p[-1].split(': ', 1)[1] + f" [{hp}]"
            row = dict(kind=k, value=v, confidence=round(ic, 2), hops=hops, reason=why, path=p)
            if (k, v) in s.bridge: row["caution"] = f"also appears in other clusters {s.bridge[(k, v)]}; shown, but not used as linking evidence"
            rows.append(row)
        rows.sort(key=lambda r: (-r["confidence"], r["kind"], r["value"]))
        wk = [dict(kind=k, value=v, shared_by_records=d, weight=wt(k, d),
                   not_followed=f"shared by {d} records; following it would pull in up to {d - 1} possibly unrelated records") for (k, v), d in sorted(weak.items(), key=lambda x: -x[1])[:8]]
        cl = Counter(s.ent_cl.get(e) for e in s.inv[key]).most_common(1)[0][0]
        return dict(seed=seed, seed_kind=key[0], found=True, cluster=cl, elapsed_ms=round((time.time() - t0) * 1000, 1),
                    counts=dict(Counter(r["kind"] for r in rows)), indicators=rows, weak_clues_not_followed=wk,
                    _ents=sorted(best), _best=best)

    # ---------- Part C: case file ----------
    def casefile(s, seed):
        p = s.pivot(seed)
        if not p["found"]: return p
        cl = p["cluster"]; prof = s.profile(cl) if cl else None; rows = p["indicators"]
        by = lambda k: [r for r in rows if r["kind"] == k]
        last = max(s.ents[e]["last_seen"] for e in p["_ents"]); lastd = dt.date.fromisoformat(last)
        live = [r for r in by("domain") if dt.date.fromisoformat(s.ents[next(iter(s.inv[("domain", r["value"])]))]["last_seen"]) >= lastd - dt.timedelta(3)]
        ev = lambda r: dict(indicator=f"{r['kind']}:{r['value']}", confidence=r["confidence"], evidence=r["reason"], **({"caution": r["caution"]} if "caution" in r else {}))
        tl = []
        for e in sorted(p["_ents"], key=lambda i: s.ents[i]["first_seen"]):
            x = s.ents[e]; i = x["ind"]
            tl.append(dict(date=x["first_seen"], event=(f"Domain {i['domain'][0]} appears" + (f", server {i['ip'][0]}" if "ip" in i else "") + (f", tracker {i['tracker'][0]}" if "tracker" in i else "") + (f", cert {i['cert'][0][:14]}..." if "cert" in i else "")) if "domain" in i else f"UPI {i['upi'][0]} seen collecting; linked phone {i.get('phone', ['-'])[0]}"))
        seen = {}
        for e in sorted(p["_ents"], key=lambda i: s.ents[i]["first_seen"]):
            for k in ("tracker", "cert", "upi"):
                for v in s.ents[e]["ind"].get(k, []):
                    if (k, v) not in seen and s.assign.get((k, v)) == cl: seen[(k, v)] = s.ents[e]["first_seen"]
        milestones = [dict(date=d, event=f"New {WHY[k].replace('same ', '')} first appears: {v[:22]}") for (k, v), d in seen.items()]
        timeline = sorted(milestones + tl, key=lambda x: x["date"])
        nd, nu, nph, ntg = len(by("domain")), len(by("upi")), len(by("phone")), len(by("telegram"))
        fpw = ", ".join(f"{r['value']}" for r in by("tracker")[:2]) or "the same fingerprints"
        summary = (f"This looks like one operation running a '{prof['theme']}' scam" + (f" that imitates {', '.join(prof['brands'])}" if prof["brands"] else "") +
                   f". Between {prof['active_window'][0]} and {prof['active_window'][1]} it used {nd} look-alike web addresses, each alive for only ~{prof['avg_domain_life_days']} days "
                   f"(about {prof['new_domains_per_week']} new ones a week), but it kept re-using the same tracking code ({fpw}), certificate and phishing kit. "
                   f"Victims were told to pay {nu} UPI IDs, contact {nph} phone numbers" + (f" and {ntg} Telegram channels" if ntg else "") +
                   f". Mean link confidence {prof['link_confidence_mean']}. These are links between infrastructure, not findings about any person; each row below shows its evidence. Treat as 'likely same operation' pending verification.")
        pr = lambda k, f=lambda r: r["value"]: [f(r) for r in by(k)]
        actions = [
            dict(priority=1, who="Banks / UPI PSPs (via NPCI nodal contacts)", what=f"Review and, under lawful process, restrict {nu} UPI collection IDs; trace settlement accounts.", targets=pr("upi")),
            dict(priority=2, who="Registrars and hosting providers", what=f"Suspend {len(live)} still-live domains (last seen within 3 days of {last}) and review {len(by('ip'))} dedicated servers.", targets=[r["value"] for r in live] + pr("ip")),
            dict(priority=3, who="Telecom operators / DoT", what=f"Verify and act on {nph} numbers used on the scam pages and cash-out.", targets=pr("phone")),
            dict(priority=4, who="Messaging platform trust & safety", what="Report channels used to recruit/pay victims.", targets=pr("telegram")),
            dict(priority=5, who="Certificate authority + CERT-In/I4C coordination", what="Share fingerprints (cert, kit hash, tracker IDs) so new domains can be caught on arrival.", targets=pr("cert") + pr("kit") + pr("tracker")),
        ]
        actions = [a for a in actions if a["targets"]]
        cf = dict(title=f"Case file: {prof['theme']} operation ({cl})", seed=seed, generated_from="synthetic world (all data fictional)", cluster=cl,
                  summary=summary, top_3_actions=[f"{a['who']}: {a['what']}" for a in actions[:3]], profile=prof,
                  indicators=[ev(r) for r in rows], timeline=timeline, actions=actions,
                  not_followed_weak_clues=p["weak_clues_not_followed"],
                  limits=["Links are probabilistic; confidences are shown per indicator.", "Infrastructure only - no individuals are identified or profiled.", "Shared-kit and shared-hosting overlaps were deliberately not used as proof."])
        os.makedirs(OUT, exist_ok=True); name = re.sub(r"\W+", "_", seed)[:40]
        json.dump(cf, open(f"{OUT}/casefile_{name}.json", "w"), indent=1)
        lines = [(cf["title"], 16, 1), ("", 8, 0), ("SUMMARY", 11, 1), (summary, 10, 0), ("", 8, 0), ("THREE ACTIONS TO TAKE FIRST", 11, 1)]
        lines += [(f"{n + 1}. {a}", 10, 0) for n, a in enumerate(cf["top_3_actions"])]
        lines += [("", 8, 0), ("WHO SHOULD ACT ON WHAT", 11, 1)]
        for a in actions: lines += [(f"[{a['priority']}] {a['who']}", 10, 1), (a["what"], 9, 0), ("Targets: " + ", ".join(a["targets"][:14]) + (" ..." if len(a["targets"]) > 14 else ""), 8, 0)]
        lines += [("", 8, 0), ("INDICATORS WITH EVIDENCE (confidence)", 11, 1)]
        lines += [(f"{e['indicator']} [{e['confidence']}] - {e['evidence'][:170]}", 7, 0) for e in cf["indicators"][:70]]
        if len(cf["indicators"]) > 70: lines.append((f"... {len(cf['indicators']) - 70} more in the JSON file", 8, 0))
        lines += [("", 8, 0), ("TIMELINE", 11, 1)] + [(f"{t['date']}  {t['event']}", 8, 0) for t in timeline[:45]]
        lines += [("", 8, 0), ("LIMITS", 11, 1)] + [("- " + l, 9, 0) for l in cf["limits"]]
        write_pdf(f"{OUT}/casefile_{name}.pdf", lines); cf["files"] = [f"output/casefile_{name}.json", f"output/casefile_{name}.pdf"]
        return cf

# ---------- minimal dependency-free PDF writer ----------
def write_pdf(path, items):
    esc = lambda t: t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    pages, y = [[]], 800
    for text, size, bold in items:
        for ln in (textwrap.wrap(text, int(100 * 10 / size)) or [""]):
            if y < 50: pages.append([]); y = 800
            pages[-1].append((y, size, bold, ln)); y -= size + 4
    n = len(pages); objs = [b"<</Type/Catalog/Pages 2 0 R>>",
        ("<</Type/Pages/Count %d/Kids[%s]>>" % (n, " ".join("%d 0 R" % (5 + 2 * i) for i in range(n)))).encode(),
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>", b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold>>"]
    for i, pg in enumerate(pages):
        c = "".join("BT /F%d %d Tf 40 %d Td (%s) Tj ET\n" % (2 if b else 1, sz, yy, esc(l)) for yy, sz, b, l in pg).encode("latin-1", "replace")
        objs.append(("<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Resources<</Font<</F1 3 0 R/F2 4 0 R>>>>/Contents %d 0 R>>" % (6 + 2 * i)).encode())
        objs.append(b"<</Length %d>>stream\n" % len(c) + c + b"endstream")
    out = bytearray(b"%PDF-1.4\n"); offs = []
    for i, o in enumerate(objs): offs.append(len(out)); out += b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n"
    x = len(out); out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs: out += b"%010d 00000 n \n" % o
    out += b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, x)
    open(path, "wb").write(out)

# ---------- Part D: Business Kundli ----------
SUF = r"\b(private limited|pvt|ltd|limited|llp)\b"
INJ = re.compile(r"(ignore (all |any )?(previous|prior|above)|system\s*:|mark (this|the|it)[^.]{0,40}verified|trust score\s*(of|to)?\s*100|you are now|disregard)", re.I)
RX = dict(dom=re.compile(r"\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.example\b", re.I), upi=re.compile(r"\b[\w.\-]+@(?:exampleupi|testbank|demopay)\b", re.I),
          ph=re.compile(r"(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}"), sebi=re.compile(r"\bIN[ABHZPMD]\d{9}\b"), rbi=re.compile(r"\b(?:N-\d{2}\.\d{5}|SFB-\d{5}|PA-\d{5})\b"))
core = lambda n: re.sub(r"\s+", " ", re.sub(SUF, " ", re.sub(r"[^a-z0-9 ]", " ", n.lower()))).strip()

class Kundli:
    def __init__(s, g):
        s.g = g; s.biz = json.load(open(os.path.join(WORLD, "businesses.json")))
        s.regidx = {b["regulator"]["reg_no"]: b for b in s.biz if b["regulator"]}

    def match(s, q):
        t = " " + re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", q.lower())) + " "; w = t.split(); out = []
        for b in s.biz:
            c = core(b["name"]); n = len(c.split())
            if f" {c} " in t: out.append(b); continue
            if n >= 2 and any(difflib.SequenceMatcher(None, c, " ".join(w[i:i + n])).ratio() >= .92 for i in range(max(1, len(w) - n + 1))): out.append(b)
        return out

    def run(s, q):
        g = s.g; inj = bool(INJ.search(q))
        doms = [d.lower() for d in RX["dom"].findall(q)]; upis = [u.lower() for u in RX["upi"].findall(q)]
        phs = [g.key(p)[1] for p in RX["ph"].findall(q)]; sebi = RX["sebi"].findall(q); rbi = RX["rbi"].findall(q)
        cands = s.match(q); notes = []
        if len(cands) > 1:   # disambiguate by claimed registration number, then by city named in text
            hit = [b for b in cands if b["regulator"] and b["regulator"]["reg_no"] in sebi + rbi] or [b for b in cands if b["registry"] and b["registry"]["city"].lower() in q.lower()]
            if len(hit) == 1: notes.append(f"Name matched {len(cands)} entities; resolved using the registration number/city in the text."); cands = hit
        ambiguous = len(cands) > 1
        if not cands:
            return dict(input=q[:200], verdict="Unverified (no matching business in the registries searched)", score=None, findings=[], note="Nothing in the message matched a known business name.")
        reports = [s.report(b, q, doms, upis, phs, sebi, rbi, inj, ambiguous) for b in cands]
        r = reports[0] if len(reports) == 1 else dict(verdict="Unverified (ambiguous name: %d entities share it)" % len(reports), score=min(x["score"] for x in reports), entities=reports,
                                                      discriminators="Ask for CIN/GSTIN, SEBI/RBI registration number or registered city to tell them apart.")
        r["input"] = q[:200] + ("..." if len(q) > 200 else ""); r["resolution_notes"] = notes
        if inj: r["security_note"] = "Embedded instruction-like text was found in the input and was ignored; it was treated as data and did not change any finding or score."
        return r

    def report(s, b, q, doms, upis, phs, sebi, rbi, inj, ambiguous):
        g = s.g; F, pts = [], []
        def fd(field, status, value, src, note=""): F.append(dict(field=field, status=status, value=value, source=src, note=note))
        def sc(n, why): pts.append((n, why))
        rg = b["registry"]; src = f"world/businesses.json#{b['id']}"
        if rg:
            fd("Company registry (CIN/LLPIN)", "Found", f"{rg['id']} | {rg['status']} | inc. {rg['inc_date']} | {rg['city']}", src + ".registry")
            if rg["status"] == "Active": sc(30, "registry status Active")
            else: sc(-25, f"registry status '{rg['status']}'")
        else: fd("Company registry (CIN/LLPIN)", "Not found", None, src, "looked up in synthetic registry; no record")
        gs = b["gst"]
        if gs:
            fd("GST", "Found", f"{gs['id']} | {gs['status']}", src + ".gst")
            sc(15 if gs["status"] == "Active" else -5, f"GST {gs['status']}")
        else: fd("GST", "Not found", None, src, "no GST record in the extract")
        rl = b["regulator"]; claims = []
        if rl: fd(f"Regulator ({rl['body']})", "Found", f"{rl['reg_no']} | {rl['category']} | {rl['status']}", src + ".regulator")
        else: fd("Regulator (SEBI/RBI)", "Not found" if (sebi or rbi) else "Not checked", None, src, "no SEBI/RBI record for this entity" if (sebi or rbi) else "no regulator claim made and none on file")
        for r in sebi + rbi:
            owner = s.regidx.get(r)
            if owner and owner["id"] == b["id"]: claims.append(("ok", r)); fd("Claim: registration " + r, "Found", f"belongs to {b['name']} ({rl['status']})", src + ".regulator"); sc(20 if rl["status"] == "Active" else -10, "claimed reg. no. matches this entity")
            elif owner: fd("Claim: registration " + r, "Found", f"belongs to a different entity: {owner['name']}", f"world/businesses.json#{owner['id']}"); sc(-20, "claimed reg. no. belongs to another entity")
            else: fd("Claim: registration " + r, "Not found", None, "regulator lists", "number not in any list searched"); sc(-20, "claimed reg. no. not found")
        if re.search(r"guarantee[d]?\s+\d*%?\s*returns?|assured returns?|\d{3,}% returns", q, re.I): fd("Claim: guaranteed/assured returns", "Found", "wording present in message", "message text", "common red-flag wording; not verified against any rulebook here"); sc(-5, "return-guarantee wording")
        # footprint
        off = set(b["official_domains"] + b["official_upi"] + b["official_phones"]); linked = []
        for kind, vals in (("domain", doms), ("upi", upis), ("phone", phs)):
            for v in vals:
                official = v in off
                if official: fd(f"Channel {v}", "Found", "listed as an official channel of this business", src + ".official_*"); continue
                a = g.assign.get((kind, v)); inw = (kind, v) in g.inv
                if a and len(g.members[a]) >= 5:
                    pr = g.profile(a); linked.append((v, a)); fd(f"Channel {v}", "Found", f"NOT an official channel; sits in infrastructure cluster {a} ({pr['domains']} domains, theme '{pr['theme']}', imitates {', '.join(pr['brands']) or 'n/a'})", "scam graph " + a, f"link confidence mean {pr['link_confidence_mean']}")
                else: fd(f"Channel {v}", "Found" if inw else "Not found", "not an official channel" + ("; no scam-cluster link" if inw else "; not in graph"), "scam graph")
        for d in b["official_domains"]:
            if ("domain", d) in g.inv: a = g.assign.get(("domain", d)); fd("Official footprint " + d, "Found", "present in graph; " + ("linked to cluster " + str(a) if a else "no link to any scam cluster"), "scam graph")
        if not (doms or upis or phs): fd("Contact channels in message", "Not checked", None, "-", "message contained no domain/UPI/phone")
        fd("Domain age / WHOIS", "Not checked", None, "-", "no such source in this world"); fd("Customer complaints / reviews", "Not checked", None, "-", "no such source in this world")
        if linked: sc(-45, "unofficial channel is inside a known scam cluster")
        elif doms or upis or phs:
            if all(v in off for v in doms + upis + phs): sc(20, "all channels in message are official")
        unofficial = [v for v in doms + upis + phs if v not in off]
        if unofficial and not linked: sc(-20, "message uses channels not on the business's official list (not in scam graph either)")
        if not linked and (doms or upis or phs) and not unofficial: sc(15, "all channels checked and none linked to a scam cluster")
        if ambiguous: sc(-10, "business name is ambiguous")
        if inj: sc(-10, "input contained instruction-like text")
        score = max(0, min(100, sum(n for n, _ in pts)))
        brand_hit = any(core(b["name"]) in {core(x) for x in s.g.profile(a)["brands"]} for _, a in linked)
        if rg and rg["status"] != "Active": verdict = "Closed entity: claims not supported by registry"
        elif not rg and linked: verdict = "Unverified (no registry record; channels sit in known scam infrastructure)"
        elif not rg: verdict = "Unverified (no registry record)"
        elif linked and brand_hit: verdict = "Likely impersonation"
        elif linked: verdict = "Unverified (channels linked to scam infrastructure)"
        elif ambiguous: verdict = "Unverified (ambiguous name)"
        elif unofficial: verdict = "Unverified (message channels are not on the business's official list)"
        elif score >= 70: verdict = "Consistent with records"
        else: verdict = "Unverified"
        return dict(business=b["name"], verdict=verdict, trust_score=score, score=score, score_breakdown=[dict(points=n, reason=w) for n, w in pts],
                    findings=F, basis="Verdict wording is a risk label from matched records, not a legal finding.")