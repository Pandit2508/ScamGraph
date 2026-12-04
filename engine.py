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

    def overview(s):
        ind_counts = Counter(k for e in s.ents.values() for k, vs in e["ind"].items() for _ in vs)
        unique_ind = Counter(k for k, _ in s.inv)
        samples = []
        for cid, mems in s.members.items():
            prof = s.profile(cid)
            doms = [s.ents[i]["ind"]["domain"][0] for i in mems if "domain" in s.ents[i]["ind"]]
            if doms:
                samples.append(dict(label=f"{cid}: {prof['theme']}", seed=doms[0], kind="domain", cluster=cid))
        benign_host = next((e["ind"]["domain"][0] for e in s.ents.values() if e.get("theme") == "small business" and "domain" in e["ind"]), None)
        awareness = next((e["ind"]["domain"][0] for e in s.ents.values() if e.get("theme") == "awareness training" and "domain" in e["ind"]), None)
        if benign_host: samples.append(dict(label="Decoy: benign site on shared host", seed=benign_host, kind="domain", cluster=None))
        if awareness: samples.append(dict(label="Decoy: awareness lab reusing kit", seed=awareness, kind="domain", cluster=None))
        return dict(
            records=len(s.ents),
            unique_indicators=sum(unique_ind.values()),
            scored_indicators=sum(v for k, v in unique_ind.items() if k in SCORED),
            indicator_breakdown=dict(unique_ind),
            observation_occurrences=dict(ind_counts),
            clusters_count=len(s.members),
            bridging_count=len(s.bridge),
            samples=samples,
        )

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
        # Record-level subgraph for interactive visualization
        seed_ents = set(s.inv[key])
        nodes = []
        for e in sorted(best):
            rec = s.ents[e]
            nodes.append(dict(
                id=e,
                label=s.label(e),
                kind=rec["type"],
                theme=rec.get("theme", ""),
                brand=rec.get("brand", ""),
                first_seen=rec["first_seen"],
                last_seen=rec["last_seen"],
                confidence=round(best[e], 2),
                hops=len(path(e)),
                is_seed=e in seed_ents,
                cluster=s.ent_cl.get(e),
                indicators=rec["ind"],
            ))
        edges = []
        best_set = set(best)
        for e in sorted(best):
            for j, (sc, rs) in s.nb(e).items():
                if j in best_set and e < j and sc >= thr:
                    edges.append(dict(
                        source=e,
                        target=j,
                        confidence=round(sc, 2),
                        reasons=[dict(kind=k, value=v, weight=round(w, 2), why=WHY.get(k, k)) for k, v, w in rs[:4]],
                    ))
        return dict(seed=seed, seed_kind=key[0], normalized_seed=key[1], found=True, cluster=cl, elapsed_ms=round((time.time() - t0) * 1000, 1),
                    counts=dict(Counter(r["kind"] for r in rows)), indicators=rows, weak_clues_not_followed=wk,
                    graph=dict(nodes=nodes, edges=edges),
                    _ents=sorted(best), _best=best)

    # ---------- Part C: case file ----------
    def casefile(s, seed):
        p = s.pivot(seed)
        if not p["found"]: return p
        cl = p["cluster"]; prof = s.profile(cl) if cl else None; rows = p["indicators"]
        ents = [s.ents[e] for e in p["_ents"]]
        dom_ents = [e for e in ents if "domain" in e["ind"]]
        if prof is None:
            first = min(e["first_seen"] for e in ents); last = max(e["last_seen"] for e in ents)
            span = max(1, (dt.date.fromisoformat(last) - dt.date.fromisoformat(first)).days)
            life = [(dt.date.fromisoformat(e["last_seen"]) - dt.date.fromisoformat(e["first_seen"])).days for e in dom_ents]
            prof = dict(
                id="UNCLUSTERED",
                theme=Counter(e["theme"] for e in ents).most_common(1)[0][0] if ents else "unclustered",
                brands=sorted({e["brand"] for e in ents if e.get("brand")}),
                records=len(ents),
                domains=len(dom_ents),
                active_window=[first, last],
                avg_domain_life_days=round(sum(life) / max(1, len(life)), 1),
                new_domains_per_week=round(len(dom_ents) / span * 7, 1),
                top_fingerprints=[],
                upi=sorted({r["value"] for r in rows if r["kind"] == "upi"}),
                phones=sorted({r["value"] for r in rows if r["kind"] == "phone"}),
                telegram=sorted({r["value"] for r in rows if r["kind"] == "telegram"}),
                link_confidence_mean=round(sum(r["confidence"] for r in rows) / max(1, len(rows)), 2),
            )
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
        fpw = ", ".join(f"{r['value']}" for r in by("tracker")[:2]) or "no shared strong tracking code"
        if cl:
            summary = (f"This looks like one operation running a '{prof['theme']}' scam" + (f" that imitates {', '.join(prof['brands'])}" if prof["brands"] else "") +
                       f". Between {prof['active_window'][0]} and {prof['active_window'][1]} it used {nd} look-alike web addresses, each alive for only ~{prof['avg_domain_life_days']} days "
                       f"(about {prof['new_domains_per_week']} new ones a week), but it kept re-using the same tracking code ({fpw}), certificate and phishing kit. "
                       f"Victims were told to pay {nu} UPI IDs, contact {nph} phone numbers" + (f" and {ntg} Telegram channels" if ntg else "") +
                       f". Mean link confidence {prof['link_confidence_mean']}. These are links between infrastructure, not findings about any person; each row below shows its evidence. Treat as 'likely same operation' pending verification.")
        else:
            summary = (f"No multi-record scam campaign cluster was matched for '{seed}' (observed category: '{prof['theme']}', {prof['records']} record(s) between {prof['active_window'][0]} and {prof['active_window'][1]}). "
                       f"Weak overlaps such as shared hosting IPs, wildcard certs, or common analytics snippets were deliberately not followed to avoid pulling in unrelated benign sites.")
        pr = lambda k, f=lambda r: r["value"]: [f(r) for r in by(k)]
        actions = [
            dict(priority=1, who="Banks / UPI PSPs (via NPCI nodal contacts)", what=f"Review and, under lawful process, restrict {nu} UPI collection IDs; trace settlement accounts.", targets=pr("upi")),
            dict(priority=2, who="Registrars and hosting providers", what=f"Suspend {len(live)} still-live domains (last seen within 3 days of {last}) and review {len(by('ip'))} dedicated servers.", targets=[r["value"] for r in live] + pr("ip")),
            dict(priority=3, who="Telecom operators / DoT", what=f"Verify and act on {nph} numbers used on the scam pages and cash-out.", targets=pr("phone")),
            dict(priority=4, who="Messaging platform trust & safety", what="Report channels used to recruit/pay victims.", targets=pr("telegram")),
            dict(priority=5, who="Certificate authority + CERT-In/I4C coordination", what="Share fingerprints (cert, kit hash, tracker IDs) so new domains can be caught on arrival.", targets=pr("cert") + pr("kit") + pr("tracker")),
        ]
        actions = [a for a in actions if a["targets"]]
        cf = dict(found=True, title=f"Case file: {prof['theme']} operation ({cl or 'unclustered'})", seed=seed, generated_from="synthetic world (all data fictional)", cluster=cl,
                  summary=summary, top_3_actions=[f"{a['who']}: {a['what']}" for a in actions[:3]] or ["No enforcement escalation needed: seed did not link to a scam campaign cluster."], profile=prof,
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
        cf["pdf_path"] = f"{OUT}/casefile_{name}.pdf"; cf["json_path"] = f"{OUT}/casefile_{name}.json"
        return cf

# ---------- minimal dependency-free PDF writer ----------
def write_pdf(path, items):
    esc = lambda t: t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    headers = {"SUMMARY", "THREE ACTIONS TO TAKE FIRST", "WHO SHOULD ACT ON WHAT", "INDICATORS WITH EVIDENCE (confidence)", "TIMELINE", "LIMITS"}
    pages, y = [[]], 795
    for idx, (text, size, bold) in enumerate(items):
        wrapped = textwrap.wrap(text, max(20, int(96 * 10 / max(1, size)))) or [""]
        for ln in wrapped:
            if y < 58: pages.append([]); y = 795
            pages[-1].append(("txt", y, size, bold, ln)); y -= size + 4
        if idx == 0 or text in headers:
            pages[-1].append(("line", y + 2, 0, 0, "")); y -= 4
    n = len(pages); objs = [b"<</Type/Catalog/Pages 2 0 R>>",
        ("<</Type/Pages/Count %d/Kids[%s]>>" % (n, " ".join("%d 0 R" % (5 + 2 * i) for i in range(n)))).encode(),
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>", b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold>>"]
    for i, pg in enumerate(pages):
        parts = []
        for kind, yy, sz, b, l in pg:
            if kind == "line": parts.append("0.75 w 40 %d m 555 %d l S\n" % (yy, yy))
            else: parts.append("BT /F%d %d Tf 40 %d Td (%s) Tj ET\n" % (2 if b else 1, sz, yy, esc(l)))
        parts.append("BT /F1 8 Tf 40 28 Td (Scam Graph Case File - Synthetic World - Page %d of %d) Tj ET\n" % (i + 1, n))
        c = "".join(parts).encode("latin-1", "replace")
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
RX = dict(
    dom=re.compile(r"\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.example\b", re.I),
    upi=re.compile(r"\b[\w.\-]+@(?:exampleupi|testbank|demopay)\b", re.I),
    ph=re.compile(r"(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}"),
    sebi=re.compile(r"\bIN[ABHZPMD]\d{9}\b"),
    rbi=re.compile(r"\b(?:N-\d{2}\.\d{5}|SFB-\d{5}|PA-\d{5})\b"),
    tg=re.compile(r"(?:tg:@|t\.me/|(?<!\w)@)([a-z0-9_]{4,})", re.I),
    cin=re.compile(r"\b(?:[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}|[A-Z]{3}-\d{4})\b"),
    gst=re.compile(r"\b\d{2}[A-Z0-9]{5}\d{4}[A-Z]\d[A-Z0-9]{2}\b"),
)
core = lambda n: re.sub(r"\s+", " ", re.sub(SUF, " ", re.sub(r"[^a-z0-9 ]", " ", n.lower()))).strip()
defang_norm = lambda q: re.sub(r"\bhxxps?://", "https://", q.replace("[.]", "."), flags=re.I)

class Kundli:
    def __init__(s, g):
        s.g = g; s.biz = json.load(open(os.path.join(WORLD, "businesses.json")))
        s.regidx = {b["regulator"]["reg_no"]: b for b in s.biz if b["regulator"]}
        s.cinidx = {b["registry"]["id"]: b for b in s.biz if b["registry"]}
        s.gstidx = {b["gst"]["id"]: b for b in s.biz if b["gst"]}

    def directory(s):
        return [dict(id=b["id"], name=b["name"], registry=b["registry"], gst=b["gst"], regulator=b["regulator"],
                     official_domains=b["official_domains"], official_phones=b["official_phones"], note=b.get("note", "")) for b in s.biz]

    def match(s, q):
        t = " " + re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", q.lower())) + " "; w = t.split(); out = []
        for b in s.biz:
            c = core(b["name"]); n = len(c.split())
            if f" {c} " in t: out.append(b); continue
            if n >= 2 and any(difflib.SequenceMatcher(None, c, " ".join(w[i:i + n])).ratio() >= .92 for i in range(max(1, len(w) - n + 1))): out.append(b)
        if out: return out
        qw = [x for x in core(q).split() if len(x) >= 4]
        if 1 <= len(qw) <= 4:
            for b in s.biz:
                bw = core(b["name"]).split()
                if all(any(tok.startswith(qtok) or qtok == tok for tok in bw) for qtok in qw): out.append(b)
        return out

    def run(s, q):
        g = s.g; inj = bool(INJ.search(q)); nq = defang_norm(q)
        doms = [d.lower() for d in RX["dom"].findall(nq)]; upis = [u.lower() for u in RX["upi"].findall(nq)]
        phs = [g.key(p)[1] for p in RX["ph"].findall(nq)]; sebi = RX["sebi"].findall(nq); rbi = RX["rbi"].findall(nq)
        tgs = ["tg:@" + m.lower() for m in RX["tg"].findall(nq) if not re.search(r"@" + re.escape(m) + r"\.", nq)]
        cins = RX["cin"].findall(nq); gsts = RX["gst"].findall(nq)
        cands = s.match(q); notes = []
        if len(cands) > 1:   # disambiguate by claimed registration number, CIN/GSTIN, then by city named in text
            hit = (
                [b for b in cands if b["regulator"] and b["regulator"]["reg_no"] in sebi + rbi]
                or [b for b in cands if b["registry"] and b["registry"]["id"] in cins]
                or [b for b in cands if b["gst"] and b["gst"]["id"] in gsts]
                or [b for b in cands if b["registry"] and b["registry"]["city"].lower() in q.lower()]
            )
            if len(hit) == 1: notes.append(f"Name matched {len(cands)} entities; resolved using the registration number/CIN/GSTIN/city in the text."); cands = hit
        ambiguous = len(cands) > 1
        if not cands:
            return dict(input=q[:200], verdict="Unverified (no matching business in the registries searched)", score=None, findings=[], note="Nothing in the message matched a known business name.")
        reports = [s.report(b, nq, doms, upis, phs, sebi, rbi, tgs, cins, gsts, inj, ambiguous) for b in cands]
        r = reports[0] if len(reports) == 1 else dict(verdict="Unverified (ambiguous name: %d entities share it)" % len(reports), score=min(x["score"] for x in reports), entities=reports,
                                                      discriminators="Ask for CIN/GSTIN, SEBI/RBI registration number or registered city to tell them apart.")
        r["input"] = q[:200] + ("..." if len(q) > 200 else ""); r["resolution_notes"] = notes
        if inj: r["security_note"] = "Embedded instruction-like text was found in the input and was ignored; it was treated as data and did not change any finding or score."
        return r

    def report(s, b, q, doms, upis, phs, sebi, rbi, tgs, cins, gsts, inj, ambiguous):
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
        for c_id in cins:
            owner = s.cinidx.get(c_id)
            if owner and owner["id"] == b["id"]: fd("Claim: CIN/LLPIN " + c_id, "Found", f"matches {b['name']} ({rg['status']})", src + ".registry")
            elif owner: fd("Claim: CIN/LLPIN " + c_id, "Found", f"belongs to a different entity: {owner['name']}", f"world/businesses.json#{owner['id']}"); sc(-20, "claimed CIN/LLPIN belongs to another entity")
            else: fd("Claim: CIN/LLPIN " + c_id, "Not found", None, "synthetic registry", "CIN/LLPIN not in registry extract"); sc(-15, "claimed CIN/LLPIN not found")
        for g_id in gsts:
            owner = s.gstidx.get(g_id)
            if owner and owner["id"] == b["id"]: fd("Claim: GSTIN " + g_id, "Found", f"matches {b['name']} ({gs['status']})", src + ".gst")
            elif owner: fd("Claim: GSTIN " + g_id, "Found", f"belongs to a different entity: {owner['name']}", f"world/businesses.json#{owner['id']}"); sc(-20, "claimed GSTIN belongs to another entity")
            else: fd("Claim: GSTIN " + g_id, "Not found", None, "synthetic GST extract", "GSTIN not in GST extract"); sc(-15, "claimed GSTIN not found")
        if re.search(r"guarantee[d]?\s+\d*%?\s*returns?|assured returns?|\d{3,}% returns", q, re.I): fd("Claim: guaranteed/assured returns", "Found", "wording present in message", "message text", "common red-flag wording; not verified against any rulebook here"); sc(-5, "return-guarantee wording")
        # footprint
        off = set(b["official_domains"] + b["official_upi"] + b["official_phones"]); linked = []
        channels = [("domain", doms), ("upi", upis), ("phone", phs), ("telegram", tgs)]
        any_ch = any(vals for _, vals in channels)
        for kind, vals in channels:
            for v in vals:
                official = v in off
                if official: fd(f"Channel {v}", "Found", "listed as an official channel of this business", src + ".official_*"); continue
                a = g.assign.get((kind, v)); inw = (kind, v) in g.inv
                if a and len(g.members[a]) >= 5:
                    pr = g.profile(a); linked.append((v, a)); fd(f"Channel {v}", "Found", f"NOT an official channel; sits in infrastructure cluster {a} ({pr['domains']} domains, theme '{pr['theme']}', imitates {', '.join(pr['brands']) or 'n/a'})", "scam graph " + a, f"link confidence mean {pr['link_confidence_mean']}")
                else: fd(f"Channel {v}", "Found" if inw else "Not found", "not an official channel" + ("; no scam-cluster link" if inw else "; not in graph"), "scam graph")
        for d in b["official_domains"]:
            if ("domain", d) in g.inv: a = g.assign.get(("domain", d)); fd("Official footprint " + d, "Found", "present in graph; " + ("linked to cluster " + str(a) if a else "no link to any scam cluster"), "scam graph")
        if not any_ch: fd("Contact channels in message", "Not checked", None, "-", "message contained no domain/UPI/phone/Telegram handle")
        fd("Domain age / WHOIS", "Not checked", None, "-", "no such source in this world"); fd("Customer complaints / reviews", "Not checked", None, "-", "no such source in this world")
        all_ch = doms + upis + phs + tgs
        if linked: sc(-45, "unofficial channel is inside a known scam cluster")
        elif any_ch:
            if all(v in off for v in all_ch): sc(20, "all channels in message are official")
        unofficial = [v for v in all_ch if v not in off]
        if unofficial and not linked: sc(-20, "message uses channels not on the business's official list (not in scam graph either)")
        if not linked and any_ch and not unofficial: sc(15, "all channels checked and none linked to a scam cluster")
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