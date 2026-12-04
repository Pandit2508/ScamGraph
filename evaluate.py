"""Scores engine output against the answer key. Only this file reads answer_key/."""
import json, os
from collections import Counter, defaultdict
ROOT = os.path.dirname(os.path.abspath(__file__))
def b3(gold, pred):
    gi, pi = defaultdict(set), defaultdict(set)
    for e, g in gold.items(): gi[g].add(e)
    for e, p in pred.items(): pi[p].add(e)
    P = sum(len(gi[gold[e]] & pi[pred[e]]) / len(pi[pred[e]]) for e in gold) / len(gold)
    R = sum(len(gi[gold[e]] & pi[pred[e]]) / len(gi[gold[e]]) for e in gold) / len(gold)
    return P, R, 2 * P * R / (P + R)
def score(clusters, kundli=None):
    key = json.load(open(f"{ROOT}/answer_key/answer_key.json")); gold = key["labels"]
    pred = {e: (clusters["assign"].get(e) or f"solo:{e}") for e in gold}
    P, R, F = b3(gold, pred)
    camps = {c: [e for e, g in gold.items() if g == c] for c in key["campaigns"]}
    per = {}
    for c, es in camps.items():
        top, n = Counter(pred[e] for e in es).most_common(1)[0]
        per[c] = dict(items=len(es), recovered_in_one_cluster=f"{n}/{len(es)}", cluster=top, purity=round(sum(1 for e, p in pred.items() if p == top and gold[e] == c) / sum(1 for p in pred.values() if p == top), 3))
    decoy = [e for e, g in gold.items() if g.startswith("decoy:") or g.startswith("benign:")]
    wrong = [e for e in decoy if not pred[e].startswith("solo:")]
    out = dict(indicators=len(gold), b3_precision=round(P, 3), b3_recall=round(R, 3), b3_f1=round(F, 3), per_campaign=per,
               decoys_total=len(decoy), decoys_wrongly_pulled_into_a_campaign=len(wrong), examples=wrong[:5])
    if kundli: out["kundli"] = {m: (k in kundli[m]) for m, k in key["kundli"].items()}
    return out
