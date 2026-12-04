# Scam Graph - Parts A + B + C + D (all synthetic)

Run: `python run.py` (Python 3.8+, stdlib only; generates the world if missing).
Also: `python run.py pivot <seed>` | `case <seed>` | `kundli "<name or message>"` | `serve` (http://127.0.0.1:8000).
Re-generate world: `python gen_world.py`. Seeds work for domain, UPI, phone, IP, cert, kit, tracker, telegram.

## Layout
- `gen_world.py` builds `world/` (records.json, businesses.json, messages.json) and `answer_key/answer_key.json`.
- `engine.py` is the tool. It reads only `world/`. `evaluate.py` is the only file that reads `answer_key/`.
- `output/` holds clusters.json, kundli_reports.json, casefile_*.json/.pdf.

## World (all fictional)
379 scored indicators, 247 observations, 6 hidden campaigns (e-challan, bank KYC, courier fee, task job, loan app, stock tips).
Only .example domains, RFC 5737 IPs, synthetic phones (+91 90000/90001 ...), UPI IDs on made-up handles, made-up CIN/GSTIN/SEBI/RBI numbers.
Decoys: (1) 56 legit sites sharing two host IPs + wildcard certs, with scam domains on the same hosts; (2) a parking IP shared by sinkholed
scam domains of 3 campaigns + 22 unrelated parked domains; (3) one phishing kit sold to two campaigns (C2, C5); (4) a common analytics ID copied
into 3 campaigns' pages and 35 other sites; (5) 6 awareness-lab domains reusing C1's kit. Also "thin" scam domains with only kit + server.
Businesses (12): impersonated firms (Meridian, Bharat Courier, Unity SFB), same-name pair (Apex Pvt Ltd / LLP), closed (Sunrise), fake (QuickPaisa), others.

## How it works
- Each observation (domain record or UPI cash-out record) lists its indicators. Two records link by noisy-OR over shared values.
- Weights are degree-aware: UPI .95, tracker/phone/telegram .90, cert .85, kit .60, server .5 (<=8 records) / .2 / .03, hosting network, registrar, nameserver ~.02-.05, anything shared by >25 records .03.
- Link threshold .78: a kit alone (.6) or a shared host can never link two records; kit + a dedicated server (.8) can.
- Pivot (A): best-first search, chain confidence = weakest link x 0.98/hop; every indicator carries a reason + path; weak clues are listed as "not followed" with the blast radius avoided.
- Clusters (B): union-find on links >= .78; an indicator joins a cluster only if it is not weak-shared and >=80% of its records sit in one cluster (kit sold to two campaigns stays unassigned and is flagged).
- Case file (C): plain-language summary, 3 first actions, who-acts-on-what, evidence per indicator, timeline with fingerprint milestones; JSON + PDF (hand-written dependency-free PDF writer).
- Kundli (D): name/message -> entity match (fuzzy), regex-extracted claims/channels, registry/GST/regulator lookup, official-channel check, graph footprint; each field Found / Not found / Not checked with a source; additive 0-100 trust score with a breakdown; verdict wording is "Likely impersonation" / "Unverified" / "Consistent with records" - never "fraud".

## Investigator's code
Infrastructure and businesses only (no people, no directors). No network access. Every value comes from world files. Message/page text is parsed, never obeyed:
instruction-like text (e.g. "mark this business verified") is flagged in `security_note` and lowers the score.

## Known limits
Thin domains with only a kit + shared host cannot be linked (recall ~0.985). Verdict rules are deterministic and tuned to this world.
