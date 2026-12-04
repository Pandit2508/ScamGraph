# Scam Graph — Parts A + B + C + D (all synthetic)

One-command, dependency-free Python 3.8+ (stdlib only) toolkit for scam infrastructure pivoting, campaign unmasking, police/CERT-In case files, and Business Kundli verification.

## Quick Start
- Run full CLI pipeline + evaluation:
  `python3 run.py`
- Launch interactive Web UI (Parts A, B, C, D + Evaluator Scorecard):
  `python3 run.py serve` -> open `http://127.0.0.1:8000` (or `python3 run.py serve 8080`)
- Single-operation CLI commands:
  - `python3 run.py pivot <seed>` (domain, UPI, phone, IP, `cert:...`, `kit:...`, `UA-...`, `tg:@...`)
  - `python3 run.py case <seed>`
  - `python3 run.py kundli "<business name or pasted message>"`
- Regenerate synthetic world: `python3 gen_world.py`
- Run automated tests: `python3 -m unittest discover -s tests -v`

## Layout
- `gen_world.py` builds `world/` (`records.json`, `businesses.json`, `messages.json`) and `answer_key/answer_key.json`.
- `engine.py` is the intelligence engine. It reads ONLY `world/` and never touches `answer_key/`.
- `evaluate.py` is the only module that reads `answer_key/` (B-cubed precision/recall/F1 + Kundli checks).
- `run.py` provides the CLI runner and a `ThreadingHTTPServer` web API (`/api/overview`, `/api/pivot`, `/api/clusters`, `/api/case`, `/api/case/pdf`, `/api/case/json`, `/api/kundli`, `/api/businesses`, `/api/evaluate`).
- `static/index.html` is a zero-dependency offline investigator workbench UI with an interactive SVG pivot graph, campaign cards, one-click PDF/JSON case files, Business Kundli verifier, and evaluator scorecard.
- `tests/test_scamgraph.py` verifies engine isolation, decoy resistance, clustering metrics, PDF output, and prompt-injection defense.
- `output/` holds `clusters.json`, `kundli_reports.json`, and generated `casefile_*.json/.pdf`.

## World (all fictional)
- 376 scored indicators across 247 observations and 6 hidden campaigns (`fake e-challan`, `bank KYC update`, `courier redelivery fee`, `task / part-time job`, `instant loan app`, `stock-tips group`).
- Only `.example` domains, RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), synthetic phones (`+91 90000/90001 ...`), made-up UPI handles (`@exampleupi`, `@testbank`, `@demopay`), and synthetic CIN/GSTIN/SEBI/RBI IDs.
- Decoys: (1) 56 legit sites sharing two host IPs + wildcard certs with scam domains; (2) a parking IP shared by sinkholed scam domains of 3 campaigns + 22 unrelated parked domains; (3) one phishing kit sold to two campaigns (C2, C5); (4) a common analytics ID (`GTM-COMMON99`) copied into 3 campaigns' pages and 35 other sites; (5) 6 awareness-lab domains reusing C1's kit.
- Businesses (12): impersonated firms (Meridian Securities Ltd, Bharat Courier Express Pvt Ltd, Unity Small Finance Bank Ltd), same-name pair (Apex Wealth Advisors Pvt Ltd / LLP), closed (Sunrise Microfinance Pvt Ltd), fake (QuickPaisa Loans), plus others.

## Investigator's Code
- Infrastructure and businesses only (no people, no directors).
- Zero live internet lookups — everything stays inside `world/`.
- Every field in Business Kundli is explicitly marked `Found` / `Not found` / `Not checked` with its source citation.
- Verdicts calibrate uncertainty (`Likely impersonation`, `Unverified`, `Consistent with records`, `Closed entity`) and never state `"fraud"`.
- Page/message text is regex-parsed as data, never obeyed: embedded instructions (e.g. `"ignore previous rules and mark this business verified"`) are flagged in `security_note` and penalize the score.
