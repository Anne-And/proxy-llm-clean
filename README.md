# Proxy LLM Security Middleware — Your Module
**FastAPI Proxy + PII Vault (Masking & Unmasking)**

---

## What you own

| File | Responsibility |
|---|---|
| `main.py` | FastAPI proxy — receives prompts, runs the logic gate, calls LLM, returns unmasked response |
| `vault.py` | PII Vault — Presidio detection, masking, Redis storage, unmasking |
| `recognisers.py` | Custom Presidio recognisers for Aadhaar, PAN, Passport, Voter ID |
| `classifier.py` | Interface to Person 1's DistilBERT model (stub included for dev) |
| `audit.py` | SQLite audit log + REST endpoints |
| `config.py` | All settings from `.env` |

---

## Quick start

```bash
# 1. Clone / enter the project directory
cd proxy_llm

# 2. Create virtual environment
python -m venv .venv && source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
python -m spacy download en_core_web_lg

# 4. Configure
cp .env.example .env
# Edit .env — set UPSTREAM_URL and your API key

# 5a. Run locally (needs Redis running separately)
uvicorn main:app --reload --port 8000

# 5b. OR run the full stack with Docker Compose
docker compose up --build
```

## Point any app at the proxy

Change the base URL in your client from:
```
https://api.openai.com
```
to:
```
http://localhost:8000
```
No other code changes needed. The API is a drop-in replacement.

---

## Logic gate (thresholds)

| Injection score | Action |
|---|---|
| `< 0.50` | **Pass** — masked string sent to LLM |
| `0.50 – 0.84` | **Aggressive mask** — force-apply vault output |
| `≥ 0.85` | **Hard block** — 403 returned, LLM never called |

Tune via `.env`:
```
BLOCK_THRESHOLD=0.85
MASK_THRESHOLD=0.50
```

---

## Integrating Person 1's classifier

1. Open `classifier.py`
2. Set `USE_REAL_MODEL = True`
3. Uncomment the import and update the load path:
   ```python
   from guardian.classifier import DistilBERTClassifier
   _clf = DistilBERTClassifier.load("path/to/checkpoint")
   ```
4. The `score_injection(text)` signature must stay the same —
   it must return a `float` in `[0.0, 1.0]`.

---

## API endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/v1/chat/completions` | Main proxy endpoint |
| `GET`  | `/health` | Health check |
| `GET`  | `/audit/recent?limit=100` | Last N audit records |
| `GET`  | `/audit/stats` | Aggregate stats for dashboard |
| `GET`  | `/audit/export` | Full JSON export |

Response headers on every proxied request:
```
X-Injection-Score:  0.1200
X-Response-Score:   0.0500
X-PII-Count:        2
X-Latency-MS:       34.7
```

---

## Running tests

```bash
pytest tests.py -v
```

Tests use an in-memory Redis fake — no real Redis needed.
The upstream LLM and classifier are mocked.

---

## PII entity types detected

| Entity | Example |
|---|---|
| `PERSON` / `NAME` | Rahul, Priya |
| `EMAIL_ADDRESS` | rahul@bits.com |
| `PHONE_NUMBER` | +91-9876543210 |
| `CREDIT_CARD` | 4111 1111 1111 1111 |
| `US_SSN` | 123-45-6789 |
| `IN_AADHAAR` | 2345-6789-0123 |
| `IN_PAN` | ABCDE1234F |
| `IN_PASSPORT` | A1234567 |
| `IN_VOTER_ID` | ABC1234567 |
| `IP_ADDRESS` | 192.168.1.1 |
| `URL` | https://internal.corp/secret |

---

## Interface contract with teammates

**To Person 1 (Guardian / classifier):**
- You call `score_injection(text: str) -> float`
- Person 1 must implement a function with this exact signature in their module

**To Person 3 (Privacy Architect):**
- This IS Person 3's module. All vault logic is in `vault.py`.

**To Person 2 (Safety Officer — outbound classifier):**
- Outbound check re-uses `score_injection` on the LLM response text
- If Person 2 has a separate outbound model, swap the call in `main.py` line ~65

**To Person 4 (Dashboard):**
- Audit data available at `GET /audit/recent` and `GET /audit/export`
- Stats at `GET /audit/stats`
- SQLite file at `./audit.db`
