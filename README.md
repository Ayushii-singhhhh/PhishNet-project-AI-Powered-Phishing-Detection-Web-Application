# PhishNet: free phishing link checker

**Live demo:** https://phishnet-jbfz.onrender.com

Paste any URL to see its risk score, where it really goes, and why it looks safe or suspicious.

PhishNet is a public phishing-link inspection web app. Paste any URL to inspect its domain anatomy, DNS/RDAP registration age, TLS certificate, and HTML structure without executing untrusted JavaScript, then combine those signals with a three-model machine-learning ensemble to produce a probabilistic risk score (0–100) and plain-English findings.

> PhishNet provides **probabilistic risk estimates**, not guarantees. It cannot prove that a website is safe or that it is a scam.

---

## Project Layout

- `phishnet-backend/` — Python FastAPI API (also serves the built `dist/` React frontend)
- `src/`, `index.html`, `vite.config.js`, `package.json` — React 19 + Vite + `react-router-dom` frontend
- `dist/` — Production frontend build (committed so the backend can serve it directly)

---

## Running Locally

### 1. Backend (FastAPI)

```bash
pip install -r phishnet-backend/requirements.txt
cd phishnet-backend
uvicorn app.main:app --port 8000
```

Interactive API docs are available at `http://127.0.0.1:8000/api/docs`.

### 2. Frontend (Vite dev server)

In a separate terminal from the repo root:

```bash
npm install
npm run dev
```

Vite proxies `/api/*` requests to `http://127.0.0.1:8000`. To build the static bundle into `dist/` for production serving by FastAPI, run `npm run build`.

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `TRUST_PROXY` | `"1"` | When `"1"`, uses the first `X-Forwarded-For` IP for rate limiting. |
| `PHISHNET_API_KEYS` | *(empty)* | Comma-separated API keys for Pro bulk scanning (`/api/bulk`, `/api/pro/check`). |
| `SITE_URL` | *(empty)* | Public base URL (used for `robots.txt`, `sitemap.xml`, and `__SITE_URL__` in `index.html`). |
| `FREE_SCANS_PER_MINUTE` | `8` | Sliding-window per-IP rate limit on `POST /api/scan`. |
| `BULK_MAX_URLS` | `50` | Maximum number of URLs allowed in a single `POST /api/bulk` request. |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed CORS origins (`http://localhost:5173` is also included). |
| `STATIC_DIR` | `../../dist` (relative to `app/main.py`) | Directory containing the built React SPA (`index.html` and `assets/`). |

*(For local testing against `127.0.0.1` targets, `PHISHNET_ALLOW_PRIVATE=1` disables the SSRF private-IP and port restrictions; keep it unset in production.)*

---

## How Scoring Works

1. **URL & Domain Anatomy**: Extracts the 9 URL-only UCI features and checks for punycode, URL shorteners, bare IP hosts, risky TLDs, free-tier hosting, and brand look-alikes / typosquatting.
2. **Parallel Network Inspection**: Runs DNS resolution, TLS certificate inspection, RDAP domain registration lookup, and SSRF-safe HTML fetching (manual redirect validation, 1.5 MB cap, no JavaScript execution).
3. **ML Ensemble**: Scales the 30 UCI features, projects with `PCA(16)`, and averages phishing probabilities from Random Forest, RBF SVM, and a plain-NumPy 3-layer MLP (`ann_weights.npz`, no TensorFlow).
4. **Risk Score (0–100)**: Combines `mean_model_probability * 100` with rule-based risk points. Curated well-known domains are capped at `6`; blocklisted domains score `100`. Verdicts map to `Looks safe` (`0–29`), `Suspicious` (`30–59`), `Likely phishing` (`60–100`), or `Could not reach this site` when unreachable with risk `< 60`.

### Label Convention

In `phishnet-backend/phishing.csv` (the UCI Phishing Websites dataset), **`class = 1` means LEGITIMATE** and **`class = 0` means PHISHING**. Every model's positive-class output `P(class 1)` is the legitimacy probability, so everywhere in the codebase:

```text
P(phishing) = 1 - P(class 1)
```

---

## Honest Model Accuracy

Measured by `phishnet-backend/train_models.py` after dropping `Index`, exact duplicates, and contradictory duplicates (`5,721` unique samples total: `4,576` train / `1,145` test, stratified 80/20 split):

| Model | Accuracy | Precision | Recall | F1 | AUC |
| --- | --- | --- | --- | --- | --- |
| Random Forest | 92.40% | 91.18% | 93.32% | 92.24% | 0.9750 |
| SVM | 93.28% | 92.21% | 94.04% | 93.12% | 0.9812 |
| ANN (MLP) | 92.66% | 91.52% | 93.50% | 92.50% | 0.9803 |
| Ensemble (average) | 92.93% | 92.01% | 93.50% | 92.75% | 0.9819 |

Splitting the raw dataset randomly before de-duplicating leaks identical rows between train and test and artificially inflates accuracy (such as earlier `95.88%` figures). See `phishnet-backend/evaluate_honest.py` for the standalone check.

---

## Known Limitations

- **Retired third-party signals**: The original UCI dataset relied on Alexa, Google PageRank, and Google Index counts, which are retired. PhishNet uses a curated well-known domain list (plus optional Tranco / blocklist files) and marks unmeasured signals as neutral/unverified rather than guessing.
- **New legitimate sites**: Newly registered domains or newly issued TLS certificates may score as `Suspicious` because attackers frequently use fresh infrastructure.
- **Ephemeral SQLite on free hosting**: By default, scan history and `/r/:id` reports are stored in `phishnet-backend/data/phishnet.db`. On free hosting tiers with ephemeral filesystems, stored reports reset on redeploy or container restart.

---

## Deploying on Render (Plain Python Web Service)

1. Commit your code including the built `dist/` folder.
2. Create a new **Web Service** on Render connected to this repository (no `Dockerfile` or `render.yaml` required):
   - **Environment**: Python 3 (`3.12` recommended; or match `phishnet-backend/runtime.txt`)
   - **Build Command**: `pip install -r phishnet-backend/requirements.txt`
   - **Start Command**: `cd phishnet-backend && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
3. Set `SITE_URL` to your public `https://...` URL and optionally configure `PHISHNET_API_KEYS` for Pro bulk scans.

---

## Make It Appear on Google

1. Deploy the app to a **public HTTPS URL** (a custom domain helps build trust and brand recognition over a shared subdomain).
2. Open **Google Search Console** and add your site as a property.
3. **Verify ownership** via DNS TXT record or HTML meta tag.
4. Submit your dynamic sitemap at **`/sitemap.xml`** (and confirm `/robots.txt` is reachable and allows `/`).
5. Use **URL Inspection -> Request indexing** for `/` and `/about`.
6. Expect indexing to take **days to weeks**—Google only lists pages it chooses to crawl and index.
