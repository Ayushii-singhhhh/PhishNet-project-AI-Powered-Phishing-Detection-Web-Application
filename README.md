# PhishNet: free phishing link checker

**Live demo:** https://phishnet-jbfz.onrender.com

Paste a link, or the whole message it came in, to see its risk score, where it really goes, and which warning signs it has.

PhishNet is a public phishing-link inspection web app. Paste any URL to inspect its domain anatomy, DNS/RDAP registration age, TLS certificate, and HTML structure without executing untrusted JavaScript, then combine those signals with public scam lists and a machine-learning model to produce a probabilistic risk score (0–100) and findings in plain words. The website is in English and Hindi.

> PhishNet provides **probabilistic risk estimates**, not guarantees. It cannot prove that a website is safe or that it is a scam.

---

## Project Layout

- `phishnet-backend/` — Python FastAPI API (also serves the built `dist/` React frontend)
- `src/`, `index.html`, `vite.config.js`, `package.json` — React 19 + Vite + `react-router-dom` frontend
- `src/text/` — every text of the website, one file per language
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

### 3. Tests

```bash
npm test          # finding links in messages, and the same texts in both languages

cd phishnet-backend
pip install -r requirements-dev.txt
pytest            # fast tests, no internet needed
pytest -m live    # scans about 40 real sites; all must score under 30
```

Set `PHISHNET_TEST_DATABASE_URL` to a throwaway Postgres on your own machine to run the storage tests against it too. They empty the `scans` table.

### 4. Saving scans in Postgres (optional)

Without this, scans are saved in a local SQLite file. To use Postgres, put `DATABASE_URL=...` in `phishnet-backend/.env` (ignored by git), then:

```bash
pip install -r requirements-dev.txt
uvicorn app.main:app --port 8000 --env-file .env
```

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `CLIENT_IP_HEADER` | `true-client-ip` on Render, otherwise empty | Header the host sets to the visitor's real IP, used for rate limiting. Never use `X-Forwarded-For`: callers can fake it. |
| `PHISHNET_API_KEYS` | *(empty)* | Comma-separated API keys for Pro bulk scanning (`/api/bulk`, `/api/pro/check`, and the `/bulk` page, which is not in the menu because it needs a key). |
| `SITE_URL` | *(empty)* | Public base URL (used for `robots.txt`, `sitemap.xml`, and `__SITE_URL__` in `index.html`). |
| `FREE_SCANS_PER_MINUTE` | `8` | Sliding-window per-IP rate limit on `POST /api/scan`. |
| `BULK_MAX_URLS` | `50` | Maximum number of URLs allowed in a single `POST /api/bulk` request. |
| `CONTACT_EMAIL` | *(empty)* | Public email address shown on `/contact`. The privacy policy sends people there, so set it before launch. |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed CORS origins (`http://localhost:5173` is also included). |
| `PHISHNET_FEEDS` | `"1"` | Set to `"0"` to turn off the scam-list downloads. |
| `DATABASE_URL` | *(empty)* | Postgres address for saved scans, for example from [Neon](https://neon.com). Contains a password: never commit it. |
| `PHISHNET_DB` | `phishnet-backend/data/phishnet.db` | SQLite file used when `DATABASE_URL` is empty. |
| `KEEP_SCANS_DAYS` | `90` | Saved scans are deleted after this many days. The website text says 90. |
| `MAX_SAVED_SCANS` | `100000` | Above this, the oldest scans are deleted first, to stay within free storage. |
| `STATIC_DIR` | `../../dist` (relative to `app/main.py`) | Directory containing the built React SPA (`index.html` and `assets/`). |

*(For local testing against `127.0.0.1` targets, `PHISHNET_ALLOW_PRIVATE=1` disables the SSRF private-IP and port restrictions; keep it unset in production.)*

---

## Live Progress

`POST /api/scan` returns the finished report. With `Accept: text/event-stream` it sends `data:` lines while it works: `{"step": "age", "status": "warn", "days": 6}` for each check (`address`, `lists`, `age`, `certificate`, `page`; status `done`, `warn`, `bad` or `unknown`), then `{"report": {...}}`. If the link leads to another site, its checks are sent again for that site. A cancelled scan is not saved.

---

## Languages

All texts are in `src/text/en.js` and `src/text/hi.js`. Change both together: `npm test`, which also runs on GitHub, fails when one of them misses an entry.

The website opens in the language the visitor chose before, or else the one in a shared link (`?lang=hi`), or else the browser's. If the API refuses a link, its answer has a `code`, and the website shows its own text for it.

---

## Which Website Is Checked

- **Links in messages**: `src/lib/links.js` finds them in the visitor's browser, so only the link reaches the server, never the message. If there are several, or only a name that the message may just mention, the visitor chooses. `src/lib/tlds.js` is the official list of website endings.
- **Tricky links**: Links are read the way browsers read them. `https://evil.top\@google.com` opens `evil.top`, so that is the site that gets checked. `as_browsers_read` in `phishnet-backend/app/netsafe.py` does this for typed links, redirects and links inside pages.
- **Forwarding pages**: Google, YouTube, Facebook and others have pages that send visitors on to any address. Such a link is judged by where it leads. The list is `REDIRECTORS` in `phishnet-backend/app/knowledge.py`.

The API refuses requests larger than 1 MB with status `413`.

---

## How Scoring Works

1. **Scam lists**: Links reported to [OpenPhish](https://openphish.com/) or [phishunt](https://phishunt.io/) score `100`. The lists refresh hourly in memory.
2. **URL & brand checks**: Look-alike and misspelled brand names, brand names joined to words such as `kyc`, look-alike letters from other alphabets, raw IP addresses, shorteners, risky endings and free hosting. Brands and the domains they own are in `phishnet-backend/data/brands.toml`, their other real websites in `brand_country_sites.txt`, look-alike letters in `lookalike_letters.txt` and other popular websites in `popular_sites.txt` next to it. Endings that only verified owners can get (`.gov.in`, `.bank.in`) are never treated as copies.
3. **Network checks**: DNS, TLS certificate, domain age (RDAP) and an SSRF-safe page fetch run in parallel within about 10 seconds. JavaScript is never run. Pages are checked for a brand's name on someone else's site, password, OTP or card fields, and Android app downloads. Redirects written into the page are followed; a page that sends the check away to a search engine is hiding something. A certificate that browsers would warn about is a warning sign, but the page is still read.
4. **Model**: One gradient-boosting model estimates the phishing probability from 15 features. Anything not measured is passed as missing, never guessed.
5. **Risk score (0-100)**: `100 x probability + rule points` (rules add at most 60). Without at least one real warning sign the model counts for at most 25. Official brand sites are capped at 6, except pages where anyone can publish (such as `sites.google.com`). If a link leads to a different site, the destination is scored too and the higher risk wins; a shortened link takes the score of where it leads. Verdicts: `No strong warning signs` (0-29), `Suspicious` (30-59), `Likely phishing` (60-100). Below 30, the verdict is `Could not check this site` if nobody saw the page: it did not open, showed an error, was empty without JavaScript, was shut down, or a shortened link did not show where it leads. The website says "Looks safe" only for sites on PhishNet's own list.

### Label Convention

In `phishnet-backend/phishing.csv` (the UCI Phishing Websites dataset), **`class = 1` means LEGITIMATE** and **`class = 0` means PHISHING**. `train_models.py` flips this once, on loading, so everywhere else `1` means phishing.

---

## Honest Model Accuracy

One gradient-boosting model, measured by `phishnet-backend/train_models.py` on held-out rows (5,721 unique samples: 4,576 train / 1,145 test). Precision and recall are for **phishing**: recall is the share of phishing sites caught.

| Test | Accuracy | Precision | Recall | F1 | AUC |
| --- | --- | --- | --- | --- | --- |
| All features measured | 94.67% | 96.17% | 93.40% | 94.76% | 0.9902 |
| Page does not load | 90.92% | 93.87% | 88.16% | 90.92% | 0.9591 |

Visitors can say whether a result was right. Their answers are in the `feedback` table and are deleted together with the scan. To review them:

```sql
SELECT s.url, s.risk, s.verdict, f.label, f.comment
FROM feedback f JOIN scans s ON s.id = f.scan_id ORDER BY f.created_at DESC;
```

**These figures flatter every model trained on this dataset.** It dates from 2015 and phishing has changed: on live links the model alone catches far fewer. That is why scam lists and brand rules do much of the work, and why the model cannot raise the alarm without another warning sign.

The model file is stored with `skops` instead of pickle, and the app refuses to start if its SHA-256 does not match `models/model_card.json`.

---

## Known Limitations

- **New scams**: A scam that is not on a list yet, copies a brand PhishNet does not know and sits on an older domain can still get `No strong warning signs`. So can a real website that was hacked.
- **Websites that need JavaScript or block robots**: PhishNet cannot see them, so it says it could not check them, unless the address itself is a warning sign, or the site is on its own list or has a verified ending.
- **New legitimate sites**: Newly registered domains or newly issued TLS certificates may score as `Suspicious` because attackers frequently use fresh infrastructure.
- **Saved scans on free hosting**: Without `DATABASE_URL`, history and `/r/:id` reports are lost whenever a free host restarts. If the database is unreachable or its free monthly hours run out, scanning still works but new results are not saved; `/api/health` then shows `"saving": "failing"`.

---

## Deploying on Render (Plain Python Web Service)

1. Commit your code including the built `dist/` folder.
2. Create a new **Web Service** on Render connected to this repository (no `Dockerfile` or `render.yaml` required):
   - **Environment**: Python 3 (`3.12` recommended; or match `phishnet-backend/runtime.txt`)
   - **Build Command**: `pip install -r phishnet-backend/requirements.txt`
   - **Start Command**: `cd phishnet-backend && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
3. To keep history and report links through restarts, create a free Postgres project on [Neon](https://neon.com) in the region closest to your Render service, and add its **pooled** connection string as the `DATABASE_URL` environment variable. The table is created on first start.
4. Set `SITE_URL` to your public `https://...` URL, `CONTACT_EMAIL` to an address you read, and optionally `PHISHNET_API_KEYS` for Pro bulk scans.

### Alert when the site is down

`.github/workflows/uptime.yml` checks the live site about every 30 minutes. If it does not answer, or cannot save results, the check opens a GitHub issue and closes it when the site is well again. To get an email, open the repository on GitHub and choose **Watch → All Activity**.

- It runs only from the `main` branch. Change `SITE_URL` in the file if the address changes.
- GitHub turns it off after 60 days without activity in the repository. Turn it on again under **Actions → uptime**.
- Each check wakes the free Render server for about 15 minutes. One service stays within the 750 free hours a month even if it never sleeps.

---

## Make It Appear on Google

1. Deploy the app to a **public HTTPS URL** (a custom domain helps build trust and brand recognition over a shared subdomain).
2. Open **Google Search Console** and add your site as a property.
3. **Verify ownership** via DNS TXT record or HTML meta tag.
4. Submit your dynamic sitemap at **`/sitemap.xml`** (and confirm `/robots.txt` is reachable and allows `/`).
5. Use **URL Inspection -> Request indexing** for `/` and `/about`.
6. Expect indexing to take **days to weeks**—Google only lists pages it chooses to crawl and index.
