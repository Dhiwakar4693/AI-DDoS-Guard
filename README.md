# AI-DDoS Guard — real visitor tracking

## Honest scope
This tracks page views from browsers that execute the JavaScript snippet. It records timestamp, page path, referrer, User-Agent and the source IP observed by the Flask server. It detects repeated requests per observed source and stores alerts in SQLite. It does not see requests where JS does not run, cannot guarantee visitor identity, and does not mitigate DDoS. Use CDN/WAF or hosting logs for complete request visibility. Public telemetry can be spoofed; treat it as indicative. CORS is not authentication.

Isolation Forest is initially untrained. Rule-based rate alerts work immediately. After at least 100 REAL observations, review the data and explicitly train the model on a representative legitimate baseline. Never train on a known attack period. Model training is in-memory and resets on app restart.

## Local setup
Python 3.10+. Create venv, activate it, then `pip install -r requirements.txt`. Copy `.env.example` to `.env`; set a long random ADMIN_TOKEN. Run `python app.py`, open http://127.0.0.1:5000.

## Deploy backend
Deploy to a Python host with HTTPS and persistent disk. Set ALLOWED_ORIGINS=https://dhiwakar4693.github.io, ADMIN_TOKEN to a long secret, DB_PATH to persistent storage. TRUST_PROXY=0 unless behind a proxy you control. Use one worker for this prototype because rate counters are in-memory. Production should replace counters with Redis/shared rate limiting.

## Deploy on Vercel
1. Push this repository to GitHub and import it in Vercel.
2. In Vercel Project Settings → Environment Variables, set `ADMIN_TOKEN` to a long random secret, `ALLOWED_ORIGINS=https://dhiwakar4693.github.io`, and `TRUST_PROXY=1`.
3. Deploy. Vercel serves the Flask app through `api/index.py` and `vercel.json`.

Vercel serverless storage is ephemeral. SQLite events, the Isolation Forest model, and per-IP counters in `/tmp` or memory may be lost or isolated between invocations and regions. This setup is suitable for a demo or a first deployment, but production needs a managed database (for example Postgres), shared Redis rate limiting, and durable model storage.

For a persistent Python deployment instead, set `DB_PATH` to writable persistent storage and keep a model file at `MODEL_PATH`.

## Add tracker to portfolio
Replace API in `static/tracker.js` with your deployed HTTPS endpoint. Copy it into your GitHub Pages repository at `assets/tracker.js`. Add before `</body>` in your portfolio HTML:
`<script src="/portfolio/assets/tracker.js" defer></script>`
Commit and push. Visit the portfolio, then open Flask admin URL and enter ADMIN_TOKEN.

## Test
`curl -X POST http://127.0.0.1:5000/api/track -H "Content-Type: application/json" -H "Origin: https://dhiwakar4693.github.io" -d '{"event_type":"page_view","path":"/portfolio/"}'`
Admin endpoints require `Authorization: Bearer YOUR_ADMIN_TOKEN`: GET `/api/admin/stats`, GET `/api/admin/events`, GET `/api/admin/model`, POST `/api/admin/train`.

## Privacy and security
Publish a privacy notice explaining collection of IP address, User-Agent, page path and referrer; set retention/deletion policy and secure the admin token. This prototype intentionally does not capture keystrokes, form contents, cookies or query strings. Do not expose the admin token in website JavaScript. Add backend abuse controls, persistent storage, authentication hardening and operational alerting before production.
