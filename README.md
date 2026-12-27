# NetKit
DNS and network diagnostics. React frontend, FastAPI backend.

## Features
- DNS lookup for common and DNSSEC record types, bulk lookup (100 domains), CSV export
- Public or custom name servers, resolver comparison across 14 providers
- SSL certificate check, IPv4/IPv6 subnet details, DNSSEC authenticated-response check
- Email health (SPF, DMARC, DKIM, MX), delegation trace, authoritative vs public
- Dangling CNAME, blocklists, IP/ASN info, SMTP STARTTLS, HTTP headers, RDAP
- DoH comparison across Google, Cloudflare, Quad9, and OpenDNS
- Scheduled DNS, DNSSEC, SSL, and website uptime monitors with in-app change alerts
- In-memory scan history and shareable, read-only JSON reports
- Snapshot compare (stored in your browser), print to PDF
- Rate limit, optional API key, health check, Docker

## Run with Docker
    docker compose up -d --build
Open http://localhost:8000

## Develop (Python 3.10+, Node 18+)
    cd backend && pip install -r requirements.txt && uvicorn main:app --host 127.0.0.1 --port 8001
    cd frontend && npm install && npm run dev
Open http://localhost:5173

The development frontend proxies `/api` to `http://127.0.0.1:8001`.
Set `BACKEND_URL` to use another backend, for example:
`BACKEND_URL=http://127.0.0.1:9000 npm run dev`

## Deploy to Vercel with GitHub Actions
1. Create a Vercel project for this repository and connect it to your Vercel account.
2. Add these GitHub repository secrets under **Settings → Secrets and variables → Actions**:
   `VERCEL_TOKEN`, `VERCEL_ORG_ID`, and `VERCEL_PROJECT_ID`. Get the IDs from `.vercel/project.json` after running `vercel link` locally.
3. Push to `main` or manually run the **Deploy to Vercel** workflow. Vercel builds the frontend and FastAPI backend as services in one project.
4. Set any application environment variables (such as `API_KEY`) in the Vercel project settings.

Vercel runs the API as a serverless function. In-memory scan history, monitors, and alerts are temporary, and scheduled monitors are not reliable in serverless environments; use a persistent store and external scheduler for those features.

Scan history, monitors, and alerts are kept in backend memory and are cleared
when the backend restarts. Monitors run in the backend process, so use one
backend worker for scheduled checks and in-app alerts.
When `API_KEY` is configured, enter it from the UI's API key control; the key is
kept in the current browser tab session.
For local secrets, set values in the root `.env` file (see `.env.example`).
The backend loads it at startup; Docker Compose passes it to the container.
Keep `.env` private and do not commit it.

## Test
    cd backend && pip install pytest httpx && pytest

## Settings
| Variable | Default | Purpose |
|---|---|---|
| RATE_PER_MINUTE | 30 | Requests per client IP |
| API_KEY | unset | Requires the x-api-key header for API requests |
| FORWARDED_ALLOW_IPS | 127.0.0.1 | Proxy addresses trusted to report the client IP |
## API
- GET /api/domain-report?name=example.com&type=A&server=1.1.1.1
- POST /api/lookup `{"domains":["example.com"],"type":"MX","server":"8.8.8.8"}`
- GET /api/propagation?name=example.com&type=A
- GET /api/dnssec?name=example.com
- GET /api/ssl?host=example.com
- GET /api/subnet?cidr=10.0.0.0/24
- GET /api/tools/{tool}?target=example.com&extra=
- GET/POST /api/monitors and DELETE /api/monitors/{monitor_id}
- GET /api/history, /api/alerts, and /api/reports/{scan_id}
- Interactive docs: /docs

## Production checklist
1. Put Nginx or Caddy in front for HTTPS and forward to port 8000.
2. Set FORWARDED_ALLOW_IPS to the proxy's address as the container sees it (often the Docker gateway). Otherwise all visitors share one rate limit.
3. Run one process: rate limits and monitor scheduling are single-process. Use
   shared storage and a distributed scheduler before scaling out.
4. Pin dependency versions and commit package-lock.json.
5. Check blocklist providers' usage terms. Many hosts block outbound port 25.

## Not included yet
Email/Slack/webhook delivery, ICMP ping/traceroute, independently verified
DNSSEC chain validation, city-level or geographically distributed DoH probes,
port scanning beyond SMTP,
dedicated CDN detection, subnet splitting,
scan-history deletion, and HTML-formatted reports.

DNSSEC checks display the authenticated-data (AD) bit returned by Google Public
DNS over HTTPS; this is not independent DNSSEC chain validation. The domain
report's DoH comparison queries Google, Cloudflare, Quad9, and OpenDNS over
HTTPS from the backend host. It is not geographically distributed, and its
latencies reflect the backend's network path. Standard DNS lookup and
propagation checks continue to use DNS directly. Shareable reports expose their
scan result to anyone with the unguessable report URL.
