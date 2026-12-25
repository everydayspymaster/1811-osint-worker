# 1811-osint-worker

Standalone FastAPI OSINT enrichment worker for Render Free (`$0/mo`, 512 MB RAM) with a phased `docker-compose.yml` for a later VPS.

The service accepts an email, phone, username, domain, IP, URL, or crypto address and runs only tools that are actually installed in the image. Each tool reports `ok`, `timeout`, `error`, or `skipped`. Failed lookups never invent hits.

## Render Free

- Runtime: Docker, `python:3.11-slim`
- Port: `$PORT` (default `8080`)
- Health check: `GET /health`
- Auth: `Authorization: Bearer $OSINT_WORKER_TOKEN` on `POST /api/enrich` and `POST /enrich` when the env var is set
- Public: `GET /health`, `GET /capabilities`
- Per-tool timeout: 12 seconds, with 25 seconds for in-process `holehe`, `socialscan`, and `maigret`
- Concurrency: `asyncio.Semaphore(3)`, one heavy scanner at a time
- Process target: peak RSS under 380 MB on Render Free

Deploy from this repo with the included `render.yaml` Blueprint. Set `OSINT_WORKER_TOKEN` in the Render dashboard.

```bash
curl -sS "$WORKER_URL/health"
curl -sS -X POST "$WORKER_URL/api/enrich" \
  -H "Authorization: Bearer $OSINT_WORKER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"deconflict.com","type":"domain"}'
```

## API

`POST /api/enrich` and `POST /enrich`:

```json
{ "query": "contact@deconflict.com", "type": "email" }
```

`type` is optional. The worker auto-detects email, phone, username, domain, IP, URL, or crypto.

Response fields: `query`, `type`, `executedAt`, `entities`, `edges`, `findings`, `toolRuns`.

## Live tools on Render Free

Email: in-process `holehe` (curated high-signal modules) and `socialscan`, Gravatar, OpenPGP (`keys.openpgp.org`), GitHub email search, `dnspython` MX/SPF/DMARC/TXT, disposable-domain detection.

Phone: `ignorant`, `phonenumbers`, NANPA/toll-free/VoIP heuristics, public footprint via Bing, DuckDuckGo Lite, Local Calling Guide, and Wikipedia area-code pages.

Username: `maigret` in-process against the top 40 sites (`timeout=4`, `retries=0`) plus GitHub, Reddit, Keybase, Hacker News, GitLab, PyPI, npm, Medium, Mastodon, Gravatar.

Domain / IP / URL: `dnspython`, RDAP, `crt.sh`, HTTP/TLS inspection via `httpx`, ASN/GeoIP, lookalike heuristics.

Imagery: `exiftool` for image URLs.

See `TOOL_STATUS.md` for the 247-tool catalog split: 215 server-runnable tools across Render Free and VPS profiles, plus 32 tools that need API keys, cookies, browser extensions, or a local GUI.

## Local run

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sudo apt-get install -y libimage-exiftool-perl
export OSINT_WORKER_TOKEN=dev-token
uvicorn app.main:app --host 0.0.0.0 --port 8080 --workers 1
```

## VPS compose

```bash
docker compose --profile core up --build
docker compose --profile core --profile network --profile social --profile docs-media --profile crypto-corp up --build
```

`core` is the Render Free image. The other profiles install extra CLI packages for later VPS capacity. `/health` and `/capabilities` still list only tools that are installed and wired on that host.
