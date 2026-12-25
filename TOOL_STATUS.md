# Tool status

This worker keeps a 247-tool OSINT catalog and a much smaller live set.

| Bucket | Count | Meaning |
| --- | ---: | --- |
| Catalog total | 247 | Full accounting returned by `GET /capabilities` |
| Server-runnable | 215 | Can run on a server across Render Free + VPS compose profiles |
| Restricted | 32 | Need API keys, cookies/sessions, browser extensions, or a local GUI |
| Live on Render Free | 30 | Installed in the Render image and executed by `/api/enrich` |

`GET /health` `liveTools` and `GET /capabilities` `liveTools` are probed at runtime. A tool appears there only if its package or binary is present.

## Live on Render Free right now

These tools are installed in the root `Dockerfile` and invoked by the API.

| Tool | Identifier types | How it runs |
| --- | --- | --- |
| holehe | email | In-process modules, curated high-signal sites, 25s timeout |
| socialscan | email, username | In-process `execute_queries`, 25s timeout |
| gravatar | email | MD5 hash + public profile/avatar lookup |
| openpgp | email | `keys.openpgp.org` VKS lookup |
| github-email | email | Public GitHub user and commit search |
| dnspython | email, domain, IP, URL | MX/SPF/DMARC/TXT and A/AAAA/NS/CNAME/SOA/PTR |
| disposable-email | email | Bundled disposable-domain list |
| ignorant | phone | Amazon / Instagram / Snapchat presence |
| phonenumbers | phone | Carrier, geocoder, timezone, line type |
| nanpa | phone | Toll-free and VoIP NPA heuristics |
| phone-footprint | phone | Bing, DuckDuckGo Lite, Local Calling Guide, Wikipedia area-code lookup |
| maigret | username | In-process top 40 sites, `timeout=4`, `retries=0`, 25s timeout |
| github | username | Public GitHub user API |
| reddit | username | Public Reddit about.json |
| keybase | username | Public Keybase lookup API |
| hackernews | username | Public HN Firebase user API |
| gitlab | username | Public GitLab users API |
| pypi | username | Public PyPI user page |
| npm | username | Public npm profile page |
| medium | username | Public Medium `@user` page |
| mastodon | username | Public mastodon.social lookup |
| gravatar-username | username | Public Gravatar username JSON |
| rdap | domain, IP, URL | `rdap.org` |
| crtsh | domain, URL | Certificate Transparency subdomain names |
| http-inspect | domain, IP, URL | Status, redirects, title, security headers |
| tls-cert | domain, URL | Peer certificate, SAN, expiry |
| geoip | domain, IP, URL | `ip-api.com` plus RDAP |
| typosquat | domain, URL | Generated lookalikes + DNS resolution |
| exiftool | URL | Image metadata via `libimage-exiftool-perl` |
| crypto | crypto | BTC via Blockstream, ETH via public RPC |

If a live tool fails or exceeds 12 seconds, `toolRuns[].status` is `error` or `timeout`. Empty hit lists stay empty.

## Full VPS `docker-compose.yml`

The compose file is phased for a later VPS. It does not change the Render Free live set.

| Profile | Role |
| --- | --- |
| `core` | Same image as Render Free, 512 MB limit |
| `network` | Installs whois, dnsrecon, dnstwist, WhatWeb, wafw00f, traceroute, DNS utils |
| `social` | Installs Maigret, Instaloader, gallery-dl, yt-dlp |
| `docs-media` | Installs ExifTool, pdfinfo, oletools, binwalk, MediaInfo, ffprobe, OCR |
| `crypto-corp` | Same Python worker plus whois, intended for public chain/company lookups |

The catalog assigns the remaining server-runnable tools to those profiles (`network`, `social`, `docs-media`, `crypto-corp`). Those catalog entries are the VPS roadmap. They are **not** listed as live unless the current host actually has them installed and the API invokes them.

## Restricted 32

These stay out of the live worker because they need credentials, cookies, a browser extension, or a desktop GUI:

- API keys: Shodan, Censys, VirusTotal, Hunter.io, Have I Been Pwned, SecurityTrails, BinaryEdge, GreyNoise, Intelligence X, DeHashed, Pipl, FullContact, Clearbit, People Data Labs, BuiltWith, X/Twitter API, SpiderFoot HX
- Cookies / logged-in sessions: Facebook Graph, Instagram private session, LinkedIn session, GHunt, Toutatis
- Browser extensions: Hunchly, Wappalyzer extension
- Local GUI: Maltego, Creepy, FOCA, Lampyre, Google Earth Pro, Autopsy, CaseFile, Paliscope YOSE

## Honesty rules

1. `/health` and `/capabilities` never advertise a tool that is not installed.
2. `/api/enrich` never fabricates findings for a failed or timed-out tool.
3. Catalog entries that are not live on the current host are accounting only.
