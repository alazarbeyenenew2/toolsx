# ToolsX

ToolsX is a modular web security testing toolkit (Go + React) focused first on
**scoped website spidering, endpoint discovery and classification**, with a
real-time dashboard and an endpoint explorer. It also includes an HTTP/HTTPS interception
proxy whose traffic feeds the same endpoint inventory. A static **APK
analyzer** reverse-engineers uploaded Android packages (manifest, components,
signing certificate, DEX package map, endpoints and secrets).

> **Authorized testing only.** Crawling stays inside explicitly configured
> scope, private/loopback/cloud-metadata destinations are blocked by default,
> and the spider never submits forms or sends state-changing methods.

See [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) for exactly
what is implemented, partial and planned.

## Quick start (Docker Compose)

```bash
cp .env.example .env
sed -i "s/^WSW_AUTH_TOKEN=.*/WSW_AUTH_TOKEN=$(openssl rand -hex 24)/" .env
docker compose up -d --build
```

Open <http://127.0.0.1:8090> and paste the `WSW_AUTH_TOKEN` value from `.env`.

**Lab / private targets** (e.g. `http://192.168.1.7/`): set
`WSW_SPIDER_ALLOW_PRIVATE_NETWORKS=true` in `.env` and restart. A scan whose
target is itself a private or loopback address then gets private scanning
enabled automatically; public targets still cannot reach private addresses.
Inside Docker, `127.0.0.1` is the container itself. To scan an app running
on your machine, use `http://host.docker.internal:<port>/`.

Both services bind to `127.0.0.1` only. PostgreSQL data lives in the
`pgdata` volume, so projects, scans and endpoints survive restarts.

## Local development

Requirements: Go 1.26+, Node 22+, Docker (for PostgreSQL), `sqlc` (only to
regenerate queries).

```bash
make db                                    # PostgreSQL on 127.0.0.1:5433
WSW_SPIDER_ALLOW_PRIVATE_NETWORKS=true make api   # API on 127.0.0.1:8090 (migrations run automatically)
make web                                   # UI on http://127.0.0.1:5173 (proxies /api + WebSocket)
make demo                                  # optional: local demo target on http://127.0.0.1:9900
```

To try the spider safely, create a project with scope `127.0.0.1:9900`,
then start a scan of `http://127.0.0.1:9900/` with
**Allow private / loopback targets** enabled. This needs the server-side
`WSW_SPIDER_ALLOW_PRIVATE_NETWORKS=true`.

`go run ./scripts/wstail -scan <id>` prints the live WebSocket event stream
(reads `WSW_AUTH_TOKEN` from the environment).

## Tests

```bash
make test-go            # Go unit tests with -race (no database needed)
make test-integration   # + PostgreSQL integration tests (creates wsw_test DB)
make test-web           # Vitest + Testing Library
make lint               # go vet, eslint, tsc
```

## Configuration

Environment variables (prefix `WSW_`, nested keys joined with `_`). An
optional YAML file can be passed with `-config`.

| Variable | Default | Description |
|---|---|---|
| `WSW_AUTH_TOKEN` | — (**required**, ≥16 chars) | Bearer token for every API call and the WebSocket |
| `WSW_SERVER_ADDR` | `127.0.0.1:8090` | API listen address |
| `WSW_SERVER_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | CORS / WebSocket origins (comma-separated) |
| `WSW_SERVER_STATIC_DIR` | empty | Serve the built frontend from this directory (set in Docker) |
| `WSW_DATABASE_URL` | `postgres://wsw:wsw@localhost:5433/wsw?sslmode=disable` | PostgreSQL DSN |
| `WSW_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `WSW_LOG_DEVELOPMENT` | `false` | Human-readable logs |
| `WSW_SPIDER_ALLOW_PRIVATE_NETWORKS` | `false` | Lets scans opt in to loopback/RFC1918 targets. Cloud metadata and link-local are always blocked |
| `WSW_SPIDER_REQUIRE_PROJECT_SCOPE` | `true` | If a project has scope entries, scan targets must be inside them |
| `WSW_SPIDER_MAX_CONCURRENT_SCANS` | `3` | Active scans per server |
| `WSW_PROXY_ADDR` | `127.0.0.1:8081` (`0.0.0.0:8081` in Docker, published on host loopback) | Interception proxy listener |
| `WSW_PROXY_PUBLIC_ADDR` | = `WSW_PROXY_ADDR` | Address shown to users for browser configuration |
| `WSW_PROXY_BODY_RETENTION` | `262144` | Max bytes of each request/response body kept in HTTP history |
| `WSW_PROXY_CA_DIR` | `data/ca` (`/app/data/ca` in Docker, `appdata` volume) | Proxy CA files: `ca.crt` (public) and `ca.key` (0600, never served) |
| `WSW_NETMAP_ALLOW_PRIVATE_NETWORKS` | `true` | Lets Network Map scans reach RFC1918/loopback addresses. Link-local and cloud metadata are always blocked |
| `WSW_NETMAP_MAX_CONCURRENT_SCANS` | `2` | Network Map scans running at once |

Compose-only: `POSTGRES_PASSWORD`, `POSTGRES_PORT` (5433), `WSW_PORT` (8090).

### Per-scan spider settings

Sent as JSON to `POST /api/v1/projects/:id/scans` (unknown fields are
rejected). Defaults come from `GET /api/v1/config/spider-defaults`.

`target_url`, `allowed_hosts` (`host`, `host:port`, `*.domain`), `max_depth`,
`max_urls`, `workers` (≤64), `requests_per_second` (0 = unlimited, ≤500),
`timeout_seconds`, `max_response_bytes`, `body_retention_bytes`, `headers`,
`cookies`, `user_agent`, `auth` (`none|basic|bearer|header`),
`follow_redirects`, `include` / `exclude` (regex), `respect_robots`,
`fetch_sitemap`, `verify_js_endpoints`, `allow_private_networks`,
`query_strategy` (`sort|preserve|ignore_values`), `drop_params`
(`utm_*` prefix syntax), `max_query_variants`, `wordlist_id`,
`wordlist_extensions` (e.g. `[".php", ".bak"]`).

### Multiple targets

The Spider form takes a list of target URLs (**Add target URL**, or paste
several lines into one field). Each target becomes its own scan with the
shared settings, its own statistics, history and pause/stop controls. API:
`POST /api/v1/projects/:id/scans/batch` with `{"targets": [...], "config":
{...}}` (max 50; all targets are validated before any scan is created).
Scans beyond `WSW_SPIDER_MAX_CONCURRENT_SCANS` wait with status `queued`
and start automatically, in order, when a slot frees. Stopping a queued
scan removes it from the queue.

The **Targets** panel on the Spider page (`GET /api/v1/projects/:id/targets`)
lists every scanned target with its latest status and endpoint count.
Clicking a target follows its latest scan in the statistics sidebar, and
**Endpoints** opens the Explorer filtered to that target (`?target=<url>`,
repeatable). The Spider form and the Explorer's filters, sort, page and
selection are kept while you move between pages. The form draft (without
credentials) also survives a reload.

### Content discovery (wordlists)

Import a wordlist on the Spider page, or call `POST /api/v1/wordlists`
(multipart `file` + `name`, or JSON `{name, content}`; max 10 MB / 200k
entries). Comments, blank lines, duplicates, absolute URLs and `../` entries
are dropped. When a scan selects a wordlist:

- each entry (plus each extension, for non-directory entries) is requested
  with **GET** relative to the target's directory;
- candidates go through the same scope, include/exclude, robots.txt,
  rate-limit and `max_urls` checks as crawled links;
- a random path is requested first to fingerprint the site's "not found"
  response. 404/410 responses and soft-404 pages are counted but not stored.
  Hits are stored with source `wordlist` and crawled further.

### Interception proxy

On the **Proxy** page, **Start proxy** listens on `127.0.0.1:8081` (Docker
publishes it on host loopback only) and records into the selected project.
Point a browser profile at it as an HTTP and HTTPS proxy.

- **HTTPS**: with a CA generated and *Inspect HTTPS* on, CONNECT tunnels are
  decrypted with per-host certificates signed by the CA (the browser must
  trust it). Otherwise HTTPS is tunnelled blindly and only the host is
  logged. Upstream certificates are not verified unless *Verify upstream
  TLS* is on (lab targets are often self-signed).
- **Endpoint Explorer integration**: every in-scope exchange is added to the
  inventory automatically (source `proxy`). A new URL creates an endpoint
  that appears live in the Explorer; a known URL gains an observation.
  "In scope" means the project's scope entries plus the hosts of every
  target scanned in the project. The *Add to Endpoint Explorer* setting
  can widen this to all traffic. Credentials are redacted in observations.
- **Interception**: hold requests and/or responses (optionally in-scope
  only, skipping static files), edit them as raw HTTP in the editor, then
  **Forward** or **Drop**. Turning interception off releases held messages.
  Binary messages can be forwarded or dropped but not edited.
- **HTTP History** (`/history`): every exchange with bounded bodies
  (`WSW_PROXY_BODY_RETENTION`, default 256 KB per body). Filter by URL,
  host, status, scope and flags. The detail view shows the raw request and
  response, and **Replay** re-sends a request, optionally edited.
- **Destination policy**: the same rules as the spider (cloud metadata and
  link-local always blocked; private networks only with
  `WSW_SPIDER_ALLOW_PRIVATE_NETWORKS=true`). The proxy never connects to
  the workbench's own API/proxy ports. Blocked requests get 403 and are
  logged.
- WebSocket upgrades are relayed; the handshake is recorded but frames
  are not inspected.

### Repeater

**Repeater** (`/repeater`) keeps editable request tabs per project:

- **Send to Repeater** from an HTTP History entry, an endpoint in the
  Endpoint Explorer (method, URL, last-seen headers without redacted
  credentials, form/body parameters pre-filled), or a held request in the
  intercept queue (the held request stays held). **+** opens a blank tab.
- Edit the raw request and **Send** (Ctrl/Cmd+Enter). Content-Length is
  recomputed. *Follow redirects* follows up to 10 hops, switches
  303 (and 301/302 for non-GET) to GET, and drops cookies/auth when the
  origin changes. Every hop obeys the destination policy.
- Responses show body (JSON pretty-print), headers and raw view. ◀ ▶ walk
  through the tab's last 50 runs.
- Edits are autosaved and kept across navigation and reloads. Tabs can be
  renamed (double-click) and closed.
- Repeater traffic is not written to HTTP History. In-scope URLs it sends
  are added to the Endpoint Explorer (source `repeater`), so a new path you
  try by hand becomes an endpoint.

### Comparer

**Comparer** (`/comparer`) diffs any two Repeater runs, from the same tab or
different tabs. In Repeater, **Compare** opens the selected run against the
previous one.

- Compare the full **Response**, only the **Body**, only the **Headers**,
  or the **Requests**.
- Monaco diff view, side by side or inline, with changed lines and words
  highlighted.
- Summary: status, size and timing per side, status change, size delta,
  and `+added / −removed` line counts (Myers diff; approximate above
  20k changed lines), or **identical**.
- *Ignore volatile headers* (on by default) drops `Date`, `Set-Cookie`,
  `ETag`, request/trace IDs and similar, so identical responses show as
  identical. *Pretty JSON* formats JSON bodies so changes are line-based.
- Selections persist while you move between pages.

### Report (findings notepad)

**Report** (`/report`) is a notepad for findings that turns into a client-ready report.

- **New finding**: pick a vulnerability type from the built-in catalog
  (26 types such as SQLi, XSS, IDOR, SSRF, CSRF, path traversal, …) to
  pre-fill CWE, OWASP Top 10 2021 category, a CVSS v3.1 vector, description,
  impact, remediation and references. Edit everything. **Template** later
  fills only empty fields.
- **Fields**: title, type, severity, status (open, confirmed, fixed, risk
  accepted, false positive), CVSS v3.1 vector (the server computes the
  score and suggests a severity), CWE, OWASP, affected URLs/assets,
  description, impact, steps to reproduce / PoC, evidence, remediation and
  references. Text supports a safe Markdown subset (**bold**, `code`,
  fenced code, lists, links). Everything autosaves.
- **Evidence**: attach a Repeater run or HTTP History exchange (request and
  response copied in, body up to 16 KB), or paste notes.
- **Add to report** in Repeater, HTTP History and the Endpoint Explorer
  creates a finding pre-filled with the affected URL and evidence.
- **Details**: report title, client, author, dates, version, classification,
  ID prefix (`ACME-001`), executive summary, scope notes and methodology (a
  default is provided). Option to include fixed findings.
- **Generate report**: downloads a self-contained HTML report (cover page,
  contents, executive summary with automatic risk overview, scope and
  methodology, risk rating, findings chart and table, detailed findings with
  evidence, appendix). **Preview** shows it in-app; **PDF** opens the print
  dialog (choose "Save as PDF"). **Export** produces Markdown or JSON.
  Findings are ordered by severity, then CVSS. False positives are always
  excluded.
- The report escapes all finding text and ships a strict
  Content-Security-Policy, so payloads in PoCs are shown, never executed.

### Proxy CA certificate

On the **Proxy** page, *Generate self-signed CA* creates an ECDSA P-256 CA
(2-year validity, `pathlen:0`, unique name per installation). It is only
created on explicit request (`POST /api/v1/proxy/ca {"confirm":true}`), and
replacing it requires `"regenerate": true`. Only the public certificate can
be downloaded (`GET /api/v1/proxy/ca/certificate?format=pem|der`). The page
shows SHA-256/SHA-1 fingerprints and install/remove steps for Firefox,
Chrome, Linux, macOS and Windows. Install it only in a dedicated testing
profile.

Secrets (`auth`, `cookies`, credential-like headers) are redacted before
the configuration is stored or returned, and request headers are stored
with credentials masked.

## Architecture

A modular monolith with ports-and-adapters boundaries:

```
cmd/api            HTTP server entry point (config, migrations, wiring, graceful shutdown)
internal/proxy     interception proxy (forwarding, CONNECT/MITM, interception queue,
                   replay, destination policy) and the local CA
internal/history   proxy HTTP history storage and queries
internal/repeater  Repeater tabs and runs
internal/report    findings, CVSS v3.1 calculator, vulnerability catalog, report generation
internal/wordlist  wordlist import/normalisation and storage
internal/spider    queue-based crawler: worker pool, scheduler (pause gate + rate limit),
                   scope + NetGuard (connect-time IP checks), dedup, stats
internal/extractor static extraction: HTML, forms, JavaScript (tokenizer), CSS,
                   headers, robots.txt, sitemaps, OpenAPI
internal/normalize URL canonicalisation (shared with the future proxy)
internal/classifier multi-signal endpoint classification with confidence
internal/endpoint  inventory queries: filters, sort, pagination, export, overrides
internal/scan      scan lifecycle orchestration, persistence, event routing
internal/project   projects and authorised scope
internal/event     event types + in-process pub/sub bus
internal/storage   PostgreSQL adapters; storage/db is generated by sqlc
internal/server    Gin REST + WebSocket handlers (no business logic)
internal/middleware auth, logging, CORS, security headers
migrations/        golang-migrate SQL (embedded into the binary)
queries/           sqlc query definitions
frontend/          React + TypeScript + Vite + Tailwind + shadcn-style UI
scripts/           demosite (local target), wstail (event stream CLI)
```

The spider depends only on the `Store`, `Publisher` and `Doer` interfaces,
so it is tested with `httptest` fixtures and an in-memory store.

**Endpoints vs. observations.** An endpoint is unique per
`(project, method, normalized URL)`. Every HTTP exchange is stored as a
separate `endpoint_observations` row and never overwritten. The endpoint
row only keeps a denormalised "latest observation" summary for fast
filtering.

## API overview

All routes are under `/api/v1` and need `Authorization: Bearer <token>`,
except `/health`. The WebSocket sends the token as the subprotocol
`bearer.<token>`.

```
GET    /health
GET    /config/spider-defaults
POST   /projects                 GET /projects     GET|DELETE /projects/:id
POST   /projects/:id/scans       GET /projects/:id/scans
POST   /projects/:id/scans/batch {"targets":[…],"config":{…}}   GET /projects/:id/targets
GET    /projects/:id/endpoints   (filters below)   GET /projects/:id/endpoints/export?format=csv|json
GET    /projects/:id/facets
GET    /scans/:id                POST /scans/:id/pause|resume|stop
GET    /scans/:id/statistics     GET /scans/:id/events?after=<id>
GET    /endpoints/:id            GET /endpoints/:id/observations   GET /endpoints/:id/sources
PATCH  /endpoints/:id/classification   {"classification": "api" | "" to clear}
GET    /ws?project_id=…|scan_id=…      (WebSocket)
GET    /wordlists                POST /wordlists   GET|DELETE /wordlists/:id
GET    /proxy/status             POST /proxy/start {project_id, …settings}   POST /proxy/stop
PUT    /proxy/settings           (alias POST /proxy/interception)
GET    /proxy/intercepts         POST /proxy/intercepts/:id {"action":"forward"|"drop","raw":"…"}
GET    /proxy/history?project_id=…&search=&host=&status=&in_scope=&flag=   DELETE /proxy/history?project_id=…
GET    /proxy/history/:id        POST /proxy/history/:id/replay {"raw":"…"}   GET /proxy/hosts?project_id=…
GET    /report/vuln-types        GET|POST /projects/:id/findings   GET|PATCH|DELETE /findings/:id
POST   /findings/:id/evidence    GET|PUT /projects/:id/report-settings
GET    /projects/:id/report?format=html|md|json[&download=1]
GET    /projects/:id/repeater    POST /projects/:id/repeater {name?, raw? | from_history | from_endpoint | from_intercept}
PATCH  /repeater/:id             DELETE /repeater/:id   POST /repeater/:id/send {raw?, follow_redirects?}
GET    /repeater/:id/runs        GET /repeater-runs/:id   GET /endpoints/:id/raw-request
GET    /proxy/ca                 POST /proxy/ca {"confirm":true[,"regenerate":true]}
GET    /proxy/ca/certificate?format=pem|der    (public certificate only)
```

Endpoint filters (combined with AND; comma-separated values are OR'd):
`status` (codes or `2xx`…`5xx`), `method`, `type`, `source` (prefix, e.g.
`javascript`), `host`, `auth_status`, `content_type`, `url_contains`,
`url_excludes`, `target` (scan target URL, repeatable), `min|max_response_size`, `min|max_request_size`,
`min|max_duration`, `has_query`, `has_body`, `observed`, `scan_id`,
`sort` (`url|method|type|status|content_type|request_size|response_size|duration|source|discovered|observed|host|confidence`),
`order`, `page`, `limit` (≤500).

WebSocket events: `scan.queued|started|progress|completed|failed|paused|resumed|stopped`,
`endpoint.discovered|updated`, `request.started|completed|failed`,
`crawler.queue.updated`, `crawler.worker.updated`,
`proxy.status`, `proxy.intercept.new|resolved`, `proxy.history.new`.
