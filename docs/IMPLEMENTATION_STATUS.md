# Implementation Status

_Last updated: 2026-12-06_

Legend: ✅ implemented and tested · 🟡 partial · ⬜ planned / not started

## Milestones

| Milestone | Status | Notes |
|---|---|---|
| 1. Project foundation | ✅ | Go module, Gin API, PostgreSQL + embedded golang-migrate migrations, sqlc, Viper, Zap, Docker Compose, React/Vite app shell, project management |
| 2. Spidering MVP | ✅ | Queue + worker pool, HTTP fetch, HTML extraction, normalization, dedup, scope + network guard, persistence |
| 3. Endpoint intelligence | ✅ | JS/form/CSS/sitemap/robots/OpenAPI extraction, multi-signal classification with confidence, status/size/time collection, Endpoint Explorer with filters, sorting, pagination, CSV/JSON export |
| 4. Live dashboard | ✅ | WebSocket events, live stats sidebar, queue chart, activity feed, pause/resume/stop |
| 5. Proxy | ✅ | HTTP proxy, HTTPS CONNECT with explicit-trust MITM (or blind tunnel), CA management, request/response interception with raw editor, HTTP history, replay, destination policy. Runs inside the API process (`cmd/proxy` remains a stub) |
| 6. Integration & hardening | ✅ | Unified inventory: spider and proxy feed the same endpoints (source `proxy`, observations per exchange). Persistent history, restart recovery, Docker |

## Acceptance criteria (spec §17)

| # | Criterion | Status |
|---|---|---|
| 1 | Create a project | ✅ |
| 2 | Configure an authorized target | ✅ project scope + per-scan allowed hosts, enforced server-side |
| 3 | Concurrent crawl | ✅ configurable workers, tested |
| 4 | Links from HTML | ✅ |
| 5 | Static JS endpoints | ✅ tokenizer-based, no execution |
| 6 | Forms and parameters | ✅ recorded, never submitted |
| 7 | Relative and absolute URLs | ✅ including `<base href>` |
| 8 | No duplicate processing | ✅ |
| 9 | Scope enforced for requests and redirects | ✅ host:port scope, connect-time IP validation |
| 10 | Every eligible endpoint observed | ✅ GET-eligible endpoints; inferred non-GET methods are recorded but not sent (by design) |
| 11 | API vs. webpage classification | ✅ with confidence + manual override |
| 12 | Status, sizes, timing recorded | ✅ |
| 13 | Filter by status/type/method/size | ✅ plus all other spec filters |
| 14 | Real-time statistics | ✅ |
| 15 | Pause/resume/stop | ✅ |
| 16 | Results survive restarts | ✅ scans active during a restart are marked `interrupted` |
| 17 | Proxy capture | ✅ HTTP + inspected HTTPS, interception, history |
| 18 | Proxy → inventory | ✅ in-scope exchanges create/observe endpoints automatically |
| 19 | Automated tests | ✅ see below |
| 20 | Runs via Docker Compose | ✅ |

## Additional features

- ✅ **Wordlist content discovery**: import (file/paste) with normalisation and limits. GET-only probes relative to the target directory, using the same scope/robots/rate/`max_urls` rules. Soft-404 calibration, misses not stored, hits crawled further, wordlist stats in the live panel.
- ✅ **Lab targets**: when the server allows private networks, a scan whose target is a private address enables private scanning automatically.

- ✅ **Multiple targets**: batch scan creation, FIFO queue beyond the concurrency limit (`queued` status, removable), Targets panel, per-target Explorer filter. Spider form and Explorer state persist across navigation.

- ✅ **Repeater**: tabs per project (autosaved), Send to Repeater from HTTP History, the Endpoint Explorer and the intercept queue, redirect following with origin-aware credential stripping, run history (last 50), inventory integration (source `repeater`), no HTTP-history noise.

- ✅ **Comparer**: diff two Repeater runs (response/body/headers/request), volatile-header filtering, JSON pretty-printing, line statistics, side-by-side/inline Monaco diff.

- ✅ **Report notepad**: findings with catalog templates, CVSS v3.1 scoring, evidence from Repeater/History, Add-to-report from Repeater/History/Explorer, report details, HTML (print to PDF), Markdown and JSON reports.

## Verification performed

- `go test -race ./...`: normalize, classifier, extractor, and spider (httptest fixture sites covering crawl, dedup, relative URLs, forms not submitted, inferred methods not sent, redirects in/out of scope, allowed hosts, depth/URL/query-variant limits, response size limits, robots.txt, sitemap index, concurrency bounds, cancellation, pause/resume, NetGuard, connect-time private IP blocking, scope rules, queue draining, config validation/redaction).
- PostgreSQL integration (`make test-integration`): endpoint dedup, observation history (append-only), all filter types, LIKE escaping, sorting, pagination, overrides, CSV export.
- Frontend (`npm test`): scan config validation, filter serialization, debounced filter bar, real-time store reducers, stats panel, scan controls calling pause/stop.
- CA (`internal/proxy`): explicit creation, 0600/0700 permissions, refusal to overwrite, regeneration, reload, mismatched key rejection, permission tightening, leaf certificates verify for DNS and IP hosts. In Docker: the key is 0600 in the app volume, downloads contain no key material, and no route serves the key.
- Wordlists: parser rules and limits. Crawler hits, misses, extensions, robots.txt, `max_urls`, soft-404. End-to-end upload and scan against the demo site from the container.
- Scan manager (PostgreSQL integration): atomic batch validation, queueing with one slot, pause refused while queued, stopping a queued scan, all queued scans completing, targets summary, endpoint filter by target.
- Proxy (`internal/proxy`): HTTP forwarding with hop-by-hop stripping, HTTPS MITM verified by a client trusting only the WSW CA, blind tunnel when inspection is off, request interception (edit, drop, release on disable), response interception (status/header/body edits), scope and static-file filters, destination policy (private, metadata, self-loop), raw HTTP parser, scope matcher, replay. PostgreSQL integration: proxied URLs become endpoints (new endpoint once, then extra observations), source recorded once with Referer, cookies redacted in observations but kept in history, history filters, replay entries.
- Manual (Docker + UI): started the proxy from the UI. HTTP and HTTPS traffic via curl landed in history and the Endpoint Explorer, including a URL only the proxy saw. Metadata and API-port requests got 403. A POST was held, edited in the browser editor and forwarded (upstream received the edit), and replayed from the History page.
- Repeater: `Send` redirect semantics (303/302 to GET, cross-origin cookie stripping, 10-hop limit), history skipping vs. replay. PostgreSQL integration: tab from an endpoint with pre-filled form body, sending and editing, tab autosave, new URL added to the inventory as `repeater`, nothing in HTTP history, run list/detail, tab from history, tunnelled entries rejected, rename/delete. Manual UI: History → Repeater → edit → Ctrl+Enter (immediate send carries the edit), Explorer → Repeater opens the new tab, intercept → Repeater keeps the original held.
- Comparer: unit tests for the Myers line diff (identical, edits, insertions, reordering, large-input fallback) and comparison text building (header sorting, volatile filtering, pretty JSON, requests, failed runs). Manual UI: Compare from Repeater (two runs differing only in volatile headers show as identical); cross-tab diff (200 vs 401) shows status/size badges and +6/−12 lines; selections persist across navigation.
- Report: CVSS v3.1 calculator against reference vectors (plus hand-checked edge cases) and catalog consistency; report ordering/filtering; HTML escaping of hostile titles, PoCs, evidence and references (no script, no javascript: links); Markdown subset renderer; template application and validation. PostgreSQL integration: finding from a Repeater run, numbering, update, evidence, settings, HTML/Markdown generation. Manual UI: Repeater → Add to report, template applied, typed PoC with a `<script>` payload, second finding via dialog, report details saved, in-app preview (sandboxed iframe) showing escaped payload and zero script elements, Markdown/JSON downloads.
- Manual: full scan of `scripts/demosite` through the REST API and the UI. Checked live WebSocket stats, pause holding the request count, stop, the persisted lifecycle events, killing the API mid-scan (scan becomes `interrupted` and data is kept), and the Docker image serving API + SPA.

## Known limitations / unfinished work

- **Scans cannot resume after a restart.** The queue is in memory, so a restart marks active scans `interrupted`. Persistent queues (DB or Redis) are future work.
- **Pause is per worker boundary.** In-flight requests finish after a pause.
- **Robots.txt** is fetched for the target host only. Other in-scope hosts are not checked against their own robots.txt.
- **Sitemaps:** gzip-compressed sitemaps (`.xml.gz`) are not decoded.
- **JavaScript extraction** is static and heuristic: string concatenation and runtime-built URLs are not resolved. Template literals become `{param}` placeholders and are recorded but never fetched.
- **OpenAPI** is parsed only when discovered during a crawl. Manual import is not built yet.
- **Response sizes** are decompressed body bytes (Go transparently decodes gzip). Request size is an HTTP/1.1 wire-size estimate.
- **Statistics:** live stats are pushed every second and persisted every ~5 s plus on completion. A crash between persists loses the latest partial stats, but not endpoints or observations.
- **Auth model:** a single shared bearer token. There are no per-user accounts or roles yet.
- **Endpoint detail "Request" tab** shows the request the spider sent (credential headers masked). Any endpoint can be sent to Repeater for manual requests.
- **Monaco** is bundled locally (no CDN) and lazy-loaded. Its chunk is ~4 MB (1.1 MB gzipped).

- **Wordlists** are applied to the target directory only, not recursively to each discovered directory. Candidates are queued after the target, so a large wordlist delays crawling of discovered links.
- **Soft-404 detection** compares status, content type and the page body with the path removed. Highly dynamic error pages can still produce false positives.

- **Queued scans are in memory.** A restart marks them `interrupted` (credentials are never stored, so they cannot be re-queued automatically).

- **Proxy**: HTTP/1.1 towards the browser (HTTP/2 is used upstream). WebSocket frames are relayed but not inspected. Responses over 32 MB, or streaming media/SSE, are passed through without interception, and only a bounded prefix is recorded. Intercepted messages are held in memory and released when the proxy stops. There is no proxy authentication: protection relies on the loopback-only listener.
- **History bodies** are stored in PostgreSQL up to the retention limit. Large projects will grow the database; use *Clear* on the History page.

- **PDF** is produced by the browser's print dialog ("Save as PDF"), not server-side. Screenshots cannot be attached to findings yet; evidence is text.

## Next steps

1. Manual OpenAPI import endpoint.
2. Persisted scan queue so scans can resume after a restart.
3. Comparer for arbitrary inputs (HTTP History entries, pasted text); WebSocket message inspection.
