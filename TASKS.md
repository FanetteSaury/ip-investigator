# Tasks

## Completed

- [x] **IP extraction engine** — regex-based parser handles any input format (comma, newline, embedded in text), validates octets, deduplicates, preserves order
- [x] **Geo/ISP enrichment** — ip-api.com batch client with GeoProvider interface for testability
- [x] **HTTP API** — analyze, health, VT reanalyze, key management endpoints
- [x] **Frontend** — single-page app with paste area, results table, copy-to-email, CSV export
- [x] **Light/dark mode** — toggle with green accent theme, persisted to localStorage
- [x] **VT reanalysis** — clicking VT link triggers server-side reanalysis via VT API v3
- [x] **Secure key storage** — AES-256-GCM encrypted API keys in SQLite, HttpOnly session cookies
- [x] **Test sample button** — loads realistic dirty SOC log data for demo/testing
- [x] **TDD test suite** — 28 tests across 4 packages (extractor, lookup, handler, store)
- [x] **Single binary build** — Go embed bundles static files into one deployable binary

## In Progress

- [ ] **Google OAuth2 login** — Sign in with Google, user profile storage, session binding to Google identity

## Backlog

### High Priority

- [ ] **AbuseIPDB inline enrichment** — fetch abuse confidence score when API key is configured
- [ ] **VT inline enrichment** — fetch detection stats when API key is configured
- [ ] **Batch rate limiting** — respect ip-api.com 45 req/min limit for large IP lists (100+ IPs)
- [ ] **Input validation hardening** — limit max IPs per request, request size limits

### Medium Priority

- [ ] **IPv6 support** — extend extractor to handle IPv6 addresses
- [ ] **WHOIS lookup** — add WHOIS data column (registrant, registration date)
- [ ] **Reverse DNS enrichment** — ip-api.com returns empty reverse DNS for some IPs, add fallback DNS lookup
- [ ] **Investigation history** — save past investigations per user (requires auth)
- [ ] **Shareable reports** — generate a unique URL to share investigation results with teammates

### Low Priority

- [ ] **Stitch UI redesign** — export from Google Stitch for polished frontend
- [ ] **Containerization** — Dockerfile for deployment
- [ ] **CI/CD pipeline** — GitHub Actions for test, build, release
- [ ] **Favicon and PWA** — installable as a desktop app
- [ ] **Keyboard shortcuts** — navigate table rows, quick copy single IP info

### Security Hardening

- [ ] **HTTPS** — TLS termination (reverse proxy or built-in)
- [ ] **CORS policy** — restrict allowed origins
- [ ] **Content Security Policy** — CSP headers to prevent XSS
- [ ] **Rate limiting** — per-session request throttling
- [ ] **Audit logging** — log API key usage and investigation requests

## Contributing

Pick a task from the backlog, open an issue to discuss approach, then submit a PR with tests.
