# Architecture

## Overview

IP Investigator follows a **layered architecture** with clear dependency boundaries. Each layer has a single responsibility, depends only on the layer below it, and is independently testable.

```
┌─────────────────────────────────────────────┐
│                  Frontend                    │
│          static/index.html (embedded)        │
└──────────────────┬──────────────────────────┘
                   │ HTTP/JSON
┌──────────────────▼──────────────────────────┐
│              HTTP Handlers                   │
│           internal/handler/                  │
│  Routes, request validation, session mgmt    │
└───────┬──────────┬──────────────┬───────────┘
        │          │              │
┌───────▼───┐ ┌────▼─────┐ ┌─────▼──────┐
│ Extractor │ │  Lookup  │ │   Store    │
│           │ │          │ │            │
│ IP regex  │ │ GeoProvider│ │ SQLite +  │
│ parse +   │ │ interface│ │ AES-256   │
│ validate  │ │          │ │ encryption│
└───────────┘ └────┬─────┘ └────────────┘
                   │
            ┌──────▼──────┐
            │  ip-api.com │
            │  (external) │
            └─────────────┘
```

## Package Structure

```
ip-investigator/
├── main.go                          # Wiring, server startup, embedded static files
├── static/
│   └── index.html                   # Single-page frontend (HTML/CSS/JS)
├── internal/
│   ├── extractor/                   # IP extraction from messy text
│   │   ├── extractor.go             # Regex-based parser with validation
│   │   └── extractor_test.go        # 9 tests
│   ├── lookup/                      # External API integrations
│   │   ├── types.go                 # IPInfo struct, GeoProvider interface
│   │   ├── ipapi.go                 # ip-api.com batch client
│   │   └── ipapi_test.go            # 3 tests (httptest mock server)
│   ├── handler/                     # HTTP handlers
│   │   ├── handler.go               # Analyze, VTReanalyze, SaveKeys, Health
│   │   └── handler_test.go          # 9 tests
│   └── store/                       # Encrypted key storage
│       ├── crypto.go                # AES-256-GCM encrypt/decrypt, key derivation
│       ├── crypto_test.go           # 4 tests
│       ├── store.go                 # SQLite CRUD with encryption
│       └── store_test.go            # 7 tests
```

## Design Decisions

### Single Binary Deployment

Go's `embed` directive bundles `static/*` into the binary. No file dependencies at runtime — just the binary, a SQLite database (auto-created), and an encryption key file (auto-generated).

### Interface-Based Testing

`GeoProvider` is an interface, not a concrete type. Handlers depend on the interface, enabling mock injection in tests without hitting external APIs. All external HTTP calls use `httptest.NewServer` for deterministic testing.

### Encryption at Rest

API keys are encrypted with AES-256-GCM before storage in SQLite. The encryption key is:
1. Read from `ENCRYPTION_KEY` env var (production), or
2. Auto-generated and saved to `.encryption.key` with 0600 permissions (development)

Keys are identified by `(session_id, provider)` composite key — session isolation is enforced at the database level.

### Session Security

- 32-byte cryptographically random session IDs
- `HttpOnly` — not accessible to JavaScript
- `Secure` — only sent over HTTPS
- `SameSite=Strict` — no cross-site request forgery
- 30-day expiry

### No Framework Dependencies

Uses Go's `net/http` standard library. No Gin, Echo, or Chi. The handler layer is thin enough that a framework adds complexity without value.

### Frontend Architecture

Single HTML file with embedded CSS and JS. No build step, no npm, no bundler. The frontend is a thin client — all business logic runs server-side:
- IP extraction: could run client-side but runs server-side for consistency
- API key handling: exclusively server-side
- VT reanalysis: server-side (key never exposed to browser)

## Data Flow

### Analyze Request

```
User pastes IPs → POST /api/analyze { input: "..." }
  → handler.Analyze()
    → extractor.Extract(input)     // regex + validate + dedup
    → geo.LookupBatch(ips)         // POST ip-api.com/batch
    → JSON response with IPInfo[]
  → Frontend renders table
```

### VT Reanalyze

```
User clicks VT link → GET /api/vt/reanalyze?ip=X.X.X.X
  → handler.VTReanalyze()
    → store.GetKey(session, "virustotal")   // decrypt from SQLite
    → triggerVTReanalysis(ip, key)          // async POST to VT API
    → 302 redirect to virustotal.com/gui/ip-address/X.X.X.X
```

### Key Storage

```
User saves key → POST /api/keys { vt_key: "..." }
  → handler.SaveKeys()
    → store.SaveKey(session, "virustotal", key)
      → encrypt(aesKey, plaintext)          // AES-256-GCM
      → INSERT into api_keys (hex-encoded ciphertext)
  → 200 { status: "saved" }
```

## External Dependencies

| Dependency | Purpose | Why |
|---|---|---|
| `modernc.org/sqlite` | SQLite driver | Pure Go, no CGO required |
| `golang.org/x/crypto` | Cryptographic primitives | Standard Go extended library |

## Rate Limits

| Service | Limit | Handling |
|---|---|---|
| ip-api.com | 45 req/min, 100 IPs/batch | Batch endpoint reduces calls |
| VirusTotal API | 4 req/min (free) | Best-effort async, non-blocking |
| AbuseIPDB API | 1,000 req/day (free) | Future: inline enrichment |
