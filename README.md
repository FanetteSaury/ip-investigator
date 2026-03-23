# IP Investigator

A SOC analyst tool for batch IP investigation. Paste messy IP lists from logs, alerts, or emails. You can get enriched geolocation, ISP, and reputation data in a copy-pasteable table.

## Features

- **Smart IP extraction** :  handles any format: comma-separated, one per line, embedded in log text, with artifacts
- **Geo/ISP enrichment** : country, region, city, timezone, ISP, ASN, org via [ip-api.com](http://ip-api.com) (free, no key)
- **Reputation links** : clickable VirusTotal and AbuseIPDB links for each IP
- **VT reanalysis** : clicking the VT link triggers a fresh reanalysis (when API key is configured)
- **Copy to email** : copies HTML table to clipboard, preserving formatting for Outlook/Gmail
- **CSV export** : download results for further analysis
- **Light/dark mode** : toggle with green accent theme
- **Secure key storage** : optional API keys encrypted at rest with AES-256-GCM

## Quick Start

### Prerequisites

- Go 1.24+

### Build and Run

```bash
go build -o ip-investigator .
./ip-investigator
```

Open http://localhost:8080 in your browser.

### Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | HTTP server port |
| `ENCRYPTION_KEY` | Auto-generated | 64 hex chars (32 bytes) for AES-256-GCM key encryption |

The encryption key is auto-generated on first run and saved to `.encryption.key` (chmod 0600). Set `ENCRYPTION_KEY` env var to override.

## Usage

1. Paste IPs into the text area (any format works)
2. Click **Analyze** (or press `Ctrl+Enter`)
3. Review the results table
4. Click **VT** / **AB** links to check reputation on VirusTotal / AbuseIPDB
5. Click **Copy Table** to paste into an email
6. Click **Export CSV** to download

### Optional: API Keys

Click the gear icon to save VirusTotal and/or AbuseIPDB API keys. Keys are encrypted server-side and never exposed to the browser.

- [Get a free VirusTotal API key](https://www.virustotal.com/gui/join-us) (500 lookups/day)
- [Get a free AbuseIPDB API key](https://www.abuseipdb.com/register) (1,000 lookups/day)

## Testing

```bash
go test ./... -v
```

### Coverage

| Package | Coverage |
|---|---|
| `internal/extractor` | 94.1% |
| `internal/lookup` | 88.2% |
| `internal/store` | 79.0% |
| `internal/handler` | 70.4% |

## API

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/analyze` | Extract and enrich IPs from input text |
| `GET` | `/api/vt/reanalyze?ip=X.X.X.X` | Trigger VT reanalysis + redirect to VT page |
| `POST` | `/api/keys` | Save encrypted API keys (VT, AbuseIPDB) |
| `GET` | `/api/keys/status` | Check which API keys are configured |
| `GET` | `/api/health` | Health check |

## Deployment

Single binary with embedded static files:

```bash
go build -o ip-investigator .
```

For production, use a systemd unit:

```ini
[Unit]
Description=IP Investigator
After=network.target

[Service]
Type=simple
ExecStart=/opt/ip-investigator/ip-investigator
WorkingDirectory=/opt/ip-investigator
Environment=PORT=8080
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

## License

MIT
