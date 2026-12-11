# QuantumShield

QuantumShield is a local dashboard for inspecting HTTPS/TLS connections and planning post-quantum cryptography (PQC) migration. It checks the certificate and encryption settings seen during a connection, explains the result in plain language, and saves technical evidence for later review.

The [hosted QuantumShield dashboard](https://quantumshield-production-a3e24203.up.railway.app) requires an access key from the deployment owner. You can also run your own local instance using the quick start below.

## Quick start

Requirements: Python 3.11 or newer and pip. Use Python 3.15 or newer for direct TLS 1.3 key-exchange evidence. The dashboard runs without a Node build or external frontend assets.

```bash
git clone https://github.com/PulindGadhia/quantumshield-pqc-scanner.git
cd quantumshield-pqc-scanner
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock.txt
python main.py
```

On Windows PowerShell, use `py -3 -m venv .venv` and `.venv\Scripts\Activate.ps1` for the environment steps.

Open [the dashboard](http://127.0.0.1:8000). Go to **Endpoint scanner**, enter a hostname such as `example.com`, and run the assessment. Enter one hostname or IP address per line for a batch of up to ten endpoints. The selected port applies to the whole batch and defaults to `443`. Scan endpoints you own or have permission to assess.

## Features

- Plain-language reports that explain certificate verification, expiry, quantum readiness, and recommended next steps.
- Technical details with the negotiated TLS version and cipher, public key, certificate fingerprint, and scoring factors.
- Scan history with search, filters, certificate alerts, and comparisons between assessments.
- Plain-text summaries, full JSON reports, CSV history, CycloneDX 1.6 cryptographic inventories (CBOMs), and SVG status badges.
- Light and dark themes, a CLI, and a FastAPI interface.

## How to read a result

| Result | Meaning |
| --- | --- |
| Certificate verified | The certificate passed the scanner's trust, hostname, and validity checks. |
| Certificate needs attention | The scanner observed an encrypted connection but could not verify the certificate. |
| Scan incomplete | The scanner could not collect enough TLS evidence. The result is unscored. |
| Classical observed | At least one observed cryptographic component uses a conventional public-key method. |
| Partial PQC or PQC observed | Some or all assessed components show recognized quantum-resistant algorithms. This does not establish compliance. |
| Unknown | The evidence does not establish a classification for that check. |

Risk scores range from 0 to 100 and help prioritize follow-up. Reports show the rules that contributed to the score. Comparisons mark changes in scoring policy and omit the risk delta when the two versions differ.

Each scan covers one negotiated connection to one address and port. Backend servers and regions may return different results. On Python 3.15 or newer the scanner reads the TLS 1.3 key-exchange group directly from the connection and recognizes the RFC 10024 hybrid ML-KEM groups. When the runtime cannot report the group, or the policy does not recognize it, the assessment shows the key-exchange classification as unknown. The certificate check and key-exchange assessment answer different questions. A scan does not enumerate every available cipher, check certificate revocation, inspect website content, or certify quantum readiness. See the [Python SSL documentation](https://docs.python.org/3/library/ssl.html#ssl.SSLSocket.group), [TLS 1.3 specification](https://www.rfc-editor.org/rfc/rfc9846.html), and [hybrid key agreement specification](https://www.rfc-editor.org/rfc/rfc10024.html).

## CLI and API

With the server running:

```bash
python demo.py --target example.com
python demo.py --target example.com --output report.json
python demo.py --target example.com --fail-on-high
```

Repeat `--target` for multiple endpoints. The CLI reads `QUANTUMSHIELD_API_KEY` when set and supports a custom server through `--api`.

[OpenAPI documentation](http://127.0.0.1:8000/docs) lists all routes. The main entry points are:

| Route | Purpose |
| --- | --- |
| `GET /health` | Service and storage health |
| `POST /api/scan/` | Assess a target using `{"target":"example.com","port":443}` |
| `POST /api/scan/batch` | Assess up to ten targets |
| `GET /api/scan/` | Browse or filter saved assessments |
| `GET /api/scan/{id}/compare` | Compare with the previous scan of that endpoint |
| `GET /api/cbom/{id}/export` | Download a CycloneDX CBOM |
| `GET /api/dashboard/stats` | Read dashboard statistics |

## Storage and configuration

### User accounts

Set `QUANTUMSHIELD_ACCOUNTS_ENABLED=true` to enable username and password sign-in. Leave `QUANTUMSHIELD_ALLOW_PRIVATE_TARGETS=false`. Visitors can see the landing page before signing in. Signed-in users see only their own dashboard and reports, with HTTPS scanning on port 443 and up to 12 targets per hour per account. The scanner also caps total account traffic at 120 targets per hour.

Sign-up is enabled in account mode unless `QUANTUMSHIELD_SIGNUP_ENABLED=false`. Passwords must be at least 15 characters. Accounts currently use usernames and have no self-service password reset. The existing API key still gives the operator access to prior scans and account reports. Sign-in stores a 12-hour session in an HTTP-only cookie, and the database stores only the token hash. Use HTTPS for shared deployments.

For Railway, add the account-mode variables to the service and keep its existing API key and persistent volume. Startup adds ownership to existing SQLite databases. Historical scans are available through the admin API key.

#### Google sign-in

Create a **Web application** OAuth client in [Google Cloud Console](https://console.cloud.google.com/auth/clients) and add this authorized redirect URI for the hosted instance:

```text
https://quantumshield-production-a3e24203.up.railway.app/api/auth/google/callback
```

Set `QUANTUMSHIELD_ACCOUNTS_ENABLED=true` and add `QUANTUMSHIELD_GOOGLE_CLIENT_ID`, `QUANTUMSHIELD_GOOGLE_CLIENT_SECRET` and `QUANTUMSHIELD_GOOGLE_REDIRECT_URI` to the Railway service variables. For local testing, register the exact local callback, such as `http://127.0.0.1:8001/api/auth/google/callback`, in Google Cloud. Use the corresponding redirect value in the local server environment. The browser must open the same host and port.

**Continue with Google** creates an account on the first successful sign-in while signup is open. The same Google account returns to the same scan history. SQLite stores the Google account identifier and the QuantumShield session. QuantumShield requests only the `openid` scope and does not store Google tokens. Existing username accounts remain separate. To offer Google-only sign-in on a new installation, set `QUANTUMSHIELD_PASSWORD_LOGIN_ENABLED=false` after configuring Google.

The server binds to loopback by default. It stores new assessments in `data/quantumshield.db`, which is created on startup and excluded from source control. The server blocks private addresses by default and connects only to IP addresses validated during DNS resolution. Runtime settings are read from environment variables. See [the example configuration](.env.example) for the timeout, scan capacity, SQLite location, host allowlist, and optional API key.

Docker is an alternative local setup:

```bash
docker compose up --build
```

Compose binds the dashboard to loopback and keeps the database in a named volume. This project is designed for local, single-user use.

### Railway

Create a single service from this GitHub repository. Railway builds the Dockerfile and uses `/health` from `railway.toml`. Set these variables before deploying:

| Variable | Value |
| --- | --- |
| `PORT` | `8000` |
| `QUANTUMSHIELD_API_KEY` | A strong random secret. The dashboard prompts for this key. |
| `QUANTUMSHIELD_ALLOW_PRIVATE_TARGETS` | `false` |
| `RAILWAY_RUN_UID` | `0`, required for the Railway volume mounted as root |

Attach a volume at `/app/data` to keep SQLite scan history across deploys. Generate a Railway domain on port 8000. The app recognizes Railway's assigned domain for HTTPS requests. Use a single replica with SQLite.

## Development

```bash
python -m pip install -r requirements-dev.lock.txt
python -m pytest -q
node --check static/app.js
node --check static/report-summary.js
```

The tests use local TLS fixtures for certificate trust, hostname, expiry, and version checks. They also cover scan policy, API behavior, and CycloneDX schema validation. Local socket access is required. See the [test workflow](.github/workflows/test.yml) for CI configuration.

- `main.py` serves the app and API.
- `tls_scanner.py`, `targets.py`, and `quantum_validator.py` handle observation, network rules, and assessment.
- `static/` holds the dashboard and report interface.
- `tests/` contains the regression suite and vendored [CycloneDX 1.6 schemas](https://github.com/CycloneDX/specification/tree/1.6/schema).

Developed by [Pulind Gadhia](https://github.com/PulindGadhia).
