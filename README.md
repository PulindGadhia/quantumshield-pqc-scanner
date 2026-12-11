# QuantumShield

QuantumShield is a mobile-friendly dashboard for checking a website’s HTTPS connection and tracking its progress toward post-quantum cryptography (PQC). It explains what the scan observed, what site owners can do next, and which precautions visitors should take.

[Open the live dashboard](https://quantumshield-production-a3e24203.up.railway.app) · [Run locally](#run-locally) · [Read a report](#read-a-report) · [Deploy your own instance](#deploy-on-railway)

## Use the live dashboard

1. Open the dashboard, select **Sign in**, and choose **Continue with Google**. Browser users can sign in with an account without entering an API key.
2. Open **Endpoint scanner**, enter the hostname or HTTPS address of a site you own or have permission to assess, and select **Run scan**.
3. Read **What to do next** and **Precautions for visitors** in the report. Find saved reports in **Scan history**.

The dashboard supports light and dark themes. On phones, navigation sits at the bottom, saved scans appear as cards, and reports open full-screen. Signed-in users can scan public HTTPS endpoints on port 443, with a limit of 12 targets per account per hour and a shared limit of 120 targets per hour. A batch accepts up to 10 targets and counts each target toward the limit.

## Read a report

| Report tab | What you’ll find |
| --- | --- |
| **Summary** | What the result means in plain language, what to fix first, and what visitors should do. |
| **Technical details** | The observed TLS version, cipher, certificate identity, fingerprint, key-exchange evidence when available, and factors behind the review-priority score. |
| **Changes** | Differences from the previous saved scan of the same endpoint. The report omits the score change when the scoring policy differs. |
| **Exports** | A plain-text summary, full JSON report, CycloneDX 1.6 cryptographic bill of materials (CBOM), unsigned assessment receipt, and SVG status badge. The history page also exports CSV. |

A **verified certificate** means the certificate passed the scanner’s trust, hostname, and validity checks. If verification fails, site owners should review the certificate and its chain. Visitors should avoid submitting sensitive information while the certificate issue is unresolved. An **incomplete scan** is unscored. A quantum-readiness result of **unknown** means the scanner lacked enough evidence to classify the relevant check.

### Scan scope

A report reflects the TLS connection negotiated from the scanner’s location to a specific address and port. Other regions, clients, or servers behind the same hostname may see different results. QuantumShield checks certificate verification and post-quantum evidence separately. Its 0–100 review-priority score comes from documented rules and helps prioritize follow-up. Website content, certificate revocation, exhaustive cipher enumeration, and compliance certification are outside the scan’s scope.

Python 3.15 adds direct reporting of the negotiated TLS 1.3 key-exchange group when the runtime provides it. QuantumShield recognizes the hybrid ML-KEM groups defined in RFC 10024 and reports unknown when the group is unavailable or unrecognized. See the [Python SSL API](https://docs.python.org/3/library/ssl.html#ssl.SSLSocket.group) and [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

## Run locally

You’ll need Python 3.11 or newer and pip. Use Python 3.15 or newer for direct TLS 1.3 key-exchange evidence. The dashboard needs no Node.js build.

```bash
git clone https://github.com/PulindGadhia/quantumshield-pqc-scanner.git
cd quantumshield-pqc-scanner
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock.txt
python main.py
```

On Windows PowerShell, create the environment with `py -3 -m venv .venv` and activate it with `.\.venv\Scripts\Activate.ps1`.

Open the [local dashboard](http://127.0.0.1:8000). The default local configuration listens on loopback and lets you scan without signing in or setting an API key. Private addresses are blocked by default.

Alternatively, run `docker compose up --build`. Compose binds the dashboard to loopback and persists SQLite data in a named volume.

## Accounts and data storage

QuantumShield stores accounts, session token hashes, and scan reports in SQLite. The default database is `data/quantumshield.db`. In account mode, each user sees their own scan history. The operator API key grants administrative access to reports, including scans saved before accounts were enabled.

Google sign-in requests the `openid` scope. QuantumShield stores the Google account identifier and uses its own 12-hour session cookie. Google access and ID tokens aren’t stored. Signing in again with the same Google account opens the same scan history. Existing username and password accounts remain separate.

## Deploy on Railway

1. Create a Railway service from this repository. It builds the [Dockerfile](Dockerfile) and uses `/health` for deployment checks. See the [Railway configuration](railway.toml).
2. Attach a persistent volume at `/app/data`, keep one replica with SQLite, and generate an HTTPS domain targeting port 8000.
3. Set the service variables below. Keep credentials in Railway’s service variables and out of source control.
4. For Google sign-in, configure your OAuth branding and audience in Google Cloud. Create a **Web application** OAuth client and add your exact authorized redirect URI, such as `https://your-service.up.railway.app/api/auth/google/callback`. In Google’s testing mode, add the accounts that should be allowed to sign in. See the [Google OAuth web server guide](https://developers.google.com/identity/protocols/oauth2/web-server).

| Variable | Value |
| --- | --- |
| `PORT` | `8000` |
| `QUANTUMSHIELD_ACCOUNTS_ENABLED` | `true` for per-user browser sign-in |
| `QUANTUMSHIELD_SIGNUP_ENABLED` | `true` to allow new accounts, including first-time Google users |
| `QUANTUMSHIELD_PASSWORD_LOGIN_ENABLED` | `true` to keep password accounts available, or `false` for Google-only sign-in |
| `QUANTUMSHIELD_GOOGLE_CLIENT_ID` | Web application OAuth client ID |
| `QUANTUMSHIELD_GOOGLE_CLIENT_SECRET` | Web application OAuth client secret |
| `QUANTUMSHIELD_GOOGLE_REDIRECT_URI` | Exact callback URI registered with Google |
| `QUANTUMSHIELD_API_KEY` | Strong random secret for operator API access |
| `QUANTUMSHIELD_ALLOW_PRIVATE_TARGETS` | `false` for the shared deployment |
| `RAILWAY_RUN_UID` | `0` for a Railway volume mounted with root-only write access |

For local Google sign-in, register `http://127.0.0.1:8000/api/auth/google/callback` and use that same value in the server environment. Open the dashboard using the matching host and port. See [.env.example](.env.example) for additional settings. The app reads variables from the environment, so export them before starting Python.

## CLI and API

Start the local server before running the CLI.

```bash
python demo.py --target example.com
python demo.py --target example.com --output report.json
python demo.py --target example.com --fail-on-high
```

Repeat `--target` for multiple endpoints or use `--api` to select another server. On deployments configured for operator API access, the CLI reads `QUANTUMSHIELD_API_KEY` from your environment and sends it as the `X-API-Key` header.

| Route | Purpose |
| --- | --- |
| `GET /health` | Check service and storage health |
| `POST /api/scan/` | Scan an endpoint using a body such as `{"target":"example.com","port":443}` |
| `POST /api/scan/batch` | Scan up to ten endpoints |
| `GET /api/scan/` | Browse and filter saved scans |
| `GET /api/scan/{id}/compare` | Compare a scan to the previous assessment |
| `GET /api/cbom/{id}/export` | Export the CycloneDX CBOM |
| `GET /api/dashboard/stats` | Read dashboard statistics |

Browse the full [local OpenAPI documentation](http://127.0.0.1:8000/docs) with the app running.

## Development

```bash
python -m pip install -r requirements-dev.lock.txt
python -m pytest -q
node --check static/app.js
node --check static/report-summary.js
```

The test suite uses local sockets for TLS fixtures and covers scan policy, account access, API behavior, and CycloneDX export validation. The [GitHub Actions workflow](.github/workflows/test.yml) runs the automated checks.

Built by [Pulind Gadhia](https://github.com/PulindGadhia).
