# QuantumShield

QuantumShield is a quantum-ready TLS scanner that analyzes public endpoints, generates a Cryptographic Bill of Materials (CBOM), evaluates post-quantum cryptography (PQC) readiness, and produces compliance badges.

It is designed to help security teams identify classical cryptography usage, estimate quantum migration risk, and track progress toward PQC adoption.

## Features

* TLS endpoint scanning
* Certificate and cipher suite analysis
* PQC readiness classification
* AI-assisted risk scoring
* CBOM generation in JSON format
* Digital compliance badge generation
* Web dashboard for scan results and history

## Project Structure

```text
quantumshield-pqc-scanner/
├── main.py
├── scan.py
├── tls_scanner.py
├── quantum_validator.py
├── cbom_generator.py
├── certificate_engine.py
├── dashboard.py
├── db.py
├── ml_model.py
├── demo.py
├── index.html
├── requirements.txt
└── sample_scan_output.json
```

## How It Works

1. The scanner connects to a target TLS endpoint.
2. It extracts certificate, protocol, and cipher information.
3. The validator checks whether the endpoint is PQC-ready.
4. A risk score is generated based on cryptographic weaknesses.
5. A CBOM is produced for reporting and compliance tracking.
6. A badge is created to show the scan status visually.

## PQC Classification

QuantumShield uses three main readiness levels:

* **FULLY_QUANTUM_SAFE** — Uses modern PQC-aligned cryptography
* **TRANSITIONAL** — Uses a mix of classical and PQC methods
* **NOT_PQC_READY** — Uses only classical cryptography

## Getting Started

### Prerequisites

* Python 3.9 or newer
* pip

### Installation

```bash
git clone https://github.com/PulindGadhia/quantumshield-pqc-scanner.git
cd quantumshield-pqc-scanner
pip install -r requirements.txt
```

### Run the Scanner

```bash
python scan.py
```

### Run the Demo

```bash
python demo.py
```

## Example Output

The scanner can return details such as:

* TLS version
* Certificate type
* Cipher suite
* Risk score
* PQC readiness status
* Suggested remediation

## API Endpoints

* `POST /api/scan/` — Start a scan
* `GET /api/scan/` — View scan history
* `GET /api/cbom/{scan_id}` — Get CBOM for a scan
* `GET /api/cbom/{scan_id}/export` — Export CBOM as JSON
* `GET /api/certificates/{scan_id}/badge` — Get badge SVG
* `GET /api/dashboard/stats` — View dashboard statistics

## Security Notes

* This project scans TLS metadata only.
* It does not intercept application data.
* Targets must be reachable from the scanner host.
* Rate limiting is recommended for production systems.

## Future Improvements

* Nmap-based port discovery
* Internal network scanning support
* CI/CD integration
* Full certificate chain analysis
* Historical trend tracking
* Email and Slack alerts
* SBOM integration
* Multi-tenant dashboard support
* Compliance report export
* Open Quantum Safe integration

## License

Add your license here.

## Author

Developed by Pulind Gadhia.
