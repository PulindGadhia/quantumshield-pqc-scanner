"""Versioned, deterministic policy. Unknown evidence never becomes a passing result."""
from dataclasses import dataclass, field
from typing import Optional
import re

POLICY_VERSION = "2.3.0"


@dataclass
class QuantumValidationResult:
    quantum_status: str
    risk_level: str
    risk_score: Optional[float]
    is_compliant: bool = False
    hndl_exposure: str = "UNKNOWN"
    findings: list = field(default_factory=list)
    remediation: list = field(default_factory=list)
    score_breakdown: list = field(default_factory=list)
    evidence_complete: bool = False
    policy_version: str = POLICY_VERSION


def _algorithm_name(name):
    return re.sub(r'[-_+\s]', '', (name or '').upper())


def is_pqc_kem(name):
    return _algorithm_name(name) in {
        'MLKEM512', 'MLKEM768', 'MLKEM1024',
        'X25519MLKEM768', 'SECP256R1MLKEM768', 'SECP384R1MLKEM1024',
    }


def is_classical_kex(name):
    return _algorithm_name(name) in {
        'RSA', 'ECDHE', 'DHE', 'ECDH', 'DH', 'X25519', 'X448',
        'SECP256R1', 'SECP384R1', 'SECP521R1', 'PRIME256V1', 'P256', 'P384', 'P521',
        'FFDHE2048', 'FFDHE3072', 'FFDHE4096', 'FFDHE6144', 'FFDHE8192',
    }


def is_pqc_signature(name):
    return bool(re.fullmatch(r'(?:MLDSA(?:44|65|87)?|SLHDSA(?:(?:SHA2|SHAKE)(?:128|192|256)[SF])?|(?:CRYSTALS)?DILITHIUM[235]?|SPHINCS)', _algorithm_name(name)))


def is_classical_signature(name):
    normalized = _algorithm_name(name)
    return normalized in {'RSA', 'RSASSAPSS', 'RSAENCRYPTION', 'DSA', 'ECDSA', 'ED25519', 'ED448'} or bool(
        re.fullmatch(r'(?:(?:MD5|SHA(?:1|224|256|384|512))WITHRSAENCRYPTION|(?:ECDSA|DSA)WITHSHA(?:1|224|256|384|512))', normalized))


def validate_quantum_safety(tls_version, cipher_suite, key_exchange, signature_alg,
                            cert_type, key_size, days_until_expiry=None,
                            cert_valid=True, scan_error=None):
    result = QuantumValidationResult("UNKNOWN", "UNKNOWN", None)
    if scan_error or tls_version in (None, "", "UNKNOWN"):
        result.findings.append("UNKNOWN: Scan did not collect a complete TLS handshake; no risk score was assigned.")
        result.remediation.append("Check DNS, network reachability and TLS configuration, then retry.")
        return result

    def add(points, finding, action=None):
        result.findings.append(finding)
        result.score_breakdown.append({"reason": finding, "points": points})
        if action and action not in result.remediation:
            result.remediation.append(action)

    tls = (tls_version or "").upper()
    kex = (key_exchange or "UNKNOWN").upper()
    sig = (signature_alg or "UNKNOWN").upper()
    cert = (cert_type or "UNKNOWN").upper()
    cipher = (cipher_suite or "UNKNOWN").upper().replace("_", "-")
    pq_kex, pq_sig, pq_key = is_pqc_kem(kex), is_pqc_signature(sig), is_pqc_signature(cert)
    classical_kex = is_classical_kex(kex)
    classical_key = cert in {'RSA', 'ECC', 'ECDSA', 'DSA', 'ED25519', 'ED448'}
    classical_sig = is_classical_signature(sig)
    classical_auth = classical_key or classical_sig
    if tls in {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}:
        add(40, "CRITICAL: Legacy TLS protocol negotiated.", "Disable legacy TLS and enable TLS 1.3.")
    elif tls == "TLSV1.2":
        add(10, "WARNING: TLS 1.2 negotiated.", "Prefer TLS 1.3 and evaluate a supported PQC hybrid deployment.")
    elif tls == "TLSV1.3":
        add(0, "PASS: TLS 1.3 negotiated; this alone does not prove PQC protection.")
    else:
        add(15, "UNKNOWN: Unrecognized TLS version.")
    if pq_kex:
        add(0, "PASS: PQC-capable key exchange observed.")
        result.hndl_exposure = "LOW"
    elif classical_kex:
        add(40, "FAIL: Classical key exchange is vulnerable to a sufficiently capable quantum computer.", "Evaluate interoperable ML-KEM hybrid key exchange and verify the negotiated group.")
        result.hndl_exposure = "HIGH"
    else:
        add(20, "UNKNOWN: The negotiated key exchange was unavailable or is not classified by this policy.", "Verify the negotiated TLS group using server telemetry or a PQC-capable inspection tool.")
    if classical_auth:
        add(30, "FAIL: Classical certificate authentication remains quantum-vulnerable.", "Inventory certificate dependencies and plan migration to supported ML-DSA or SLH-DSA authentication.")
    elif pq_sig and pq_key:
        add(0, "PASS: PQC signature and certificate public key observed.")
    else:
        add(15, "UNKNOWN: Certificate authentication algorithm could not be assessed.")
    if re.search(r'MD5|SHA-?1(?!\d)', sig):
        add(30, 'CRITICAL: Certificate uses an obsolete signature hash.', 'Replace certificates signed with MD5 or SHA-1.')
    if cert == "RSA" and key_size < 2048 or cert in ("ECC", "ECDSA") and key_size < 256 or cert == "DSA":
        add(30, "CRITICAL: Weak or obsolete certificate public key.", "Replace weak keys and certificates; stronger classical keys still require a PQC migration plan.")
    implicit_cbc = re.search(r'(?:^|-)(?:AES|CAMELLIA|ARIA)\d+-(?:SHA\d*|MD5)$', cipher)
    if implicit_cbc or any(x in cipher for x in ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "CBC")):
        add(25, "CRITICAL: Legacy cipher construction observed.", "Use modern AEAD cipher suites.")
    if "AES-128" in cipher or "AES128" in cipher:
        add(5, "INFO: AES-128 observed; assess AES-256 for long-term security margins.")
    if not cert_valid:
        add(40, "CRITICAL: Certificate trust, hostname, or validity verification failed.", "Correct the certificate chain, hostname and validity period; retry with trusted verification.")
    if days_until_expiry is not None and days_until_expiry < 0:
        add(20, "CRITICAL: Certificate is expired.", "Renew the certificate immediately.")
    elif days_until_expiry is not None and days_until_expiry <= 30:
        add(10, "WARNING: Certificate expires within 30 days.", "Schedule certificate renewal.")
    result.evidence_complete = (pq_kex or classical_kex) and (classical_sig or pq_sig) and (classical_key or pq_key)
    if pq_kex and pq_sig and pq_key:
        result.quantum_status = "PQC_OBSERVED"
    elif pq_kex or pq_sig or pq_key:
        result.quantum_status = "TRANSITIONAL"
    elif classical_kex or classical_auth:
        result.quantum_status = "NOT_PQC_READY"
    result.risk_score = float(min(100, sum(x["points"] for x in result.score_breakdown)))
    result.risk_level = "HIGH" if result.risk_score >= 60 else "MEDIUM" if result.risk_score >= 30 else "LOW"
    # Observing algorithm names does not certify a deployment or a validated module.
    return result
