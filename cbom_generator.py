"""CycloneDX 1.6 cryptographic inventory; assessments use namespaced properties."""
import json
import uuid
from datetime import datetime, timezone

from quantum_validator import POLICY_VERSION


def generate_cbom(target, port, tls_version, cipher_suite, key_exchange, signature_alg,
                  cert_type, key_size, cert_expiry, cert_subject, cert_issuer,
                  quantum_status, risk_level, risk_score, findings, remediation,
                  is_compliant=False):
    def properties(values):
        return [{"name": f"quantumshield:{key}", "value": json.dumps(value) if not isinstance(value, str) else value}
                for key, value in values.items()]

    components = []
    for ref, name, asset, extra in [
        ('tls', tls_version, 'protocol', {"cipher_suite": cipher_suite}),
        ('kex', key_exchange, 'algorithm', {"role": "key-exchange", "observable": key_exchange != 'UNKNOWN'}),
        ('signature', signature_alg, 'algorithm', {"role": "certificate-signature"}),
        ('certificate', cert_subject, 'certificate', {"public_key_algorithm": cert_type, "key_size": key_size, "expiry": cert_expiry, "issuer": cert_issuer}),
    ]:
        components.append({"type": "cryptographic-asset", "bom-ref": ref, "name": name or 'UNKNOWN',
                           "cryptoProperties": {"assetType": asset}, "properties": properties(extra)})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "QuantumShield", "version": POLICY_VERSION}]},
            "properties": properties({"target": target, "port": port, "scope": "Single TLS connection and leaf certificate"}),
        },
        "components": components,
        "properties": properties({"policy_version": POLICY_VERSION, "quantum_status": quantum_status,
            "risk_level": risk_level, "risk_score": risk_score, "findings": findings,
            "remediation": remediation, "is_compliant": False}),
    }
