"""Unsigned assessment receipts and safely escaped status badges; no certification claims."""
import hashlib
import json
import uuid
from datetime import datetime, timezone
from html import escape

LABELS = {"NOT_PQC_READY": "Classical crypto observed", "TRANSITIONAL": "Partial PQC observed",
          "PQC_OBSERVED": "PQC algorithms observed", "UNKNOWN": "Insufficient evidence"}
COLORS = {"NOT_PQC_READY": "#f5b95f", "TRANSITIONAL": "#7b9fff", "PQC_OBSERVED": "#64d9a4", "UNKNOWN": "#a2afc4"}


def generate_pqc_certificate(target, scan_id, quantum_status, risk_level, risk_score, cbom):
    receipt = {"receipt_id": str(uuid.uuid4()), "type": "TLS_ASSESSMENT_RECEIPT", "scan_id": scan_id,
        "target": target, "issued_at": datetime.now(timezone.utc).isoformat(),
        "quantum_status": quantum_status, "risk_level": risk_level, "risk_score": risk_score,
        "cbom_reference": cbom['serialNumber'], "is_compliant": False,
        "notice": "An unsigned point-in-time assessment, not a compliance certificate. SHA-256 is a content checksum, not a digital signature."}
    receipt['fingerprint'] = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
    return receipt


def generate_badge_svg(quantum_status, target, risk_score):
    label = LABELS.get(quantum_status, LABELS['UNKNOWN'])
    color = COLORS.get(quantum_status, COLORS['UNKNOWN'])
    host = escape(target[:45])
    score = escape(str(risk_score)) if risk_score is not None else 'unscored'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="420" height="110" viewBox="0 0 420 110" role="img" aria-label="TLS assessment">
<rect width="420" height="110" rx="12" fill="#111c2e"/>
<rect width="5" height="110" rx="2" fill="{color}"/>
<g font-family="sans-serif"><text x="22" y="30" font-size="16" fill="{color}">{label}</text>
<text x="22" y="54" font-size="13" fill="#e5ecf5">{host}</text>
<text x="22" y="76" font-size="12" fill="#acbcd0">Risk: {score} · QuantumShield</text>
<text x="22" y="96" font-size="10" fill="#acbcd0">Point-in-time assessment · not a compliance certification</text></g></svg>'''
