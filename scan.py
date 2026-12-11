"""TLS scan orchestration, bounded concurrency, history and comparison API."""
import csv
import io
from dataclasses import asdict
from datetime import timezone
from threading import BoundedSemaphore
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

import config
from db import get_db, ScanResult
from auth import Access, SCANS_PER_HOUR, require_access, reserve_quota, scans_for
from targets import normalize_target, TargetRejected
from tls_scanner import scan_tls
from quantum_validator import validate_quantum_safety
from cbom_generator import generate_cbom
from certificate_engine import generate_pqc_certificate, generate_badge_svg

router = APIRouter()
slots = BoundedSemaphore(config.MAX_CONCURRENT_SCANS)


class ScanRequest(BaseModel):
    target: str = Field(max_length=300)
    port: int = Field(default=443, ge=1, le=65535)

    @field_validator('target')
    @classmethod
    def validate_target(cls, value):
        return normalize_target(value)


class BatchRequest(BaseModel):
    targets: list[ScanRequest] = Field(min_length=1, max_length=10)


def require_scan(db, access, scan_id):
    record = scans_for(db, access).filter(ScanResult.id == scan_id).one_or_none()
    if record is None:
        raise HTTPException(404, 'Scan not found')
    return record


def _scan_to_dict(record, full=False):
    names = ('id', 'target', 'port', 'tls_version', 'cipher_suite', 'key_exchange', 'signature_alg',
             'cert_type', 'key_size', 'cert_expiry', 'cert_subject', 'cert_issuer', 'cert_valid',
             'quantum_status', 'risk_level', 'risk_score', 'is_compliant', 'scan_error')
    result = {name: getattr(record, name) for name in names}
    result['scan_id'] = record.id
    result['scanned_at'] = record.scanned_at.replace(tzinfo=timezone.utc).isoformat()
    if full:
        result.update(record.details_json or {})
        result['cbom'] = record.cbom_json
        result['certificate'] = record.certificate_json
        result['badge_svg'] = generate_badge_svg(record.quantum_status, record.target, record.risk_score)
    return result


def run_scan(req, db, access):
    if not slots.acquire(blocking=False):
        raise HTTPException(429, 'Scanner is at capacity; retry shortly', headers={'Retry-After': '5'})
    try:
        if access.account_id is not None:
            if req.port != 443:
                raise HTTPException(400, 'Account scans support HTTPS on port 443.')
            reserve_quota(db, [('scan:all', 120), (f'scan:{access.account_id}', SCANS_PER_HOUR)], 3600)
        try:
            data = scan_tls(req.target, req.port)
        except TargetRejected as exc:
            raise HTTPException(400, str(exc)) from exc
        validation = validate_quantum_safety(data.tls_version, data.cipher_suite, data.key_exchange,
            data.signature_alg, data.cert_type, data.key_size, data.days_until_expiry,
            cert_valid=data.cert_valid, scan_error=data.error)
        assessment = asdict(validation)
        cbom = generate_cbom(req.target, req.port, data.tls_version, data.cipher_suite,
            data.key_exchange, data.signature_alg, data.cert_type, data.key_size,
            data.cert_expiry, data.cert_subject, data.cert_issuer, validation.quantum_status,
            validation.risk_level, validation.risk_score, validation.findings, validation.remediation)
        names = ('target', 'port', 'tls_version', 'cipher_suite', 'key_exchange', 'signature_alg',
                 'cert_type', 'key_size', 'cert_expiry', 'cert_subject', 'cert_issuer', 'cert_valid')
        details = {**data.to_dict(), **assessment}
        details.pop('error', None)
        details.pop('scanned_at', None)
        record = ScanResult(owner_id=access.account_id, **{name: getattr(data, name) for name in names},
            quantum_status=validation.quantum_status, risk_level=validation.risk_level,
            risk_score=validation.risk_score, is_compliant=False, scan_error=data.error,
            cbom_json=cbom, details_json=details, remediation=validation.remediation)
        try:
            db.add(record)
            db.flush()
            record.certificate_json = generate_pqc_certificate(req.target, record.id,
                validation.quantum_status, validation.risk_level, validation.risk_score, cbom)
            db.commit()
        except Exception:
            db.rollback()
            raise
        return _scan_to_dict(record, full=True)
    finally:
        slots.release()


@router.post('/')
def create_scan(req: ScanRequest, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    return run_scan(req, db, access)


@router.post('/batch')
def batch_scan(req: BatchRequest, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    items = []
    for target in req.targets:
        try:
            items.append({'target': target.target, 'result': run_scan(target, db, access)})
        except HTTPException as exc:
            items.append({'target': target.target, 'error': exc.detail, 'status_code': exc.status_code})
    return {'total': len(items), 'items': items}


def filtered_query(db, access, target='', risk=None, status=None):
    query = scans_for(db, access)
    if target:
        query = query.filter(ScanResult.target.contains(target, autoescape=True))
    if risk:
        query = query.filter(ScanResult.risk_level == risk)
    if status:
        query = query.filter(ScanResult.quantum_status == status)
    return query


@router.get('/')
def list_scans(skip: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=200),
               target: str = Query('', max_length=253), risk: Optional[str] = None,
               status: Optional[str] = None, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    query = filtered_query(db, access, target, risk, status)
    items = query.order_by(ScanResult.id.desc()).offset(skip).limit(limit).all()
    return {'total': query.count(), 'skip': skip, 'limit': limit, 'items': [_scan_to_dict(s) for s in items]}


@router.get('/export.csv')
def export_csv(target: str = '', risk: Optional[str] = None, status: Optional[str] = None,
               db: Session = Depends(get_db), access: Access = Depends(require_access)):
    rows = filtered_query(db, access, target, risk, status).order_by(ScanResult.id.desc()).limit(10000).all()
    out = io.StringIO()
    fields = ['id', 'target', 'port', 'scanned_at', 'tls_version', 'cert_type', 'quantum_status', 'risk_level', 'risk_score', 'scan_error']
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    for row in rows:
        values = _scan_to_dict(row)
        # Neutralize spreadsheet formulas in any string originating outside the app.
        writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(('=', '+', '-', '@', '\t', '\r', '\n')) else v for k, v in values.items()})
    return Response(out.getvalue(), media_type='text/csv', headers={'Content-Disposition': 'attachment; filename="quantumshield-scans.csv"'})


@router.get('/{scan_id}/compare')
def compare_scan(scan_id: int, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    current = require_scan(db, access, scan_id)
    previous = scans_for(db, access).filter(ScanResult.owner_id == current.owner_id,
        ScanResult.target == current.target,
        ScanResult.port == current.port, ScanResult.id < current.id).order_by(ScanResult.id.desc()).first()
    if not previous:
        return {'previous_scan_id': None, 'changes': [], 'risk_delta': None}
    fields = ('tls_version', 'cipher_suite', 'key_exchange', 'signature_alg', 'cert_type', 'key_size', 'cert_valid', 'cert_expiry', 'quantum_status', 'risk_score')
    policy_changed = (current.details_json or {}).get('policy_version') != (previous.details_json or {}).get('policy_version')
    return {'previous_scan_id': previous.id, 'policy_changed': policy_changed, 'risk_delta': None if policy_changed or None in (current.risk_score, previous.risk_score) else current.risk_score - previous.risk_score,
            'changes': [{'field': k, 'before': getattr(previous, k), 'after': getattr(current, k)} for k in fields if getattr(previous, k) != getattr(current, k)]}


@router.get('/{scan_id}')
def get_scan(scan_id: int, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    return _scan_to_dict(require_scan(db, access, scan_id), full=True)


@router.delete('/{scan_id}')
def delete_scan(scan_id: int, db: Session = Depends(get_db), access: Access = Depends(require_access)):
    db.delete(require_scan(db, access, scan_id))
    db.commit()
    return {'deleted': scan_id}
