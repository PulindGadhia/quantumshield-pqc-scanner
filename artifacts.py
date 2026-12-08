"""Persisted inventory, receipt and badge downloads."""
import json
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from db import get_db, ScanResult
from scan import require_scan
from certificate_engine import generate_badge_svg

router = APIRouter()


@router.get('/cbom/')
def list_cboms(skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    records = db.query(ScanResult).order_by(ScanResult.id.desc()).offset(skip).limit(limit).all()
    return [{'scan_id': s.id, 'target': s.target, 'quantum_status': s.quantum_status,
             'scanned_at': s.scanned_at.isoformat(), 'serial_number': s.cbom_json['serialNumber']} for s in records]


@router.get('/cbom/{scan_id}')
def get_cbom(scan_id: int, db: Session = Depends(get_db)):
    return require_scan(db, scan_id).cbom_json


@router.get('/cbom/{scan_id}/export')
def export_cbom(scan_id: int, db: Session = Depends(get_db)):
    return Response(json.dumps(require_scan(db, scan_id).cbom_json, indent=2), media_type='application/json',
                    headers={'Content-Disposition': f'attachment; filename="cbom-{scan_id}.json"'})


@router.get('/certificates/{scan_id}')
def get_receipt(scan_id: int, db: Session = Depends(get_db)):
    return require_scan(db, scan_id).certificate_json


@router.get('/certificates/{scan_id}/badge')
def get_badge(scan_id: int, db: Session = Depends(get_db)):
    record = require_scan(db, scan_id)
    return Response(generate_badge_svg(record.quantum_status, record.target, record.risk_score),
                    media_type='image/svg+xml', headers={'Content-Disposition': f'attachment; filename="assessment-{scan_id}.svg"'})
