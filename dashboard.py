"""Dashboard summaries exclude failed scans from risk averages."""
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from db import get_db, ScanResult
from auth import Access, require_access, scans_for
from scan import _scan_to_dict
from quantum_validator import POLICY_VERSION

router = APIRouter()


@router.get('/stats')
def get_stats(db: Session = Depends(get_db), access: Access = Depends(require_access)):
    scans = scans_for(db, access)
    total = scans.count()
    successful = scans.filter(ScanResult.scan_error.is_(None))
    assessed = successful.count()
    def distribution(column):
        return {k or 'UNKNOWN': v for k, v in scans.with_entities(column, func.count(ScanResult.id)).group_by(column).all()}
    quantum = {k: 0 for k in ['PQC_OBSERVED', 'TRANSITIONAL', 'NOT_PQC_READY', 'UNKNOWN']}
    quantum.update(distribution(ScanResult.quantum_status))
    risk = {k: 0 for k in ['HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']}
    risk.update(distribution(ScanResult.risk_level))
    average = successful.with_entities(func.avg(ScanResult.risk_score)).scalar()
    now = datetime.now(timezone.utc)
    expiry_limit = (now + timedelta(days=30)).isoformat()
    trends = scans.with_entities(func.date(ScanResult.scanned_at), func.count(ScanResult.id), func.avg(ScanResult.risk_score)).filter(
        ScanResult.scanned_at >= now - timedelta(days=30)).group_by(func.date(ScanResult.scanned_at)).all()
    return {'total_scans': total, 'successful_scans': assessed, 'failed_scans': total-assessed,
        'policy_version': POLICY_VERSION,
        'invalid_certificates': successful.filter(ScanResult.cert_valid.is_(False)).count(),
        'unique_targets': scans.with_entities(ScanResult.target, ScanResult.port).distinct().count(),
        'avg_risk_score': round(average, 1) if average is not None else None,
        'expiring_certificates': successful.filter(ScanResult.cert_expiry <= expiry_limit, ScanResult.cert_expiry != 'UNKNOWN').count(),
        'risk_distribution': risk, 'quantum_distribution': quantum,
        'tls_distribution': distribution(ScanResult.tls_version),
        'cert_type_distribution': distribution(ScanResult.cert_type),
        'recent_scans': [_scan_to_dict(s) for s in scans.order_by(ScanResult.id.desc()).limit(6)],
        'trend': [{'date': date, 'scans': count, 'avg_risk': round(avg, 1) if avg is not None else None} for date, count, avg in trends],
        'compliant_count': 0, 'compliance_pct': 0, 'pqc_readiness_pct': 0}


@router.get('/summary')
def get_summary(db: Session = Depends(get_db), access: Access = Depends(require_access)):
    stats = get_stats(db, access)
    return {'status': 'NO_DATA' if not stats['total_scans'] else 'REVIEW_REQUIRED',
            'total': stats['total_scans'], 'high_risk': stats['risk_distribution']['HIGH'], 'failed': stats['failed_scans']}
