import hashlib
import json
from pathlib import Path
import threading

from jsonschema import Draft7Validator, FormatChecker
import config
from certificate_engine import generate_badge_svg
from tls_scanner import TLSScanData


def create(client, target='example.com'):
    response = client.post('/api/scan/', json={'target':target})
    assert response.status_code == 200, response.text
    return response.json()


def test_dashboard_is_served_offline(client):
    response = client.get('/')
    assert response.status_code == 200
    assert '/static/app.js' in response.text
    assert 'unpkg.com' not in response.text
    assert "script-src 'self'" in response.headers['content-security-policy']
    assert client.get('/static/app.js').status_code == 200
    assert client.get('/health').json()['status'] == 'ok'


def test_full_scan_roundtrip_artifacts_and_deletion(client, mock_scan):
    result = create(client)
    scan_id = result['id']
    restored = client.get(f'/api/scan/{scan_id}').json()
    assert restored == result
    assert not restored['is_compliant']
    assert result['risk_score'] == 50
    cbom = client.get(f'/api/cbom/{scan_id}/export')
    assert cbom.json() == result['cbom']
    assert 'attachment' in cbom.headers['content-disposition']
    assert client.get('/api/cbom/').json()[0]['scan_id'] == scan_id
    receipt = client.get(f'/api/certificates/{scan_id}').json()
    checksum = receipt.pop('fingerprint')
    assert hashlib.sha256(json.dumps(receipt,sort_keys=True).encode()).hexdigest() == checksum
    assert client.get(f'/api/certificates/{scan_id}/badge').headers['content-type'].startswith('image/svg+xml')
    assert client.delete(f'/api/scan/{scan_id}').status_code == 200
    for path in [f'/api/scan/{scan_id}',f'/api/cbom/{scan_id}',f'/api/certificates/{scan_id}']:
        assert client.get(path).status_code == 404


def test_cbom_validates_against_official_schema(client, mock_scan):
    cbom = create(client)['cbom']
    schema=json.loads((Path(__file__).parent/'schemas'/'bom-1.6.schema.json').read_text())
    Draft7Validator(schema, format_checker=FormatChecker()).validate(cbom)


def test_batch_is_bounded_and_keeps_partial_results(client, mock_scan, monkeypatch):
    from targets import TargetRejected
    def scan(target, port):
        if target == 'localhost': raise TargetRejected('Private target')
        return mock_scan(target, port)
    monkeypatch.setattr('scan.scan_tls',scan)
    result=client.post('/api/scan/batch', json={'targets':[{'target':'example.com'}, {'target':'localhost'}]}).json()
    assert result['items'][0]['result']['id']
    assert result['items'][1]['status_code'] == 400
    assert client.post('/api/scan/batch', json={'targets':[{'target':'example.com'}]*11}).status_code == 422


def test_failed_scan_excluded_from_average(client, mock_scan, monkeypatch):
    create(client)
    monkeypatch.setattr('scan.scan_tls', lambda target,port:TLSScanData(target,port,error='timeout'))
    failed=create(client,'unreachable.example')
    assert failed['risk_score'] is None and failed['quantum_status']=='UNKNOWN'
    stats=client.get('/api/dashboard/stats').json()
    assert stats['avg_risk_score']==50
    assert stats['failed_scans']==1
    assert stats['risk_distribution']['UNKNOWN']==1


def test_comparison_identifies_scoring_policy_changes(client, mock_scan, monkeypatch):
    from dataclasses import replace
    from scan import validate_quantum_safety

    with monkeypatch.context() as previous_policy:
        previous_policy.setattr('scan.validate_quantum_safety', lambda *args, **kwargs:
            replace(validate_quantum_safety(*args, **kwargs), policy_version='2.0.0', risk_score=35))
        first = create(client)
    current = create(client)
    comparison = client.get(f"/api/scan/{current['id']}/compare").json()
    assert comparison['previous_scan_id'] == first['id']
    assert comparison['policy_changed'] is True
    assert comparison['risk_delta'] is None


def test_filters_pagination_comparison_and_csv(client, mock_scan, monkeypatch):
    first=create(client)
    second=create(client,'other.example')
    def changed(target,port):
        data=mock_scan(target,port);data.cert_valid=False;return data
    monkeypatch.setattr('scan.scan_tls',changed)
    third=create(client)
    response=client.get('/api/scan/?target=example.com&limit=1').json()
    assert response['total']==2 and response['items'][0]['id']==third['id']
    assert client.get('/api/scan/?risk=HIGH').json()['total']==1
    comparison=client.get(f"/api/scan/{third['id']}/compare").json()
    assert comparison['previous_scan_id']==first['id']
    assert comparison['risk_delta']==40
    assert client.get(f"/api/scan/{second['id']}/compare").json()['previous_scan_id'] is None
    csv=client.get('/api/scan/export.csv?target=other').text
    assert 'other.example' in csv and 'example.com' not in csv


def test_badge_escapes_external_text():
    badge=generate_badge_svg('UNKNOWN','<script>alert(1)</script>',None)
    assert '<script>' not in badge
    assert '&lt;script&gt;' in badge
    assert 'unscored' in badge


def test_auth_origin_and_host_guards(client, monkeypatch):
    monkeypatch.setattr(config,'API_KEY','test-key')
    assert client.get('/api/scan/').status_code==401
    assert client.get('/api/scan/',headers={'X-API-Key':'test-key'}).status_code==200
    assert client.get('/api/scan/',headers={'X-API-Key':'test-key','Origin':'https://evil.example'}).status_code==403
    assert client.get('/health',headers={'Host':'evil.example'}).status_code==400


def test_validation_rejects_url_and_invalid_port(client):
    assert client.post('/api/scan/',json={'target':'https://example.com'}).status_code==422
    assert client.post('/api/scan/',json={'target':'example.com','port':0}).status_code==422
    assert client.get('/api/scan/?limit=999').status_code==422


def test_capacity_returns_retry_header(client, monkeypatch):
    import scan
    semaphore=threading.BoundedSemaphore(1)
    semaphore.acquire()
    monkeypatch.setattr(scan,'slots',semaphore)
    response=client.post('/api/scan/',json={'target':'example.com'})
    assert response.status_code==429
    assert response.headers['retry-after']=='5'


def test_slow_scan_does_not_block_health(client, mock_scan, monkeypatch):
    entered=threading.Event();release=threading.Event()
    def slow(target,port):
        entered.set();assert release.wait(5);return mock_scan(target,port)
    monkeypatch.setattr('scan.scan_tls',slow)
    responses=[]
    thread=threading.Thread(target=lambda:responses.append(client.post('/api/scan/',json={'target':'example.com'})))
    thread.start()
    try:
        assert entered.wait(3)
        assert client.get('/health').status_code==200
    finally:
        release.set();thread.join(5)
    assert responses[0].status_code==200
