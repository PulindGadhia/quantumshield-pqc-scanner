import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import config
from db import Base, get_db
from main import app
from tls_scanner import TLSScanData


@pytest.fixture
def client(monkeypatch):
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    def database():
        with sessions() as db:
            yield db
    app.dependency_overrides[get_db] = database
    monkeypatch.setattr(config, 'API_KEY', '')
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
    engine.dispose()


@pytest.fixture
def mock_scan(monkeypatch):
    def scanner(target, port):
        return TLSScanData(target, port, tls_version='TLSv1.3', cipher_suite='TLS_AES_256_GCM_SHA384',
            signature_alg='sha256WithRSAEncryption', cert_type='RSA', key_size=2048,
            cert_expiry='2030-01-01T00:00:00+00:00', cert_subject=f'CN={target}',
            cert_issuer='CN=Test CA', cert_valid=True, days_until_expiry=90,
            evidence_notes=['TLS 1.3 group is unknown.'])
    monkeypatch.setattr('scan.scan_tls', scanner)
    return scanner
