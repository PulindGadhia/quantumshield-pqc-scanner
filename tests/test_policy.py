import pytest
from dataclasses import asdict
from quantum_validator import validate_quantum_safety


def assess(**kwargs):
    values = dict(tls_version='TLSv1.3', cipher_suite='TLS_AES_256_GCM_SHA384',
        key_exchange='UNKNOWN', signature_alg='sha256WithRSAEncryption', cert_type='RSA',
        key_size=2048, days_until_expiry=100, cert_valid=True)
    values.update(kwargs)
    return validate_quantum_safety(**values)


@pytest.mark.parametrize('tls', ['TLSv1.2', 'TLSv1.3'])
def test_modern_tls_not_misidentified_as_tlsv1(tls):
    result = assess(tls_version=tls)
    assert not any('Legacy TLS' in f for f in result.findings)
    assert result.quantum_status == 'NOT_PQC_READY'


@pytest.mark.parametrize('tls', ['TLSv1', 'TLSv1.0', 'TLSv1.1', 'SSLv3'])
def test_legacy_tls_is_penalized(tls):
    result = assess(tls_version=tls)
    assert any('Legacy TLS' in f for f in result.findings)
    assert result.risk_level == 'HIGH'


def test_repeated_assessments_are_identical():
    assert asdict(assess()) == asdict(assess())


def test_failed_scan_is_unscored():
    result = assess(scan_error='Connection refused')
    assert result.quantum_status == 'UNKNOWN'
    assert result.risk_score is None
    assert not result.is_compliant


def test_classical_forward_secrecy_is_not_pqc():
    result = assess(key_exchange='ECDHE')
    assert result.quantum_status == 'NOT_PQC_READY'
    assert result.hndl_exposure == 'HIGH'


def test_unknown_kex_does_not_invent_hndl_evidence():
    result = assess()
    assert result.hndl_exposure == 'UNKNOWN'
    assert not result.evidence_complete


def test_real_hybrid_evidence_is_transitional():
    result = assess(key_exchange='X25519MLKEM768')
    assert result.quantum_status == 'TRANSITIONAL'
    assert result.hndl_exposure == 'LOW'


def test_bare_hybrid_label_is_not_evidence():
    assert assess(key_exchange='HYBRID').quantum_status == 'NOT_PQC_READY'


def test_pqc_signature_does_not_make_classical_public_key_safe():
    result = assess(key_exchange='ML-KEM-768', signature_alg='ML-DSA-65')
    assert result.quantum_status == 'TRANSITIONAL'


def test_pqc_evidence_never_issues_certification():
    result = assess(key_exchange='ML-KEM-768', signature_alg='ML-DSA-65', cert_type='ML-DSA-65')
    assert result.quantum_status == 'PQC_OBSERVED'
    assert result.risk_score == 0
    assert not result.is_compliant


def test_invalid_and_expired_cert_not_overridden_by_ml():
    result = assess(cert_valid=False, days_until_expiry=-3, key_size=1024)
    assert result.risk_score == 100
    assert result.risk_level == 'HIGH'
    assert any('expired' in f for f in result.findings)


def test_ntru_is_not_a_signature_algorithm():
    result = assess(key_exchange='UNKNOWN', signature_alg='NTRU', cert_type='UNKNOWN')
    assert result.quantum_status == 'UNKNOWN'


@pytest.mark.parametrize('name', ['NOT-ML-KEM', 'ML-KEM-invalid', 'FAKEKYBER', 'ML-KEM-999'])
def test_unrecognized_kem_names_do_not_create_pqc_evidence(name):
    assert assess(key_exchange=name).quantum_status == 'NOT_PQC_READY'


def test_pqc_signature_is_not_confused_with_classical_dsa():
    result = assess(signature_alg='ML-DSA-65', cert_type='UNKNOWN')
    assert result.quantum_status == 'TRANSITIONAL'
    assert not any('Classical certificate' in finding for finding in result.findings)
    assert not result.evidence_complete


@pytest.mark.parametrize('cipher', ['AES128-SHA', 'ECDHE-RSA-AES256-SHA384', 'TLS_RSA_WITH_AES_128_CBC_SHA'])
def test_cbc_suites_are_detected_in_openssl_and_iana_names(cipher):
    assert any('Legacy cipher' in finding for finding in assess(cipher_suite=cipher).findings)


@pytest.mark.parametrize('signature', ['sha1WithRSAEncryption','ecdsa-with-SHA1','md5WithRSAEncryption'])
def test_weak_certificate_signature_hashes(signature):
    assert any('obsolete signature hash' in finding for finding in assess(signature_alg=signature).findings)
