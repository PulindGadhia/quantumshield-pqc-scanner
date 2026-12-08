import socket
import pytest
import config
from targets import normalize_target, resolve_target, TargetRejected
from tls_scanner import _extract_kex


@pytest.mark.parametrize('value', ['https://example.com', 'example.com/path', '<svg>', 'user@example.com', 'example.com:443', 'a..com', '-bad.com', 'localhost%00', ''])
def test_malformed_targets(value):
    with pytest.raises(ValueError):
        normalize_target(value)


@pytest.mark.parametrize(('value','expected'), [(' Example.COM. ', 'example.com'), ('[2001:4860:4860::8888]', '2001:4860:4860::8888'), ('bücher.de', 'xn--bcher-kva.de')])
def test_normalization(value, expected):
    assert normalize_target(value) == expected


@pytest.mark.parametrize('ip', ['127.0.0.1','10.0.0.1','169.254.169.254','192.168.1.1','::1','fe80::1','::ffff:127.0.0.1','0.0.0.0'])
def test_ssrf_rejected(monkeypatch, ip):
    monkeypatch.setattr(config, 'ALLOW_PRIVATE_TARGETS', False)
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip,443))])
    with pytest.raises(TargetRejected):
        resolve_target('example.com',443)


def test_mixed_dns_answers_rejected(monkeypatch):
    monkeypatch.setattr(config, 'ALLOW_PRIVATE_TARGETS', False)
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **kw: [(2,1,6,'',(ip,443)) for ip in ['1.1.1.1','127.0.0.1']])
    with pytest.raises(TargetRejected): resolve_target('example.com',443)



@pytest.mark.parametrize(('version', 'metadata', 'expected'), [
    ('TLSv1.3', 'kx-any', 'UNKNOWN'),
    ('TLSv1.3', 'kx-ecdhe', 'UNKNOWN'),
    ('TLSv1.2', 'kx-ecdhe', 'ECDHE'),
    ('TLSv1.2', 'kx-rsa', 'RSA'),
    ('TLSv1.2', 'kx-rsa-psk', 'UNKNOWN'),
    ('TLSv1.2', None, 'UNKNOWN'),
])
def test_key_exchange_requires_negotiated_cipher_metadata(version, metadata, expected):
    assert _extract_kex(version, metadata) == expected


@pytest.mark.parametrize('ip', ['224.0.0.1', 'ff02::1', '::ffff:224.0.0.1'])
def test_multicast_is_never_a_scan_target(monkeypatch, ip):
    monkeypatch.setattr(config, 'ALLOW_PRIVATE_TARGETS', True)
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **kw: [(2, 1, 6, '', (ip, 443))])
    with pytest.raises(TargetRejected):
        resolve_target('example.com', 443)
