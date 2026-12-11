"""Single-handshake TLS inventory with explicit trust and evidence limits."""
import socket
import ssl
import time
from math import ceil, floor
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448

import config
from targets import normalize_target, resolve_target, TargetRejected


@dataclass
class TLSScanData:
    target: str
    port: int
    tls_version: str = "UNKNOWN"
    cipher_suite: str = "UNKNOWN"
    key_exchange: str = "UNKNOWN"
    key_exchange_source: Optional[str] = None
    tls_library: str = ssl.OPENSSL_VERSION
    signature_alg: str = "UNKNOWN"
    cert_type: str = "UNKNOWN"
    key_size: int = 0
    cert_expiry: str = "UNKNOWN"
    cert_subject: str = "UNKNOWN"
    cert_issuer: str = "UNKNOWN"
    cert_valid: bool = False
    days_until_expiry: Optional[int] = None
    cert_not_before: Optional[str] = None
    certificate_sha256: Optional[str] = None
    subject_alt_names: list = field(default_factory=list)
    resolved_ip: Optional[str] = None
    verification_error: Optional[str] = None
    failure_reason: Optional[str] = None
    evidence_notes: list = field(default_factory=list)
    scanned_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: float = 0
    raw_cert_der: Optional[bytes] = field(default=None, repr=False)
    error: Optional[str] = None

    def to_dict(self):
        result = asdict(self)
        result.pop("raw_cert_der")
        return result


def _context(verify=True):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _handshake(result, entry, ctx, deadline):
    family, kind, protocol, address = entry
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("TLS scan deadline exceeded")
    with socket.socket(family, kind, protocol) as sock:
        sock.settimeout(remaining)
        sock.connect(address)
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        with ctx.wrap_socket(sock, server_hostname=result.target) as tls:
            result.tls_version = tls.version() or "UNKNOWN"
            cipher = tls.cipher()
            result.cipher_suite = cipher[0] if cipher else "UNKNOWN"
            if result.tls_version == "TLSv1.3":
                group_reader = getattr(tls, 'group', None)
                group = group_reader() if group_reader else None
                if group:
                    result.key_exchange = group
                    result.key_exchange_source = 'negotiated_group'
            else:
                metadata = next((item for item in ctx.get_ciphers() if item['name'] == result.cipher_suite), {})
                result.key_exchange = _extract_kex(result.tls_version, metadata.get('kea'))
                if result.key_exchange != "UNKNOWN":
                    result.key_exchange_source = 'cipher_metadata'
            result.resolved_ip = address[0]
            der = tls.getpeercert(binary_form=True)
            if not der:
                raise ValueError("The peer supplied no certificate")
            result.raw_cert_der = der
            _parse_certificate(result, der)


def scan_tls(target: str, port: int = 443, timeout: Optional[float] = None) -> TLSScanData:
    target = normalize_target(target)
    result = TLSScanData(target=target, port=port)
    started = time.monotonic()
    timeout = config.SCAN_TIMEOUT if timeout is None else timeout
    deadline = started + timeout
    try:
        addresses = resolve_target(target, port)
        last_error = None
        for entry in addresses:
            try:
                _handshake(result, entry, _context(), deadline)
                result.cert_valid = True
                last_error = None
                break
            except ssl.SSLCertVerificationError as exc:
                # Inspect the same IP without trust only to report the invalid cert.
                result.verification_error = str(exc)[:300]
                _handshake(result, entry, _context(verify=False), deadline)
                result.cert_valid = False
                last_error = None
                break
            except (OSError, ValueError) as exc:
                last_error = exc
        if last_error:
            raise last_error
        if result.key_exchange == "UNKNOWN":
            if result.tls_version == "TLSv1.3":
                result.evidence_notes.append("This runtime did not report the TLS 1.3 key exchange group. The cipher name cannot establish quantum resistance.")
            else:
                result.evidence_notes.append("The TLS library did not identify a recognized key exchange for this connection.")
        result.evidence_notes.append("Observed one negotiated connection and the leaf certificate. This is not a full protocol/cipher enumeration, revocation check, or compliance certification.")
    except TargetRejected:
        raise
    except (OSError, ValueError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"[:300]
        result.failure_reason = _failure_reason(exc)
    finally:
        result.duration_ms = round((time.monotonic() - started) * 1000, 1)
    return result


def _parse_certificate(result, der):
    cert = x509.load_der_x509_certificate(der)
    oid = cert.signature_algorithm_oid
    name = getattr(oid, '_name', None)
    result.signature_alg = name if name and name != 'Unknown OID' else oid.dotted_string
    result.cert_subject = cert.subject.rfc4514_string()
    result.cert_issuer = cert.issuer.rfc4514_string()
    result.cert_expiry = cert.not_valid_after_utc.isoformat()
    result.cert_not_before = cert.not_valid_before_utc.isoformat()
    remaining = (cert.not_valid_after_utc - datetime.now(timezone.utc)).total_seconds() / 86400
    result.days_until_expiry = ceil(remaining) if remaining > 0 else floor(remaining)
    result.certificate_sha256 = cert.fingerprint(hashes.SHA256()).hex()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        result.subject_alt_names = [str(x.value) for x in san]
    except x509.ExtensionNotFound:
        pass
    try:
        key = cert.public_key()
    except UnsupportedAlgorithm:
        result.evidence_notes.append('The certificate public-key algorithm is unsupported by this runtime and was not classified.')
        return
    for key_class, name in [(rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "ECC"), (dsa.DSAPublicKey, "DSA"), (ed25519.Ed25519PublicKey, "Ed25519"), (ed448.Ed448PublicKey, "Ed448")]:
        if isinstance(key, key_class):
            result.cert_type = name
            result.key_size = getattr(key, "key_size", 256 if name == "Ed25519" else 448)
            break


def _extract_kex(tls_version: str, key_exchange: Optional[str]) -> str:
    if tls_version not in {'TLSv1', 'TLSv1.1', 'TLSv1.2'}:
        return 'UNKNOWN'
    return {'kx-rsa': 'RSA', 'kx-ecdhe': 'ECDHE', 'kx-dhe': 'DHE',
            'kx-ecdh': 'ECDH', 'kx-dh': 'DH'}.get(key_exchange, 'UNKNOWN')


def _failure_reason(error):
    if isinstance(error, socket.gaierror):
        return 'dns'
    if isinstance(error, TimeoutError):
        return 'timeout'
    if isinstance(error, ConnectionRefusedError):
        return 'refused'
    if isinstance(error, ssl.SSLError):
        return 'tls'
    return 'connection'
