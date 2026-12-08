"""Real loopback TLS handshakes using disposable test keys and a private test CA."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID

import config
import tls_scanner


@contextmanager
def tls_server(tmp_path, mode):
    now=datetime.now(timezone.utc)
    key=ec.generate_private_key(ec.SECP256R1()) if mode == 'ecc' else rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'QuantumShield test CA')])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=2)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False).sign(ca_key,hashes.SHA256()))
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now+timedelta(days=1) if mode=='future' else now-timedelta(days=2))
        .not_valid_after(now-timedelta(days=1) if mode=='expired' else now+timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .sign(ca_key,hashes.SHA256()))
    cert_path=tmp_path/'cert.pem';key_path=tmp_path/'key.pem';ca_path=tmp_path/'ca.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert_path,key_path)
    if mode == 'tls12':
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(.1)
    stopped=threading.Event()
    def serve():
        while not stopped.is_set():
            try: connection,_=listener.accept()
            except socket.timeout: continue
            except OSError: break
            try:
                connection.settimeout(2)
                with ctx.wrap_socket(connection,server_side=True) as stream:
                    stream.recv(1)
            except (ssl.SSLError,OSError):
                connection.close()
    thread=threading.Thread(target=serve,daemon=True);thread.start()
    try: yield listener.getsockname()[1],ca_path
    finally: stopped.set();listener.close();thread.join(3)


@pytest.mark.parametrize('mode',['trusted','untrusted','hostname','expired','future','tls12','ecc'])
def test_real_certificate_verification(tmp_path,monkeypatch,mode):
    monkeypatch.setattr(config,'ALLOW_PRIVATE_TARGETS',True)
    with tls_server(tmp_path,mode) as (port,ca_path):
        def context(verify=True):
            ctx=ssl.create_default_context(cafile=str(ca_path) if mode!='untrusted' else None)
            if not verify:ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
            return ctx
        monkeypatch.setattr(tls_scanner,'_context',context)
        resolved=[]
        def resolve(host,port):
            resolved.append(host)
            return [(socket.AF_INET,socket.SOCK_STREAM,6,('127.0.0.1',port))]
        monkeypatch.setattr(tls_scanner,'resolve_target',resolve)
        result=tls_scanner.scan_tls('wrong.example' if mode=='hostname' else 'localhost',port,timeout=3)
        assert result.error is None,result.error
        trusted = mode in ('trusted', 'tls12', 'ecc')
        assert result.cert_valid == trusted
        assert bool(result.verification_error) == (not trusted)
        assert result.certificate_sha256
        assert result.cert_type == ('ECC' if mode == 'ecc' else 'RSA')
        assert result.key_size == (256 if mode == 'ecc' else 2048)
        if mode == 'tls12':
            assert result.tls_version == 'TLSv1.2'
            assert result.key_exchange == 'ECDHE'
        assert result.subject_alt_names==['localhost']
        assert len(resolved)==1 # Verification fallback must not perform a second DNS lookup.
        if mode=='expired':assert result.days_until_expiry<0
