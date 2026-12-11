"""SQLite persistence with explicit transactions and independent request sessions."""
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, Text, DateTime, JSON, ForeignKey, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

url = make_url(DATABASE_URL)
if url.get_backend_name() != 'sqlite':
    raise ValueError('This release supports SQLite database URLs only')
if url.database and url.database != ':memory:':
    Path(url.database).parent.mkdir(parents=True, exist_ok=True)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False, "timeout": 30})


@event.listens_for(engine, "connect")
def configure_sqlite(connection, _):
    connection.execute('PRAGMA journal_mode=WAL')
    connection.execute('PRAGMA foreign_keys=ON')


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base = declarative_base()


class Account(Base):
    __tablename__ = 'accounts'
    id = Column(Integer, primary_key=True)
    username = Column(String(32), unique=True, nullable=False)
    password_hash = Column(String, nullable=False)


class LoginSession(Base):
    __tablename__ = 'login_sessions'
    token_hash = Column(String(64), primary_key=True)
    account_id = Column(Integer, ForeignKey('accounts.id', ondelete='CASCADE'), nullable=False)
    expires_at = Column(Integer, index=True, nullable=False)


class GoogleIdentity(Base):
    __tablename__ = 'google_identities'
    subject = Column(String(255), primary_key=True)
    account_id = Column(Integer, ForeignKey('accounts.id', ondelete='CASCADE'), unique=True, nullable=False)


class GoogleLoginAttempt(Base):
    __tablename__ = 'google_login_attempts'
    state_hash = Column(String(64), primary_key=True)
    verifier = Column(String(86), nullable=False)
    nonce = Column(String(43), nullable=False)
    expires_at = Column(Integer, index=True, nullable=False)


class RateWindow(Base):
    __tablename__ = 'rate_windows'
    bucket = Column(String, primary_key=True)
    expires_at = Column(Integer, primary_key=True, index=True)
    count = Column(Integer, nullable=False)


class ScanResult(Base):
    __tablename__ = 'scan_results_v2'
    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey('accounts.id'), index=True, nullable=True)
    target = Column(String, index=True, nullable=False)
    port = Column(Integer, nullable=False)
    scanned_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    tls_version = Column(String)
    cipher_suite = Column(String)
    key_exchange = Column(String)
    signature_alg = Column(String)
    cert_type = Column(String)
    key_size = Column(Integer)
    cert_expiry = Column(String)
    cert_subject = Column(String)
    cert_issuer = Column(String)
    cert_valid = Column(Boolean)
    quantum_status = Column(String, index=True)
    risk_level = Column(String, index=True)
    risk_score = Column(Float, nullable=True)
    is_compliant = Column(Boolean, default=False)
    badge_issued = Column(Boolean, default=False)
    scan_error = Column(Text, nullable=True)
    cbom_json = Column(JSON)
    details_json = Column(JSON)
    certificate_json = Column(JSON)
    remediation = Column(JSON)


def init_db():
    with engine.begin() as connection:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
        Base.metadata.create_all(connection)
        columns = {column[1] for column in connection.exec_driver_sql('PRAGMA table_info(scan_results_v2)')}
        if 'owner_id' not in columns:
            connection.exec_driver_sql('ALTER TABLE scan_results_v2 ADD COLUMN owner_id INTEGER REFERENCES accounts(id)')
            connection.exec_driver_sql('CREATE INDEX ix_scan_results_v2_owner_id ON scan_results_v2 (owner_id)')


def get_db():
    with SessionLocal() as session:
        yield session
