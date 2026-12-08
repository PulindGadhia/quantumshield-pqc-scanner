"""SQLite persistence with explicit transactions and independent request sessions."""
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, Text, DateTime, JSON, event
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


class ScanResult(Base):
    __tablename__ = 'scan_results_v2'
    id = Column(Integer, primary_key=True)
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
    Base.metadata.create_all(engine)


def get_db():
    with SessionLocal() as session:
        yield session
