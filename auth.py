"""Account sign-in, server-side sessions and bounded account workloads."""
import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass
from threading import BoundedSemaphore

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import config
from db import Account, LoginSession, RateWindow, ScanResult, get_db


router = APIRouter(prefix='/api/auth', tags=['Accounts'])
SESSION_SECONDS = 12 * 60 * 60
SCANS_PER_HOUR = 12
password_workers = BoundedSemaphore(2)


@dataclass(frozen=True)
class Access:
    account_id: int | None = None
    admin: bool = False


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=128)


def scans_for(db, access):
    query = db.query(ScanResult)
    if not access.admin:
        query = query.filter(ScanResult.owner_id == access.account_id)
    return query


def secure_cookie(request):
    return bool(os.getenv('RAILWAY_ENVIRONMENT_ID')) or request.url.scheme == 'https'


def _cookie_name(request):
    return '__Host-qs-session' if secure_cookie(request) else 'qs-session'


def _token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _active_session(request, db):
    token = request.cookies.get(_cookie_name(request), '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
        return None
    session = db.get(LoginSession, _token_digest(token))
    if session and session.expires_at > time.time():
        return session
    return None


def require_access(request: Request, db: Session = Depends(get_db)):
    key = request.headers.get('x-api-key', '')
    if config.API_KEY and hmac.compare_digest(key.encode(), config.API_KEY.encode()):
        return Access(admin=True)
    if config.ACCOUNTS_ENABLED:
        session = _active_session(request, db)
        if session is not None:
            return Access(session.account_id)
        raise HTTPException(401, 'Sign in to access your scans.')
    if config.API_KEY:
        raise HTTPException(401, 'A valid API key is required')
    return Access()


def reserve_quota(db, limits, interval):
    """Persist counters atomically so parallel requests share the same quota."""
    now = int(time.time())
    expires_at = (now // interval + 1) * interval
    db.execute(delete(RateWindow).where(RateWindow.expires_at <= now))
    for bucket, maximum in limits:
        statement = insert(RateWindow).values(bucket=bucket, expires_at=expires_at, count=1)
        statement = statement.on_conflict_do_update(
            index_elements=[RateWindow.bucket, RateWindow.expires_at],
            set_={'count': RateWindow.count + 1},
            where=RateWindow.count < maximum,
        )
        if not db.execute(statement).rowcount:
            db.rollback()
            raise HTTPException(429, 'Limit reached. Please try again later.',
                                headers={'Retry-After': str(expires_at - now)})
    db.commit()


def _username(credentials):
    username = credentials.username.lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{2,31}', username):
        raise HTTPException(400, 'Use 3–32 letters, numbers, underscores or hyphens for your username.')
    return username


def _password_hash(password, salt):
    if not password_workers.acquire(blocking=False):
        raise HTTPException(429, 'Sign-in is busy. Please try again in a few seconds.', headers={'Retry-After': '5'})
    try:
        return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2).hex()
    finally:
        password_workers.release()


def start_session(request, response, db, account):
    previous = _active_session(request, db)
    if previous:
        db.delete(previous)
    db.execute(delete(LoginSession).where(LoginSession.expires_at <= int(time.time())))
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=_token_digest(token), account_id=account.id,
                        expires_at=int(time.time()) + SESSION_SECONDS))
    db.commit()
    response.set_cookie(_cookie_name(request), token, max_age=SESSION_SECONDS, path='/',
                        secure=secure_cookie(request), httponly=True, samesite='strict')
    return {'username': account.username if account.password_hash else 'Google account'}


@router.post('/register', status_code=201)
def register(credentials: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    if not config.ACCOUNTS_ENABLED or not config.SIGNUP_ENABLED or not config.PASSWORD_LOGIN_ENABLED:
        raise HTTPException(403, 'Account registration is closed.')
    username = _username(credentials)
    if len(credentials.password) < 15:
        raise HTTPException(400, 'Choose a password of at least 15 characters.')
    reserve_quota(db, [('register:all', 30)], 3600)
    salt = secrets.token_bytes(16)
    account = Account(username=username, password_hash=f'{salt.hex()}:{_password_hash(credentials.password, salt)}')
    db.add(account)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, 'Choose a different username.') from exc
    return start_session(request, response, db, account)


@router.post('/login')
def login(credentials: Credentials, request: Request, response: Response, db: Session = Depends(get_db)):
    if not config.ACCOUNTS_ENABLED or not config.PASSWORD_LOGIN_ENABLED:
        raise HTTPException(403, 'Password sign-in is disabled.')
    username = _username(credentials)
    reserve_quota(db, [('login:all', 120), (f'login:{username}', 8)], 900)
    account = db.query(Account).filter_by(username=username).one_or_none()
    has_password = account is not None and bool(account.password_hash)
    salt, expected = account.password_hash.split(':') if has_password else ('00' * 16, '00' * 64)
    matches = hmac.compare_digest(_password_hash(credentials.password, bytes.fromhex(salt)), expected)
    if not has_password or not matches:
        raise HTTPException(401, 'Username or password is incorrect.')
    return start_session(request, response, db, account)


@router.get('/me')
def current_account(request: Request, db: Session = Depends(get_db)):
    session = _active_session(request, db) if config.ACCOUNTS_ENABLED else None
    if session:
        account = db.get(Account, session.account_id)
        if account:
            return {'username': account.username if account.password_hash else 'Google account'}
    return {'username': None}


@router.post('/logout')
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    session = _active_session(request, db)
    if session:
        db.delete(session)
        db.commit()
    response.delete_cookie(_cookie_name(request), path='/', secure=secure_cookie(request),
                           httponly=True, samesite='strict')
    return {'signed_out': True}
