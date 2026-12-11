"""Google OAuth authorization-code flow using server-side token verification."""
import base64
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import urlencode, urlsplit

import requests
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from google.auth import exceptions as google_errors
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import config
from auth import reserve_quota, secure_cookie, start_session
from db import Account, GoogleIdentity, GoogleLoginAttempt, get_db


router = APIRouter(prefix='/api/auth/google', tags=['Accounts'])
CALLBACK_PATH = '/api/auth/google/callback'
GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token'
ATTEMPT_SECONDS = 300


def enabled():
    return config.ACCOUNTS_ENABLED and all((
        config.GOOGLE_CLIENT_ID, config.GOOGLE_CLIENT_SECRET, config.GOOGLE_REDIRECT_URI
    ))


def validate_configuration():
    values = (config.GOOGLE_CLIENT_ID, config.GOOGLE_CLIENT_SECRET, config.GOOGLE_REDIRECT_URI)
    if not any(values):
        return
    if not all(values):
        raise RuntimeError('Google sign-in requires a client ID, a client secret and a redirect URI')
    uri = urlsplit(config.GOOGLE_REDIRECT_URI)
    local_http = uri.scheme == 'http' and uri.hostname in {'localhost', '127.0.0.1', '::1'}
    if (not uri.hostname or not (uri.scheme == 'https' or local_http)
        or uri.username or uri.password or uri.query or uri.fragment or uri.path != CALLBACK_PATH):
        raise RuntimeError(f'Google sign-in requires an HTTPS redirect URI ending in {CALLBACK_PATH}; HTTP is only for localhost')


def _flow_cookie(request):
    return '__Secure-qs-google' if secure_cookie(request) else 'qs-google'


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _oauth_redirect(request, error=None):
    destination = '/?signin=' + error if error else '/'
    response = RedirectResponse(destination, status_code=303)
    response.delete_cookie(_flow_cookie(request), path=CALLBACK_PATH, httponly=True,
                           secure=secure_cookie(request), samesite='lax')
    return response


@router.post('/start')
def start(request: Request, response: Response, db: Session = Depends(get_db)):
    if not enabled():
        raise HTTPException(404, 'Google sign-in is not configured.')
    redirect = urlsplit(config.GOOGLE_REDIRECT_URI)
    if request.headers.get('origin') != f'{redirect.scheme}://{redirect.netloc}':
        raise HTTPException(400, 'Open QuantumShield at its configured website address to use Google sign-in.')
    reserve_quota(db, [('google-start:all', 120)], ATTEMPT_SECONDS)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    now = int(time.time())
    db.execute(delete(GoogleLoginAttempt).where(GoogleLoginAttempt.expires_at <= now))
    db.add(GoogleLoginAttempt(state_hash=_digest(state), verifier=verifier,
                              nonce=nonce, expires_at=now + ATTEMPT_SECONDS))
    db.commit()
    response.set_cookie(_flow_cookie(request), state, path=CALLBACK_PATH,
                        max_age=ATTEMPT_SECONDS, httponly=True, secure=secure_cookie(request), samesite='lax')
    params = {
        'client_id': config.GOOGLE_CLIENT_ID,
        'redirect_uri': config.GOOGLE_REDIRECT_URI,
        'response_type': 'code',
        'scope': 'openid',
        'state': state,
        'nonce': nonce,
        'code_challenge_method': 'S256',
        'code_challenge': challenge,
    }
    return {'authorization_url': f'{GOOGLE_AUTH_URL}?{urlencode(params)}'}


class _TimedGoogleRequest(GoogleRequest):
    def __call__(self, *args, **kwargs):
        kwargs['timeout'] = 8
        return super().__call__(*args, **kwargs)


def _verified_subject(code, verifier, nonce):
    with requests.Session() as session:
        tokens = session.post(GOOGLE_TOKEN_URL, data={
            'code': code,
            'code_verifier': verifier,
            'client_id': config.GOOGLE_CLIENT_ID,
            'client_secret': config.GOOGLE_CLIENT_SECRET,
            'redirect_uri': config.GOOGLE_REDIRECT_URI,
            'grant_type': 'authorization_code',
        }, timeout=8, allow_redirects=False)
        tokens.raise_for_status()
        claims = id_token.verify_oauth2_token(
            tokens.json()['id_token'], _TimedGoogleRequest(session=session), config.GOOGLE_CLIENT_ID
        )
    subject = claims.get('sub')
    if (claims.get('nonce') != nonce or claims.get('azp', config.GOOGLE_CLIENT_ID) != config.GOOGLE_CLIENT_ID
        or not isinstance(subject, str) or not re.fullmatch(r'[!-~]{1,255}', subject)):
        raise ValueError('Google returned an invalid identity')
    return subject


def _google_account(db, subject):
    identity = db.get(GoogleIdentity, subject)
    if identity:
        return db.get(Account, identity.account_id)
    if not config.SIGNUP_ENABLED:
        return None
    account = Account(username='google-' + secrets.token_hex(12), password_hash='')
    try:
        db.add(account)
        db.flush()
        db.add(GoogleIdentity(subject=subject, account_id=account.id))
        db.flush()
    except IntegrityError:
        db.rollback()
        # A first sign-in from another tab may already have created this identity.
        identity = db.get(GoogleIdentity, subject)
        if identity:
            return db.get(Account, identity.account_id)
        raise
    return account


@router.get('/callback')
def callback(request: Request, db: Session = Depends(get_db)):
    if not enabled():
        raise HTTPException(404, 'Google sign-in is not configured.')
    if request.url.netloc != urlsplit(config.GOOGLE_REDIRECT_URI).netloc:
        raise HTTPException(400, 'Google sign-in returned to an unexpected website address.')
    state = request.query_params.get('state', '')
    cookie = request.cookies.get(_flow_cookie(request), '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}', state) or not hmac.compare_digest(state.encode(), cookie.encode()):
        return _oauth_redirect(request, 'expired')
    attempt = db.execute(
        delete(GoogleLoginAttempt)
        .where(GoogleLoginAttempt.state_hash == _digest(state),
               GoogleLoginAttempt.expires_at > int(time.time()))
        .returning(GoogleLoginAttempt.verifier, GoogleLoginAttempt.nonce)
    ).one_or_none()
    db.commit()
    if attempt is None:
        return _oauth_redirect(request, 'expired')
    code = request.query_params.get('code', '')
    if request.query_params.get('error') or not code or len(code) > 2048:
        return _oauth_redirect(request, 'cancelled')
    try:
        subject = _verified_subject(code, attempt.verifier, attempt.nonce)
    except (ValueError, TypeError, KeyError, requests.RequestException, google_errors.GoogleAuthError):
        return _oauth_redirect(request, 'failed')
    account = _google_account(db, subject)
    if not account:
        return _oauth_redirect(request, 'closed')
    response = _oauth_redirect(request)
    start_session(request, response, db, account)
    return response
