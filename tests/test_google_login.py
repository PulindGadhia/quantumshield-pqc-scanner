from urllib.parse import parse_qs, urlsplit

import config
import google_login


BASE = 'http://testserver'
ORIGIN = {'Origin': BASE}
START = '/api/auth/google/start'
CALLBACK = '/api/auth/google/callback'


def configure(monkeypatch):
    monkeypatch.setattr(config, 'ACCOUNTS_ENABLED', True)
    monkeypatch.setattr(config, 'GOOGLE_CLIENT_ID', 'test-client.apps.googleusercontent.com')
    monkeypatch.setattr(config, 'GOOGLE_CLIENT_SECRET', 'test-secret')
    monkeypatch.setattr(config, 'GOOGLE_REDIRECT_URI', BASE + CALLBACK)


def begin(client):
    response = client.post(START, headers=ORIGIN)
    assert response.status_code == 200
    assert 'HttpOnly' in response.headers['set-cookie']
    assert 'SameSite=lax' in response.headers['set-cookie']
    redirect = urlsplit(response.json()['authorization_url'])
    assert redirect.netloc == 'accounts.google.com'
    parameters = parse_qs(redirect.query)
    assert parameters['redirect_uri'] == [BASE + CALLBACK]
    assert parameters['scope'] == ['openid']
    assert parameters['code_challenge_method'] == ['S256']
    assert 'client_secret' not in parameters and 'code_verifier' not in parameters
    return parameters


def finish(client, parameters):
    return client.get(CALLBACK, params={'code': 'provider-code', 'state': parameters['state'][0]},
                      follow_redirects=False)


def test_google_reuses_account_without_linking_password_accounts(client, monkeypatch, mock_scan):
    configure(monkeypatch)
    calls = []

    def verify(code, verifier, nonce):
        assert code == 'provider-code'
        assert len(verifier) >= 43
        calls.append(nonce)
        return 'stable-google-subject'

    monkeypatch.setattr(google_login, '_verified_subject', verify)
    params = begin(client)
    result = finish(client, params)
    assert result.status_code == 303 and result.headers['location'] == '/'
    assert calls == params['nonce']
    assert client.get('/api/auth/me').json() == {'username': 'Google account'}
    assert finish(client, params).headers['location'] == '/?signin=expired'
    assert client.post('/api/scan/', headers=ORIGIN, json={'target': 'example.com'}).status_code == 200
    assert client.post('/api/auth/logout', headers=ORIGIN).status_code == 200
    assert client.get('/api/scan/').status_code == 401
    monkeypatch.setattr(config, 'SIGNUP_ENABLED', False)
    assert finish(client, begin(client)).headers['location'] == '/'
    assert client.get('/api/scan/').json()['total'] == 1


def test_invalid_state_and_invalid_identity_do_not_create_a_session(client, monkeypatch):
    configure(monkeypatch)
    params = begin(client)
    client.cookies.clear()
    assert finish(client, params).headers['location'] == '/?signin=expired'

    def invalid_identity(*args):
        raise ValueError('Invalid token')

    monkeypatch.setattr(google_login, '_verified_subject', invalid_identity)
    params = begin(client)
    state = params['state'][0]
    assert finish(client, params).headers['location'] == '/?signin=failed'
    client.cookies.set('qs-google', state, path=CALLBACK)
    assert finish(client, params).headers['location'] == '/?signin=expired'
    assert client.get('/api/auth/me').json() == {'username': None}


def test_password_controls_and_google_signup_setting(client, monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(config, 'PASSWORD_LOGIN_ENABLED', False)
    monkeypatch.setattr(config, 'SIGNUP_ENABLED', False)
    credentials = {'username': 'tester', 'password': 'a long test password'}
    assert client.get('/health').json()['google_login_enabled'] is True
    for path in ('/api/auth/register', '/api/auth/login'):
        assert client.post(path, headers=ORIGIN, json=credentials).status_code == 403
    monkeypatch.setattr(google_login, '_verified_subject', lambda *_: 'new-subject')
    assert finish(client, begin(client)).headers['location'] == '/?signin=closed'
