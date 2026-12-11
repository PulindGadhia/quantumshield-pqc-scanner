import config


ORIGIN = {'Origin': 'http://testserver'}
PASSWORD = 'abc example passphrase xyz'


def register(client, username):
    return client.post('/api/auth/register', headers=ORIGIN,
                       json={'username': username, 'password': PASSWORD})


def logout(client):
    result = client.post('/api/auth/logout', headers=ORIGIN)
    assert result.status_code == 200


def test_accounts_isolate_reports_and_revoke_sessions(client, monkeypatch, mock_scan):
    monkeypatch.setattr(config, 'API_KEY', 'admin-key')
    legacy = client.post('/api/scan/', headers={'X-API-Key': 'admin-key'},
                         json={'target': 'example.net'}).json()['id']
    monkeypatch.setattr(config, 'ACCOUNTS_ENABLED', True)
    assert client.get('/api/scan/').status_code == 401
    assert register(client, 'Alice').status_code == 201
    old_cookie = client.cookies.get('qs-session')
    assert client.get('/api/auth/me').json() == {'username': 'alice'}
    assert client.get(f'/api/scan/{legacy}').status_code == 404
    scan = client.post('/api/scan/', headers=ORIGIN, json={'target': 'example.net'})
    assert scan.status_code == 200
    owned = scan.json()['id']
    assert client.get(f'/api/cbom/{owned}/export').status_code == 200
    assert client.get(f'/api/scan/{owned}/compare').json()['previous_scan_id'] is None
    assert client.delete(f'/api/scan/{owned}').status_code == 403
    logout(client)
    assert client.get('/api/scan/', headers={'Cookie': f'qs-session={old_cookie}'}).status_code == 401

    assert register(client, 'Bob').status_code == 201
    assert client.get('/api/dashboard/stats').json()['total_scans'] == 0
    assert client.get('/api/scan/').json()['items'] == []
    assert client.get('/api/cbom/').json() == []
    assert 'example.net' not in client.get('/api/scan/export.csv').text
    for path in (f'/api/scan/{owned}', f'/api/scan/{owned}/compare', f'/api/cbom/{owned}/export',
                 f'/api/certificates/{owned}', f'/api/certificates/{owned}/badge'):
        assert client.get(path).status_code == 404
    assert client.delete(f'/api/scan/{owned}', headers=ORIGIN).status_code == 404
    assert client.get(f'/api/scan/{legacy}', headers={'X-API-Key': 'admin-key'}).status_code == 200

    logout(client)
    rejected = client.post('/api/auth/login', headers=ORIGIN,
                           json={'username': 'alice', 'password': 'incorrect password'})
    assert rejected.status_code == 401
    login = client.post('/api/auth/login', headers=ORIGIN,
                        json={'username': 'alice', 'password': PASSWORD})
    assert login.status_code == 200
    assert 'HttpOnly' in login.headers['set-cookie'] and 'SameSite=strict' in login.headers['set-cookie']
    assert client.cookies.get('qs-session') != old_cookie
    assert client.get(f'/api/scan/{owned}').status_code == 200


def test_registration_validation_and_account_scan_limits(client, monkeypatch, mock_scan):
    import scan
    monkeypatch.setattr(config, 'ACCOUNTS_ENABLED', True)
    monkeypatch.setattr(scan, 'SCANS_PER_HOUR', 1)
    invalid = 'private-value-' * 12
    response = client.post('/api/auth/register', headers=ORIGIN, json={'username': 'alice', 'password': invalid})
    assert response.status_code == 422
    assert invalid not in response.text
    assert client.post('/api/auth/login', json={'username': 'alice', 'password': PASSWORD}).status_code == 403
    assert register(client, 'alice').status_code == 201
    assert client.post('/api/scan/', headers=ORIGIN, json={'target': 'example.net', 'port': 444}).status_code == 400
    first = client.post('/api/scan/', headers=ORIGIN, json={'target': 'example.net'})
    assert first.status_code == 200
    assert client.delete(f"/api/scan/{first.json()['id']}", headers=ORIGIN).status_code == 200
    limited = client.post('/api/scan/', headers=ORIGIN, json={'target': 'example.net'})
    assert limited.status_code == 429 and int(limited.headers['retry-after']) > 0
    monkeypatch.setattr(config, 'SIGNUP_ENABLED', False)
    assert register(client, 'bob').status_code == 403
