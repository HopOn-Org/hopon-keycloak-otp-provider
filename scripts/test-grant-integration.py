"""Isolated Keycloak 26.8.2 integration test; never sends real OTPs or touches live realm data.
Run after mvn package: python scripts/test-grant-integration.py
Requires Docker image quay.io/keycloak/keycloak:26.8.2 (or --image).
"""
import argparse
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument('--image', default='quay.io/keycloak/keycloak:26.8.2')
args = parser.parse_args()
ROOT = Path(__file__).resolve().parents[1]
BASE = 'http://localhost:18080/realms/ticket-test'
CLIENT = 'hopon-passenger-app'
DRIVER = 'hopon-driver-app'
GRANT = 'urn:hopon:params:oauth:grant-type:login-ticket'
secret = secrets.token_urlsafe(32)
name = 'hopon-ticket-test-' + secrets.token_hex(4)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

class Identity(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        if self.headers.get('X-HopOn-Internal-Token') != secret:
            self.send_error(403); return
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/internal/auth/otp/request':
            result = {'otp_session_id': 'fixture'}
        elif self.path == '/internal/auth/otp/verify':
            user = {'111111': 'disabled', '222222': 'no-role', '333333': 'deleted', '555555': 'incomplete'}.get(body['otp_code'], 'passenger')
            if body.get('client_id') == DRIVER:
                user = {'600001': 'pending-driver', '600002': 'driver-no-role',
                        '600003': 'driver-disabled', '600004': 'driver-incomplete'}.get(body['otp_code'], 'driver')
            result = {'status': 'EXISTING', 'keycloak_user_id': user}
            if body['otp_code'] == '444444': result = {'status': 'NEW', 'registration_proof': 'test-proof'}
        elif self.path == '/internal/auth/passenger/register':
            result = {'keycloak_user_id': 'passenger'}
        elif self.path == '/internal/auth/driver/register':
            assert body.get('client_id') == DRIVER
            result = {'keycloak_user_id': 'driver'}
        else:
            self.send_error(404); return
        data = json.dumps(result).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(data)

def request(path, body=None, form=False, base=BASE):
    data = None if body is None else (urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode())
    headers = {'Content-Type': 'application/x-www-form-urlencoded' if form else 'application/json'}
    req = urllib.request.Request(base + path, data=data, headers=headers)
    try:
        response = opener.open(req, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    raw = response.read()
    return response.status, json.loads(raw) if raw else {}

def fixture(realm):
    representation = {'realm': realm, 'enabled': True, 'sslRequired': 'none',
        'revokeRefreshToken': True, 'refreshTokenMaxReuse': 0,
        'roles': {'realm': [{'name': 'PASSENGER'}, {'name': 'DRIVER'}]},
        'users': [{'id': user if realm == 'ticket-test' else realm + '-' + user, 'username': user, 'enabled': user != 'disabled',
            'firstName': '' if user == 'incomplete' else 'Test', 'lastName': '' if user == 'incomplete' else 'Passenger',
            'email': None if user == 'incomplete' else user + '@example.test', 'emailVerified': True,
            'realmRoles': [] if user == 'no-role' else ['PASSENGER']} for user in ['passenger', 'disabled', 'no-role', 'incomplete']],
        'clients': [{'clientId': CLIENT, 'publicClient': True, 'protocol': 'openid-connect',
            'standardFlowEnabled': True, 'directAccessGrantsEnabled': False,
            'attributes': {'hopon.login-ticket.enabled': 'true'},
            'defaultClientScopes': ['basic', 'profile', 'roles'],
            'protocolMappers': [{'name': 'identity-audience', 'protocol': 'openid-connect',
                'protocolMapper': 'oidc-audience-mapper', 'config': {'included.client.audience': 'hopon-identity-api', 'access.token.claim': 'true'}},
                {'name': 'passenger-roles', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-realm-role-mapper',
                 'config': {'multivalued': 'true', 'claim.name': 'realm_access.roles', 'jsonType.label': 'String', 'access.token.claim': 'true'}}]},
            {'clientId': 'hopon-identity-api', 'enabled': True, 'protocol': 'openid-connect', 'bearerOnly': True},
            {'clientId': 'other-client', 'publicClient': True, 'protocol': 'openid-connect', 'standardFlowEnabled': True}]}
    driver_client = copy.deepcopy(representation['clients'][0])
    driver_client['clientId'] = DRIVER
    representation['clients'].append(driver_client)
    for user in ['driver', 'pending-driver', 'driver-no-role', 'driver-disabled', 'driver-incomplete']:
        representation['users'].append({
            'id': user if realm == 'ticket-test' else realm + '-' + user,
            'username': user, 'enabled': user != 'driver-disabled',
            'firstName': '' if user == 'driver-incomplete' else 'Test',
            'lastName': '' if user == 'driver-incomplete' else 'Driver',
            'email': None if user == 'driver-incomplete' else user + '@example.test',
            'emailVerified': True,
            'realmRoles': ['PASSENGER'] if user == 'driver-no-role' else ['DRIVER'],
            'attributes': {'onboarding_status': ['PENDING' if user == 'pending-driver' else 'APPROVED']}})
    return representation

def proof():
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    return verifier, challenge

def ticket(code='000000', register=False, client=CLIENT):
    verifier, challenge = proof()
    body = {'otp_session_id': 'fixture', 'otp_code': code, 'code_challenge': challenge}
    if client != CLIENT: body['client_id'] = client
    status, data = request('/hopon-auth/otp/verify', body)
    assert status == 200, (status, data)
    if register:
        assert data['status'] == 'NEW'
        route = '/hopon-auth/driver/register' if client == DRIVER else '/hopon-auth/passenger/register'
        status, data = request(route, {'registration_proof': data['registration_proof'],
            'first_name': 'Test', 'last_name': 'User', 'code_challenge': challenge, 'client_id': client})
        assert status == 200, (status, data)
    return data['login_ticket'], verifier

def exchange(value, verifier, client=CLIENT, **extra):
    return request('/protocol/openid-connect/token', dict(grant_type=GRANT, client_id=client,
        login_ticket=value, code_verifier=verifier, scope='openid profile', **extra), True)

def invalid(result, error='invalid_grant'):
    assert result[0] == 400 and result[1]['error'] == error, result

def decode(token):
    data = token.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(data + '=' * (-len(data) % 4)))

server = ThreadingHTTPServer(('0.0.0.0', 18081), Identity)
threading.Thread(target=server.serve_forever, daemon=True).start()
try:
    with tempfile.TemporaryDirectory(prefix='hopon-ticket-') as tmp:
        realm = Path(tmp) / 'realm.json'; realm.write_text(json.dumps(fixture('ticket-test')))
        other = Path(tmp) / 'other.json'; other.write_text(json.dumps(fixture('other-test')))
        subprocess.run(['docker', 'run', '-d', '--name', name, '--memory=768m', '-p', '127.0.0.1:18080:8080',
            '-e', 'JAVA_OPTS_KC_HEAP=-Xms128m -Xmx384m',
            '-e', 'HOPON_IDENTITY_URL=http://host.docker.internal:18081', '-e', 'HOPON_INTERNAL_TOKEN=' + secret,
            '-v', str(ROOT / 'target/hopon-keycloak-otp-provider-1.0.0.jar') + ':/opt/keycloak/providers/hopon-keycloak-otp-provider.jar:ro',
            '-v', str(realm) + ':/opt/keycloak/data/import/realm.json:ro',
            '-v', str(other) + ':/opt/keycloak/data/import/other.json:ro',
            args.image, 'start-dev', '--import-realm'], check=True, capture_output=True)
        print('Waiting for isolated Keycloak 26.8.2...', flush=True)
        for _ in range(180):
            try:
                if request('/.well-known/openid-configuration')[0] == 200: break
            except (OSError, ValueError): pass
            time.sleep(1)
        else:
            logs = subprocess.run(['docker', 'logs', name, '--tail', '30'], capture_output=True, text=True)
            print(logs.stdout + logs.stderr, flush=True)
            raise RuntimeError('Keycloak did not start')
        status, metadata = request('/.well-known/openid-configuration')
        assert GRANT in metadata['grant_types_supported']
        value, verifier = ticket()
        status, tokens = exchange(value, verifier)
        assert status == 200, (status, tokens)
        assert {'access_token', 'id_token', 'refresh_token', 'token_type', 'expires_in', 'refresh_expires_in'} <= tokens.keys()
        claims = decode(tokens['access_token'])
        assert 'hopon-identity-api' in claims['aud']
        assert 'PASSENGER' in claims['realm_access']['roles']
        assert decode(tokens['id_token'])['aud'] == CLIENT
        invalid(exchange(value, verifier))
        print('PASS tokens, audience, roles, ID token and replay rejection', flush=True)
        value, verifier = ticket()
        invalid(exchange(value, 'x' * 43)); invalid(exchange(value, verifier))
        for code in ['111111', '222222', '333333']:
            value, verifier = ticket(code); invalid(exchange(value, verifier))
        invalid(exchange('x' * 43, 'v' * 43))
        invalid(request('/protocol/openid-connect/token', {'grant_type': GRANT, 'client_id': CLIENT, 'scope': 'openid'}, True), 'invalid_request')
        print('PASS incorrect proof burns ticket; disabled, missing and non-passenger users rejected', flush=True)
        value, verifier = ticket('555555')
        status, failure = exchange(value, verifier)
        invalid((status, failure))
        assert failure.get('error_description') == 'Invalid or expired login ticket'
        logs = subprocess.run(['docker', 'logs', name], capture_output=True, text=True)
        assert 'HOPON_LOGIN_TICKET_REJECTED reason=REQUIRED_ACTION_VERIFY_PROFILE' in logs.stdout + logs.stderr
        invalid(exchange(value, verifier))
        print('PASS runtime Verify Profile trigger has safe reason code, generic OAuth response, and burns ticket', flush=True)
        value, verifier = ticket()
        invalid(request('/protocol/openid-connect/token', {'grant_type': GRANT, 'client_id': CLIENT, 'scope': 'openid profile',
            'login_ticket': value, 'code_verifier': verifier}, True, base=BASE.replace('ticket-test', 'other-test')))
        value, verifier = ticket()
        results = list(ThreadPoolExecutor(8).map(lambda _: exchange(value, verifier), range(8)))
        assert sum(result[0] == 200 for result in results) == 1, [r[0] for r in results]
        print('PASS cross-realm binding and concurrent single consumption', flush=True)
        value, verifier = ticket('444444', register=True)
        assert exchange(value, verifier)[0] == 200
        status, refreshed = request('/protocol/openid-connect/token', {'grant_type': 'refresh_token', 'client_id': CLIENT, 'refresh_token': tokens['refresh_token']}, True)
        assert status == 200, (status, refreshed)
        assert refreshed['refresh_token'] != tokens['refresh_token']
        invalid(request('/protocol/openid-connect/token', {'grant_type': 'refresh_token', 'client_id': CLIENT, 'refresh_token': tokens['refresh_token']}, True))
        # Use an independent session: replaying a refresh token can invalidate its entire token family.
        value, verifier = ticket(); _, fresh = exchange(value, verifier)
        status, data = request('/protocol/openid-connect/logout', {'client_id': CLIENT, 'refresh_token': fresh['refresh_token']}, True)
        assert status == 204, (status, data)
        invalid(request('/protocol/openid-connect/token', {'grant_type': 'refresh_token', 'client_id': CLIENT, 'refresh_token': fresh['refresh_token']}, True))
        print('PASS registration, refresh rotation, refresh replay and browser-free server logout', flush=True)
        value, verifier = ticket(client=DRIVER)
        status, driver_tokens = exchange(value, verifier, client=DRIVER)
        assert status == 200, (status, driver_tokens)
        claims = decode(driver_tokens['access_token'])
        assert 'DRIVER' in claims['realm_access']['roles']
        assert 'hopon-identity-api' in claims['aud']
        assert decode(driver_tokens['id_token'])['aud'] == DRIVER
        invalid(exchange(value, verifier, client=DRIVER))
        value, verifier = ticket('600001', client=DRIVER)
        assert exchange(value, verifier, client=DRIVER)[0] == 200
        for code in ['600002', '600003', '600004']:
            value, verifier = ticket(code, client=DRIVER)
            invalid(exchange(value, verifier, client=DRIVER))
        value, verifier = ticket(client=DRIVER)
        invalid(exchange(value, verifier, client=CLIENT))
        invalid(exchange(value, verifier, client=DRIVER))
        value, verifier = ticket()
        invalid(exchange(value, verifier, client=DRIVER))
        value, verifier = ticket('444444', register=True, client=DRIVER)
        assert exchange(value, verifier, client=DRIVER)[0] == 200
        status, driver_refreshed = request('/protocol/openid-connect/token', {
            'grant_type': 'refresh_token', 'client_id': DRIVER,
            'refresh_token': driver_tokens['refresh_token']}, True)
        assert status == 200, (status, driver_refreshed)
        assert driver_refreshed['refresh_token'] != driver_tokens['refresh_token']
        value, verifier = ticket(client=DRIVER)
        _, driver_session = exchange(value, verifier, client=DRIVER)
        status, data = request('/protocol/openid-connect/logout', {
            'client_id': DRIVER, 'refresh_token': driver_session['refresh_token']}, True)
        assert status == 204, (status, data)
        invalid(request('/protocol/openid-connect/token', {'grant_type': 'refresh_token',
            'client_id': DRIVER, 'refresh_token': driver_session['refresh_token']}, True))
        print('PASS driver tokens, pending login, role/client boundaries, registration, refresh and logout', flush=True)
        value, verifier = ticket()
        print('Waiting 62 seconds to verify actual ticket-store expiry...', flush=True)
        time.sleep(62)
        invalid(exchange(value, verifier))
        print('PASS expiry; all integration checks passed', flush=True)
finally:
    server.shutdown()
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
