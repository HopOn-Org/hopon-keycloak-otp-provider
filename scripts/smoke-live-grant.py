"""Read-only/invalid-credential smoke test of the deployed public endpoint; sends no OTP."""
import json
import subprocess
import time
import urllib.parse

BASE = 'https://4c7cs42p-8080.asse.devtunnels.ms/realms/hopon'
GRANT = 'urn:hopon:params:oauth:grant-type:login-ticket'
def call(path, form=None):
    command = ['curl.exe', '-sS', '--max-time', '8', '-w', '\n%{http_code}', BASE + path]
    if form is not None:
        command += ['-H', 'Content-Type: application/x-www-form-urlencoded', '--data', urllib.parse.urlencode(form)]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode: raise OSError('Endpoint is not ready')
    body, status = result.stdout.rsplit('\n', 1)
    return int(status), json.loads(body)

for _ in range(90):
    try:
        status, discovery = call('/.well-known/openid-configuration')
        if status == 200 and GRANT in discovery['grant_types_supported']: break
    except (OSError, ValueError, KeyError): pass
    time.sleep(2)
else: raise RuntimeError('Public grant did not become ready')
status, data = call('/protocol/openid-connect/token', {'grant_type': GRANT, 'client_id': 'hopon-passenger-app', 'scope': 'openid profile'})
assert status == 400 and data['error'] == 'invalid_request', (status, data)
status, data = call('/protocol/openid-connect/token', {'grant_type': GRANT, 'client_id': 'hopon-passenger-app', 'scope': 'openid profile',
    'login_ticket': 'a' * 43, 'code_verifier': 'b' * 43})
assert status == 400 and data['error'] == 'invalid_grant', (status, data)
print('PASS public discovery advertises ticket grant; missing parameters return invalid_request; invalid ticket returns invalid_grant')
