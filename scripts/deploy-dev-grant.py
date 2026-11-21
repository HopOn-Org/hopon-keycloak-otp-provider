"""Deploy the built provider to the existing local development container.
Preserves other client attributes and stores rollback artifacts in target/.
Requires a pre-authenticated kcadm session inside hopon-keycloak.
"""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CONTAINER = 'hopon-keycloak'
def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, **kwargs)

jar = ROOT / 'target/hopon-keycloak-otp-provider-1.0.0.jar'
assert jar.is_file(), 'Run mvn verify first'
previous = ROOT / 'target/hopon-keycloak-otp-provider.before-ticket.jar'
if not previous.exists():
    run('docker', 'cp', CONTAINER + ':/opt/keycloak/providers/hopon-keycloak-otp-provider.jar', str(previous))
result = run('docker', 'exec', CONTAINER, '/opt/keycloak/bin/kcadm.sh', 'get', 'clients',
    '-r', 'hopon', '-q', 'clientId=hopon-passenger-app', capture_output=True, text=True)
clients = json.loads(result.stdout)
assert len(clients) == 1, 'Expected exactly one passenger client'
client = clients[0]
client_id = client['id']
assert client['clientId'] == 'hopon-passenger-app' and client['publicClient'] is True
backup = ROOT / 'target/passenger-client-attributes.before-ticket.json'
if not backup.exists(): backup.write_text(json.dumps({'attributes': client.get('attributes', {})}, indent=2))
attributes = client.get('attributes', {})
attributes['hopon.login-ticket.enabled'] = 'true'
patch = ROOT / 'target/passenger-client-ticket.json'
patch.write_text(json.dumps({'attributes': attributes}))
run('docker', 'cp', str(patch), CONTAINER + ':/tmp/hopon-ticket-client.json')
run('docker', 'exec', CONTAINER, '/opt/keycloak/bin/kcadm.sh', 'update', 'clients/' + client_id,
    '-r', 'hopon', '-f', '/tmp/hopon-ticket-client.json')
run('docker', 'cp', str(jar), CONTAINER + ':/opt/keycloak/providers/hopon-keycloak-otp-provider.jar')
run('docker', 'restart', CONTAINER)
print('Provider installed and passenger client opted in; wait for startup and verify discovery.')
