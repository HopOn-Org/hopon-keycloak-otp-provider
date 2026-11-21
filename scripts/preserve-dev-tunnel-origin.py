"""Preserve the real browser Origin on the existing development tunnel's port 8080.
Requires an authenticated Microsoft devtunnel CLI. Does not alter Keycloak clients,
allowed origins, tunnel access controls, public URLs, or other forwarded ports.
"""
import argparse
import json
from pathlib import Path
import subprocess
import time
import urllib.parse

parser = argparse.ArgumentParser()
parser.add_argument('--apply', action='store_true')
parser.add_argument('--tunnel-id', help='Owned tunnel identifier from devtunnel list; do not infer it from the public URL')
args = parser.parse_args()
if args.apply and not args.tunnel_id:
    parser.error('--apply requires --tunnel-id from devtunnel list')
ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'target/devtunnel.exe'
TUNNEL = args.tunnel_id or '<owned-tunnel-id>'
BASE = 'https://4c7cs42p-8080.asse.devtunnels.ms'

def command(*values):
    result = subprocess.run([str(CLI), *values], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('Dev Tunnels command failed; check CLI sign-in and tunnel ownership')
    return result.stdout

def probe(origin):
    result = subprocess.run(['curl.exe', '-sS', '--max-time', '12', '-w', '\n%{http_code}',
        '-H', 'X-Tunnel-Skip-AntiPhishing-Page: true', '-H', 'Origin: ' + origin,
        '--data', urllib.parse.urlencode({'grant_type': 'authorization_code',
            'client_id': 'security-admin-console', 'code': 'diagnostic-invalid-code'}),
        BASE + '/realms/master/protocol/openid-connect/token'], capture_output=True, text=True)
    if result.returncode: return 0, 'unreachable'
    try:
        body, status = result.stdout.rsplit('\n', 1)
        return int(status), json.loads(body).get('error')
    except (ValueError, AttributeError): return 0, 'unexpected_response'

print('Proposed change: preserve Origin on tunnel ' + TUNNEL + ', port 8080 only.')
if not args.apply:
    print('Preview only. Sign in with target/devtunnel.exe user login, then rerun with --apply.')
    raise SystemExit(0)

status = command('user', 'show')
if 'Not logged in' in status: raise RuntimeError('Sign in to the tunnel owner account first')
port_result = json.loads(command('port', 'show', TUNNEL, '-p', '8080', '--json'))
port = port_result.get('port', port_result)
# Back up only non-credential port options. Never persist returned access tokens.
backup = ROOT / 'target/dev-tunnel-8080-options.before-origin-fix.json'
if not backup.exists():
    backup.write_text(json.dumps({'tunnelId': TUNNEL, 'portNumber': 8080,
        'settings': {key: port[key] for key in
            ('protocol', 'originRequestHeader', 'hostRequestHeader', 'options') if key in port}}, indent=2))
print('Before:', probe(BASE), flush=True)
command('port', 'update', TUNNEL, '-p', '8080', '--origin-header', 'unchanged')
for _ in range(12):
    result = probe(BASE)
    if result == (400, 'invalid_grant'): break
    time.sleep(3)
else: raise RuntimeError('Header setting updated but token-origin verification did not pass; inspect tunnel forwarding')
print('PASS real public origin reaches normal authorization-code validation', flush=True)
denied = probe('https://untrusted-origin.example')
assert denied[0] == 403, 'Unexpected result for unrelated origin'
print('PASS unrelated origin is still rejected', flush=True)
