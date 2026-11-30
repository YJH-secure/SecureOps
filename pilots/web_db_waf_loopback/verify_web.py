"""Fixed loopback-only lab probe; no installation or configuration changes."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import urllib.request
import urllib.error

BASE = 'http://127.0.0.1/secureops-pilot/index.php'
CASES = [('health', '?mode=health', 200, 'ready'),
         ('db_read', '?mode=db', 200, 'db_read_verified'),
         ('waf_marker', '?mode=health&secureops_waf_probe=deny', 403, None),
         ('health_after', '?mode=health', 200, 'ready')]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': 'SecureOps-Lab-Probe/1'})
    try:
        response = opener.open(request, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read(8193)
        if len(body) > 8192:
            raise ValueError('response_too_large')
        return response.code, body

def assess(case, status, body):
    name, _, expected_status, outcome = case
    if status != expected_status:
        return False
    if name == 'waf_marker':
        return True  # HTTP observation only, not WAF provenance verification.
    data = json.loads(body)
    if data.get('component') != 'web-pilot' or data.get('outcome') != outcome:
        return False
    if name == 'db_read':
        return (data.get('transport') == 'local_unix_socket' and
                type(data.get('rows')) is int and data['rows'] == 1 and
                data.get('remote_network_verified') is False)
    return data.get('database_checked') is False and data.get('scope') == 'isolated-lab'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--agreement-reference', required=True)
    args = parser.parse_args()
    if not args.execute or not args.agreement_reference.strip():
        parser.error('explicit execution and an agreed record reference required')
    os.umask(0o077)
    folder = Path.home() / ('secureops-web-evidence-' + secrets.token_hex(8))
    folder.mkdir(mode=0o700)
    results = []
    for case in CASES:
        item = {'case': case[0], 'url': BASE + case[1],
                'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'matched': False}
        try:
            status, body = fetch(item['url'])
            (folder / (case[0] + '.body')).write_bytes(body)
            item['http_status'] = status
            item['matched'] = assess(case, status, body)
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            item['error_type'] = type(exc).__name__
        results.append(item)
        # Stop at the first unexpected response; later cases remain unexecuted.
        # Do not resend, retry or change server settings.
        if not item['matched']:
            break
    report = {'agreement_reference': args.agreement_reference, 'source': 'loopback_http_probe',
              'results': results, 'waf_audit_correlation': 'REQUIRED_SEPARATELY',
              'scope': 'local HTTP observations only; no DMZ->INT or TLS verification'}
    (folder / 'result.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    (folder / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256(f.read_bytes()).hexdigest() + '  ' + f.name + '\n'
        for f in sorted(folder.iterdir()) if f.is_file()), encoding='ascii')
    print('Evidence:', folder)
    matched = len(results) == 4 and all(r['matched'] for r in results)
    print('HTTP expectations matched:', matched, '; WAF audit correlation still required')
    return 0 if matched else 1

if __name__ == '__main__':
    raise SystemExit(main())
