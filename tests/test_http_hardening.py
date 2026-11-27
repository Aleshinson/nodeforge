"""Exercise the real config migration and transaction; stub Docker/network only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
CONFIG = '''map $http_upgrade $connection_upgrade { default upgrade; "" close; }
ssl_protocols TLSv1.3;
server {
    server_name de.example.org;
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
    ssl_certificate /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;
    root /var/www/html;
    index index.html;
    add_header X-Robots-Tag "noindex" always;
    location /api/ {
        add_header Cache-Control "no-store";
        proxy_pass http://unix:/dev/shm/xhttp.socket;
    }
}
server {
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol default_server;
    server_name _;
    ssl_reject_handshake on;
    return 444;
}
'''


class HttpHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=REPO)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.conf = self.base / "nginx.conf"
        self.conf.write_text(CONFIG, encoding="utf-8")
        self.inspect = self.base / "inspect.json"
        self.info = [{"HostConfig": {"NetworkMode": "host"}, "Mounts": [
            {"Type": "bind", "Source": str(self.conf),
             "Destination": "/etc/nginx/conf.d/default.conf"}]}]
        self.save_inspect()
        self.candidate = self.base / "candidate.conf"

    def save_inspect(self):
        self.inspect.write_text(json.dumps(self.info), encoding="utf-8")

    def bash(self, script, *args):
        shim = 'python3() { python "$@" | tr -d "\\r"; }; flock() { :; };' if os.name == "nt" else ""
        return subprocess.run(
            [shutil.which("bash"), "-c", shim + 'source ./setup; ' + script, "test",
             *(str(a) if not isinstance(a, Path) else a.relative_to(REPO).as_posix() for a in args)],
            cwd=REPO, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )

    def prepare(self):
        return self.bash('_node_http_tool prepare "$1" "$2"', self.inspect, self.candidate)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_installer_config_gets_hsts_and_both_tls_versions_without_http(self):
        result = self.prepare()
        self.assert_ok(result)
        self.assertEqual(result.stdout.split()[-1], 'closed')
        conf = self.candidate.read_text()
        self.assertNotIn('listen 80', conf)
        self.assertNotIn('return 301', conf)
        self.assertNotIn('ssl_protocols TLSv1.3;', conf)
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', conf)
        # A location with its own add_header does not inherit the server header.
        self.assertEqual(conf.count('add_header Strict-Transport-Security "max-age=31536000" always;'), 2)
        self.assertIn('listen unix:/dev/shm/nginx.sock ssl proxy_protocol;', conf)
        self.assertIn('proxy_pass http://unix:/dev/shm/xhttp.socket;', conf)
        self.assertIn('ssl_reject_handshake on;', conf)
        self.assertEqual(self.conf.read_text(), CONFIG)

    def test_second_run_is_identical(self):
        self.assert_ok(self.prepare())
        once = self.candidate.read_text()
        self.conf.write_text(once)
        self.assert_ok(self.prepare())
        self.assertEqual(self.candidate.read_text(), once)

    def test_full_nginx_config_and_quoted_braces(self):
        self.conf.write_text('events {}\nhttp {\n' + CONFIG.replace(
            'index index.html;', 'index index.html;\n    # ignore { broken syntax\n'
            '    location ~ "^/v[0-9]{1,2}/" { add_header X-Test "a;{b}"; }') + '}\n')
        self.assert_ok(self.prepare())
        conf = self.candidate.read_text()
        self.assertIn('X-Test "a;{b}";', conf)
        self.assertTrue(conf.rstrip().endswith('}'))
        self.assertEqual(conf.count('listen 80;'), 0)

    ACME = 'location /.well-known/acme-challenge/ { root /var/www/acme; }'
    REDIRECT = ('\nserver {\n    listen 80;\n    server_name de.example.org;\n'
                '    location / { return 301 https://de.example.org$request_uri; }\n}\n')

    def test_http_server_with_acme_keeps_acme_and_stops_naming_the_domain(self):
        self.conf.write_text(CONFIG + '\nserver { listen 80; server_name de.example.org;\n'
                             + self.ACME + '\nlocation / { return 302 https://$host$request_uri; }\n}\n')
        result = self.prepare()
        self.assert_ok(result)
        self.assertEqual(result.stdout.split()[-1], 'open')
        conf = self.candidate.read_text()
        self.assertEqual(conf.count('listen 80;'), 1)
        self.assertIn(self.ACME, conf)
        self.assertNotIn('return 302', conf)
        self.assertIn('location / { return 444; }', conf)

    def test_redirect_only_http_server_is_removed(self):
        self.conf.write_text(CONFIG + self.REDIRECT)
        result = self.prepare()
        self.assert_ok(result)
        self.assertEqual(result.stdout.split()[-1], 'closed')
        conf = self.candidate.read_text()
        self.assertNotIn('listen 80', conf)
        self.assertNotIn('$request_uri', conf)
        self.assertIn('ssl_reject_handshake on;', conf)
        self.assertTrue(conf.endswith('}\n'))
        self.conf.write_text(conf)
        self.assert_ok(self.prepare())
        self.assertEqual(self.candidate.read_text(), conf)

    def test_other_http_server_naming_the_domain_is_rejected(self):
        config = CONFIG + 'server { listen 80 default_server; server_name _; return 301 https://de.example.org$request_uri; }\n'
        self.conf.write_text(config)
        self.assertNotEqual(self.prepare().returncode, 0)
        self.assertEqual(self.conf.read_text(), config)

    def test_other_http_site_without_the_domain_stays_open(self):
        other = 'server { listen 80; server_name other.example.org; return 301 https://$host$request_uri; }'
        self.conf.write_text(CONFIG + other + '\n')
        result = self.prepare()
        self.assert_ok(result)
        self.assertEqual(result.stdout.split()[-1], 'open')
        self.assertIn(other, self.candidate.read_text())

    def test_existing_hsts_is_updated_without_duplicate(self):
        self.conf.write_text(CONFIG.replace('index index.html;',
            'index index.html; add_header Strict-Transport-Security "max-age=0";'))
        self.assert_ok(self.prepare())
        conf = self.candidate.read_text()
        self.assertNotIn('max-age=0', conf)
        self.assertEqual(conf.count('Strict-Transport-Security'), 2)

    def test_ambiguous_or_unsupported_config_is_rejected_without_write(self):
        for config in [CONFIG.replace('de.example.org', '*.example.org'),
                       CONFIG.replace('index index.html;', 'index index.html; include custom.conf;'),
                       CONFIG + 'server { listen 80; server_name de.example.org other.example.org; }',
                       CONFIG + 'server { listen 443 ssl; server_name other.example.org; }']:
            with self.subTest(config=config):
                self.conf.write_text(config)
                result = self.prepare()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.conf.read_text(), config)

    def test_bridge_network_is_rejected_before_config_change(self):
        self.info[0]['HostConfig']['NetworkMode'] = 'bridge'
        self.save_inspect()
        self.assertNotEqual(self.prepare().returncode, 0)
        self.assertEqual(self.conf.read_text(), CONFIG)

    def test_localhost_only_http_listener_is_left_alone(self):
        self.conf.write_text(CONFIG + '\nserver { listen 127.0.0.1:80; server_name de.example.org; }')
        result = self.prepare()
        self.assert_ok(result)
        self.assertEqual(result.stdout.split()[-1], 'closed')
        self.assertIn('listen 127.0.0.1:80;', self.candidate.read_text())

    def test_adding_hsts_keeps_inherited_http_headers(self):
        config = CONFIG.replace('    add_header X-Robots-Tag "noindex" always;\n', '')
        self.conf.write_text('add_header X-Frame-Options DENY always;\n' + config)
        self.assert_ok(self.prepare())
        # Adding the first server-level header must copy its formerly inherited headers.
        self.assertEqual(self.candidate.read_text().count('add_header X-Frame-Options DENY always;'), 2)

    def transaction(self, nginx_rc=0, reload_rc=0, probe_rc=0, firewall_rc=0):
        return self.bash('''
INSPECT="$1" BACKUPS="$2" NGINX_RC="$3" RELOAD_RC="$4" PROBE_RC="$5" FIREWALL_RC="$6"
require_node() { NODE_DIR=/opt/remnanode; }
docker() {
  case "$1 $2" in
    'ps --filter') echo 'nginx-id nginx:1.30';;
    'inspect nginx-id') cat "$INSPECT";;
    'exec nginx-id')
      echo "DOCKER:$*" >&2
      [ "$4" != -t ] || return "$NGINX_RC"
      [ "$4" != -s ] || return "$RELOAD_RC";;
    *) echo "UNEXPECTED_DOCKER:$*" >&2; return 99;;
  esac
}
_node_http_probe() { echo PROBE >&2; return "$PROBE_RC"; }
_node_http_close_port() { echo FIREWALL >&2; return "$FIREWALL_RC"; }
set -e
block_http_hardening "$BACKUPS"
''', self.inspect, self.base / 'backups', nginx_rc, reload_rc, probe_rc, firewall_rc)

    def test_transaction_preserves_inode_and_backs_up_before_reload(self):
        inode = self.conf.stat().st_ino
        result = self.transaction()
        self.assert_ok(result)
        self.assertEqual(self.conf.stat().st_ino, inode)
        self.assertNotIn('listen 80', self.conf.read_text())
        self.assertIn('FIREWALL', result.stderr)
        backups = list((self.base / 'backups').glob('http-*/nginx.conf'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), CONFIG)

    def test_failed_validation_reload_or_probe_restores_original(self):
        for kwargs in [dict(nginx_rc=1), dict(reload_rc=1), dict(probe_rc=1)]:
            with self.subTest(kwargs=kwargs):
                result = self.transaction(**kwargs)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.conf.read_text(), CONFIG)
                self.assertNotIn('FIREWALL', result.stderr)

    def test_firewall_failure_is_not_reported_as_success(self):
        result = self.transaction(firewall_rc=1)
        self.assertNotEqual(result.returncode, 0)

    def test_registry_is_kept_while_port_80_still_serves_acme(self):
        self.conf.write_text(CONFIG + '\nserver { listen 80; server_name de.example.org;\n'
                             + self.ACME + '\nlocation / { return 301 https://de.example.org$request_uri; }\n}\n')
        result = self.transaction()
        self.assert_ok(result)
        self.assertNotIn('FIREWALL', result.stderr)
        self.assertIn('return 444;', self.conf.read_text())

    def test_probe_checks_real_status_headers_and_exact_tls_versions(self):
        headers = self.base / 'headers.txt'
        script = '''
HEADERS="$1" CURL_RC="$2" HTTP="$3"
curl() {
  echo "CURL:$*" >&2
  local output url
  while [ "$#" -gt 0 ]; do
    case "$1" in -D) output="$2"; shift;; http://*|https://*) url="$1";; esac
    shift
  done
  if [[ "$url" = http://* ]]; then
    [ "$HTTP" != closed ] || return 7
    printf 'HTTP/1.1 301 Moved Permanently\\r\\nLocation: %s\\r\\n' "$HTTP" > "$output"
    return 0
  fi
  cp "$HEADERS" "$output"
  return "$CURL_RC"
}
_node_http_probe de.example.org
'''
        headers.write_text('HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n')
        result = self.bash(script, headers, 0, 'closed')
        self.assert_ok(result)
        self.assertIn('http://127.0.0.1/', result.stderr)
        self.assertIn('--tlsv1.2 --tls-max 1.2', result.stderr)
        self.assertIn('--tlsv1.3 --tls-max 1.3', result.stderr)
        self.assertIn('--resolve de.example.org:443:127.0.0.1', result.stderr)
        self.assert_ok(self.bash(script, headers, 0, 'https://127.0.0.1/'))
        self.assertNotEqual(self.bash(script, headers, 0, 'https://de.example.org/').returncode, 0)
        for response, rc in [('HTTP/1.1 200 OK\n', 0),
                             ('HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=0\n', 0),
                             ('HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n', 60)]:
            headers.write_text(response)
            self.assertNotEqual(self.bash(script, headers, rc, 'closed').returncode, 0)

    def test_http_location_naming_the_domain_is_rejected(self):
        headers = self.base / 'headers.txt'
        for location, good in (('https://de.example.org/', False), ('https://de.example.org:443/x', False),
                               ('https://127.0.0.1/', True), ('', True)):
            with self.subTest(location=location):
                headers.write_text('HTTP/1.1 301 Response\n' + (f'Location: {location}\n' if location else ''))
                result = self.bash('_node_http_tool headers "$1" http de.example.org', headers)
                self.assertEqual(result.returncode == 0, good, result.stderr)

    def test_apply_firewall_propagates_installer_failure(self):
        result = self.bash('''
fw_load() { SSH_PORT=22; NODE_PORT=2222; TCP_PORTS=443; UDP_PORTS=443; }
fw_neutralize_ufw() { :; }
curl() {
  while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then printf '#!/bin/bash\\nexit 7\\n' > "$2"; return 0; fi
    shift
  done
}
panel_only_apply() { echo PANEL_APPLIED; }
fw_confirm_safety() { echo FALSE_SUCCESS; }
apply_firewall
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('FALSE_SUCCESS', result.stdout)

    def test_panel_filter_failure_cannot_reach_safety_confirmation(self):
        for failure in ('runtime', 'enable', 'restart'):
            result = self.bash('''
FAILURE="$1"
fw_load() { SSH_PORT=22; NODE_PORT=2222; TCP_PORTS=443; UDP_PORTS=443; PANEL_IPS=100.64.0.10; }
fw_neutralize_ufw() { :; }
curl() {
  while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then printf '#!/bin/bash\\nexit 0\\n' > "$2"; return 0; fi
    shift
  done
}
_panel_only_write_runtime() { [ "$FAILURE" != runtime ]; }
systemctl() { [ "$1" != "$FAILURE" ]; }
_panel_in_na_whitelist() { return 0; }
fw_confirm_safety() { echo FALSE_SUCCESS; }
apply_firewall
''', failure)
            self.assertNotEqual(result.returncode, 0, failure)
            self.assertNotIn('FALSE_SUCCESS', result.stdout)

    def test_missing_firewall_or_armed_safety_is_an_error(self):
        for failure in ('table', 'boot', 'safety'):
            result = self.bash('''
FAILURE="$1"
nft() { [ "$FAILURE" != table ]; }
systemctl() { [ "$FAILURE" != boot ]; }
na_safety_armed() { [ "$FAILURE" = safety ]; }
fw_verify
''', failure)
            self.assertNotEqual(result.returncode, 0, failure)

    def test_closing_port_80_keeps_other_ports_and_panel_access(self):
        registry = self.base / 'firewall.env'
        registry.write_text('EXTRA_TCP="80,8443"\nPANEL_IPS="100.64.0.10"\nNODE_PORT="2222"\n')
        result = self.bash('''
FW_ENV="$1"
fw_init() { :; }
nft() { [ "$*" = 'list table inet na_filter' ]; }
ufw() { echo 'Status: inactive'; }
apply_firewall() { echo APPLY; }
_node_http_close_port
''', registry)
        self.assert_ok(result)
        self.assertNotIn('APPLY', result.stdout)
        text = registry.read_text()
        self.assertIn('EXTRA_TCP="8443"', text)
        self.assertIn('PANEL_IPS="100.64.0.10"', text)
        self.assertIn('NODE_PORT="2222"', text)

    def test_audit_flags_port_80_that_names_the_domain(self):
        script = '''
LOC="$1"
curl() { printf '%s' "$LOC"; }
_a_ok() { echo "OK:$*"; }
_a_warn() { echo "WARN:$*"; }
_a_fix() { echo "FIX:$3"; }
_audit_port80_name
'''
        named = self.bash(script, 'https://de.example.org/')
        self.assertIn('WARN:', named.stdout)
        self.assertIn('FIX:block_http_hardening', named.stdout)
        for location in ('', 'https://127.0.0.1/'):
            with self.subTest(location=location):
                result = self.bash(script, location)
                self.assertIn('OK:', result.stdout)
                self.assertNotIn('FIX:', result.stdout)

    def test_menu_dispatches_http_hardening(self):
        result = self.bash('''
print_menu() { :; }
block_http_hardening() { echo HTTP_HARDENING; }
menu <<< $'j\\n\\n0'
''')
        self.assert_ok(result)
        self.assertIn('HTTP_HARDENING', result.stdout)


if __name__ == '__main__':
    unittest.main()
