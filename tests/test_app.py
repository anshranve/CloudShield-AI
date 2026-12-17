"""HTTP, startup and command-line tests. Run from the project root:

    python -m unittest discover -s tests -v

Uses temporary databases and random test credentials. No internet access needed.
"""
import contextlib, http.cookiejar, io, json, os, secrets, socket, subprocess, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import CloudShield as cs  # noqa: E402
import uvicorn  # noqa: E402

PASSWORD = secrets.token_urlsafe(18)
ADMIN = cs.DEFAULT_ADMIN_EMAIL


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Client:
    def __init__(self, base):
        self.base, self.csrf = base, ''
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, path, body=None, headers=None, raw=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        head = {'Content-Type': 'application/json', 'X-CSRF-Token': self.csrf, **(headers or {})}
        request = urllib.request.Request(self.base + path, data=data, headers=head)
        try:
            with self.opener.open(request, timeout=20) as response:
                status, text, out = response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            status, text, out = error.code, error.read(), error.headers
        try:
            return status, json.loads(text), out
        except ValueError:
            return status, text.decode(), out

    def login(self, email=ADMIN, password=PASSWORD):
        status = self.call('/api/login', {'email': email, 'password': password})[0]
        if status == 200:
            self.csrf = self.call('/api/me')[1]['csrf']
        return status


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        cs.DB = Path(self.folder.name) / 'test.sqlite3'
        cs.FAILURES.clear()
        cs.OTP_FAILURES.clear()
        for name in ('VIRUSTOTAL_API_KEY', 'ABUSEIPDB_API_KEY'):
            os.environ.pop(name, None)
        self.secret = cs.new_totp_secret()
        cs.init_db(ADMIN, PASSWORD, self.secret)
        port = free_port()
        self.server = uvicorn.Server(uvicorn.Config(cs.app, host='127.0.0.1', port=port, log_level='critical'))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.02)
        self.base = f'http://127.0.0.1:{port}'
        self.admin = Client(self.base)
        self.assertEqual(self.admin.login(), 200)

    def tearDown(self):
        self.server.should_exit = True
        self.thread.join(10)
        self.folder.cleanup()

    def otp(self):
        return cs.totp_code(self.secret, int(time.time() // 30))

    def access(self, client=None, **changes):
        body = {'resource_id': 3, 'device_id': 1, 'risk': 0, 'otp': '', **changes}
        return (client or self.admin).call('/api/access', body)

    def new_user(self, role):
        email, password = f'{role}@test.example', secrets.token_urlsafe(16)
        status = self.admin.call('/api/users', {'email': email, 'name': role, 'role': role, 'password': password})[0]
        self.assertEqual(status, 200)
        client = Client(self.base)
        self.assertEqual(client.login(email, password), 200)
        return client

    # ---- authentication and sessions
    def test_bad_login_is_rejected_audited_and_rate_limited(self):
        statuses = [Client(self.base).login(password='wrong') for _ in range(11)]
        self.assertEqual(statuses, [401] * 10 + [429])
        actions = [row['action'] for row in self.admin.call('/api/audit')[1]]
        self.assertEqual(actions.count('login_failed'), 10)

    def test_cookie_flags_headers_and_logout(self):
        client = Client(self.base)
        status, _, headers = client.call('/api/login', {'email': ADMIN, 'password': PASSWORD})
        cookie = headers['Set-Cookie'].lower()
        self.assertIn('httponly', cookie)
        self.assertIn('samesite=strict', cookie)
        self.assertIn("script-src 'sha256-", headers['Content-Security-Policy'])
        client.csrf = client.call('/api/me')[1]['csrf']
        self.assertEqual(client.call('/api/logout', {})[0], 200)
        self.assertEqual(client.call('/api/me')[0], 401)

    def test_anonymous_requests_are_refused(self):
        anonymous = Client(self.base)
        for path in ('/api/me', '/api/telemetry', '/api/users', '/api/audit', '/api/incidents/1'):
            self.assertEqual(anonymous.call(path)[0], 401, path)
        self.assertEqual(anonymous.call('/api/rules', {})[0], 401)

    def test_csrf_origin_and_host_checks(self):
        good, self.admin.csrf = self.admin.csrf, 'wrong'
        self.assertEqual(self.access()[0], 403)
        self.admin.csrf = good
        self.assertEqual(self.admin.call('/api/logout', {}, {'Origin': 'http://evil.example'})[0], 403)
        self.assertEqual(self.admin.call('/api/me', headers={'Host': 'evil.example'})[0], 403)

    def test_role_restrictions(self):
        requester = self.new_user('requester')
        for path in ('/api/users', '/api/audit', '/api/rules', '/api/incidents', '/api/correlations'):
            self.assertEqual(requester.call(path)[0], 403, path)
        self.assertEqual(requester.call('/api/analyze/url', {'url': 'http://example.com'})[0], 403)
        self.assertEqual(requester.call('/api/telemetry')[1], [])
        self.assertEqual(requester.call('/api/summary')[1]['recent'], [])
        self.assertEqual(requester.call('/api/devices')[1], [])

    def test_invalid_input_returns_4xx_not_500(self):
        cases = [
            ('/api/analyze/url', {'url': 'http://[oops'}),
            ('/api/analyze/url', {'url': 'javascript:alert(1)'}),
            ('/api/users', {'email': 'a@b.co', 'name': 'a', 'password': 'x1y2z3w4v5u6', 'role': []}),
            ('/api/users', {'email': 'a@b.co', 'name': 'a', 'password': 'short', 'role': 'admin'}),
            ('/api/rules', {'kind': [], 'field': [], 'operator': 'eq'}),
            ('/api/policies/1', {'min_role': {}}),
            ('/api/incidents/1/update', {'action': 'assign', 'user_id': []}),
            ('/api/incidents', {'title': 't', 'severity': 'Low', 'evidence_ids': [10 ** 30]}),
        ]
        for path, body in cases:
            self.assertEqual(self.admin.call(path, body)[0], 400, (path, body))
        self.assertEqual(self.admin.call('/api/rules', raw=b'not json')[0], 400)
        self.assertEqual(self.admin.call('/api/rules', raw=b' ' * (cs.MAX_BODY + 1))[0], 413)

    def test_sql_injection_text_is_stored_as_text(self):
        title = "x'); DROP TABLE users;--"
        iid = self.admin.call('/api/incidents', {'title': title, 'severity': 'Low'})[1]['id']
        self.assertEqual(self.admin.call(f'/api/incidents/{iid}')[1]['incident']['title'], title)
        self.assertEqual(self.admin.call('/api/users')[0], 200)

    # ---- analysis and incidents
    def test_three_analyzers_and_batch_upload(self):
        url = self.admin.call('/api/analyze/url', {'url': 'http://192.0.2.1/login'})[1]
        self.assertGreaterEqual(url['score'], 30)
        self.assertTrue(url['findings'])
        mail = self.admin.call('/api/analyze/email', {
            'sender': 'a@example.com', 'reply_to': 'b@other.example', 'subject': 'Urgent payment',
            'body': 'Send your password', 'attachments': [{'name': 'x.js', 'size': 1}]})[1]
        self.assertEqual(mail['severity'], 'Critical')
        csv_text = ('source_ip,destination_ip,destination_port,protocol,bytes,connections,duration_seconds\n'
                    '198.51.100.1,10.0.0.1,445,TCP,200000000,100,10\n')
        batch = self.admin.call('/api/network/upload', {'text': csv_text, 'format': 'csv'})[1]
        self.assertEqual(batch['processed'], 1)
        bad = self.admin.call('/api/network/upload', {'text': '[{"source_ip":"no"}]', 'format': 'json'})
        self.assertEqual(bad[0], 400)

    def test_incident_lifecycle(self):
        iid = self.admin.call('/api/incidents', {'title': 'Case', 'severity': 'High', 'evidence_ids': [1]})[1]['id']
        for change in ({'action': 'note', 'note': 'checked'}, {'action': 'status', 'status': 'Resolved'},
                       {'action': 'severity', 'severity': 'Low'}, {'action': 'assign', 'user_id': 2},
                       {'action': 'false_positive', 'value': True}, {'action': 'evidence', 'telemetry_id': 2}):
            self.assertEqual(self.admin.call(f'/api/incidents/{iid}/update', change)[0], 200, change)
        detail = self.admin.call(f'/api/incidents/{iid}')[1]
        self.assertEqual(detail['incident']['status'], 'Resolved')
        self.assertEqual(detail['incident']['assignee_id'], 2)
        self.assertEqual(len(detail['evidence']), 2)
        self.assertEqual(len(detail['timeline']), 7)

    # ---- Zero Trust
    def test_allow_needs_a_fresh_totp_code(self):
        result = self.access()[1]
        self.assertEqual((result['decision'], result['content']), ('VERIFY', None))
        self.assertEqual(self.access(otp='123456' if self.otp() != '123456' else '654321')[1]['decision'], 'VERIFY')
        code = self.otp()
        result = self.access(otp=code)[1]
        self.assertEqual(result['decision'], 'ALLOW')
        self.assertIn('Demo Vault', result['content'])
        self.assertEqual(self.access(otp=code)[1]['decision'], 'VERIFY', 'replayed code must not work')

    def test_mfa_guessing_is_limited(self):
        wrong = [c for c in ('000000', '111111', '222222', '333333', '444444', '555555', '666666', '777777')
                 if cs.totp_match(self.secret, c) is None][:5]
        for code in wrong:
            self.assertEqual(self.access(otp=code)[0], 200)
        self.assertEqual(self.access(otp=self.otp())[0], 429)

    def test_deny_paths(self):
        self.assertEqual(self.access(otp=self.otp(), risk=90)[1]['decision'], 'DENY')
        self.assertEqual(self.access(device_id=999)[1]['decision'], 'DENY')
        self.assertEqual(self.access(device_id=None)[1]['decision'], 'DENY')
        self.assertEqual(self.access(device_id=2)[1]['decision'], 'VERIFY')
        self.admin.call('/api/devices/1/posture', {'posture': 'blocked'})
        self.assertEqual(self.access(resource_id=1)[1]['decision'], 'DENY')
        self.assertEqual(self.access(self.new_user('requester'), device_id=None)[1]['decision'], 'DENY')

    def test_client_cannot_lower_server_observed_risk(self):
        self.admin.call('/api/analyze/email', {
            'sender': 'a@example.com', 'subject': 'Urgent payment', 'body': 'Send password',
            'reply_to': 'b@other.example', 'user_ref': ADMIN})
        result = self.access(risk=0, otp=self.otp())[1]
        self.assertEqual(result['decision'], 'DENY')
        self.assertGreater(result['risk'], 69)

    def test_user_without_mfa_is_told_so(self):
        requester = self.new_user('requester')
        result = self.access(requester, resource_id=1, device_id=None)[1]
        self.assertEqual(result['decision'], 'VERIFY')
        self.assertIn('not enrolled', result['reason'])

    def test_integrations_are_off_by_default(self):
        self.assertEqual(self.admin.call('/api/integrations')[1], {'virustotal': False, 'abuseipdb': False})
        self.assertEqual(self.admin.call('/api/integrations/check', {'provider': 'abuseipdb', 'target': '8.8.8.8'})[0], 400)


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.db = Path(self.folder.name) / 'cli.sqlite3'
        self.env = {**os.environ, 'CLOUDSHIELD_DB': str(self.db), 'CLOUDSHIELD_ADMIN_PASSWORD': PASSWORD,
                    'CLOUDSHIELD_ADMIN_EMAIL': ADMIN, 'CLOUDSHIELD_ADMIN_TOTP_SECRET': '', 'NO_PROXY': '*'}

    def tearDown(self):
        self.folder.cleanup()

    def run_app(self, *args, stdin='', **env):
        return subprocess.run([sys.executable, str(ROOT / 'CloudShield.py'), *args], input=stdin,
                              capture_output=True, text=True, timeout=60, env={**self.env, **env})

    def test_self_test_passes(self):
        result = self.run_app('--test')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_first_run_refuses_missing_or_weak_password(self):
        for password in ('', 'admin123'):
            result = self.run_app('--no-browser', CLOUDSHIELD_ADMIN_PASSWORD=password)
            self.assertNotEqual(result.returncode, 0, password)

    def test_set_password_and_enrol_mfa(self):
        new = secrets.token_urlsafe(16)
        self.assertEqual(self.run_app('--set-password', ADMIN, stdin=new + '\n').returncode, 0)
        mfa = self.run_app('--setup-mfa', ADMIN)
        self.assertIn('otpauth://totp/', mfa.stdout)
        cs.DB = self.db
        with cs.conn() as c:
            user = c.execute('SELECT * FROM users WHERE id=1').fetchone()
        self.assertTrue(cs.password_ok(new, user['password_hash']))
        self.assertIn(user['otp_secret'], mfa.stdout)

    def test_old_demo_password_blocks_startup(self):
        cs.DB = self.db
        cs.init_db(ADMIN, PASSWORD, '')
        with cs.conn() as c:
            c.execute('UPDATE users SET password_hash=? WHERE id=1', (cs.password_hash('admin123'),))
        result = self.run_app('--no-browser')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--set-password', result.stderr)

    def test_server_starts_and_never_prints_the_password(self):
        port = free_port()
        process = subprocess.Popen([sys.executable, str(ROOT / 'CloudShield.py'), '--no-browser'],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                   env={**self.env, 'CLOUDSHIELD_PORT': str(port)})
        try:
            client, status = Client(f'http://127.0.0.1:{port}'), 0
            for _ in range(100):
                with contextlib.suppress(OSError):
                    status = client.call('/')[0]
                    break
                time.sleep(0.1)
            self.assertEqual(status, 200)
            self.assertEqual(client.login(), 200)
        finally:
            process.terminate()
            output = process.communicate(timeout=20)[0]
        self.assertNotIn(PASSWORD, output)


if __name__ == '__main__':
    unittest.main()
