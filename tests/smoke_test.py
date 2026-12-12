#!/usr/bin/env python3
"""End-to-end tests for SecureOps Audit. Starts a throw-away server on a free port with a temp data dir.

Usage: python3 tests/smoke_test.py [path/to/app.py]
"""
import http.client, json, os, pathlib, re, socket, sqlite3, subprocess, sys, tempfile, time
from urllib.parse import urlencode

APP = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / 'app.py'
RESULTS = []


def check(name, cond, detail=''):
    RESULTS.append((name, bool(cond)))
    print(('PASS  ' if cond else 'FAIL  ') + name + ('' if cond else '  -> ' + str(detail)))


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, data_dir):
        self.port = free_port()
        env = dict(os.environ, XDG_DATA_HOME=data_dir, SECUREOPS_PORT=str(self.port))
        self.errfile = tempfile.TemporaryFile()
        self.p = subprocess.Popen([sys.executable, str(APP)], env=env, stdout=subprocess.DEVNULL,
                                  stderr=self.errfile, stdin=subprocess.DEVNULL)
        for _ in range(60):
            try:
                if self.req('GET', '/health')[0] == 200:
                    return
            except Exception:
                time.sleep(0.2)
        raise RuntimeError('server did not start')

    def req(self, method, path, body=None, headers=None, timeout=5):
        h = {'Host': '127.0.0.1:%d' % self.port}
        h.update(headers or {})
        if isinstance(body, dict):
            body = urlencode(body)
            h.setdefault('Content-Type', 'application/x-www-form-urlencoded')
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        try:
            c.putrequest(method, path, skip_host=True)
            for k, v in h.items():
                c.putheader(k, v)
            if body is not None:
                c.putheader('Content-Length', h.get('Content-Length', str(len(body.encode()))))
            c.endheaders(body.encode() if body else None)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read().decode('utf-8', 'replace')
        finally:
            c.close()

    def token(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.req('GET', '/profile')[2]).group(1)

    def post(self, path, data, **kw):
        data = dict(data)
        data.setdefault('csrf', self.token())
        return self.req('POST', path, data, **kw)

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.p.kill()
        self.errfile.seek(0)
        return self.errfile.read().decode()


def main():
    with tempfile.TemporaryDirectory() as td:
        s = Server(td)
        try:
            # --- basics
            st, h, body = s.req('GET', '/health')
            check('health endpoint ok and reports version', st == 200 and json.loads(body)['status'] == 'ok' and json.loads(body)['version'])
            for path, needle in [('/', 'Audit dashboard'), ('/checklist', 'Governance &amp; Risk'),
                                 ('/profile', 'Audit profile'), ('/findings', 'Findings register')]:
                st, h, body = s.req('GET', path)
                check('GET %s renders' % path, st == 200 and needle in body, st)
            check('security headers present', h.get('X-Content-Type-Options') == 'nosniff' and h.get('X-Frame-Options') == 'DENY'
                  and 'Content-Security-Policy' in s.req('GET', '/')[2])
            check('server header carries current version', json.loads(s.req('GET', '/health')[2])['version'] in h.get('Server', ''))
            st, h, body = s.req('HEAD', '/')
            check('HEAD works (no 501, empty body)', st == 200 and body == '', st)
            check('unknown page is 404', s.req('GET', '/nope')[0] == 404)
            check('20 seeded checklist domains', s.req('GET', '/checklist')[2].count('<tr><td>') == 20)

            # --- request guards
            check('POST without CSRF token rejected (403)', s.req('POST', '/profile', {'organization': 'X'})[0] == 403)
            check('POST with wrong CSRF token rejected (403)', s.req('POST', '/profile', {'organization': 'X', 'csrf': 'bad'})[0] == 403)
            check('cross-origin POST rejected (403)', s.post('/profile', {'organization': 'PWNED'}, headers={'Origin': 'http://evil.example'})[0] == 403)
            check('Sec-Fetch-Site cross-site POST rejected (403)', s.post('/profile', {'organization': 'PWNED'}, headers={'Sec-Fetch-Site': 'cross-site'})[0] == 403)
            check('foreign Host header rejected on GET (403)', s.req('GET', '/', headers={'Host': 'evil.example'})[0] == 403)
            check('foreign Host header rejected on POST (403)', s.req('POST', '/profile', {'organization': 'X'}, headers={'Host': 'evil.example'})[0] == 403)
            check('no PWNED data written', 'PWNED' not in s.req('GET', '/')[2])
            t0 = time.time()
            st = s.post('/profile', {}, headers={'Content-Length': '-1'}, timeout=4)[0]
            check('negative Content-Length rejected quickly (400)', st == 400 and time.time() - t0 < 3, st)
            check('oversized Content-Length rejected (400)', s.post('/profile', {}, headers={'Content-Length': '99999999'})[0] == 400)
            check('non-numeric Content-Length rejected (400)', s.post('/profile', {}, headers={'Content-Length': 'abc'})[0] == 400)

            # --- profile
            st = s.post('/profile', {'organization': 'Acme <b>', 'auditor': 'A. Auditor', 'framework': 'NIST CSF 2.0', 'scope': 'HQ'})[0]
            body = s.req('GET', '/')[2]
            check('profile save redirects and persists', st == 303 and 'NIST CSF 2.0' in body)
            check('profile output is HTML-escaped', 'Acme &lt;b&gt;' in body and 'Acme <b>' not in body)
            check('invalid framework rejected (400)', s.post('/profile', {'framework': 'Bogus'})[0] == 400)
            body = s.req('GET', '/checklist?framework=profile')[2]
            check('checklist filtered by profile framework', 'NIST CSF 2.0' in body and body.count('<tr><td>') == 2, body.count('<tr><td>'))

            # --- checklist
            check('add checklist item', s.post('/checklist/add', {'domain': 'D1', 'control': '=HYPERLINK("x")', 'framework': 'Custom', 'priority': 'Low'})[0] == 303)
            check('add checklist rejects bad priority (400)', s.post('/checklist/add', {'domain': 'D', 'control': 'C', 'priority': 'Urgent'})[0] == 400)
            check('add checklist rejects empty control (400)', s.post('/checklist/add', {'domain': 'D', 'control': ''})[0] == 400)
            check('update checklist item', s.post('/checklist/1', {'control': 'c', 'status': 'Not Applicable', 'owner': 'Bob'})[0] == 303)
            check('Not Applicable filter finds it', s.req('GET', '/checklist?status=Not+Applicable')[2].count('<tr><td>') == 1)
            check('Needs Improvement filter works', s.req('GET', '/checklist?status=Needs+Improvement')[0] == 200)
            check('bad status filter rejected (400)', s.req('GET', '/checklist?status=Bogus')[0] == 400)
            check('bogus checklist status rejected (400)', s.post('/checklist/1', {'control': 'c', 'status': 'Bogus'})[0] == 400)
            check('out-of-range checklist id is 404, not a dropped connection', s.post('/checklist/99999999999999999999999', {'control': 'c', 'status': 'Implemented'})[0] == 404)
            check('non-existent checklist id is 404', s.post('/checklist/99999', {'control': 'c', 'status': 'Implemented'})[0] == 404)

            # --- findings
            good = {'title': 'Smoke test finding', 'severity': 'High', 'likelihood': '3', 'impact': '4', 'due_date': '2020-01-01'}
            check('add finding', s.post('/findings/add', good)[0] == 303)
            body = s.req('GET', '/findings')[2]
            check('finding listed with risk 12', 'Smoke test finding' in body and '3 × 4 = <b>12</b>' in body)
            check('past due date flagged overdue', 'overdue' in body)
            check('dashboard counts overdue finding', re.search(r'Overdue findings</h3><p class="overdue">1<', s.req('GET', '/')[2]) is not None)
            check('bad severity rejected (400)', s.post('/findings/add', dict(good, severity='Bogus'))[0] == 400)
            check('likelihood out of range rejected (400)', s.post('/findings/add', dict(good, likelihood='9'))[0] == 400)
            check('likelihood non-integer rejected (400)', s.post('/findings/add', dict(good, likelihood='x'))[0] == 400)
            check('bad due date rejected (400)', s.post('/findings/add', dict(good, due_date='31/12/2026'))[0] == 400)
            check('empty title rejected (400)', s.post('/findings/add', dict(good, title=''))[0] == 400)
            check('edit finding and close it', s.post('/findings/1/edit', dict(good, status='Closed', title='Edited title'))[0] == 303)
            body = s.req('GET', '/findings')[2]
            check('edit persisted', 'Edited title' in body and 'Smoke test finding' not in body)
            dash = s.req('GET', '/')[2]
            check('closed finding leaves open + overdue counts', re.search(r'Open findings</h3><p>0<', dash) and re.search(r'Overdue findings</h3><p class="">0<', dash))
            check('bad finding status rejected (400)', s.post('/findings/1/edit', dict(good, status='Bogus'))[0] == 400)
            check('out-of-range finding id is 404', s.post('/findings/99999999999999999999999/edit', dict(good, status='Open'))[0] == 404)
            check('edit non-existent finding is 404', s.post('/findings/999/edit', dict(good, status='Open'))[0] == 404)

            # --- export
            st, h, csv_body = s.req('GET', '/export.csv')
            check('CSV export has header and findings', st == 200 and 'Risk score' in csv_body and 'Due date' in csv_body and 'Edited title' in csv_body)
            check('CSV neutralises formula injection', "'=HYPERLINK" in csv_body and ',=HYPERLINK' not in csv_body)
            check('unknown POST route is 404', s.post('/nothing', {})[0] == 404)
        finally:
            err = s.stop()
        check('server wrote nothing to stderr', not err.strip(), err[-500:])

    # --- migration from 1.2.0 schema (no due_date column)
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td) / 'secureops-audit'
        d.mkdir()
        con = sqlite3.connect(d / 'audit.sqlite3')
        con.executescript("""CREATE TABLE findings(id INTEGER PRIMARY KEY,title TEXT NOT NULL,severity TEXT NOT NULL,likelihood INTEGER NOT NULL,impact INTEGER NOT NULL,owner TEXT NOT NULL DEFAULT '',action TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'Open');
                            INSERT INTO findings(title,severity,likelihood,impact) VALUES('Legacy finding','Low',1,2);""")
        con.commit(); con.close()
        s = Server(td)
        try:
            st, h, body = s.req('GET', '/findings')
            check('1.2.0 database migrates and keeps old findings', st == 200 and 'Legacy finding' in body, st)
        finally:
            s.stop()

    failed = [n for n, ok in RESULTS if not ok]
    print('\n%d checks, %d passed, %d failed' % (len(RESULTS), len(RESULTS) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
