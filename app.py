#!/usr/bin/env python3
"""SecureOps Audit: local-first IT infrastructure and cybersecurity audit tracker."""
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from pathlib import Path
from contextlib import contextmanager
from datetime import date
import csv, hmac, html, io, json, os, re, secrets, sqlite3, sys, traceback

VERSION = '1.3.1'
HOST = os.environ.get('SECUREOPS_HOST', '127.0.0.1')
MAX_BODY = 1_000_000
MAX_FIELD = 5000


def _port():
    raw = os.environ.get('SECUREOPS_PORT') or os.environ.get('PORT', '8765')
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit('SECUREOPS_PORT must be an integer, got %r' % raw)
    if not 1 <= port <= 65535:
        raise SystemExit('SECUREOPS_PORT must be between 1 and 65535')
    return port


PORT = _port()
DATA_DIR = Path(os.environ.get('XDG_DATA_HOME', str(Path.home() / '.local' / 'share'))) / 'secureops-audit'
DB = DATA_DIR / 'audit.sqlite3'

# Allowed values for every dropdown. Anything else is rejected with HTTP 400.
FRAMEWORKS = ['ISO/IEC 27001:2022', 'ISO/IEC 20000-1:2018', 'ISO 9001:2015', 'ISO 22301:2019', 'ISO 31000:2018', 'ISO/IEC 27017:2015', 'ISO/IEC 27018:2019', 'NIST CSF 2.0', 'CIS Controls v8', 'Data Center Audit', 'GRC Framework', 'AI Management (ISO/IEC 42001:2023)', 'Custom']
PRIORITIES = ['High', 'Medium', 'Low']
CHECK_STATUSES = ['Not Started', 'In Progress', 'Implemented', 'Not Applicable', 'Needs Improvement']
SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational']
FINDING_STATUSES = ['Open', 'In Progress', 'Pending Validation', 'Closed']

# Host/Origin values this server will accept (blocks DNS rebinding and cross-site writes).
ALLOWED_HOSTS = set(os.environ.get('SECUREOPS_ALLOWED_HOSTS','').split(',')) | {'%s:%d' % (HOST, PORT), 'localhost:%d' % PORT, '127.0.0.1:%d' % PORT}
if '*' in ALLOWED_HOSTS:
    ALLOWED_HOSTS = None
if ALLOWED_HOSTS is not None:
    ALLOWED_HOSTS = {h.strip() for h in ALLOWED_HOSTS if h.strip()}
    ALLOWED_ORIGINS = {'http://' + h for h in ALLOWED_HOSTS} | {'https://' + h for h in ALLOWED_HOSTS}
else:
    ALLOWED_ORIGINS = None
# Per-process CSRF token, embedded in every form and verified on every POST.
CSRF_TOKEN = secrets.token_urlsafe(32)

SEED = [
    ('Governance & Risk', 'Defined security policies, risk assessment, risk treatment and management review', 'ISO/IEC 27001:2022', 'High'),
    ('Asset Management', 'Maintain hardware, software, data and service inventories with accountable owners', 'CIS Controls v8', 'High'),
    ('Identity & Access', 'Review joiner/mover/leaver processes, MFA, privileged access and periodic reviews', 'ISO/IEC 27001:2022', 'High'),
    ('Network Security', 'Review segmentation, firewall rules, remote access, secure protocols and diagrams', 'CIS Controls v8', 'High'),
    ('Vulnerability & Patch Management', 'Track scanning coverage, remediation SLAs, exceptions and patch compliance', 'CIS Controls v8', 'High'),
    ('Endpoint Protection', 'Verify endpoint protection, device encryption, secure configuration and EDR coverage', 'CIS Controls v8', 'High'),
    ('Logging & Monitoring', 'Validate centralized logging, alert coverage, retention, time synchronization and escalation', 'NIST CSF 2.0', 'High'),
    ('Backup & Recovery', 'Test backup integrity, restore procedures, recovery objectives and offline/immutable copies', 'ISO/IEC 27001:2022', 'High'),
    ('Incident Response', 'Maintain response plans, contact lists, evidence handling and exercise records', 'NIST CSF 2.0', 'High'),
    ('Data Protection', 'Review classification, retention, encryption, data sharing and secure disposal', 'ISO/IEC 27001:2022', 'High'),
    ('Cloud & Application Security', 'Review cloud posture, secrets, dependency risks, secure SDLC and application testing', 'CIS Controls v8', 'High'),
    ('Change Management', 'Verify approvals, testing, separation of duties, rollback plans and change records', 'ISO/IEC 27001:2022', 'Medium'),
    ('Physical Security', 'Review facility access, visitor records, environmental protections and equipment disposal', 'ISO/IEC 27001:2022', 'Medium'),
    ('Security Awareness', 'Track onboarding training, recurring awareness and phishing exercise follow-up', 'ISO/IEC 27001:2022', 'Medium'),
    ('Supplier Security', 'Assess supplier risk, contracts, access, assurance reports and exit arrangements', 'ISO/IEC 27001:2022', 'High'),
    ('Business Continuity', 'Review business impact analysis, continuity plans, dependencies and exercises', 'ISO/IEC 27001:2022', 'High'),
    ('Configuration Management', 'Maintain secure baselines, configuration drift checks and approved exceptions', 'CIS Controls v8', 'High'),
    ('Email & Collaboration', 'Review anti-phishing controls, external sharing, retention and account protection', 'CIS Controls v8', 'Medium'),
    ('Database Security', 'Review privileged database access, encryption, logging, patching and backup', 'Custom', 'High'),
    ('Compliance & Privacy', 'Identify legal, contractual, privacy and records-retention obligations', 'Custom', 'High'),
]

SCHEMA = '''
CREATE TABLE IF NOT EXISTS checklist(
  id INTEGER PRIMARY KEY, domain TEXT NOT NULL, control TEXT NOT NULL, framework TEXT NOT NULL,
  priority TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Not Started', owner TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL, likelihood INTEGER NOT NULL,
  impact INTEGER NOT NULL, owner TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'Open', due_date TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS profile(
  id INTEGER PRIMARY KEY CHECK(id=1), organization TEXT NOT NULL DEFAULT '', auditor TEXT NOT NULL DEFAULT '',
  framework TEXT NOT NULL DEFAULT 'ISO/IEC 27001:2022', scope TEXT NOT NULL DEFAULT '');
INSERT OR IGNORE INTO profile(id) VALUES(1);
'''


@contextmanager
def db():
    """Open a connection, commit on success, roll back on error, and always close it."""
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    with db() as c:
        c.executescript(SCHEMA)
        # Migration: databases created by 1.2.0 have no findings.due_date column.
        cols = {r['name'] for r in c.execute('PRAGMA table_info(findings)')}
        if 'due_date' not in cols:
            c.execute("ALTER TABLE findings ADD COLUMN due_date TEXT NOT NULL DEFAULT ''")
        if c.execute('SELECT COUNT(*) FROM checklist').fetchone()[0] == 0:
            c.executemany('INSERT INTO checklist(domain,control,framework,priority) VALUES(?,?,?,?)', SEED)
    try:
        os.chmod(DB, 0o600)
    except OSError:
        pass


def e(x):
    return html.escape(str(x if x is not None else ''), quote=True)


def csrf():
    return '<input type="hidden" name="csrf" value="%s">' % e(CSRF_TOKEN)


def options(values, selected=None):
    return ''.join('<option%s>%s</option>' % (' selected' if v == selected else '', e(v)) for v in values)


def is_overdue(due, status):
    return bool(due) and status != 'Closed' and due < date.today().isoformat()


CSS = ('body{font:16px system-ui,sans-serif;margin:0;background:linear-gradient(135deg,#eef3fb,#dde7f7);color:#192538}'
       'header{background:linear-gradient(90deg,#0f2340,#1f4e8c);color:#fff;padding:1rem 5vw;box-shadow:0 4px 16px #0002}'
       'nav a{color:#eaf2ff;margin-right:1rem;text-decoration:none}nav a:hover{text-decoration:underline}'
       'main{max-width:1200px;margin:1.4rem auto;padding:0 1rem}'
       '.card{background:rgba(255,255,255,.85);backdrop-filter:blur(8px);padding:1.1rem;margin:1rem 0;border-radius:14px;box-shadow:0 8px 24px #15263d1a;border:1px solid #ffffff80}'
       '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1rem}'
       'input,select,textarea{box-sizing:border-box;max-width:100%;padding:.6rem;border:1px solid #c8d3e3;border-radius:8px;background:#fff}'
       'input[type=text],textarea{width:100%}label{display:block;margin:.5rem 0;font-weight:500}'
       'button{padding:.65rem 1.1rem;background:linear-gradient(90deg,#1558a6,#2b7bd6);color:#fff;border:0;border-radius:8px;cursor:pointer;box-shadow:0 4px 12px #1558a640}'
       'table{border-collapse:collapse;width:100%;background:#fff;border-radius:10px;overflow:hidden}'
       'th,td{padding:.6rem;text-align:left;border-bottom:1px solid #e6ecf5;vertical-align:top}'
       'th{background:#eaf0f7}tr:hover{background:#f5f9ff}.scroll{overflow-x:auto}small,.muted{color:#5d6879}' '@media(prefers-color-scheme:dark){body{background:linear-gradient(135deg,#0f172a,#1e293b);color:#e2e8f0}.card{background:rgba(30,41,59,.85);border-color:#334155}table{background:#1e293b}th{background:#334155}tr:hover{background:#273449}input,select,textarea{background:#0f172a;color:#e2e8f0;border-color:#475569}th,td{border-color:#334155}small,.muted{color:#94a3b8}nav a{color:#cbd5e1}}'
       '.overdue{color:#b00020;font-weight:600}summary{cursor:pointer;color:#1558a6}')


def layout(title, body):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; style-src \'unsafe-inline\'; '
            'form-action \'self\'; base-uri \'none\'; frame-ancestors \'none\'">'
            '<title>%s | SecureOps Audit</title><style>%s</style></head><body>'
            '<header><h1>SecureOps Audit</h1><nav><a href="/">Dashboard</a><a href="/checklist">Checklist</a>'
            '<a href="/findings">Findings</a><a href="/profile">Audit profile</a><a href="/export.csv">Export CSV</a></nav></header>'
            '<main>%s<p class="muted"><small>Local-only starter v%s. No login. Do not expose to a network or store '
            'sensitive evidence before security hardening.</small></p></main></body></html>'
            % (e(title), CSS, body, VERSION))


class BadInput(Exception):
    """Raised for invalid user input; answered with HTTP 400."""


class Handler(BaseHTTPRequestHandler):
    server_version = 'SecureOpsAudit/' + VERSION
    timeout = 15  # drop slow or stalled clients instead of hanging a thread

    def log_message(self, *args):
        pass

    # ---------- response helpers ----------
    def send(self, status, content, typ='text/html; charset=utf-8', extra=None):
        b = content if isinstance(content, bytes) else content.encode()
        self.send_response(status)
        self.send_header('Content-Type', typ)
        self.send_header('Content-Length', str(len(b)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(b)

    def text(self, status, msg):
        return self.send(status, msg, 'text/plain; charset=utf-8')

    def redirect(self, location):
        self.send_response(303)
        self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        self.end_headers()

    # ---------- request guards ----------
    def guard(self, post):
        if ALLOWED_HOSTS is not None and self.headers.get('Host', '') not in ALLOWED_HOSTS:
            return 'Invalid Host header'
        if post:
            origin = self.headers.get('Origin')
            if origin is not None and ALLOWED_ORIGINS is not None and origin not in ALLOWED_ORIGINS:
                return 'Cross-origin request blocked'
            if self.headers.get('Sec-Fetch-Site') not in (None, 'same-origin', 'none'):
                return 'Cross-site request blocked'
        return None

    def form(self):
        try:
            n = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise BadInput('Invalid Content-Length')
        if n < 0 or n > MAX_BODY:
            raise BadInput('Invalid or oversized request')
        return parse_qs(self.rfile.read(n).decode('utf-8', 'replace'), keep_blank_values=True)

    @staticmethod
    def val(d, k, default=''):
        return d.get(k, [default])[0].strip()[:MAX_FIELD]

    def choice(self, d, k, allowed, default):
        v = self.val(d, k, default)
        if v not in allowed:
            raise BadInput('Invalid value for %s' % k)
        return v

    def score(self, d, k):
        try:
            n = int(self.val(d, k, '3'))
        except ValueError:
            raise BadInput('%s must be an integer from 1 to 5' % k)
        if not 1 <= n <= 5:
            raise BadInput('%s must be an integer from 1 to 5' % k)
        return n

    def due(self, d):
        v = self.val(d, 'due_date')
        if v:
            try:
                date.fromisoformat(v)
            except ValueError:
                raise BadInput('due_date must be YYYY-MM-DD')
        return v

    # ---------- GET / HEAD ----------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.safely(self.handle_get)

    def do_POST(self):
        self.safely(self.handle_post)

    def safely(self, fn):
        """Run a handler; on an unexpected error log it to stderr and answer a clean HTTP 500."""
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # client went away
        except Exception:
            traceback.print_exc()
            try:
                self.text(500, 'Internal server error')
            except Exception:
                pass

    def handle_get(self):
        bad = self.guard(False)
        if bad:
            return self.text(403, bad)
        url = urlparse(self.path)
        path = url.path
        if path == '/health':
            return self.send(200, json.dumps({'status': 'ok', 'version': VERSION, 'database_exists': DB.exists()}), 'application/json')
        pages = {'/': self.page_dashboard, '/profile': self.page_profile, '/checklist': self.page_checklist,
                 '/findings': self.page_findings}
        if path in pages:
            return pages[path](parse_qs(url.query))
        if path == '/export.csv':
            return self.export_csv()
        return self.send(404, layout('Not found', '<div class="card"><h2>Page not found</h2><a href="/">Return to dashboard</a></div>'))

    def page_dashboard(self, q):
        with db() as c:
            total = c.execute('SELECT COUNT(*) FROM checklist').fetchone()[0]
            done = c.execute("SELECT COUNT(*) FROM checklist WHERE status='Implemented'").fetchone()[0]
            open_f = c.execute("SELECT COUNT(*) FROM findings WHERE status!='Closed'").fetchone()[0]
            overdue = c.execute("SELECT COUNT(*) FROM findings WHERE status!='Closed' AND due_date!='' AND due_date<?",
                                (date.today().isoformat(),)).fetchone()[0]
            p = c.execute('SELECT * FROM profile WHERE id=1').fetchone()
        body = ('<div class="card"><h2>Audit dashboard</h2><p>Organization: <b>%s</b> · Framework: <b>%s</b></p><p>%s</p></div>'
                '<div class="grid"><div class="card"><h3>Checklist items</h3><p>%d</p></div>'
                '<div class="card"><h3>Implemented</h3><p>%d / %d</p></div>'
                '<div class="card"><h3>Open findings</h3><p>%d</p></div>'
                '<div class="card"><h3>Overdue findings</h3><p class="%s">%d</p></div></div>'
                '<div class="card"><h3>Suggested workflow</h3><ol><li>Define scope, systems, locations, audit period and criteria.</li>'
                '<li>Confirm asset inventory and control owners.</li><li>Assess controls using evidence, not assumptions.</li>'
                '<li>Record findings, risk, corrective actions and due dates in the findings register.</li>'
                '<li>Validate remediation and retain an approved audit record.</li></ol></div>'
                % (e(p['organization'] or 'Not configured'), e(p['framework']),
                   e(p['scope'] or 'Set the audit scope in Audit profile.'), total, done, total, open_f,
                   'overdue' if overdue else '', overdue))
        self.send(200, layout('Dashboard', body))

    def page_profile(self, q):
        with db() as c:
            p = c.execute('SELECT * FROM profile WHERE id=1').fetchone()
        body = ('<div class="card"><h2>Audit profile</h2><form method="post" action="/profile">%s'
                '<label>Organization<input name="organization" value="%s"></label>'
                '<label>Auditor<input name="auditor" value="%s"></label>'
                '<label>Framework<select name="framework">%s</select></label>'
                '<label>Audit scope<textarea name="scope" rows="4">%s</textarea></label>'
                '<button>Save profile</button></form></div>'
                % (csrf(), e(p['organization']), e(p['auditor']), options(FRAMEWORKS, p['framework']), e(p['scope'])))
        self.send(200, layout('Audit profile', body))

    def page_checklist(self, q):
        status = q.get('status', [''])[0]
        only_profile = q.get('framework', [''])[0] == 'profile'
        if status and status not in CHECK_STATUSES:
            return self.text(400, 'Invalid status filter')
        with db() as c:
            fw = c.execute('SELECT framework FROM profile WHERE id=1').fetchone()[0] if only_profile else ''
            rows = c.execute("SELECT * FROM checklist WHERE (?='' OR status=?) AND (?='' OR framework=?) ORDER BY domain,id",
                             (status, status, fw, fw)).fetchall()
        trs = []
        for r in rows:
            trs.append(
                '<tr><td>%d</td><td>%s<br><small>%s · %s</small></td><td><form method="post" action="/checklist/%d">%s'
                '<label>Control<textarea name="control" rows="3">%s</textarea></label>'
                '<label>Status<select name="status">%s</select></label>'
                '<label>Owner<input name="owner" value="%s"></label>'
                '<label>Evidence<textarea name="evidence" rows="2">%s</textarea></label>'
                '<label>Notes<textarea name="notes" rows="2">%s</textarea></label><button>Save</button></form></td></tr>'
                % (r['id'], e(r['domain']), e(r['framework']), e(r['priority']), r['id'], csrf(),
                   e(r['control']), options(CHECK_STATUSES, r['status']), e(r['owner']), e(r['evidence']), e(r['notes'])))
        links = ' · '.join(['<a href="/checklist">All</a>', '<a href="/checklist?framework=profile">Profile framework only</a>'] +
                           ['<a href="/checklist?status=%s">%s</a>' % (s.replace(' ', '+'), e(s)) for s in CHECK_STATUSES])
        body = ('<div class="card"><h2>Implementation checklist</h2><p>Filter: %s</p><p>%d item(s) shown. Record evidence '
                'references and exceptions; avoid storing secrets directly.</p></div>'
                '<div class="scroll"><table><tr><th>ID</th><th>Domain</th><th>Control record</th></tr>%s</table></div>'
                '<div class="card"><h3>Add checklist item</h3><form method="post" action="/checklist/add">%s'
                '<label>Domain<input name="domain" required></label><label>Control<input name="control" required></label>'
                '<label>Framework<select name="framework">%s</select></label>'
                '<label>Priority<select name="priority">%s</select></label><button>Add item</button></form></div>'
                % (links, len(rows), ''.join(trs), csrf(), options(FRAMEWORKS), options(PRIORITIES)))
        self.send(200, layout('Checklist', body))

    def page_findings(self, q):
        with db() as c:
            rows = c.execute('SELECT * FROM findings ORDER BY id DESC').fetchall()
        trs = []
        for r in rows:
            od = is_overdue(r['due_date'], r['status'])
            due = '<span class="overdue">%s (overdue)</span>' % e(r['due_date']) if od else e(r['due_date'] or '—')
            edit = ('<details><summary>Edit</summary><form method="post" action="/findings/%d/edit">%s'
                    '<label>Title<input name="title" value="%s" required></label>'
                    '<label>Severity<select name="severity">%s</select></label>'
                    '<div class="grid"><label>Likelihood (1–5)<input type="number" min="1" max="5" name="likelihood" value="%d" required></label>'
                    '<label>Impact (1–5)<input type="number" min="1" max="5" name="impact" value="%d" required></label></div>'
                    '<label>Owner<input name="owner" value="%s"></label><label>Corrective action<input name="action" value="%s"></label>'
                    '<label>Due date<input type="date" name="due_date" value="%s"></label>'
                    '<label>Status<select name="status">%s</select></label><button>Save finding</button></form></details>'
                    % (r['id'], csrf(), e(r['title']), options(SEVERITIES, r['severity']), r['likelihood'], r['impact'],
                       e(r['owner']), e(r['action']), e(r['due_date']), options(FINDING_STATUSES, r['status'])))
            trs.append('<tr><td>%d</td><td>%s</td><td>%s</td><td>%d × %d = <b>%d</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                       % (r['id'], e(r['title']), e(r['severity']), r['likelihood'], r['impact'], r['likelihood'] * r['impact'],
                          e(r['owner']), e(r['status']), due, e(r['action']), edit))
        body = ('<div class="card"><h2>Findings register</h2><p>Risk score is likelihood × impact and must be interpreted using '
                'your approved methodology.</p><form method="post" action="/findings/add">%s'
                '<label>Finding title<input name="title" required></label>'
                '<label>Severity<select name="severity">%s</select></label>'
                '<div class="grid"><label>Likelihood (1–5)<input type="number" min="1" max="5" name="likelihood" value="3" required></label>'
                '<label>Impact (1–5)<input type="number" min="1" max="5" name="impact" value="3" required></label></div>'
                '<label>Owner<input name="owner"></label><label>Corrective action<input name="action"></label>'
                '<label>Due date<input type="date" name="due_date"></label><button>Add finding</button></form></div>'
                '<div class="card"><h3>Recorded findings</h3><div class="scroll"><table><tr><th>ID</th><th>Finding</th><th>Severity</th>'
                '<th>Risk</th><th>Owner</th><th>Status</th><th>Due</th><th>Action</th><th></th></tr>%s</table></div></div>'
                % (csrf(), options(SEVERITIES, 'Medium'), ''.join(trs)))
        self.send(200, layout('Findings', body))

    def export_csv(self):
        with db() as c:
            checks = c.execute('SELECT * FROM checklist ORDER BY id').fetchall()
            findings = c.execute('SELECT * FROM findings ORDER BY id').fetchall()
        rows = [['Type', 'ID', 'Domain/Title', 'Control/Severity', 'Framework', 'Priority', 'Status', 'Owner',
                 'Evidence', 'Notes/Action', 'Likelihood', 'Impact', 'Risk score', 'Due date']]
        for r in checks:
            rows.append(['Checklist', r['id'], r['domain'], r['control'], r['framework'], r['priority'], r['status'],
                         r['owner'], r['evidence'], r['notes'], '', '', '', ''])
        for r in findings:
            rows.append(['Finding', r['id'], r['title'], r['severity'], '', '', r['status'], r['owner'], '', r['action'],
                         r['likelihood'], r['impact'], r['likelihood'] * r['impact'], r['due_date']])
        out = io.StringIO(newline='')
        w = csv.writer(out)
        for row in rows:  # neutralise spreadsheet formula injection
            w.writerow([("'" + str(x)) if str(x).lstrip().startswith(('=', '+', '-', '@', '\t', '\r')) else x for x in row])
        self.send(200, out.getvalue(), 'text/csv; charset=utf-8',
                  {'Content-Disposition': 'attachment; filename="secureops-audit.csv"'})

    # ---------- POST ----------
    def handle_post(self):
        bad = self.guard(True)
        if bad:
            return self.text(403, bad)
        try:
            d = self.form()
        except BadInput as ex:
            return self.text(400, str(ex))
        if not hmac.compare_digest(self.val(d, 'csrf').encode(), CSRF_TOKEN.encode()):
            return self.text(403, 'Missing or invalid CSRF token')
        path = urlparse(self.path).path
        try:
            target = self.apply(path, d)
        except BadInput as ex:
            return self.text(400, str(ex))
        if target is None:
            return self.text(404, 'Not found')
        if target == 404:
            return self.text(404, 'Record not found')
        self.redirect(target)

    def apply(self, path, d):
        """Validate and apply one POST action. Returns a redirect target, 404, or None for an unknown route."""
        m_check = re.fullmatch(r'/checklist/(\d{1,9})', path)
        m_find = re.fullmatch(r'/findings/(\d{1,9})/edit', path)
        with db() as c:
            if path == '/profile':
                c.execute('UPDATE profile SET organization=?,auditor=?,framework=?,scope=? WHERE id=1',
                          (self.val(d, 'organization'), self.val(d, 'auditor'),
                           self.choice(d, 'framework', FRAMEWORKS, FRAMEWORKS[0]), self.val(d, 'scope')))
                return '/profile'
            if path == '/checklist/add':
                domain, control = self.val(d, 'domain'), self.val(d, 'control')
                if not domain or not control:
                    raise BadInput('Domain and control are required')
                c.execute('INSERT INTO checklist(domain,control,framework,priority) VALUES(?,?,?,?)',
                          (domain, control, self.choice(d, 'framework', FRAMEWORKS, 'Custom'),
                           self.choice(d, 'priority', PRIORITIES, 'Medium')))
                return '/checklist'
            if m_check:
                if not self.val(d, 'control'):
                    raise BadInput('Control text is required')
                cur = c.execute('UPDATE checklist SET control=?,status=?,owner=?,evidence=?,notes=? WHERE id=?',
                                (self.val(d, 'control'), self.choice(d, 'status', CHECK_STATUSES, 'Not Started'),
                                 self.val(d, 'owner'), self.val(d, 'evidence'), self.val(d, 'notes'), int(m_check.group(1))))
                return '/checklist' if cur.rowcount else 404
            if path == '/findings/add' or m_find:
                title = self.val(d, 'title')
                if not title:
                    raise BadInput('Finding title is required')
                vals = (title, self.choice(d, 'severity', SEVERITIES, 'Medium'), self.score(d, 'likelihood'),
                        self.score(d, 'impact'), self.val(d, 'owner'), self.val(d, 'action'), self.due(d))
                if m_find:
                    status = self.choice(d, 'status', FINDING_STATUSES, 'Open')
                    cur = c.execute('UPDATE findings SET title=?,severity=?,likelihood=?,impact=?,owner=?,action=?,due_date=?,status=? WHERE id=?',
                                    vals + (status, int(m_find.group(1))))
                    return '/findings' if cur.rowcount else 404
                c.execute('INSERT INTO findings(title,severity,likelihood,impact,owner,action,due_date) VALUES(?,?,?,?,?,?,?)', vals)
                return '/findings'
        return None


class Server(ThreadingHTTPServer):
    request_queue_size = 128  # default is 5, which drops bursts of simultaneous connections


def main():
    if '--version' in sys.argv[1:]:
        print('secureops-audit ' + VERSION)
        return
    init_db()
    server = Server((HOST, PORT), Handler)
    print('SecureOps Audit %s running at http://%s:%d (Ctrl+C to stop)' % (VERSION, HOST, PORT))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
