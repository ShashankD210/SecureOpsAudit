"""Regenerates secureops_architecture.png (needs matplotlib: pip install matplotlib).

Usage: python3 tools/make_architecture_diagram.py
"""
import pathlib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

fig, ax = plt.subplots(figsize=(16, 10.5), dpi=160)
ax.set_xlim(0, 160); ax.set_ylim(0, 102); ax.axis('off')
fig.patch.set_facecolor('white')
INK = '#192538'

def box(x, y, w, h, title, body='', fc='#eaf0f7', ec='#1558a6', ls='-', tsize=10.5, bsize=8.6, lw=1.6, tcolor=INK):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=1.2', fc=fc, ec=ec, lw=lw, ls=ls))
    if body:
        ax.text(x + w / 2, y + h - 2.0, title, ha='center', va='top', fontsize=tsize, fontweight='bold', color=tcolor)
        ax.text(x + w / 2, y + h - 5.4, body, ha='center', va='top', fontsize=bsize, color=INK, linespacing=1.45)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha='center', va='center', fontsize=tsize, fontweight='bold', color=tcolor)

def arrow(p, q, label='', color=INK, ls='-', rad=0.0, lx=None, ly=None, ha='left', size=8.6):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle='-|>', mutation_scale=14, lw=1.6, color=color, ls=ls,
                                 connectionstyle='arc3,rad=%s' % rad, shrinkA=0, shrinkB=0))
    if label:
        ax.text(lx if lx is not None else (p[0] + q[0]) / 2 + 1, ly if ly is not None else (p[1] + q[1]) / 2,
                label, fontsize=size, color=color, ha=ha, va='center', style='italic',
                bbox=dict(fc='white', ec='none', pad=1.2))

ax.text(80, 99.2, 'SecureOps Audit 1.3.1 — Architecture', ha='center', va='center', fontsize=18, fontweight='bold', color=INK)

# machine boundary
ax.add_patch(FancyBboxPatch((3, 2), 96, 91, boxstyle='round,pad=0,rounding_size=1.5', fc='#fbfcfe', ec='#5d6879', lw=1.4, ls=(0, (6, 4))))
ax.text(5, 91.3, 'ONE MACHINE  ·  server bound to 127.0.0.1 (http://127.0.0.1:8765)  ·  no network exposure', fontsize=8.8, color='#5d6879', fontweight='bold', va='center')

# browser
box(30, 82, 40, 6.5, 'Web browser (the auditor)', fc='#ffffff', ec='#192538', tsize=11)

# app container
ax.add_patch(FancyBboxPatch((8, 24), 86, 55, boxstyle='round,pad=0,rounding_size=1.5', fc='#f3f6fa', ec='#15263d', lw=2.2))
ax.text(51, 77.0, 'app.py  —  Python standard-library HTTP server (no dependencies)', ha='center', va='center', fontsize=10.2, fontweight='bold', color='#15263d')

box(11, 63.5, 80, 10.5, '1 · Request guards',
    'Host allow-list (127.0.0.1 / localhost)  ·  Origin + Sec-Fetch-Site check on POST  ·  CSRF token in every form\n1 MB body limit  ·  bad Content-Length rejected  ·  15 s timeout  ·  backlog 128  ·  errors → clean 500',
    fc='#fdecea', ec='#b3261e', tcolor='#8c1d18', bsize=7.9)
box(11, 50.5, 80, 11.5, '2 · Router / handlers',
    'GET / HEAD: Dashboard · Checklist (status + framework filters) · Findings · Audit profile · /export.csv · /health\nPOST: save profile · add / update checklist item · add / edit / close finding  (unknown route or ID → 404)',
    fc='#e3eefb', ec='#1558a6', bsize=7.9)
box(11, 37.5, 80, 11.5, '3 · Validation & output safety',
    'Allow-lists (framework, priority, status, severity) · likelihood / impact 1–5 · due date YYYY-MM-DD\nHTML escaping · CSP + security headers · CSV formula-injection protection → invalid input = HTTP 400',
    fc='#e3eefb', ec='#1558a6', bsize=7.9)
box(11, 26, 80, 10, '4 · Data access',
    'db(): commit on success, rollback on error, always close · schema + 1.2.0 → 1.3.x migration at startup',
    fc='#e3eefb', ec='#1558a6', bsize=7.9)

for y0, y1 in [(63.5, 62), (50.5, 49), (37.5, 36)]:
    arrow((51, y0), (51, y1))

# browser <-> app
arrow((20, 82), (20, 79), 'HTTP GET / HEAD / POST', lx=21.5, ly=80.5)
arrow((80, 79), (80, 82), 'HTML · CSV · JSON', lx=78.5, ly=80.5, ha='right')

# sqlite
box(12, 6, 48, 13.5, 'SQLite database file',
    '~/.local/share/secureops-audit/audit.sqlite3\nfolder mode 0700, file mode 0600\ntables: checklist · findings · profile',
    fc='#e7f5ec', ec='#1e7a43', tcolor='#145a31')
arrow((36, 26), (36, 19.5), 'SQL (parameterised)', lx=37.5, ly=22.7, color='#1e7a43')

# not included
box(63, 6, 33, 13.5, 'Not included yet',
    'login / MFA · roles\ntamper-evident audit log\nrecord deletion · change history', fc='#fff4e5', ec='#c25e00', ls=(0, (4, 3)), tcolor='#8a4200', bsize=8.4)

# delivery panel
ax.add_patch(FancyBboxPatch((103, 41.5), 55, 53.5, boxstyle='round,pad=0,rounding_size=1.5', fc='#fffaf3', ec='#c25e00', lw=1.8))
ax.text(130.5, 92.6, 'Delivery & packaging', ha='center', va='center', fontsize=11.5, fontweight='bold', color='#8a4200')
box(107, 78, 47, 10, 'Source tree', 'app.py · README · INTRODUCTION · CHANGELOG\ntests/ · tools/ · debian/ · launch scripts', fc='#ffffff', ec='#c25e00', tsize=9.8, bsize=8.2)
box(107, 65, 47, 10, 'build_deb.sh', 'version check · md5sums · Installed-Size\ncopyright + changelog · dpkg-deb', fc='#ffffff', ec='#c25e00', tsize=9.8, bsize=8.2)
box(107, 55, 47, 7.0, 'dist/secureops-audit_1.3.1_all.deb', fc='#ffffff', ec='#c25e00', tsize=9.2)
box(107, 43.5, 47, 9.5, 'sudo apt install ./….deb', '/usr/bin/secureops-audit → /usr/share/secureops-audit/app.py', fc='#ffffff', ec='#c25e00', tsize=9.8, bsize=7.6)
for y0, y1 in [(78, 75), (65, 62), (55, 53)]:
    arrow((130.5, y0), (130.5, y1), color='#c25e00')
arrow((107, 48), (94, 48), 'runs', lx=100.5, ly=49.6, color='#c25e00', ha='center', size=8)

# other ways to run
box(103, 27, 55, 12.5, 'Other ways to run',
    'run_web.sh  ·  python3 app.py  ·  run_windows.bat\ninstall_linux.sh --user (launcher in ~/.local/bin)\nneeds Python 3.10+, no pip packages', fc='#fffaf3', ec='#c25e00', ls=(0, (4, 3)), tcolor='#8a4200', bsize=8.4)
arrow((103, 33), (94, 33), 'runs', lx=98.5, ly=34.6, color='#c25e00', ha='center', size=8, ls=(0, (4, 3)))

# tests
box(103, 6, 55, 16.5, 'tests/  —  54 smoke + 32 probe checks',
    'start a temporary server (free port, temp data dir)\nreal HTTP requests: pages, CSRF / Origin / Host, validation,\nedit-close, CSV, migration, XSS / SQLi, 100 simultaneous writes', fc='#f1ecfb', ec='#6a3fb5', tcolor='#4b2a86', bsize=8.4)
arrow((103, 20.5), (94, 27), 'HTTP', lx=98, ly=25.2, color='#6a3fb5', ha='center', size=8, rad=-0.15)

ax.text(80, 0.6, 'Diagram reflects the code in this pack: request path (blue/red), storage (green), delivery (orange), tests (purple).',
        ha='center', va='center', fontsize=8, color='#5d6879')
OUT = pathlib.Path(__file__).resolve().parents[1] / 'secureops_architecture.png'
fig.savefig(OUT, dpi=160, bbox_inches='tight', facecolor='white')
print('saved')
