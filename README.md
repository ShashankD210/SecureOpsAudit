# SecureOps Audit — Project Pack 1.3.1

## Introduction
SecureOps Audit is a local-first starter web application for organizing IT infrastructure and cybersecurity audit work. It provides an audit dashboard, an editable checklist, an audit profile, a findings register with due dates and status tracking, a basic likelihood × impact risk score, SQLite persistence, and CSV export. See `INTRODUCTION.md` for the project handover and `CHANGELOG.md` for what changed.

## Run from source
Python 3.10+ is required. No third-party packages are needed.
- Linux/macOS: `./run_web.sh` or `python3 app.py`
- Windows: double-click `run_windows.bat` or run `py -3 app.py`

Then open `http://127.0.0.1:8765`. Set `SECUREOPS_PORT` before launch to change the port. Open the app using `127.0.0.1` or `localhost` only; requests with any other Host header are refused on purpose.

Data is stored in `~/.local/share/secureops-audit/audit.sqlite3` (or under `$XDG_DATA_HOME`). Back this file up to keep your audit records.

## Install on Debian/Ubuntu
Build the package, then install it:
```
./build_deb.sh
sudo apt install ./dist/secureops-audit_1.3.1_all.deb
secureops-audit
```
Removing the package does not delete your data in `~/.local/share/secureops-audit/`. Before distributing the package, set a real maintainer address in `debian/DEBIAN/control` and replace the placeholder license text in `build_deb.sh`.

Without root: `./install_linux.sh --user` installs a launcher into `~/.local/bin`.

## Architecture diagram
`secureops_architecture.png` shows how a request flows through the app and how the package is built and tested. To regenerate it: `pip install matplotlib` then `python3 tools/make_architecture_diagram.py`.

## Included domains
Governance and risk; asset management; identity and access; network security; vulnerability and patch management; endpoint protection; logging and monitoring; backup and recovery; incident response; data protection; cloud and application security; change management; physical security; awareness; suppliers; business continuity; configuration management; email and collaboration; database security; compliance and privacy.

## Security controls in this version
- Binds to 127.0.0.1 only; Host header allow-list.
- CSRF token on every form; Origin and Sec-Fetch-Site checks on every POST.
- Server-side validation of all dropdowns, scores and dates; request size limit; request timeout.
- HTML escaping of all output, a Content Security Policy, and CSV formula-injection protection.
- Private data directory (0700) and database file (0600).

## Important security limitations
This starter still has **no authentication, role-based permissions, tamper-evident audit log, or multi-user controls**. Any local user or process on this machine that can reach 127.0.0.1 can read and change the data. Keep it bound to localhost. Do not expose it to a network or store sensitive audit evidence in it until hardening and a security review are complete. Risk scoring is illustrative and must be aligned with your approved risk methodology. It is not an automated scanner or certification product. Records cannot be deleted from the interface; there is no change history.

## Validation
From this directory:
```
python3 -m py_compile app.py tests/smoke_test.py tests/security_probe.py
python3 tests/smoke_test.py
python3 tests/security_probe.py
```
The suite (54 checks) starts a temporary server and covers pages, security headers, CSRF/Origin/Host protection, input validation, profile/checklist/finding create-edit-close, overdue logic, CSV export and injection protection, and migration of a 1.2.0 database. `security_probe.py` adds 32 adversarial checks (XSS and SQL-injection payloads, malformed and oversized requests, odd Host/Origin values, 100 simultaneous writes, HTML well-formedness, file permissions). Neither replaces a security review or an installation test on your own machine. The Windows launcher and the Debian package were not tested on Windows or against other Debian/Ubuntu releases.
