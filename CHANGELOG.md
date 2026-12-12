# Changelog

## 1.3.1
- Fixed: a checklist or finding ID too large for SQLite (for example `/checklist/99999999999999999999999`) raised an unhandled exception and the client got no response. Out-of-range IDs now return 404.
- Added a catch-all error handler: any unexpected server error now logs a traceback to stderr and returns a clean HTTP 500 instead of dropping the connection.
- Fixed: the server dropped connections when many requests arrived at once (listen backlog was 5; 100 simultaneous requests lost 77%). Backlog raised to 128; 100 simultaneous requests now all succeed.
- Added `tools/make_architecture_diagram.py` to regenerate the architecture diagram.
- Tests: 54 checks in `smoke_test.py` (two new regression tests) plus the new `tests/security_probe.py` with 32 adversarial checks.

## 1.3.0
Bug fixes
- Findings can now be edited and moved through Open / In Progress / Pending Validation / Closed; the dashboard "Open findings" count now goes down.
- All dropdown values (severity, status, framework, priority) are validated against fixed lists; invalid values return HTTP 400 instead of being stored.
- Likelihood and impact outside 1-5 are rejected instead of silently clamped.
- Updating a non-existent checklist or finding ID returns 404 instead of a false success.
- Checklist filter now covers every status (including Not Applicable and Needs Improvement) and can show only the profile framework.
- A negative or non-numeric Content-Length no longer hangs a request thread; slow clients time out after 15 s.
- SQLite connections are now always closed.
- HEAD requests are supported; the Server header reports the real version.
- SECUREOPS_PORT is validated with a clear error message.
Security
- Per-process CSRF token on every form, plus Origin / Sec-Fetch-Site checks on POST.
- Host header allow-list on every request (blocks DNS rebinding).
- Data directory created with mode 0700 and database with 0600.
New
- Findings have an optional due date, overdue highlighting, and an overdue counter on the dashboard.
- Automatic migration of 1.2.0 databases (adds findings.due_date).
- `secureops-audit --version`.
Packaging
- `build_deb.sh` builds the .deb from the top-level sources (no duplicate copies); package now has md5sums, Installed-Size, copyright and changelog files.
- Removed no-op postinst/postrm scripts.
- `install_linux.sh --user` installs a per-user launcher; `run_windows.bat` reports a missing Python.
Tests
- Test suite expanded from 8 to 52 checks, including security and migration tests.

## 1.2.0
Initial pack.
