# SecureOps Audit — Architecture

## Overview
Single-file Python 3.10+ stdlib HTTP app (`app.py`) bound to 127.0.0.1:8765. SQLite persistence. No external dependencies.

## Components
- HTTP server (ThreadingHTTPServer) with request guards
- Router + handlers
- Input validation layer
- SQLite data layer (profile, checklist, findings)
- CSV export

## Data Flow
Request -> Host allow-list -> size/timeout limits -> Origin/CSRF checks (POST) -> router -> validation -> SQLite -> HTML/CSV response.

## Deployment
Source run, per-user launcher, or Debian package. Data in `~/.local/share/secureops-audit/audit.sqlite3`.
