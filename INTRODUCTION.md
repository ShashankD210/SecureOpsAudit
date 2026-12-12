# SecureOps Audit — Introduction and Project Handover (1.3.1)

## Executive overview
SecureOps Audit is a local-first application intended to help IT operations, infrastructure, information security, risk, and compliance teams organize audit preparation and follow-up. It brings together an audit profile, an editable implementation checklist, a findings register, a simple risk score, and CSV export in a browser-based interface backed by SQLite.

## Goals
- Structure audit work and checklist implementation.
- Record control owners, status, evidence references, and notes.
- Capture findings with severity, likelihood, impact, owner, corrective action, due date and status.
- Provide a simple progress dashboard (including open and overdue findings) and portable CSV reports.
- Offer source files that run on Linux, Windows, or macOS and a Debian/Ubuntu package.

## Architecture
A single Python file (`app.py`, standard library only) runs an HTTP server bound to 127.0.0.1. Each request passes request guards (Host allow-list, Origin/Sec-Fetch-Site and CSRF checks on POST, size limit), then a router, then input validation, then SQLite. See `secureops_architecture.png` for the diagram.

## Current feature set
- Dashboard with checklist, open-finding and overdue-finding counts.
- Audit profile for organization, auditor, selected framework, and scope; the framework can filter the checklist.
- Twenty seeded audit domains plus editable and custom checklist items, filterable by every status.
- Findings register with likelihood × impact score, due dates, overdue highlighting, editing and a Closed state.
- SQLite persistence with automatic migration from 1.2.0, CSV export, health endpoint, security headers.
- Framework options: ISO/IEC 27001:2022, NIST CSF 2.0, CIS Controls v8, and Custom. Choosing one does not by itself certify compliance.

## Suggested next improvements
1. Authentication, MFA, role-based access and secure session management.
2. Tamper-evident audit trail recording who changed what and when.
3. Finding workflow extras: root cause, risk acceptance approval, remediation verification, ageing report.
4. Evidence repository with access controls, integrity hashes and retention policy.
5. Report generation for executives, audit committees and control owners.
6. Framework control mapping review, applicability statements and version tracking (verify against authoritative materials).
7. Automated backup/restore, upgrade and rollback procedures; signed packages.
8. Dependency scanning, penetration testing and documented acceptance testing.
9. Multi-user database and hardened deployment only after threat modeling and security design review.

## Installation
Build and install the Debian/Ubuntu package with `./build_deb.sh` then `sudo apt install ./dist/secureops-audit_1.3.1_all.deb`, and run `secureops-audit`. For source use, install Python 3.10+ and run `python3 app.py` (Windows: `py -3 app.py`). Open `http://127.0.0.1:8765`.

## Status and limitations
Automated tests pass in the development environment, but a local test is not production assurance. Installation on a target workstation must be confirmed by the operator. The application does not scan infrastructure, provide certification, or guarantee ISO compliance. Validate control mappings and risk methods against official materials and organizational policy.

## Safe-use warning
Until authentication, authorization, a tamper-evident log, and a full security review are in place, use only on the local machine and do not enter secrets or sensitive evidence. Do not expose the service to a LAN or the internet.
