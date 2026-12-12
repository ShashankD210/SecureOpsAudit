# SecureOps Audit — Security Architecture

## Trust Boundary
Localhost only. No authentication/authorization in v1.3.1. Planned demo account: demo / DemoPass123! (local only, remove before distribution).

## Controls
- Bind 127.0.0.1; Host header allow-list
- CSRF token on forms; Origin/Sec-Fetch-Site checks on POST
- Server-side validation of dropdowns, scores, dates
- Request size limit and timeout
- HTML escaping; CSP; CSV formula-injection protection
- Private data dir (0700) and DB file (0600)

## Limitations
No auth, RBAC, tamper-evident audit log, multi-user. Local users/processes can read/modify data. Not for network exposure or sensitive evidence.

## Recommendations
Add auth/MFA, RBAC, audit trail, evidence integrity, backup/restore, dependency scanning, pen testing.
