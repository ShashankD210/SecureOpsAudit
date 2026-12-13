# SecureOps Audit — Roadmap for Broader Audits

## Scope Expansion
- IT audit, security & compliance, system hardening, GRC, privacy, cloud, OT/ICS.
- Framework mappings: ISO 27001, NIST CSF, CIS Controls, SOC 2, PCI DSS, GDPR, HIPAA.

## OSINT Integration
- Asset discovery: subdomain/DNS, certificate transparency, Shodan/Censys (API keys).
- Exposure checks: leaked credentials, breach data, public S3 buckets, GitHub secrets.
- Threat intel: CVE feeds, KEV, exploit DB, MITRE ATT&CK.
- Evidence capture with hashes and source URLs.

## Hardening & GRC
- Benchmark checks (CIS), configuration baselines, patch posture.
- Risk register, control testing, exceptions/waivers, audit trail.

## Architecture Changes
- Plugin system for audit modules and OSINT providers.
- Auth/RBAC, multi-user, tamper-evident logs, encrypted storage.
- API layer for automation and CI integration.
- Evidence upload: multipart handler, storage in data dir, DB table, virus scanning, size limits.
