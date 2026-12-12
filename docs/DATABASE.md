# Database Recommendation

## Current
SQLite (local, single-user, file-based). Good for starter/local-first.

## Recommended for GRC/OSINT multi-user
- PostgreSQL 15+ (primary): JSONB for evidence, full-text search, row-level security, backups.
- Redis (cache/queue) for OSINT job scheduling.
- Object storage (S3/MinIO) for evidence artifacts with integrity hashes.

## Migration Path
Abstract DB layer (repository pattern), add migrations (Alembic), keep SQLite for offline mode.
