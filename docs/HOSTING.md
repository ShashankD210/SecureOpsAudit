# Zero-Cost Hosting Recommendations

App is localhost-bound with no auth; do not expose publicly as-is.

Options (free tiers):
- Render (web service, Python) — easy, sleeps on free tier.
- Railway — generous trial, then usage-based.
- Fly.io — free allowance, good for containers.
- PythonAnywhere — free tier, limited.

Before hosting: add auth, HTTPS, persistent volume for SQLite, env-based port/host, secrets management.
