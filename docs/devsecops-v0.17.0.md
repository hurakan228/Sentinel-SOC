# Security CI v0.17.0

Runs on PR to main, push to main, and manual dispatch. All seven jobs must succeed for `security-gate` to pass. Configure required checks in GitHub when the repository plan allows enforcement; a green job alone does not enforce branch protection. Independent human approval remains separate.

| Job | Gate policy | Evidence |
|---|---|---|
| Secret hygiene | tracked-file rules plus Gitleaks history scan, redacted logs | Actions log |
| Tests | pytest and production frontend build | JUnit XML |
| SAST | Bandit Medium or High fails | JSON |
| Python SCA | pip-audit known vulnerabilities fail | JSON |
| npm SCA | moderate or higher fails | JSON |
| Integration | isolated PostgreSQL suite must pass | log |
| DAST | frontend baseline (modern spider) and OpenAPI safe/passive scan; Medium or High fails, scanner failure or missing report fails | HTML, JSON, logs |

DAST uses an independent Compose file on a disposable Linux runner, no operational accounts, volumes or credentials. API scan is unauthenticated and safe mode skips active attacks; it does not establish authenticated DAST coverage or absence of exploitable vulnerabilities. Authenticated access control is covered separately by integration tests. ZAP scans through the local TLS gateway; curl verifies readiness against its own temporary CA. Scan reports are retained for 14 days. Review Low findings; no alert suppression is configured. SCA does not include OS packages or a complete audit of the vendored Swagger bundle. CI resolves Python requirements without a lockfile; ZAP stable and base image tags are mutable. These are reproducibility/supply-chain limitations. No automated production deployment.

Feedback: failed test -> Code; scanner finding -> Code/Plan; incidents and KPI review -> Improve/Plan. Record named owners and exceptions. No exception for exposed secrets. Do not merge a red security gate to claim compliance.
