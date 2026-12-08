# HTTP hardening — ZAP baseline remediation

Initial unauthenticated baseline scan: 8 December 2026, 22:57:07 UTC as recorded in the local report; 0 High, 3 Medium, 6 Low, 2 Informational alert types. Four endpoints reported, all GET. This is not an authenticated or active penetration test.

Remediation: local Swagger UI 5.36.0 (npm distribution downloaded during Docker build, lifecycle scripts disabled); external validator disabled; restrictive CSP without inline scripts; anti-framing, MIME sniffing, permissions, cross-origin isolation and no-store headers. CORS remains restricted to the existing frontend origin. ReDoc is disabled rather than serving its external resources. The OpenAPI schema and Swagger route remain available in the local development environment. No HSTS or Secure-cookie change is made because the deployment is still HTTP. The browser and repeat ZAP scan must confirm actual behavior. A Modern Web Application informational alert may remain; it requires no remediation. Unexpected server errors generated outside the middleware are not covered by the new header tests.

Evidence: retain the original report; run the same baseline target and save a separately named report after the change. Check Swagger in the browser and confirm sign-in, asset list, and API health. Record actual alerts, do not claim zero in advance.
