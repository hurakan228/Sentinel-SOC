# Week 3 — Asset inventory

Register actual infrastructure and services in the six categories from the course example. Each asset has a stable ID, technical detail, a named owner, one criticality band and a business-impact justification. Known gaps require a review date. Records can be archived to preserve IDs for future risk references.

Admin and Engineer can add/edit/archive; Analyst and Viewer can read. Authentication and MFA are unchanged. Audit logs record successful mutations and denied writes. The audit store is not independently tamper-resistant yet. Do not enter passwords, secret keys or raw credentials in asset descriptions.

Acceptance: add a real asset, edit it, reload to confirm persistence, test filters, check audit history, and confirm a Viewer cannot write (including directly to the API). Record dated evidence. No production deployment or compliance certification is claimed. Inventory should be reviewed monthly by named owners; actual review evidence must be collected.
