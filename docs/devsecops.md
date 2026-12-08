# Week 13 / Week 4 engineering

Pipeline assignments and board cards are stored in PostgreSQL and changes are audited. Admin and Engineer can edit. The board has five columns, four proposed tracks, five maturity epics and a two-card Doing limit per named owner. The team must populate twelve real cards and confirm track allocation.

The workflow is a plan until GitHub executes it. The three gates are independent PR approval, the secret-hygiene job and the tests job. Create a GitHub repository, push main, run the workflow, then configure main protection to require one independent approval and both status checks. Availability depends on repository settings/plan. Record dated evidence; no claim of protected main before verification. Document emergency exceptions with named approval, record and correction deadline. Secret hygiene checks only current tracked filenames and selected patterns; no historical or comprehensive scanner. The tests job executes unit tests and frontend build, not full integration tests. Dependency audit and deployment automation remain planned.

Feedback loops: Test → Code (failure details); Monitor → Improve → Plan (incident findings and updated threat model); Monitor → Plan (monthly KPI sheet).
