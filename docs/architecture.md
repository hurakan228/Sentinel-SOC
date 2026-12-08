# Sentinel SOC — Week 4 logical architecture

Development topology: browser (Vite localhost:5174) → host loopback API entry (127.0.0.1:8015) → FastAPI container (8000) → PostgreSQL container (5432, not published). Four logical zones: client/external, edge, application/internal, data/restricted. The edge is a port mapping, not an independently isolated DMZ. Application and data share the Compose network. No claim of TLS, WAF, or independently verified network segmentation. The diagram is a documented local configuration, not automated network discovery.

Asset-to-zone assignments are persisted in `soc_asset_zones`, linked to the existing inventory by foreign key. Only admins and engineers may change them; all signed-in roles may read them. Changes produce audit events. Archived assets do not appear in the active mapping. Assigning a zone does not change network policy.

Acceptance: map existing PostgreSQL asset to Data, reload and verify persistence; check audit event; verify Viewer cannot modify assignments; capture topology and actual port configuration. Unit tests validate permitted zone values, not database or browser integration.
