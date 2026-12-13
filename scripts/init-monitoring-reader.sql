\set ON_ERROR_STOP on
BEGIN;
SELECT format('CREATE ROLE sentinel_monitor LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT', :'monitor_password') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sentinel_monitor') \gexec
ALTER ROLE sentinel_monitor PASSWORD :'monitor_password';
ALTER ROLE sentinel_monitor SET default_transaction_read_only = on;
ALTER ROLE sentinel_monitor SET statement_timeout = '5s';
CREATE SCHEMA IF NOT EXISTS sentinel_monitoring;
REVOKE ALL ON SCHEMA sentinel_monitoring FROM PUBLIC;
CREATE OR REPLACE VIEW sentinel_monitoring.events AS
 SELECT occurred_at, event, result FROM public.soc_audit;
CREATE OR REPLACE VIEW sentinel_monitoring.metrics AS
 SELECT 'sentinel_security_events'::text AS metric, count(*) AS value FROM public.soc_audit
 UNION ALL SELECT 'sentinel_waf_blocked', count(*) FROM public.soc_audit WHERE event LIKE 'waf_blocked:%'
 UNION ALL SELECT 'sentinel_waf_sqli', count(*) FROM public.soc_audit WHERE event='waf_blocked:sqli'
 UNION ALL SELECT 'sentinel_waf_xss', count(*) FROM public.soc_audit WHERE event='waf_blocked:xss'
 UNION ALL SELECT 'sentinel_failed_logins', count(*) FROM public.soc_audit WHERE event='login_failed'
 UNION ALL SELECT 'sentinel_open_alerts', count(*) FROM public.soc_alerts WHERE acknowledged_at IS NULL
 UNION ALL SELECT 'sentinel_active_incidents', count(*) FROM public.soc_incidents WHERE closed_at IS NULL
 UNION ALL SELECT 'sentinel_recorded_incidents', count(*) FROM public.soc_incidents
 UNION ALL SELECT 'sentinel_telegram_delivered', count(*) FROM public.soc_audit WHERE event LIKE 'telegram_sent:%';
GRANT USAGE ON SCHEMA sentinel_monitoring TO sentinel_monitor;
GRANT SELECT ON sentinel_monitoring.events, sentinel_monitoring.metrics TO sentinel_monitor;
COMMIT;
