\set ON_ERROR_STOP on
\getenv reader_password AUDIT_READER_PASSWORD
SELECT format('CREATE ROLE sentinel_audit_reader LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION', :'reader_password') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='sentinel_audit_reader') \gexec
ALTER ROLE sentinel_audit_reader PASSWORD :'reader_password';
GRANT USAGE ON SCHEMA public TO sentinel_audit_reader;
GRANT SELECT ON public.soc_audit TO sentinel_audit_reader;
