\set ON_ERROR_STOP on
\getenv archive_password AUDIT_WRITER_PASSWORD
CREATE ROLE sentinel_archive_writer LOGIN PASSWORD :'archive_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE TABLE public.audit_archive (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    actor varchar(64) NOT NULL,
    event varchar(64) NOT NULL,
    source_ip varchar(64) NOT NULL,
    result varchar(16) NOT NULL,
    request_id uuid NOT NULL,
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    archived_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON public.audit_archive FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentinel_archive_writer;
GRANT SELECT, INSERT ON public.audit_archive TO sentinel_archive_writer;
REVOKE CONNECT ON DATABASE sentinel_archive FROM PUBLIC;
GRANT CONNECT ON DATABASE sentinel_archive TO sentinel_archive_writer;
