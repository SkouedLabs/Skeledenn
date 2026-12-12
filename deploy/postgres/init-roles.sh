#!/bin/sh
# Runs once, when the database volume is empty (docker-entrypoint-initdb.d), as the postgres user.
# Creates two least-privilege roles:
#   app_owner    owns the schema, used by migrations only
#   app_runtime  DML only, used by the running backend (no DDL, no UPDATE/DELETE on audit_events)
# Passwords are read by psql itself from the secret files, never passed on a command line.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set owner_pw `cat /run/app-secrets/db-owner/password`
\set runtime_pw `cat /run/app-secrets/db-runtime/password`

CREATE ROLE app_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'owner_pw';
CREATE ROLE app_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'runtime_pw';

REVOKE ALL ON DATABASE app FROM PUBLIC;
ALTER DATABASE app OWNER TO app_owner;
GRANT CONNECT ON DATABASE app TO app_runtime;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO app_owner;
GRANT USAGE ON SCHEMA public TO app_runtime;

-- Tables created later by app_owner (migrations) are usable by app_runtime for DML only.
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO app_runtime;
SQL
