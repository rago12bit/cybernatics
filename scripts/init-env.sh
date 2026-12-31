#!/usr/bin/env bash
# Generate a local .env with random secrets and create the shared scan work directory.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then
  # Before 3.2.0 the settings started with BULWARK_. Rename them in place; no value changes.
  if grep -q '^BULWARK_' .env; then
    umask 077
    sed 's/^BULWARK_/SEKUROVA_/' .env > .env.tmp && mv .env.tmp .env
    echo "Renamed the BULWARK_ settings in .env to SEKUROVA_ (same values)."
  else
    echo ".env already exists; leaving it alone."
  fi
  exit 0
fi
rand() { openssl rand -hex 24; }
WORKDIR="${SEKUROVA_WORKDIR:-/tmp/sekurova}"
mkdir -p "$WORKDIR" && chmod 1777 "$WORKDIR"
cat > .env <<EOF
POSTGRES_PASSWORD=$(rand)
# Credentials for the non-superuser role the API/worker connect as (ADR-0013); migrations still run
# as POSTGRES_PASSWORD's role so they can create it and alter schema. Required for Postgres
# Row-Level Security to do anything at all -- a superuser bypasses RLS regardless of policies.
APP_DB_PASSWORD=$(rand)
S3_ACCESS_KEY=sekurova
S3_SECRET_KEY=$(rand)
SEKUROVA_API_TOKEN=$(rand)
# Encrypts the integration secrets (webhook URLs, GitHub/Jira tokens) in the database. Keep a copy:
# without it they cannot be read back and have to be entered again (docs/data-protection.md).
SEKUROVA_SECRETS_KEY=$(openssl rand -hex 32)
# OpenBao's dev-mode root token (Week 47, plan §22.2): fine for local dev, where OpenBao auto-unseals
# and this token is already root -- production must never run OpenBao in dev mode or use a token
# generated this way (see docs/data-protection.md).
SEKUROVA_OPENBAO_TOKEN=$(rand)
# Temporal's own auto-setup image (Week 47 task 3, plan §22.2): a dedicated, password-authenticated
# role, never a member of bulwark_app -- see docker/postgres/init-temporal-role.sh.
TEMPORAL_DB_PASSWORD=$(rand)
# Must be a path shared with the Docker host (scanner containers bind-mount from it).
SEKUROVA_WORKDIR=$WORKDIR
EOF
chmod 600 .env
echo "Wrote .env (API token: see SEKUROVA_API_TOKEN inside it)."
echo "Next: ./scripts/gen-mtls-certs.sh && docker compose --profile scanners build"
