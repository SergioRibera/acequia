#!/usr/bin/env bash
# Query plans of the coordinator's hot queries on a seeded Postgres
# (docs/ops/postgres.md, "Index checks").
#
# Starts a throwaway Postgres (as `just test-postgres` does) unless
# PG_PLANS_URL names an empty database to use, applies the migrations in
# order, seeds a large organization (scripts/pg-plans/seed.sql; DEVICES
# devices, 50 000 by default) and prints EXPLAIN (ANALYZE, BUFFERS) of
# every query in scripts/pg-plans/plans.sql. Run it in `nix develop`.
#
#   scripts/pg-plans.sh > plans.txt
#   grep -E '^###|Seq Scan|Execution Time' plans.txt
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
devices=${DEVICES:-50000}

if [ -z "${PG_PLANS_URL:-}" ]; then
    dir=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/aqpg.XXXXXX")
    trap 'pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
    initdb -D "$dir/data" -U postgres --auth=trust >/dev/null
    pg_ctl -D "$dir/data" -o "-k $dir -c listen_addresses='' -c shared_buffers=256MB" \
        -l "$dir/log" -w start >/dev/null
    PG_PLANS_URL="postgres://postgres@localhost/postgres?host=$dir"
fi

psql() { command psql -X -q -v ON_ERROR_STOP=1 "$PG_PLANS_URL" "$@"; }

for migration in "$root"/crates/acequia-coordinator/migrations/postgres/*.sql; do
    psql -1 -f "$migration" >/dev/null
done
psql -v devices="$devices" -f "$root/scripts/pg-plans/seed.sql" >/dev/null
psql -f "$root/scripts/pg-plans/plans.sql"
