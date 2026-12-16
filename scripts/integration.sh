#!/bin/sh
# Complete native test run. Provision a private socket-only PostgreSQL
# cluster. Do not select or reset an existing application database.
set -eu
umask 077
cd "$(dirname "$0")/.."
for exe in cargo rustc go git node jq curl python3 bash; do
    command -v "$exe" >/dev/null || { echo "Missing command $exe" >&2; exit 1; }
done
python3 -c 'import yaml, sys; assert sys.version_info >= (3, 11) and __debug__'
pg=${NUTS_TEST_PG_TOOLS:-$(pg_config --bindir)}
for exe in initdb pg_ctl pg_dump pg_restore createdb dropdb psql; do
    test -x "$pg/$exe" || { echo "Missing PostgreSQL command $pg/$exe" >&2; exit 1; }
done

work=$(mktemp -d /tmp/nuts-integration.XXXXXXXX)
cleanup() {
    if [ -f "$work/data/postmaster.pid" ]; then
        "$pg/pg_ctl" -D "$work/data" -m fast -w stop || return 1
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
export NUTS_TOOLS="${NUTS_TOOLS:-$work/bin}"
export ORACLE="$NUTS_TOOLS/nuts"
export REF="${REF:-/tmp/nuts-node-v6.2.23}"
export NUTS_TEST_PG_TOOLS="$pg"
unset RUST_NODE
case "$NUTS_TOOLS" in
    /*) ;;
    *) echo "Use an absolute NUTS_TOOLS path" >&2; exit 1 ;;
esac
scripts/oracle.sh
scripts/tls.sh
"$pg/initdb" -D "$work/data" --username=nuts --auth=trust --encoding=UTF8 --no-locale >/dev/null
"$pg/pg_ctl" -D "$work/data" -l "$work/postgres.log" -o "-h '' -k $work -p 5432" -w start
socket=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1],safe=""))' "$work")
export NUTS_TEST_DATABASE="postgresql://nuts@localhost:5432/postgres?host=$socket&sslmode=disable"
scripts/verify.sh
