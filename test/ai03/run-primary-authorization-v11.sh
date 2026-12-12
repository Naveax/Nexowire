#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" != 0
root="$(mktemp -d /tmp/nx03-pg.XXXXXXXX)"
trap 'for c in primary external; do pg_ctl -D "$root/$c/data" -m immediate -w stop >/dev/null 2>&1 || true; done; rm -rf "$root"' EXIT
for v in $(compgen -e | grep '^PG' || true); do unset "$v"; done
export LC_ALL=C
printf 'NX03_DISPOSABLE_ONLY\n' > "$root/fixture.marker"
for c in primary external; do
 mkdir -p "$root/$c/sock"
 chmod 700 "$root/$c/sock"
 port=55483; test "$c" = primary || port=55484
 initdb -D "$root/$c/data" -U nx_fixture_admin --auth=trust --no-locale >/dev/null
 pg_ctl -D "$root/$c/data" -l "$root/$c/postgres.log" -o "-c listen_addresses='' -c unix_socket_directories='$root/$c/sock' -p $port" -w start >/dev/null
done
primary=(psql -X -w -h "$root/primary/sock" -p 55483 -U nx_fixture_admin -d postgres -v ON_ERROR_STOP=1)
external=(psql -X -w -h "$root/external/sock" -p 55484 -U nx_fixture_admin -d postgres -v ON_ERROR_STOP=1)
for f in core-broker-dispatch-authority helper-selection-authority core-broker-dispatch-credentials core-broker-dispatch-credential-fence large-transfer-authority; do
 "${primary[@]}" -f "sql/$f.sql" >/dev/null
done
"${primary[@]}" -c 'CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_consume LOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_consume TO nx_fixture_consume; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile;' >/dev/null
"${primary[@]}" -f sql/helper-selection-lifecycle-review.sql >/dev/null
for f in agent-monotonic-witness agent-witness-delegation agent-witness-lifecycle agent-witness-scheduled-v6 agent-witness-terminal agent-witness-primary-settlement agent-witness-primary-authorization-v10; do "${external[@]}" -f "sql/$f.sql" >/dev/null; done
"${primary[@]}" -c 'CREATE ROLE nx_lifecycle_ack_observer NOLOGIN; CREATE ROLE nx_fixture_ack LOGIN; GRANT nx_lifecycle_ack_observer TO nx_fixture_ack;' >/dev/null
"${primary[@]}" -f sql/recovery-ack-issuance-lock-review.sql >/dev/null
"${primary[@]}" -c 'GRANT USAGE ON SCHEMA helper_selection TO nx_lifecycle_ack_observer; GRANT EXECUTE ON FUNCTION helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text) TO nx_lifecycle_ack_observer;' >/dev/null
"${primary[@]}" -c 'CREATE ROLE nx_transfer_settlement_owner NOLOGIN; CREATE ROLE nx_transfer_settlement NOLOGIN; CREATE ROLE nx_fixture_transfer_settle LOGIN; GRANT nx_transfer_settlement TO nx_fixture_transfer_settle;' >/dev/null
"${primary[@]}" -f sql/transfer-primary-settlement-v8.sql >/dev/null
"${primary[@]}" -f sql/transfer-primary-settlement-v9.sql >/dev/null
"${primary[@]}" -c 'CREATE ROLE nx_fixture_guest LOGIN;' >/dev/null
"${primary[@]}" -c 'CREATE SCHEMA nx_transfer_crypto; CREATE EXTENSION pgcrypto WITH SCHEMA nx_transfer_crypto;' >/dev/null
"${primary[@]}" -f sql/transfer-primary-settlement-v10.sql >/dev/null
"${primary[@]}" -f sql/transfer-primary-settlement-v11.sql >/dev/null
NX03_DISPOSABLE_ROOT="$root" node --import tsx --test test/ai03/primary-authorization-v11.integration.mjs
