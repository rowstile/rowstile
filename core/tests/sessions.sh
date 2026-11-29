#!/bin/bash
# sessions.sh: signed sessions: authz.user_id and the other settings are plain settings anyone
# may set. Only the signature authz.act_as(), the logins and authz.view_as() make keeps the app role from
# choosing its own user by setting them, widening its scopes, or reusing a sign-in in another transaction or on
# another connection.
#   PGHOST=... PGUSER=authz_owner PGSUPERUSER=postgres tests/sessions.sh [database]
set -u
cd "$(dirname "$0")/.."
DB=${1:-authz_sessions}
APP=authz_sess_app          # logs in, a member of app_user
OTHER=authz_sess_other      # logs in, not a member of app_user
fails=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1${2:+: $2}"; fails=$((fails + 1)); }
PSQL() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB" "$@"; }
# as $APP (or $ROLE), in one transaction: the last line of output, or the error's SQLSTATE
as() { psql -X -q -At -1 -U "${ROLE:-$APP}" -d "$DB" -v VERBOSITY=sqlstate "$@" 2>&1 | tail -n 1; }
. tests/words.sh
expect() {   # $1 label, $2 expected (for an error, "SQLSTATE: the message's words"), rest: psql arguments
  local label=$1 want=$2; shift 2
  local got; got=$(error_of "$(psql -X -q -At -1 -U "${ROLE:-$APP}" -d "$DB" -v VERBOSITY=verbose "$@" 2>&1)")
  agrees "$label" "$want" "$got" && ok "$label" || bad "$label" "expected '$want', got '$got'"
}
ACT() { echo "DO \$\$ BEGIN PERFORM authz.act_as($1); END \$\$"; }
T=$(mktemp -d)
# whatever way the suite ends: its databases, its roles, its files
cleanup() {
  for d in "$DB" "${DB}_half"; do dropdb --force --if-exists "$d" 2>/dev/null; done
  for r in $APP $OTHER authz_sess_owners; do psql -X -q -d postgres -c "DROP ROLE IF EXISTS $r" >/dev/null 2>&1; done
  [ -z "${PGSUPERUSER:-}" ] || psql -X -q -U "$PGSUPERUSER" -d postgres -c "DROP ROLE IF EXISTS authz_sess_bypass" >/dev/null 2>&1
  rm -rf "$T"
}
trap cleanup EXIT

dropdb --if-exists "$DB" 2>/dev/null; createdb "$DB" || exit 1
PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f example/app_schema.sql >/dev/null || exit 1
python3 cli/rowstile_cli.py --db "dbname=$DB" apply example/docs.authz >/dev/null 2>&1 || { bad "apply"; exit 1; }
for r in $APP $OTHER; do psql -X -q -d postgres -c "DROP ROLE IF EXISTS $r" >/dev/null 2>&1; done
psql -X -q -d postgres -c "CREATE ROLE $APP LOGIN IN ROLE app_user" -c "ALTER ROLE $APP SET jit = on" \
     -c "CREATE ROLE $OTHER LOGIN" >/dev/null
# a login that is neither the app role nor a member of it has nothing of rowstile's, connection_check() included
ROLE=$OTHER expect "a login outside the app role can't call connection_check() at all" "42501: permission denied for schema authz" \
  -c "SELECT count(*) FROM authz.connection_check()"
# (given the schema and the function, as below, it says what is wrong instead)
PSQL -c "GRANT USAGE ON SCHEMA app, authz TO $OTHER" -c "GRANT EXECUTE ON FUNCTION authz.connection_check() TO $OTHER" >/dev/null
# erin shares the Company folder with the org, as in tests/adversarial.sh
PSQL -c "SET ROLE app_user; SET authz.user_id = 5; SELECT authz.share('folder', 1, 'viewer', 'org', 1, 'member')" >/dev/null
# what carol (user 3) sees, as the owner says it: the owner's and superusers' sessions may set it
carol=$(PSQL -c "SET ROLE app_user" -c "SET authz.user_id = 3" -c "SELECT count(*) FROM app.files")
all=$(PSQL -c "SELECT count(*) FROM app.files")
[ "$carol" -gt 0 ] && [ "$carol" -lt "$all" ] && ok "the owner's session sets authz.user_id and is believed (carol sees $carol of $all)" ||
  bad "setup" "$carol of $all"

echo "-- the settings are anyone's to set"
expect "the app's login role sets authz.user_id, and Postgres doesn't stop it" "t" -c "SET LOCAL authz.user_id = 1" \
  -c "SELECT current_setting('authz.user_id') = '1'"
expect "... but nobody signed in is an error, not an empty result" "28000: nobody signed in in this transaction" -c "SELECT count(*) FROM app.files"
expect "... and so is a user set directly" "28000: authz.user_id was set directly, so it is not believed" -c "SET LOCAL authz.user_id = 1" -c "SELECT count(*) FROM app.files"

echo "-- signing in"
expect "authz.act_as signs carol in: she sees her files" "$carol" -c "$(ACT "'user', '3'")" -c "SELECT count(*) FROM app.files"
# JIT on, as most servers have it: signing in turns it off for the transaction (the rules' estimates are high)
expect "signing in turns JIT off until the transaction ends" "off" -c "$(ACT "'user', '3'")" -c "SELECT current_setting('jit')"
got=$(psql -X -q -At -U "$APP" -d "$DB" -c "BEGIN" -c "$(ACT "'user', '3'")" -c "COMMIT" -c "SELECT current_setting('jit')" 2>&1)
[ "$got" = on ] && ok "... and the next transaction has the session's own setting" || bad "JIT after the transaction" "$got"
expect "... which the app may turn back on after signing in" "on" -c "$(ACT "'user', '3'")" -c "SET LOCAL jit = on" -c "SELECT current_setting('jit')"
expect "view_as signs who it shows: erin, viewing as carol, sees what carol sees" "$carol|3" -c "$(ACT "'user', '5'")" \
  -c "DO \$\$ BEGIN PERFORM authz.view_as('3', 'ticket 7'); END \$\$" -c "SELECT count(*) || '|' || authz.uid() FROM app.files"
expect "... and leaving view-as by clearing who views is an error, not a way to write as carol" "28000: who is signed in was changed after signing in" \
  -c "$(ACT "'user', '5'")" -c "DO \$\$ BEGIN PERFORM authz.view_as('3', 'ticket 7'); END \$\$" -c "SET LOCAL authz.acting_user = ''" \
  -c "UPDATE app.files SET name = name WHERE id = 11"
expect "... nor by clearing its scopes" "28000: who is signed in was changed after signing in" \
  -c "$(ACT "'user', '5'")" -c "DO \$\$ BEGIN PERFORM authz.view_as('3', 'ticket 7'); END \$\$" -c "SET LOCAL authz.scopes = ''" \
  -c "UPDATE app.files SET name = name WHERE id = 11"
expect "act_as(NULL, NULL): nobody, on purpose, no error" "0" -c "$(ACT "NULL, NULL")" -c "SELECT count(*) FROM app.files WHERE id = 12"
expect "changing authz.user_id after signing in is an error" "28000: who is signed in was changed after signing in" -c "$(ACT "'user', '3'")" -c "SET LOCAL authz.user_id = 1" \
  -c "SELECT count(*) FROM app.files"
expect "... authz.principal_type too" "28000: who is signed in was changed after signing in" -c "$(ACT "'user', '3'")" -c "SET LOCAL authz.principal_type = 'user'" \
  -c "SELECT count(*) FROM app.files"
expect "... authz.acting_user too" "28000: who is signed in was changed after signing in" -c "$(ACT "'user', '3'")" -c "SET LOCAL authz.acting_user = 'x'" \
  -c "SELECT authz.share('file', 11, 'viewer', 'user', 4)"
expect "a forged signature is an error" "28000: who is signed in was changed after signing in" -c "SET LOCAL authz.user_id = 1" -c "SET LOCAL authz.session = 'deadbeef'" \
  -c "SELECT count(*) FROM app.files"
expect "sharing as a chosen user is refused" "28000: who is signed in was changed after signing in" -c "$(ACT "'user', '3'")" -c "SET LOCAL authz.user_id = 1" \
  -c "SELECT authz.share('folder', 1, 'viewer', 'user', 3)"
expect "... and so is asking can() as one" "28000: who is signed in was changed after signing in" -c "$(ACT "'user', '3'")" -c "SET LOCAL authz.user_id = 1" \
  -c "SELECT authz.can('folder', 5, 'view')"
# A user id or a token's subject may hold any character: settings that differ never sign alike, however one is
# cut. (user 7␟service, and user 7 of type service, put side by side with a separator, would read the same.)
got=$(PSQL 2>&1 <<'SQL' | tail -n 1
BEGIN;
SELECT set_config('authz.user_id', E'7\x1fservice', true), set_config('authz.principal_type', '', true),
       set_config('authz.scopes', 'read', true), set_config('authz.acting_user', '', true);
CREATE TEMP TABLE sigs ON COMMIT DROP AS SELECT authz_int.session_sig() AS s;
SELECT set_config('authz.user_id', '7', true), set_config('authz.principal_type', 'service', true),
       set_config('authz.scopes', '', true), set_config('authz.acting_user', E'read\x1f', true);
SELECT count(DISTINCT s) FROM (SELECT s FROM sigs UNION ALL SELECT authz_int.session_sig()) x;
COMMIT;
SQL
)
[ "$got" = 2 ] && ok "settings that differ never sign alike, whatever characters an id holds" || bad "two settings, one signature" "$got"

echo "-- a signature is good for one transaction on one connection"
got=$(error_of "$(psql -X -q -At -U "$APP" -d "$DB" -v VERBOSITY=verbose 2>&1 <<'SQL'
BEGIN;
SELECT authz.act_as('user', '1');
SELECT current_setting('authz.session') AS sig \gset
COMMIT;
BEGIN;
SET LOCAL authz.user_id = 1;
SELECT set_config('authz.session', :'sig', true);
SELECT count(*) FROM app.files;
COMMIT;
SQL
)")
[ "$got" = "28000: who is signed in was changed after signing in" ] && ok "a signature from an earlier transaction is refused in the next one" || bad "replay in the next transaction" "$got"
sig=$(psql -X -q -At -U "$APP" -d "$DB" -c "BEGIN" -c "SELECT authz.act_as('user', '1')" -c "SELECT current_setting('authz.session')" -c "COMMIT" | tail -n 1)
expect "... and one from another connection too" "28000: who is signed in was changed after signing in" -c "SET LOCAL authz.user_id = 1" -c "SELECT set_config('authz.session', '$sig', true)" \
  -c "SELECT count(*) FROM app.files"
# ... and for its transaction whole, not for a moment in it: what an earlier sign-in of the same transaction signed,
# put back with that signature, is what rowstile signed there, and is believed. It gives the backend nothing that
# authz.sign_out() and a sign-in don't (the threat model says so). What no sign-in signed stays an error: erin,
# viewing as carol, gets back to herself, never to carol without the view
got=$(psql -X -q -At -U "$APP" -d "$DB" -v VERBOSITY=verbose 2>&1 <<'SQL' | tail -n 1
BEGIN;
SELECT authz.act_as('user', '5');
SELECT current_setting('authz.session') AS sig \gset
SELECT authz.view_as('3', 'ticket 7');
SELECT set_config('authz.user_id', '5', true), set_config('authz.principal_type', '', true),
       set_config('authz.scopes', '', true), set_config('authz.acting_user', '', true),
       set_config('authz.session', :'sig', true);
SELECT authz.uid() || '|' || coalesce(current_setting('authz.acting_user', true), '');
COMMIT;
SQL
)
[ "$got" = "5|" ] && ok "an earlier sign-in of the same transaction, put back with its signature, is believed: erin again, as act_as left her" || bad "an earlier sign-in put back" "$got"
got=$(error_of "$(psql -X -q -At -U "$APP" -d "$DB" -v VERBOSITY=verbose 2>&1 <<'SQL'
BEGIN;
SELECT authz.act_as('user', '5');
SELECT current_setting('authz.session') AS sig \gset
SELECT authz.view_as('3', 'ticket 7');
SELECT set_config('authz.scopes', '', true), set_config('authz.acting_user', '', true), set_config('authz.session', :'sig', true);
UPDATE app.files SET name = name WHERE id = 11;
COMMIT;
SQL
)")
[ "$got" = "28000: who is signed in was changed after signing in" ] && ok "... but not with the user view-as shows: that signature signed erin, and writing as carol stays an error" || bad "an earlier signature, the viewed user kept" "$got"
got=$(psql -X -q -At -U "$APP" -d "$DB" -v VERBOSITY=sqlstate 2>&1 <<'SQL' | tail -n 1
BEGIN;
SAVEPOINT s;
SELECT authz.act_as('user', '1');
ROLLBACK TO SAVEPOINT s;
SELECT authz.act_as('user', '3');
SELECT count(*) FROM app.files;
COMMIT;
SQL
)
[ "$got" = "$carol" ] && ok "a sign-in rolled back with a savepoint gives back the one before it (nobody: so carol may sign in)" ||
  bad "savepoint" "$got"

echo "-- a transaction is one principal's"
alice=$(as -c "$(ACT "'user', '1'")" -c "SELECT count(*) FROM app.files")
ALICE_KEY=$(PSQL -c "SET authz.user_id = 1" -c "SELECT authz.create_api_key('sessions test, alice')" | tail -n 1)
CAROL_KEY=$(PSQL -c "SET authz.user_id = 3" -c "SELECT authz.create_api_key('sessions test, carol', 'read')" | tail -n 1)
PSQL -c "INSERT INTO authz.settings VALUES ('jwt_secret', 's3cret-for-sessions')" >/dev/null
jwt() { python3 - "$1" <<'PY'
import base64, hashlib, hmac, json, sys, time
b = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
msg = b({"alg": "HS256", "typ": "JWT"}) + "." + b({"sub": sys.argv[1], "exp": int(time.time()) + 300})
sig = hmac.new(b"s3cret-for-sessions", msg.encode(), hashlib.sha256).digest()
print(msg + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode())
PY
}
expect "act_as in a transaction signed in as carol, for alice: refused" \
  "28000: this transaction is signed in as user 3 already, so it can't sign in as user 1" \
  -c "$(ACT "'user', '3'")" -c "$(ACT "'user', '1'")"
got=$(psql -X -q -At -U "$APP" -d "$DB" -1 -c "$(ACT "'user', '3'")" -c "$(ACT "'user', '1'")" 2>&1)
case "$got" in *"HINT:  a transaction is one principal's: sign in in a transaction of its own (rowstile help AZ716)"*)
  ok "... with its code, AZ716";; *) bad "the one-principal refusal's code" "$got";; esac
expect "... and for nobody: refused too" "28000: this transaction is signed in as user 3 already, so it can't sign in as nobody" \
  -c "$(ACT "'user', '3'")" -c "$(ACT "NULL, NULL")"
expect "login_key in a transaction signed in as carol, with alice's key: refused" \
  "28000: this transaction is signed in as user 3 already, so it can't sign in as user 1" \
  -c "$(ACT "'user', '3'")" -c "SELECT authz.login_key('$ALICE_KEY')"
expect "login_jwt in a transaction signed in as carol, with alice's token: refused" \
  "28000: this transaction is signed in as user 3 already, so it can't sign in as user 1" \
  -c "$(ACT "'user', '3'")" -c "SELECT authz.login_jwt('$(jwt 1)')"
expect "act_as after a key's sign-in limited by scopes, even as its user: refused (it would end the scopes)" \
  "28000: this transaction is limited by scopes (read), so it can't sign in again" \
  -c "SELECT authz.login_key('$CAROL_KEY') IS NOT NULL" -c "$(ACT "'user', '3'")"
expect "act_as while viewing as someone, even as the one viewed: refused (it would end view-as)" \
  "28000: this transaction views as user 3, so it can't sign in again" \
  -c "$(ACT "'user', '5'")" -c "DO \$\$ BEGIN PERFORM authz.view_as('3', 'ticket 7'); END \$\$" -c "$(ACT "'user', '3'")"
got=$(as -c "$(ACT "'user', '3'")" -c "SAVEPOINT s" -c "$(ACT "'user', '1'")" -c "ROLLBACK TO SAVEPOINT s" \
  -c "SELECT count(*) || '|' || authz.uid() FROM app.files")
[ "$got" = "$carol|3" ] && ok "refused at a savepoint, the transaction goes on as carol" || bad "refused at a savepoint" "$got"
expect "the same principal again: no error" "$carol" -c "$(ACT "'user', '3'")" -c "$(ACT "'user', '03'")" \
  -c "SELECT count(*) FROM app.files"
expect "nobody, then carol: a sign-in, no error" "$carol" -c "$(ACT "NULL, NULL")" -c "$(ACT "'user', '3'")" \
  -c "SELECT count(*) FROM app.files"
expect "nobody, then a key's sign-in: no error" "$carol" -c "$(ACT "NULL, NULL")" \
  -c "SELECT authz.login_key('$CAROL_KEY') IS NOT NULL" -c "SELECT count(*) FROM app.files"
expect "nobody, then a token's sign-in: no error" "$alice" -c "$(ACT "NULL, NULL")" \
  -c "SELECT authz.login_jwt('$(jwt 1)') IS NOT NULL" -c "SELECT count(*) FROM app.files"
expect "carol, then her own read-only key: no error, and read-only" "UPDATE 0" -c "$(ACT "'user', '3'")" \
  -c "SELECT authz.login_key('$CAROL_KEY') IS NOT NULL" -c "\\set QUIET off" -c "UPDATE app.files SET name = name WHERE id = 11"
expect "sign_out, then alice: a test's transaction acting for one, then another" "$alice|1" -c "$(ACT "'user', '3'")" \
  -c "SELECT authz.sign_out()" -c "$(ACT "'user', '1'")" -c "SELECT count(*) || '|' || authz.uid() FROM app.files"
expect "... and signed out, nobody is signed in" "0|true" -c "$(ACT "'user', '3'")" -c "SELECT authz.sign_out()" \
  -c "SELECT count(*) || '|' || (authz.uid() IS NULL) FROM app.files WHERE id = 12"
expect "... which ends view-as and scopes too: alice may sign in after" "$alice" -c "SELECT authz.login_key('$CAROL_KEY') IS NOT NULL" \
  -c "SELECT authz.sign_out()" -c "$(ACT "'user', '1'")" -c "SELECT count(*) FROM app.files"
got=$(PSQL -1 -c "SET ROLE app_user" -c "SELECT authz.act_as('user', '3')" -c "SELECT authz.act_as('user', '1')" \
  -c "SELECT count(*) FROM app.files" 2>&1 | tail -n 1)
[ "$got" = "$alice" ] && ok "the owner's session signs in one, then another: not held to it (it says who is signed in by hand)" ||
  bad "the owner signs in twice" "$got"

echo "-- keys and scopes"
key=$(PSQL -c "SET authz.user_id = 3" -c "SELECT authz.create_api_key('sessions test', 'read')" | tail -n 1)
expect "a read-only key signs carol in" "$carol" -c "SELECT authz.login_key('$key') IS NOT NULL" -c "SELECT count(*) FROM app.files"
expect "a key's sign-in turns JIT off too" "off" -c "SELECT authz.login_key('$key') IS NOT NULL" -c "SELECT current_setting('jit')"
expect "... and can't write" "UPDATE 0" -c "SELECT authz.login_key('$key') IS NOT NULL" -c "\\set QUIET off" \
  -c "UPDATE app.files SET name = name WHERE id = 11"
expect "clearing its scopes is an error, not a way to write" "28000: who is signed in was changed after signing in" -c "SELECT authz.login_key('$key') IS NOT NULL" \
  -c "SET LOCAL authz.scopes = ''" -c "UPDATE app.files SET name = name WHERE id = 11"
expect "who_among isn't a way out of a key's scopes" "42501: authz.who_among() signs people in, which a session limited by scopes or view-as may not" -c "SELECT authz.login_key('$key') IS NOT NULL" \
  -c "SELECT count(*) FROM authz.who_among('file', '11', 'view', ARRAY['1', '2'])"

echo "-- is the session limited"
plain=$(PSQL -c "SET authz.user_id = 3" -c "SELECT authz.create_api_key('sessions test, no scopes')" | tail -n 1)
expect "session_limited: a plain sign-in isn't limited" "f" -c "$(ACT "'user', '3'")" -c "SELECT authz.session_limited()"
expect "session_limited: nobody signed in isn't either" "f" -c "$(ACT "NULL, NULL")" -c "SELECT authz.session_limited()"
expect "session_limited: a key without scopes isn't" "f" -c "SELECT authz.login_key('$plain') IS NOT NULL" -c "SELECT authz.session_limited()"
expect "session_limited: a key with scopes is" "t" -c "SELECT authz.login_key('$key') IS NOT NULL" -c "SELECT authz.session_limited()"
expect "session_limited: viewing as someone is" "t" -c "$(ACT "'user', '5'")" \
  -c "DO \$\$ BEGIN PERFORM authz.view_as('3', 'ticket 7'); END \$\$" -c "SELECT authz.session_limited()"
expect "session_limited: settings set by hand aren't believed, an error" "28000: authz.user_id was set directly, so it is not believed" \
  -c "SET LOCAL authz.user_id = 3" -c "SET LOCAL authz.scopes = ''" -c "SELECT authz.session_limited()"
expect "session_limited: ... nor scopes cleared after a key's sign-in" "28000: who is signed in was changed after signing in" \
  -c "SELECT authz.login_key('$key') IS NOT NULL" -c "SET LOCAL authz.scopes = ''" -c "SELECT authz.session_limited()"
got=$(PSQL -c "SET authz.user_id = 3" -c "SET authz.scopes = 'read'" -c "SELECT authz.session_limited()")
[ "$got" = t ] && ok "session_limited: the owner's session sets the scopes and is believed" || bad "session_limited as the owner" "$got"

echo "-- rowstile's own functions switch users and sign again"
expect "who checks each person, and alice is still signed in afterwards" "$alice" -c "$(ACT "'user', '1'")" \
  -c "SELECT count(*) > 0 FROM authz.who('file', '11', 'view')" -c "SELECT count(*) FROM app.files"
expect "explain for carol, then alice again" "$alice" -c "$(ACT "'user', '1'")" \
  -c "SELECT count(*) > 0 FROM authz.explain('file', '11', 'view', '3')" -c "SELECT count(*) FROM app.files"
want=$(for u in 1 2 3 4 5; do [ "$(as -c "$(ACT "'user', '$u'")" -c "SELECT authz.can('file', 11, 'view')")" = t ] && printf '%s,' $u; done)
expect "who_among asks each one in turn" "${want%,}" -c "$(ACT "'user', '3'")" \
  -c "SELECT string_agg(x, ',' ORDER BY x) FROM authz.who_among('file', '11', 'view', ARRAY['1', '2', '3', '4', '5']) x"
expect "... and leaves carol signed in" "$carol" -c "$(ACT "'user', '3'")" \
  -c "SELECT count(*) FROM authz.who_among('file', '11', 'view', ARRAY['1', '2'])" -c "SELECT count(*) FROM app.files"
# (it signs the caller in again at its end, as the settings name them: so it asks first that they are to be believed)
expect "who_among asks first who is signed in: a user set by hand after signing in is an error, not one it signs" "28000: who is signed in was changed after signing in" \
  -c "$(ACT "'user', '1'")" -c "SET LOCAL authz.user_id = 5" -c "SELECT count(*) FROM authz.who_among('file', '11', 'view', ARRAY['1', '2'])"
expect "... and so is one set with nobody signed in" "28000: authz.user_id was set directly, so it is not believed" \
  -c "SET LOCAL authz.user_id = 5" -c "SELECT count(*) FROM authz.who_among('file', '11', 'view', ARRAY['1', '2'])"
expect "... signed in as nobody on purpose, it answers, and nobody is signed in afterwards" "2|" -c "$(ACT "NULL, NULL")" \
  -c "CREATE TEMP TABLE among ON COMMIT DROP AS SELECT count(*) AS n FROM authz.who_among('file', '11', 'view', ARRAY['1', '2'])" \
  -c "SELECT n || '|' || coalesce(current_setting('authz.user_id', true), '') FROM among"

echo "-- ... and when they fail half way, signed in as someone else, who is signed in is as it was"
# A policy whose condition fails for user 3 (as one reading a broken row would): who, explain, who_among and
# check_invariants, asked as user 3 after others, fail with its error, in the middle of switching users. Caught (a
# savepoint, an exception block), the transaction goes on signed in exactly as before: the same settings and
# signature, the same rows seen and changed. They have no handler of their own: Postgres undoes what was set
# since the savepoint or the block, the settings and the signature among it.
H=${DB}_half
dropdb --if-exists "$H" 2>/dev/null; createdb "$H" || exit 1
PGOPTIONS="-c client_min_messages=warning" psql -X -q -v ON_ERROR_STOP=1 -d "$H" >/dev/null <<'SQL' || exit 1
CREATE SCHEMA sh;
CREATE TABLE sh.users (id bigint PRIMARY KEY);
CREATE TABLE sh.bots (id bigint PRIMARY KEY);
CREATE TABLE sh.docs (id bigint PRIMARY KEY, owner_id bigint, bot_id bigint, title text);
INSERT INTO sh.users VALUES (1), (2), (3), (4);
INSERT INTO sh.bots VALUES (1);
INSERT INTO sh.docs VALUES (1, 1, 1, 'one'), (2, 2, NULL, 'two'), (3, 3, NULL, 'three'), (4, 4, NULL, 'four');
CREATE FUNCTION sh.trips() RETURNS boolean LANGUAGE plpgsql STABLE AS $f$
BEGIN
  IF current_setting('authz.user_id', true) = '3' AND coalesce(current_setting('authz.principal_type', true), '') = '' THEN
    RAISE EXCEPTION 'sh.trips() fails for user 3';
  END IF;
  RETURN false;
END $f$;
GRANT USAGE ON SCHEMA sh TO app_user;
GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA sh TO app_user;
SQL
cat > "$T/half.authz" <<'POLICY'
app role app_user
type user = sh.users
type bot = sh.bots principal
type doc = sh.docs
  owner  : user = owner_id
  keeper : bot  = bot_id
  viewer : user shared
  can share = owner or keeper
  can edit  = share
  can view  = edit or viewer or {sh.trips()}
scope look = select, view, share
rules sh.docs
  select                 : view
  update                 : edit
  update owner_id, bot_id : share
invariants
  never doc: view and not edit and not viewer
POLICY
python3 compile_policy.py "$T/half.authz" > "$T/half.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$H" -f "$T/half.sql" >/dev/null ||
  { bad "apply the policy that fails half way"; exit 1; }
psql -X -q -d "$H" -c "SET authz.user_id = 1" -c "SELECT authz.share('doc', 1, 'viewer', 'user', 2)" \
  -c "SELECT authz.share('doc', 1, 'viewer', 'user', 3)" >/dev/null
look=$(psql -X -q -At -d "$H" -c "SET authz.user_id = 1" -c "SELECT authz.create_api_key('half way', 'look')")
OWNER=$(PSQL -c "SELECT current_user")
SETTINGS="concat_ws('|', current_setting('authz.user_id', true), current_setting('authz.principal_type', true),
  current_setting('authz.scopes', true), current_setting('authz.acting_user', true), current_setting('authz.session', true))"
# who is signed in, what they see, and what an update changes (nothing, for a read-only key)
SIGNED="WITH u AS (UPDATE sh.docs SET title = title RETURNING 1)
  SELECT concat_ws('|', authz.uid(), (SELECT principal_type || ':' || principal_id FROM authz.principal()),
    current_setting('authz.scopes', true), (SELECT count(*) FROM sh.docs), (SELECT count(*) FROM u))"
half() {   # $1 label, $2 the sign-in, $3 the call that fails half way; as $ROLE (else $APP), a role RLS applies to
  local label=$1 signin=$2 call=$3 want out err
  want=$(psql -X -q -At -U "${ROLE:-$APP}" -d "$H" -1 -c "$signin" -c "SET LOCAL ROLE app_user" -c "$SIGNED" 2>&1 | tail -n 1)
  out=$(psql -X -q -At -U "${ROLE:-$APP}" -d "$H" -v VERBOSITY=verbose 2>&1 <<SQL
BEGIN;
$signin;
SELECT $SETTINGS AS before \gset
SAVEPOINT s;
$call;
ROLLBACK TO SAVEPOINT s;
SET LOCAL ROLE app_user;
SELECT ($SETTINGS) = :'before';
$SIGNED;
COMMIT;
SQL
)
  err=$(printf '%s\n' "$out" | grep '^ERROR:  ' | head -n 1)
  out=$(printf '%s\n' "$out" | tail -n 2 | paste -sd '|')
  if [ "$err" = "ERROR:  P0001: sh.trips() fails for user 3" ] && [ "$out" = "t|$want" ] && [ -n "$want" ]; then ok "$label"
  else bad "$label" "error '$err', then '$out' (signed in before: '$want')"; fi
}
half "who fails half way: its error, and the same user signed in, seeing and changing the same" \
  "SELECT authz.act_as('user', '1')" "SELECT count(*) FROM authz.who('doc', '1', 'view')"
half "... signed in as a service: the same service" "SELECT authz.act_as('bot', '1')" \
  "SELECT count(*) FROM authz.who('doc', '1', 'view')"
half "... with a key's scopes, which who clears while it asks: the same scopes, still read-only" \
  "SELECT authz.login_key('$look')" "SELECT count(*) FROM authz.who('doc', '1', 'view')"
half "explain for user 3 fails: the same user signed in" "SELECT authz.act_as('user', '1')" \
  "SELECT count(*) FROM authz.explain('doc', '1', 'view', '3')"
half "... signed in as a service" "SELECT authz.act_as('bot', '1')" "SELECT count(*) FROM authz.explain('doc', '1', 'view', '3')"
half "who_among fails at user 3: the same user signed in" "SELECT authz.act_as('user', '1')" \
  "SELECT count(*) FROM authz.who_among('doc', '1', 'view', ARRAY['2', '3', '4'])"
half "... signed in as a service" "SELECT authz.act_as('bot', '1')" \
  "SELECT count(*) FROM authz.who_among('doc', '1', 'view', ARRAY['2', '3', '4'])"
ROLE=$OWNER half "check_invariants fails at user 3: the same user signed in" "SELECT authz.act_as('user', '1')" \
  "SELECT count(*) FROM authz.check_invariants()"
ROLE=$OWNER half "... with a key's scopes, which it clears while it asks: the same scopes" "SELECT authz.login_key('$look')" \
  "SELECT count(*) FROM authz.check_invariants()"
# caught by an exception block instead of a savepoint
got=$(psql -X -q -At -U "$APP" -d "$H" -1 -c "$(ACT "'user', '1'")" -c "DO \$\$ BEGIN
    PERFORM count(*) FROM authz.who('doc', '1', 'view');
  EXCEPTION WHEN OTHERS THEN RAISE NOTICE 'caught: %', SQLERRM;
  END \$\$" -c "SELECT concat_ws('|', authz.uid(), (SELECT count(*) FROM sh.docs))" 2>&1)
[ "$got" = "$(printf 'NOTICE:  caught: sh.trips() fails for user 3\n1|1')" ] &&
  ok "... caught by an exception block: the same user signed in" || bad "who caught by an exception block" "$got"
# not caught: the transaction fails, and the next one on the connection has nobody signed in, not user 3
got=$(error_of "$(psql -X -q -At -U "$APP" -d "$H" -v VERBOSITY=verbose -c "BEGIN" -c "SELECT authz.act_as('user', '1')" \
  -c "SELECT count(*) FROM authz.who('doc', '1', 'view')" -c "COMMIT" -c "SELECT count(*) FROM sh.docs" 2>&1)")
[ "$got" = "28000: nobody signed in in this transaction" ] && ok "... not caught: the next transaction has nobody signed in" || bad "who not caught" "$got"

echo "-- ... and when they answer, who is signed in is as it was for the rest of the transaction"
# doc 5: user 2 owns it and bot 1 keeps it, so bot 1 may ask who has access, and the answer is someone else
psql -X -q -d "$H" -c "INSERT INTO sh.docs VALUES (5, 2, 1, 'five')" >/dev/null
AFTER="SELECT concat_ws('|', coalesce(authz.uid()::text, 'no user'),
  (SELECT principal_type || ':' || principal_id FROM authz.principal()), current_setting('authz.scopes', true))"
got=$(psql -X -q -At -U "$APP" -d "$H" -1 -v VERBOSITY=sqlstate -c "$(ACT "'bot', '1'")" \
  -c "SELECT string_agg(x, ',') FROM authz.who('doc', '5', 'edit') x" -c "$AFTER" 2>&1 | paste -sd ' ')
[ "$got" = "2 no user|bot:1|" ] && ok "a service asks who may edit (user 2), and is still the service afterwards" ||
  bad "a service after who" "$got"
# an id that isn't the type's: who has no one to ask about, explain nothing more to say, and both put back the
# caller's settings (only an administrator gets that far: the app role may not inspect such an id)
got=$(psql -X -q -At -U "$OWNER" -d "$H" -1 -v VERBOSITY=sqlstate -c "$(ACT "'bot', '1'")" \
  -c "SELECT count(*) FROM authz.who('doc', 'abc', 'view')" -c "SELECT count(*) FROM authz.explain('doc', 'abc', 'view', '2')" \
  -c "$AFTER" 2>&1 | paste -sd ' ')
[ "$got" = "0 1 no user|bot:1|" ] && ok "who and explain on an id that isn't a doc's: still the service afterwards" ||
  bad "a service after who on a bad id" "$got"
got=$(psql -X -q -At -U "$OWNER" -d "$H" -1 -v VERBOSITY=sqlstate -c "SELECT authz.login_key('$look') IS NOT NULL" \
  -c "SELECT count(*) FROM authz.who('doc', 'abc', 'view')" -c "$AFTER" 2>&1 | paste -sd ' ')
[ "$got" = "t 0 1|user:1|look" ] && ok "... and a key's scopes, which who clears while it asks, are the key's again" ||
  bad "a key's scopes after who on a bad id" "$got"

echo "-- what is wrong with a connection (authz.connection_check)"
expect "the app's role: nothing to report" "0" -c "SELECT count(*) FROM authz.connection_check()"
got=$(PSQL -c "SELECT string_agg(severity || ': ' || problem, '; ') FROM authz.connection_check()")
case "$got" in *"error: $(PSQL -c "SELECT current_user") owns app."*" an owner skips row-level security, and may turn it off"*|"error: "*" is a superuser"*)
  ok "the owner's connection: an error";; *) bad "owner connection" "$got";; esac
case "$got" in *"error: $(PSQL -c "SELECT current_user") is the policy's owner, or a member of it: who is signed in is believed without a signature, and it may turn row-level security off. Log in as an app role of its own"*|"error: "*" is a superuser"*)
  ok "... that says it is the policy's owner, whose sessions are believed unsigned";; *) bad "owner connection, the policy's owner" "$got";; esac
if [ -n "${PGSUPERUSER:-}" ]; then
  got=$(PSQL -U "$PGSUPERUSER" -c "SELECT string_agg(severity || ': ' || problem, '; ') FROM authz.connection_check()")
  case "$got" in "error: $PGSUPERUSER is a superuser"*) ok "a superuser's connection: an error";; *) bad "superuser connection" "$got";; esac
fi
ROLE=$OTHER expect "a role the policy doesn't govern: an error" "t" \
  -c "SELECT bool_or(severity = 'error' AND problem LIKE '%is not the policy''s app role app_user%') FROM authz.connection_check()"
got=$(PSQL -c "SET ROLE app_user" -c "SELECT string_agg(problem, '; ') FROM authz.connection_check() WHERE severity = 'error'")
case "$got" in "this connection logs in as $(PSQL -c "SELECT current_user"), a superuser, BYPASSRLS or the policy's owner, and switched to app_user: RESET ROLE leaves row-level security"*)
  ok "the owner's login, switched to the app role: an error (RESET ROLE, and settings believed unsigned)";; *) bad "owner as app role" "$got";; esac
if [ -n "${PGSUPERUSER:-}" ]; then
  got=$(PSQL -U "$PGSUPERUSER" -c "SET ROLE app_user" -c "SELECT count(*) FROM authz.connection_check() WHERE problem LIKE 'this connection logs in as $PGSUPERUSER, %'")
  [ "$got" = 1 ] && ok "... and a superuser's" || bad "superuser as app role" "$got"
  # (only a superuser may make a role with BYPASSRLS)
  psql -X -q -U "$PGSUPERUSER" -d postgres -c "DROP ROLE IF EXISTS authz_sess_bypass" \
    -c "CREATE ROLE authz_sess_bypass LOGIN BYPASSRLS IN ROLE app_user" >/dev/null 2>&1
  ROLE=authz_sess_bypass expect "a login in the app role with BYPASSRLS: an error, and the only one" \
    "error: authz_sess_bypass has BYPASSRLS: row-level security does not apply to it" \
    -c "SELECT string_agg(severity || ': ' || problem, '; ') FROM authz.connection_check()"
  # BYPASSRLS without being a superuser is enough to be an administrator after SET ROLE
  ROLE=authz_sess_bypass expect "... and after SET ROLE app_user, that it logs in as an administrator" "1" -c "SET ROLE app_user" \
    -c "SELECT count(*) FROM authz.connection_check() WHERE problem LIKE 'this connection logs in as authz_sess_bypass, %'"
  # ... and is one in its own: signed in as a user who can't see folder 5, it may still ask who has access to it
  ROLE=authz_sess_bypass expect "... and is one: it may ask who has access to an object its user can't see" "t" \
    -c "$(ACT "'user', '3'")" -c "SELECT count(*) > 0 FROM authz.who('folder', '5', 'view')"
  psql -X -q -U "$PGSUPERUSER" -d postgres -c "DROP ROLE IF EXISTS authz_sess_bypass" >/dev/null 2>&1
fi
expect "a login in the app role: no errors" "0" -c "SELECT count(*) FROM authz.connection_check() WHERE severity = 'error'"
expect "... nor after SET ROLE app_user" "0" -c "SET ROLE app_user" -c "SELECT count(*) FROM authz.connection_check() WHERE severity = 'error'"
# a login in the app role that owns a governed table: FORCE ROW LEVEL SECURITY or not, it may turn it off
PSQL -c "GRANT CREATE ON SCHEMA app TO app_user" -c "ALTER TABLE app.files OWNER TO app_user" -c "ALTER TABLE app.files FORCE ROW LEVEL SECURITY" >/dev/null
expect "a login in the app role that owns a table with rules: an error, FORCE ROW LEVEL SECURITY or not" \
  "$APP owns app.files, or is a member of its owner: an owner skips row-level security, and may turn it off" \
  -c "SELECT string_agg(problem, '; ') FROM authz.connection_check() WHERE severity = 'error'"
# (the owner's privileges go with the table, the app role's own grants with them: given back as app_schema.sql gives them)
PSQL -c "ALTER TABLE app.files NO FORCE ROW LEVEL SECURITY" -c "ALTER TABLE app.files OWNER TO CURRENT_USER" -c "REVOKE CREATE ON SCHEMA app FROM app_user" \
     -c "GRANT SELECT, INSERT, UPDATE, DELETE ON app.files TO app_user" >/dev/null
# ... or a member of the owner without its rights (INHERIT FALSE): it may SET ROLE to the owner all the same
PGOPTIONS="-c client_min_messages=error" PSQL -c "DROP ROLE IF EXISTS authz_sess_owners" -c "CREATE ROLE authz_sess_owners" \
     -c "GRANT authz_sess_owners TO $APP WITH INHERIT FALSE" -c "GRANT CREATE ON SCHEMA app TO authz_sess_owners" \
     -c "ALTER TABLE app.files OWNER TO authz_sess_owners" >/dev/null
expect "... and one that is a member of the owner without its rights, who may SET ROLE to it" \
  "$APP owns app.files, or is a member of its owner: an owner skips row-level security, and may turn it off" \
  -c "SELECT string_agg(problem, '; ') FROM authz.connection_check() WHERE severity = 'error'"
# ... and once it switched to the app role: RESET ROLE, then SET ROLE to the owner, leaves the rules
expect "... and after SET ROLE app_user, that it logs in as a member of a table's owner" \
  "this connection logs in as $APP, which owns app.files or is a member of its owner, and switched to app_user: RESET ROLE leaves row-level security. Log in as the app role" \
  -c "SET ROLE app_user" -c "SELECT string_agg(problem, '; ') FROM authz.connection_check() WHERE severity = 'error'"
PSQL -c "ALTER TABLE app.files OWNER TO CURRENT_USER" -c "REVOKE CREATE ON SCHEMA app FROM authz_sess_owners" -c "DROP ROLE authz_sess_owners" >/dev/null
PSQL -c "ALTER TABLE app.files DISABLE ROW LEVEL SECURITY"
expect "row-level security off on a table with rules: an error" "row-level security is off on app.files: the policy's rules don't apply to it"   -c "SELECT problem FROM authz.connection_check() WHERE severity = 'error'"
PSQL -c "ALTER TABLE app.files ENABLE ROW LEVEL SECURITY"

echo "-- what a function sets lasts its transaction"
# each sets the settings for its own transaction only: the next one has what the session had before (in the
# owner's session, where a setting the session made itself is believed)
after() {   # $1 the settings the session makes, $2 what runs in a transaction: the four settings after it
  PSQL -c "$1" -c "BEGIN" -c "$2" -c "COMMIT" -c "SELECT format('%s|%s|%s|%s|%s', current_setting('authz.user_id', true),
    current_setting('authz.principal_type', true), current_setting('authz.scopes', true),
    current_setting('authz.acting_user', true), current_setting('authz_debug.logging', true))" 2>&1 | tail -n 1
}
SESSION="SET authz.user_id = '9'; SET authz.principal_type = ''; SET authz.scopes = 'read'; SET authz.acting_user = '8'"
KEY=$(PSQL -c "SET authz.user_id = 1" -c "SELECT authz.create_api_key('sessions', 'files')")
while IFS='|' read -r label what; do
  got=$(after "$SESSION" "$what")
  [ "$got" = "9||read|8|" ] && ok "$label: the next transaction has the session's own settings" || bad "$label: after" "$got"
done <<EOF2
act_as|SELECT authz.act_as('user', '3')
login_key|SELECT authz.login_key('$KEY')
login_jwt|SELECT authz.login_jwt('$(jwt 3)')
check_invariants, signed in as a bot|SET LOCAL authz.user_id = '1'; SET LOCAL authz.principal_type = 'bot'; SELECT count(*) FROM authz.check_invariants()
EOF2
# who, explain and the policy tests switch who is signed in while they ask, then put back the transaction's own: in a
# session signed in as a service and a transaction as a user, the next transaction is the service's again
# (the policy tests' function alone: the block that reports them raises when one fails, which undoes everything)
python3 compile_policy.py example/docs.authz --tests | sed '/^DO \$t\$/,$d' > "$T/tests.sql" || exit 1
BOT="SET authz.user_id = '9'; SET authz.principal_type = 'bot'; SET authz.scopes = 'read'; SET authz.acting_user = '8'"
AS_ERIN="SET LOCAL authz.user_id = '5'; SET LOCAL authz.principal_type = ''; SET LOCAL authz.scopes = ''"
while IFS='|' read -r label what; do
  got=$(after "$BOT" "$AS_ERIN; $what")
  [ "$got" = "9|bot|read|8|" ] && ok "$label: the next transaction has the session's own settings" || bad "$label: after" "$got"
done <<EOF2
who|SELECT count(*) FROM authz.who('folder', '1', 'view')
explain, for another user|SELECT count(*) FROM authz.explain('folder', '1', 'view', '3')
EOF2
got=$(PSQL -c "$BOT" -c "BEGIN" -c "$AS_ERIN" -f "$T/tests.sql" \
  -c "SELECT count(*) FROM pg_temp.authz_policy_tests()" -c "COMMIT" -c "SELECT format('%s|%s|%s|%s',
  current_setting('authz.user_id', true), current_setting('authz.principal_type', true), current_setting('authz.scopes', true),
  current_setting('authz.acting_user', true))" 2>/dev/null | tail -n 1)
[ "$got" = "9|bot|read|8" ] && ok "the policy tests: the next transaction has the session's own settings" ||
  bad "the policy tests: after" "$got"
# ... and the transaction itself goes on as it was: the same principal, scopes and acting user
got=$(PSQL -c "$BOT" -c "BEGIN" -c "SET LOCAL authz.user_id = '1'; SET LOCAL authz.scopes = 'files'" \
  -c "SELECT count(*) FROM authz.check_invariants()" -c "SELECT format('%s|%s|%s|%s', current_setting('authz.user_id', true),
  current_setting('authz.principal_type', true), current_setting('authz.scopes', true),
  current_setting('authz.acting_user', true))" -c "COMMIT" 2>&1 | tail -n 1)
[ "$got" = "1|bot|files|8" ] && ok "check_invariants, signed in as a service: the transaction goes on as that service" ||
  bad "check_invariants: within" "$got"
got=$(PSQL -c "$BOT" -c "BEGIN" -c "$AS_ERIN" -c "SELECT count(*) > 0 FROM authz.explain('folder', '1', 'view', '3')" \
  -c "SELECT format('%s|%s', current_setting('authz.user_id', true), current_setting('authz.principal_type', true))" \
  -c "SELECT count(*) FROM authz.who('folder', '1', 'view') WHERE false" \
  -c "SELECT format('%s|%s', current_setting('authz.user_id', true), current_setting('authz.principal_type', true))" -c "COMMIT" 2>&1 |
  paste -sd' ')
[ "$got" = "t 5| 0 5|" ] && ok "explain for another user, then who: the transaction goes on as its own user" || bad "explain and who: within" "$got"
got=$(after "SET authz_debug.log_decisions = on" "SELECT authz.can('file', '11', 'view')")
[ "${got##*|}" != on ] && ok "the decision log: the next transaction's decisions are logged too" || bad "decision log after" "$got"
# a session that never set any: nobody acted, and a refused write says so
got=$(PSQL -c "SELECT authz_int.actor() IS NULL" -c "SET authz.principal_type = 'bot'" -c "SELECT authz_int.actor() IS NULL")
[ "$got" = "$(printf 't\nt')" ] && ok "nothing set in the session (or a principal type alone): nobody acted, and no error" ||
  bad "actor, nothing set" "$got"
got=$(PSQL -c "SET ROLE app_user" -c "INSERT INTO app.files (folder_id, name) VALUES (1, 'x')" 2>&1 | head -n 1)
[ "$got" = "ERROR:  permission denied: someone not signed in may not insert this row into app.files" ] &&
  ok "... and an insert refused says someone not signed in may not" || bad "a refusal, nothing set" "$got"

echo "-- who may sign in whom"
expect "the key is out of the app role's reach" "42501: permission denied for table settings" -c "SELECT value FROM authz.settings WHERE key = 'session_key'"
# (the owner may call it: the schema refuses the app role before the name is looked up, so a name that is gone would
# be refused alike)
got=$(PSQL -c "SELECT authz_int.session_sig() IS NOT NULL")
if [ "$got" = t ]; then expect "... and so is the signing" "42501: permission denied for schema authz_int" -c "SELECT authz_int.session_sig()"
else bad "... and so is the signing" "the owner can't call authz_int.session_sig() either: $got"; fi
ROLE=$OTHER expect "a role that isn't the app role can't act_as" "42501: permission denied for function act_as" -c "$(ACT "'user', '1'")"
expect "act_as names only types that sign in" "P0001: folder is not a type that signs in" -c "$(ACT "'folder', '1'")"

echo "-- a token checked once is remembered for its connection"
# authz.login_jwt checks an RS256 token's signature once on a connection, and leaves a note of it in a setting of
# the connection (authz.checked_tokens), which the app role may read and set as any setting: so a note is believed
# only as the database made it, for that token, that key and that connection.
rs256() {  # tokens for user $2 signed by the key of $1.pem, naming it k1, valid ten minutes: $3 of them (default 1), each its own
python3 - "$T/$1.pem" "$2" "${3:-1}" <<'PY'
import base64, json, subprocess, sys, time
part = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
for i in range(int(sys.argv[3])):
    head, claims = {"alg": "RS256", "typ": "JWT", "kid": "k1"}, {"sub": sys.argv[2], "exp": int(time.time()) + 600, "jti": i, "iss": "https://id.example"}
    msg = part(json.dumps(head).encode()) + "." + part(json.dumps(claims).encode())
    print(msg + "." + part(subprocess.run(["openssl", "dgst", "-sha256", "-sign", sys.argv[1]], input=msg.encode(), check=True, capture_output=True).stdout))
PY
}
jwks() {  # a key set: for each argument FILE:KID, the public half of the key of FILE.pem, named KID
python3 - "$T" "$@" <<'PY'
import base64, json, subprocess, sys
keys = []
for pem, kid in (spec.split(":") for spec in sys.argv[2:]):
    out = subprocess.run(["openssl", "rsa", "-in", f"{sys.argv[1]}/{pem}.pem", "-noout", "-modulus"], check=True, capture_output=True, text=True)
    n = bytes.fromhex(out.stdout.strip().split("=")[1])
    keys.append({"kty": "RSA", "kid": kid, "n": base64.urlsafe_b64encode(n).rstrip(b"=").decode(), "e": "AQAB"})
print(json.dumps({"keys": keys}))
PY
}
openssl genrsa -out "$T/first.pem" 3072 2>/dev/null; openssl genrsa -out "$T/second.pem" 2048 2>/dev/null
PSQL -c "SELECT count(*) FROM authz.set_jwks('$(jwks first:k1)')" >/dev/null
GOOD=$(rs256 first 2)
case "$GOOD" in *A) BAD="${GOOD%?}B";; *) BAD="${GOOD%?}A";; esac   # the same token, the last character of its signature another
NOTES="coalesce(current_setting('authz.checked_tokens', true), '')"
AS_APP() { psql -X -q -At -U "$APP" -d "$DB" "$@" 2>&1; }   # as the app's login role, each statement a transaction of its own
refusal() { grep '^ERROR:  ' | head -n 1; }
got=$(AS_APP -c "SELECT authz.login_jwt('$GOOD')" -c "SELECT length($NOTES)" -c "BEGIN" -c "SELECT authz.login_jwt('$GOOD')" -c "SELECT authz.uid()" -c "COMMIT" -c "SELECT length($NOTES)" | tr '\n' ' ')
[ "$got" = "2 32 2 2 32 " ] && ok "a token's first sign-in on a connection leaves its note there, and its next one adds none" || bad "a token's note" "$got"
got=$(AS_APP -c "SELECT authz.login_jwt('$GOOD')" -c "SELECT length($NOTES)" | tr '\n' ' ')
[ "$got" = "2 32 " ] && ok "... another connection starts with none, and checks the token itself" || bad "another connection's notes" "$got"
got=$(AS_APP -c "BEGIN" -c "SELECT authz.login_jwt('$GOOD')" -c "ROLLBACK" -c "SELECT length($NOTES)" | tr '\n' ' ')
[ "$got" = "2 0 " ] && ok "... and a note made in a transaction that is rolled back goes with it, as any setting" || bad "a note after a rollback" "$got"
# the second sign-in skips the check: twenty of each on one connection, the notes emptied before each first one; three
# rounds of both in turn, the fastest of each kind compared, so a moment the machine is busy elsewhere fails nothing
got=$(AS_APP -c "DO \$\$ DECLARE t timestamptz; once interval; again interval; BEGIN
  FOR r IN 1..3 LOOP
    t := clock_timestamp();
    FOR i IN 1..20 LOOP PERFORM set_config('authz.checked_tokens', '', false); PERFORM authz.login_jwt('$GOOD'); END LOOP;
    once := least(once, clock_timestamp() - t); t := clock_timestamp();
    FOR i IN 1..20 LOOP PERFORM authz.login_jwt('$GOOD'); END LOOP;
    again := least(again, clock_timestamp() - t);
  END LOOP;
  PERFORM set_config('sessions.again', CASE WHEN again < once / 4 THEN 'under a quarter'
    ELSE again::text || ' against ' || once::text END, false);
END \$\$" -c "SELECT current_setting('sessions.again')")
[ "$got" = "under a quarter" ] && ok "the same token signing in again on a connection costs under a quarter of its first sign-in" || bad "a second sign-in's cost" "$got"
# a note stands in for the check: the owner, who may make one, makes it for a token whose signature is wrong, on its
# own connection, and that token signs in there. So everything below is what keeps the app role from making one.
N="(SELECT n FROM authz.jwt_keys WHERE kid = 'k1')"
got=$(PSQL -c "SELECT authz.login_jwt('$BAD')" 2>&1 | refusal)
[ "$got" = "ERROR:  invalid token" ] && ok "a token whose signature is wrong signs nobody in" || bad "a wrong signature" "$got"
got=$(PSQL -c "SELECT set_config('authz.checked_tokens', authz_int.token_note('$BAD', $N), false)" -c "SELECT authz.login_jwt('$BAD')" 2>&1 | tail -n 1)
[ "$got" = 2 ] && ok "... but with the note the database would have made for it on this connection, it does: a note stands in for the check" || bad "a note of the connection" "$got"
expect "the app role cannot make a note: the function is out of its reach" "42501: permission denied for schema authz_int" -c "SELECT authz_int.token_note('$BAD', 1)"
COPIED=$(PSQL -c "SELECT authz_int.token_note('$BAD', $N)")
got=$(AS_APP -c "SELECT set_config('authz.checked_tokens', '$COPIED', false)" -c "SELECT authz.login_jwt('$BAD')" | refusal)
[ "${#COPIED}" = 32 ] && [ "$got" = "ERROR:  invalid token" ] && ok "a note copied from another connection is not believed" || bad "a copied note" "${#COPIED} $got"
MADE=$(PSQL -c "SELECT left(encode(sha256(convert_to('$BAD', 'UTF8')), 'hex'), 32) || ' ' || left(md5('$BAD') || md5('k1'), 32) || ' ' || repeat('0', 32)")
got=$(AS_APP -c "SELECT set_config('authz.checked_tokens', '$MADE', false)" -c "SELECT authz.login_jwt('$BAD')" | refusal)
[ "$got" = "ERROR:  invalid token" ] && ok "... nor one made up: the token's hash, hashes of what the app role knows" || bad "a made-up note" "$got"
got=$(AS_APP -c "SELECT authz.login_jwt('$GOOD')" -c "SELECT authz.login_jwt('$BAD')" | refusal)
[ "$got" = "ERROR:  invalid token" ] && ok "... nor another token's note" || bad "another token's note" "$got"
# what a note doesn't say is read at every sign-in: the issuer asked for since
got=$(PSQL -c "SELECT authz.login_jwt('$GOOD')" -c "INSERT INTO authz.settings VALUES ('jwt_issuer', 'https://other.example')" -c "SELECT authz.login_jwt('$GOOD')" 2>&1 | refusal)
[ "$got" = "ERROR:  token from another issuer" ] && ok "a token with a note is still held to the issuer asked for, at every sign-in" || bad "the issuer, with a note" "$got"
PSQL -c "DELETE FROM authz.settings WHERE key = 'jwt_issuer'" >/dev/null
# the keys change while the connection lasts: its notes were for the key before
got=$(PSQL -c "SELECT authz.login_jwt('$GOOD')" -c "SELECT count(*) FROM authz.set_jwks('$(jwks second:k1)')" -c "SELECT authz.login_jwt('$GOOD')" 2>&1 | refusal)
[ "$got" = "ERROR:  invalid token" ] && ok "a note kept after its kid was given another key is not believed" || bad "a note after the key changed" "$got"
SECOND=$(rs256 second 2)
got=$(PSQL -c "SELECT count(*) FROM authz.set_jwks('$(jwks second:k1 first:k2)')" -c "SELECT authz.login_jwt('$SECOND')" \
  -c "SELECT count(*) FROM authz.set_jwks('$(jwks first:k2)')" -c "SELECT authz.login_jwt('$SECOND')" 2>&1 | tr '\n' ' ')
case "$got" in "2 2 2 ERROR:  invalid token "*) ok "... nor one kept after its key left the set";; *) bad "a note after its key left" "$got";; esac
# a connection keeps the newest 64: a pooled one serves many tokens
PSQL -c "SELECT count(*) FROM authz.set_jwks('$(jwks second:k1)')" >/dev/null
rs256 second 2 65 > "$T/tokens"
got=$( { sed "s/.*/SELECT authz.login_jwt('&');/" "$T/tokens"; echo "SELECT set_config('sessions.notes', $NOTES, false) = $NOTES;"
         echo "SELECT authz.login_jwt('$(head -n 1 "$T/tokens")');"
         echo "SELECT cardinality(string_to_array($NOTES, ' ')), $NOTES = current_setting('sessions.notes');"
       } | psql -X -q -At -U "$APP" -d "$DB" 2>&1 | tail -n 3 | tr '\n' ' ')
[ "$got" = "t 2 64|f " ] && ok "65 tokens on one connection: the newest 64 notes are kept, and the first token's is made again" || bad "the notes kept" "$got"

# (taking the grant back makes the function's catalog row anew, and with it the statements the run measures: they
# are kept first; tests/coverage_functions.sh)
bash tests/coverage_functions.sh "$DB"
PSQL -c "REVOKE ALL ON SCHEMA app, authz FROM $OTHER" -c "REVOKE ALL ON FUNCTION authz.connection_check() FROM $OTHER" >/dev/null 2>&1
[ $fails -eq 0 ] && echo "sessions: all passed" || { echo "sessions: $fails failed"; exit 1; }
