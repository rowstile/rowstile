#!/bin/bash
# apply.sh: what applying a policy with the rowstile command does to a database: no extension,
# no superuser needed, only-if-changed, included files, previews, tests, backup and restore, applying
# again after an upgrade, and removing.
#   PGHOST=... PGUSER=authz_owner PGSUPERUSER=postgres tests/apply.sh
set -u
cd "$(dirname "$0")/.."
DB=authz_apply
fails=0
PSQL() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB" "$@"; }
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1${2:+: $2}"; fails=$((fails + 1)); }
quiet() { PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 "$@"; }
# a database of the suite's, made anew (and dropped when the suite ends)
made=()
fresh() { made+=("$1"); dropdb --if-exists "$1" 2>/dev/null; createdb "$1" || exit 1; }
CLI() { python3 cli/rowstile_cli.py --db "dbname=$DB" "$@"; }
run() { out=$(CLI "$@" 2>&1); rc=$?; }
T=$(mktemp -d)
. tests/races.sh
# whatever way the suite ends: the sessions it left running, its databases, then its roles, and its files
cleanup() {
  local d r
  stop_sessions
  for d in "${made[@]}"; do dropdb --force --if-exists "$d" 2>/dev/null; done
  for r in authz_apply_web authz_apply_was authz_apply_bypass authz_apply_mine authz_apply_other authz_apply_owner "${DB}_plain_app"; do
    psql -X -q -d postgres -c "DROP ROLE IF EXISTS $r" >/dev/null 2>&1
  done
  rm -rf "$T"
}
trap cleanup EXIT
# the end-to-end scenario, with the tests at the bottom of the policy file
python3 compile_policy.py example/docs.authz --tests > "$T/docs_tests.sql" || exit 1
scenario() { psql -X -q -v ON_ERROR_STOP=1 -v docs_tests="$T/docs_tests.sql" -d "$DB" -f tests/scenario.sql; }

# (user, readable files, files it may view): what access looks like, to compare databases
access() {
  for u in $(psql -X -At -d "$1" -c "SELECT id FROM app.users ORDER BY id"); do
    psql -X -At -d "$1" -c "SELECT set_config('authz.user_id', '$u', false)" \
         -c "SELECT '$u', (SELECT count(*) FROM authz.list('file', 'view')), (SELECT count(*) FROM authz.list('folder', 'edit'))" \
         -c "SET ROLE app_user" -c "SELECT count(*) FROM app.files" | tail -n 2 | tr '\n' ' '
    echo
  done
}

echo "-- applying the example policy"
fresh "$DB"
quiet -d "$DB" -f example/app_schema.sql >/dev/null || exit 1
run apply example/docs.authz
[ "$out" = "example/docs.authz: applied" ] && ok "rowstile apply, on a database with no extension" || bad "apply" "$out"
[ "$(PSQL -c "SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql'")" = 0 ] &&
  ok "... which needs nothing installed but plpgsql" || bad "extensions" "$(PSQL -c "SELECT string_agg(extname, ',') FROM pg_extension")"
# a table never analyzed is planned as ten pages of rows (JIT then compiles reads of a few rows): applying
# analyzes the types' tables and its own that were never analyzed
unanalyzed() { PSQL -c "SELECT count(*) FROM pg_class c WHERE c.relkind = 'r' AND c.reltuples < 0
  AND (c.oid IN (SELECT to_regclass(tbl) FROM authz_int.types)
       OR c.relnamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('authz', 'authz_int')))"; }
[ "$(unanalyzed)" = 0 ] && ok "... and leaves none of the tables the policy reads, nor of its own, never analyzed" ||
  bad "never analyzed after apply" "$(unanalyzed)"
run apply example/docs.authz; [ "$out" = "example/docs.authz: unchanged" ] && ok "... again: unchanged" || bad "apply unchanged" "$out"
cp example/docs.authz "$T/docs.authz"; echo "-- a comment" >> "$T/docs.authz"
run apply "$T/docs.authz"; [ "$out" = "$T/docs.authz: applied" ] && ok "... a changed text is applied" || bad "apply changed" "$out"
run apply "$T/docs.authz" --force; [ "$out" = "$T/docs.authz: applied" ] && ok "... and --force applies the same text again" || bad "apply --force" "$out"
PSQL -c "DROP POLICY authz_select ON app.files" >/dev/null
run apply "$T/docs.authz"
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SELECT count(*) FROM pg_policy WHERE polrelid = 'app.files'::regclass AND polname = 'authz_select'")" = 1 ] &&
  ok "... and so is the same text when something it made is gone" || bad "apply after a dropped policy" "$out"
PSQL -c "ALTER TABLE app.files DISABLE ROW LEVEL SECURITY" >/dev/null
run apply "$T/docs.authz"
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SELECT relrowsecurity FROM pg_class WHERE oid = 'app.files'::regclass")" = t ] &&
  ok "... or row-level security turned off on a table with rules" || bad "apply after RLS off" "$out"
PSQL -c "DROP TRIGGER authz_folder__trees_del ON app.folders" >/dev/null
run apply "$T/docs.authz"
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SELECT count(*) FROM pg_trigger WHERE tgname = 'authz_folder__trees_del'")" = 1 ] &&
  ok "... or a trigger it made on an app table dropped" || bad "apply after a dropped trigger" "$out"
PSQL -c "ALTER TABLE app.files DISABLE TRIGGER authz_file_forget_del" >/dev/null
run apply "$T/docs.authz"
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SELECT tgenabled FROM pg_trigger WHERE tgname = 'authz_file_forget_del'")" = O ] &&
  ok "... or disabled" || bad "apply after a disabled trigger" "$out"
# a column named begin, in a condition a refused write's explaining function reads (BEGIN ATOMIC): the statements
# after that function are still each read as one, so a trigger made after it is missed when it is gone
B="${DB}_begin"
fresh "$B"
quiet -d "$B" -f example/app_schema.sql -c 'ALTER TABLE app.files ADD COLUMN "begin" int' >/dev/null || exit 1
sed 's/^  update                            : edit$/  update                            : edit and {begin is not null}/' \
  example/docs.authz > "$T/begin.authz"
grep -q '{begin is not null}' "$T/begin.authz" || bad "the policy with a begin column" "the rule wasn't changed"
python3 cli/rowstile_cli.py --db "dbname=$B" apply "$T/begin.authz" >/dev/null 2>&1 || bad "apply with a begin column"
psql -X -q -d "$B" -c 'DROP TRIGGER "authz_update id, owner_id, confidential" ON app.files' >/dev/null
out=$(python3 cli/rowstile_cli.py --db "dbname=$B" apply "$T/begin.authz" 2>&1)
[ "$out" = "$T/begin.authz: applied" ] &&
  [ "$(psql -X -At -d "$B" -c "SELECT count(*) FROM pg_trigger WHERE tgname = 'authz_update id, owner_id, confidential'")" = 1 ] &&
  ok "... with a column named begin in a write rule's condition too" || bad "apply after a dropped trigger, begin column" "$out"
# what lint says the next apply takes back, an apply of the same text has to take back
PSQL -c "GRANT SELECT ON authz.shares TO app_user" -c "GRANT EXECUTE ON FUNCTION authz.trim_audit(interval) TO PUBLIC" >/dev/null
run apply "$T/docs.authz"
case "$out" in *"took back 1 privileges on rowstile's schemas"*"$T/docs.authz: applied") true;; *) false;; esac &&
  [ "$(PSQL -c "SELECT has_table_privilege('app_user', 'authz.shares', 'SELECT'), has_function_privilege('public', 'authz.trim_audit(interval)', 'EXECUTE')")" = "f|f" ] &&
  ok "... or a privilege on rowstile's own schemas given since, which it takes back" || bad "apply after a grant" "$out"
PSQL -c "GRANT SELECT (subject_id) ON authz.shares TO app_user" >/dev/null
got=$(PSQL -c "SELECT object || '|' || problem FROM authz.lint() WHERE object LIKE 'authz.shares%'")
[ "$got" = "authz.shares (subject_id)|app_user holds SELECT on it, which the policy doesn't give (a default privilege of the owner, or a grant made since the last apply): the next apply takes it back, or REVOKE SELECT (subject_id) ON authz.shares FROM app_user CASCADE" ] &&
  ok "lint names a privilege on one column of rowstile's tables, and the REVOKE that takes it back" || bad "lint, a column's privilege" "$got"
run apply "$T/docs.authz"
case "$out" in *"took back 1 privileges on rowstile's schemas"*"$T/docs.authz: applied") true;; *) false;; esac &&
  [ "$(PSQL -c "SELECT has_column_privilege('app_user', 'authz.shares', 'subject_id', 'SELECT')")" = f ] &&
  ok "... and applying takes it back" || bad "apply after a column's grant" "$out"
# (tables made under one with rules since, partitions and tables that inherit: tests/children.sh)
run apply "$T/docs.authz"; [ "$out" = "$T/docs.authz: unchanged" ] && ok "... and then it is unchanged again" || bad "unchanged after repairs" "$out"
# the app's own views and functions may call the authz.* functions: applying replaces those in place
PSQL -c "CREATE VIEW app.my_files AS SELECT f.id, authz.can('file', f.id::text, 'edit') AS editable FROM app.files f" >/dev/null
run apply "$T/docs.authz" --force
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SET authz.user_id = '1'; SELECT count(*) > 0 FROM app.my_files WHERE editable")" = t ] &&
  ok "applying again keeps an app view that calls authz.can(), and the view works" || bad "apply with a view on authz.can()" "$out"
PSQL -c "CREATE FUNCTION authz.can(p_type text) RETURNS boolean LANGUAGE sql AS 'SELECT true'" \
     -c "CREATE VIEW app.old_view AS SELECT authz.can('file') AS x" >/dev/null
run apply "$T/docs.authz" --force
case "$out" in *"no longer makes a function that something in the database uses: authz.can(text) ("*"app.old_view"*"[AZ614]"*)
  ok "a function this policy doesn't make, with something that uses it: refused, both named";; *) bad "a stale function in use" "$out";; esac
PSQL -c "DROP VIEW app.old_view" >/dev/null
run apply "$T/docs.authz" --force
[ "$out" = "$T/docs.authz: applied" ] && [ "$(PSQL -c "SELECT to_regprocedure('authz.can(text)') IS NULL")" = t ] &&
  ok "... and once nothing uses it, applying drops it" || bad "apply after dropping the view" "$out"
# what an older version made under the names this one's functions have, with other arguments: applying drops each
# (authz.uid() it keeps, and refuses another type of, AZ606; ctx and link_hashes are the base's)
PSQL -c "DO \$o\$ DECLARE f name; BEGIN
  FOR f IN SELECT DISTINCT proname FROM pg_proc WHERE pronamespace = 'authz'::regnamespace AND proname NOT IN ('ctx', 'link_hashes', 'uid') LOOP
    EXECUTE format('CREATE FUNCTION authz.%I(p_older date) RETURNS int LANGUAGE sql AS ''SELECT 1''', f);
  END LOOP; END \$o\$" >/dev/null
older=$(PSQL -c "SELECT count(*) FROM pg_proc WHERE pronamespace = 'authz'::regnamespace AND 'date'::regtype = ANY (proargtypes)")
run apply "$T/docs.authz" --force
left=$(PSQL -c "SELECT coalesce(string_agg(oid::regprocedure::text, ', ' ORDER BY oid::regprocedure::text), '') FROM pg_proc WHERE pronamespace = 'authz'::regnamespace AND 'date'::regtype = ANY (proargtypes)")
[ "$out" = "$T/docs.authz: applied" ] && [ "$older" -gt 40 ] && [ -z "$left" ] &&
  ok "the $older functions an older version made under this one's names, with other arguments: applying drops each" ||
  bad "older signatures of the generated functions" "$out; left: $left"
PSQL -c "DROP VIEW app.my_files" >/dev/null
PSQL -c "UPDATE authz.policy_versions SET version = '0.0.1' WHERE id = (SELECT max(id) FROM authz.policy_versions)" >/dev/null
run apply "$T/docs.authz"; [ "$out" = "$T/docs.authz: applied" ] && ok "... and so is a policy another version of rowstile applied" || bad "apply after upgrade" "$out"
[ "$(PSQL -c "SELECT version FROM authz.policy_versions ORDER BY id DESC LIMIT 1")" = "$(python3 -c 'import authzlib; print(authzlib.BUILD)')" ] &&
  ok "the history records which version applied it" || bad "version in history"
# the other way round: a database a newer rowstile wrote is not put back to this version's work
PSQL -c "UPDATE authz.policy_versions SET version = '99.0.0' WHERE id = (SELECT max(id) FROM authz.policy_versions)" >/dev/null
run apply "$T/docs.authz"
case "$out" in *"last written by rowstile 99.0.0, which is newer than this command"*"[AZ616]"*"--downgrade"*) [ $rc -ne 0 ] &&
  ok "a policy a newer version applied is refused, naming both versions" || bad "apply over a newer version: rc" "$rc";;
  *) bad "apply over a newer version" "$out";; esac
[ "$(PSQL -c "SELECT version FROM authz.policy_versions ORDER BY id DESC LIMIT 1")" = 99.0.0 ] && ok "... and nothing is changed" || bad "the refused apply changed the history"
PSQL -c "UPDATE authz.policy_versions SET version = '99.0.0-beta.1' WHERE id = (SELECT max(id) FROM authz.policy_versions)" >/dev/null
run apply "$T/docs.authz"
case "$out" in *"last written by rowstile 99.0.0-beta.1, which is newer than this command"*"[AZ616]"*) [ $rc -ne 0 ] &&
  ok "... and so is one a newer beta applied" || bad "apply over a newer beta: rc" "$rc";;
  *) bad "apply over a newer beta" "$out";; esac
run apply "$T/docs.authz" --downgrade; [ "$out" = "$T/docs.authz: applied" ] && ok "... unless asked: --downgrade" || bad "apply --downgrade" "$out"
# push applies whole over what another version applied: the same refusal, and the same way back
PSQL -c "UPDATE authz.policy_versions SET version = '99.0.0' WHERE id = (SELECT max(id) FROM authz.policy_versions)" >/dev/null
run push "$T/docs.authz" --development
case "$out" in *"last written by rowstile 99.0.0, which is newer than this command"*"[AZ616]"*"--downgrade"*) [ $rc -ne 0 ] &&
  ok "push refuses it too" || bad "push over a newer version: rc" "$rc";; *) bad "push over a newer version" "$out";; esac
run push "$T/docs.authz" --development --downgrade
[ $rc -eq 0 ] && [ "$(PSQL -c "SELECT version FROM authz.policy_versions ORDER BY id DESC LIMIT 1")" = "$(python3 -c 'import authzlib; print(authzlib.BUILD)')" ] &&
  ok "... unless asked: push --downgrade" || bad "push --downgrade" "$rc $out"
PSQL -c "DELETE FROM authz.settings WHERE key = 'development'" >/dev/null
scenario > $T/scenario.log 2>&1
rc=$?; n=$(grep -c 'ok  ' $T/scenario.log)
[ $rc -eq 0 ] && ok "the end-to-end scenario passes ($n checks)" || bad "scenario" "$(grep 'FAIL\|ERROR' $T/scenario.log | head -3)"
nshares=$(PSQL -c "SELECT count(*) FROM authz.shares")
run reapply; first="$rc $out"; run reapply
[ "$first" = "0 applied again" ] && [ "$rc $out" = "0 applied again" ] &&
  [ "$(PSQL -c "SELECT count(*) FROM authz.shares")" = "$nshares" ] && [ "$(PSQL -c "SELECT authz.verify()")" = t ] &&
  ok "applying again keeps the $nshares shares and the trees stay consistent" || bad "reapply" "$first, then $rc $out"
# applying again warns of what the policy can't make safe: a foreign key that deletes or changes rows of a governed
# table (its actions skip row-level security), and a table that lost its rules (its row-level security stays on).
# ON UPDATE CASCADE is no warning: the docs app's files.folder_id has it, and the first apply above says nothing
PSQL -c "ALTER TABLE app.files ADD CONSTRAINT files_folder_cascade FOREIGN KEY (folder_id) REFERENCES app.folders ON DELETE CASCADE" \
     -c "ALTER TABLE app.files ADD CONSTRAINT files_owner_null FOREIGN KEY (owner_id) REFERENCES app.users ON DELETE SET NULL" \
     -c "ALTER TABLE app.folders ADD CONSTRAINT folders_owner_default FOREIGN KEY (owner_id) REFERENCES app.users ON UPDATE SET DEFAULT" >/dev/null
run apply "$T/docs.authz" --force
case "$out" in *"foreign key files_folder_cascade on app.files is ON DELETE CASCADE: deleting a row of app.folders also deletes rows of app.files. Foreign key actions skip row-level security, so a user could delete rows the policy doesn't let them delete. Use RESTRICT, or if that is meant, say so under rules app.files: cascade from app.folders"*"$T/docs.authz: applied")
  ok "re-applying warns of a foreign key that deletes a governed table's rows by cascade";; *) bad "a cascading foreign key" "$out";; esac
case "$out" in *"foreign key files_owner_null on app.files is ON DELETE SET NULL: deleting a row of app.users also changes rows of app.files. Foreign key actions skip row-level security, so a user could change rows the policy doesn't let them change."*)
  ok "... and of one that changes them when a row it names is deleted (ON DELETE SET NULL)";; *) bad "ON DELETE SET NULL" "$out";; esac
case "$out" in *"foreign key folders_owner_default on app.folders is ON UPDATE SET DEFAULT: changing the key of a row of app.users also changes rows of app.folders."*)
  ok "... or when that row's key changes (ON UPDATE SET DEFAULT)";; *) bad "ON UPDATE SET DEFAULT" "$out";; esac
# a `cascade from` line says the key's action is meant: no warning for it, whatever the action
sed -e 's/^rules app.files$/rules app.files\n  cascade from app.folders\n  cascade from app.users/' \
    -e 's/^rules app.folders$/rules app.folders\n  cascade from app.users/' "$T/docs.authz" > "$T/meant.authz"
run apply "$T/meant.authz"
[ $rc -eq 0 ] && [ "$out" = "$T/meant.authz: applied" ] &&
  ok "a cascade marked as meant (cascade from) is no warning, for CASCADE, SET NULL and SET DEFAULT" || bad "cascade from" "$out"
# a second key of files to users that acts: a line must say which, by its columns, and one that does quiets only it
PSQL -c "ALTER TABLE app.files ADD COLUMN editor_id bigint REFERENCES app.users ON DELETE SET NULL" >/dev/null
run apply "$T/meant.authz" --force
case "$out" in *"cascade from app.users: 2 foreign keys of app.files to app.users delete or change rows of app.files: say which by its columns, cascade from app.users (column, ...) [AZ625]"*)
  [ $rc -ne 0 ] && ok "a cascade line that two keys answer to is refused: it must say which, by its columns" || bad "two keys: exit" "$rc";;
  *) bad "a cascade line two keys answer to" "$out";; esac
sed -i 's/^  cascade from app.users$/  cascade from app.users (owner_id)/' "$T/meant.authz"
run apply "$T/meant.authz"
case "$out" in *"foreign key files_editor_id_fkey on app.files is ON DELETE SET NULL"*"say so under rules app.files: cascade from app.users (editor_id)"*"$T/meant.authz: applied")
  case "$out" in *"files_owner_null"*) bad "the key a line names still warns" "$out";;
    *) ok "... and one that names its columns quiets that key only; the other's warning gives the line to write";; esac;;
  *) bad "a cascade line by its columns" "$out";; esac
PSQL -c "ALTER TABLE app.files DROP COLUMN editor_id" \
     -c "ALTER TABLE app.files DROP CONSTRAINT files_folder_cascade, DROP CONSTRAINT files_owner_null" \
     -c "ALTER TABLE app.folders DROP CONSTRAINT folders_owner_default" >/dev/null
# a line that names no key that acts (files.folder_id is ON UPDATE CASCADE now, which needs no line): refused,
# nothing applied
run apply "$T/meant.authz" --force
case "$out" in *"cascade from app.folders: no foreign key of app.files to app.folders deletes or changes rows of app.files (ON DELETE CASCADE, SET NULL or SET DEFAULT, ON UPDATE SET NULL or SET DEFAULT): remove the line [AZ625]"*)
  [ $rc -ne 0 ] && ok "a cascade line that names no foreign key that acts is refused (AZ625)" || bad "no key: exit" "$rc";;
  *) bad "a cascade line that names no key" "$out";; esac
# a column the line names that the table hasn't, a system column's name too (xmin): said as such, not as a key
sed 's/^rules app.files$/rules app.files\n  cascade from app.users (xmin)/' "$T/docs.authz" > "$T/xmin.authz"
run apply "$T/xmin.authz"
case "$out" in *"xmin"*"[AZ601]"*)
  case "$out" in *"[AZ625]"*) bad "a system column's name counted as a column of the line" "$out";;
    *) ok "a cascade line naming a column the table hasn't (xmin) is that mistake alone (AZ601)";; esac;;
  *) bad "a cascade line naming xmin" "$out";; esac
sed '/^rules app.files$/,/^$/d' "$T/docs.authz" > "$T/nofiles.authz"
run apply "$T/nofiles.authz"
case "$out" in *"app.files has no rules any more, and row-level security is still on, so the app role sees none of its rows"*"$T/nofiles.authz: applied")
  [ "$(PSQL -c "SELECT relrowsecurity FROM pg_class WHERE oid = 'app.files'::regclass")" = t ] &&
    ok "re-applying warns of a table that lost its rules, whose row-level security stays on" || bad "row-level security after the rules went";;
  *) bad "a table that lost its rules" "$out";; esac
# rowstile's policies are known by the comment that marks them, never by their names: the app's own policies
# named as rowstile names its own (authz_select is the obvious name for a rule written by hand) are left as they
# are, by applying and by removing, and lint names one on a governed table
run apply "$T/docs.authz" >/dev/null
PSQL -c "CREATE POLICY authz_select ON app.org_members FOR SELECT TO app_user USING (true)" \
     -c "COMMENT ON POLICY authz_select ON app.org_members IS 'who is in which org is no secret'" \
     -c "DROP POLICY authz_delete ON app.files" -c "CREATE POLICY authz_delete ON app.files FOR DELETE TO app_user USING (true)" >/dev/null
mine() { PSQL -c "SELECT string_agg(polrelid::regclass || ' ' || polname, ', ' ORDER BY polname) FROM pg_policy p
                  WHERE obj_description(p.oid, 'pg_policy') IS DISTINCT FROM 'rowstile'"; }
[ "$(mine)" = "app.files authz_delete, app.org_members authz_select" ] &&
  [ "$(PSQL -c "SELECT problem FROM authz.lint() WHERE object = 'app.files' AND problem LIKE 'the policy authz_delete %'")" = \
    "the policy authz_delete (delete) on it is not rowstile's: Postgres joins a table's policies with OR, so it lets app_user through whatever the rules say. DROP POLICY authz_delete ON app.files, and say what it allowed in the policy file" ] &&
  ok "lint names the app's own policy on a governed table, though it is called as rowstile calls its own" ||
  bad "lint and the app's own authz_delete" "$(mine)"
run remove --yes
[ "$(mine)" = "app.files authz_delete, app.org_members authz_select" ] &&
  [ "$(PSQL -c "SELECT count(*) FROM pg_policy p WHERE obj_description(p.oid, 'pg_policy') = 'rowstile'")" = 0 ] &&
  ok "... and removing leaves the app's own policies, taking only rowstile's" || bad "remove and the app's own policies" "$out: $(mine)"
PSQL -c "DROP POLICY authz_delete ON app.files" >/dev/null
run apply "$T/docs.authz"
[ "$out" = "$T/docs.authz: applied" ] && [ "$(mine)" = "app.org_members authz_select" ] &&
  ok "... and so does applying: no warning, the app's authz_select on a table with no rules kept" ||
  bad "apply and the app's own authz_select" "$out: $(mine)"
PSQL -c "DROP POLICY authz_select ON app.org_members" >/dev/null
# a policy for another app role: the role it named before keeps no row and none of rowstile's functions
psql -X -q -d postgres -c "DROP ROLE IF EXISTS authz_apply_web" -c "CREATE ROLE authz_apply_web" >/dev/null 2>&1
sed 's/^app role app_user$/app role authz_apply_web/' "$T/docs.authz" > "$T/web.authz"
run apply "$T/web.authz"
[ $rc -eq 0 ] && [ "$(PSQL -c "SET ROLE app_user" -c "SET authz.user_id = 1" -c "SELECT count(*) FROM app.files")" = 0 ] &&
  [ "$(PSQL -c "SELECT has_schema_privilege('app_user', 'authz', 'USAGE') OR has_schema_privilege('app_user', 'authz_gen', 'USAGE')")" = f ] &&
  ok "re-applying for another app role takes the old one's access away: no row, none of rowstile's functions" ||
  bad "the app role the policy no longer names" "$out"
# lint looks at the app role itself and at the roles it is a member of: row-level security doesn't hold for a role
# with BYPASSRLS, nor for one that inherits it (only a superuser may give BYPASSRLS; the role is this suite's own)
APPLIER=$(PSQL -c "SELECT current_user")
if [ -n "${PGSUPERUSER:-}" ]; then
  SU() { psql -X -q -U "$PGSUPERUSER" -d postgres "$@" >/dev/null 2>&1; }
  applint() { PSQL -c "SELECT severity || '|' || object || '|' || problem FROM authz.lint() WHERE object = 'authz_apply_web' ORDER BY problem"; }
  [ -z "$(applint)" ] && ok "lint finds nothing to say of an app role without BYPASSRLS" || bad "lint, the app role" "$(applint)"
  SU -c "DROP ROLE IF EXISTS authz_apply_bypass" -c "CREATE ROLE authz_apply_bypass NOLOGIN BYPASSRLS" \
    -c "GRANT authz_apply_bypass TO authz_apply_web"
  [ "$(applint)" = "error|authz_apply_web|is a member of authz_apply_bypass, which bypasses row-level security" ] &&
    ok "lint reports an app role that is a member of a role with BYPASSRLS: an error" || bad "lint, a member of a BYPASSRLS role" "$(applint)"
  SU -c "REVOKE authz_apply_bypass FROM authz_apply_web" -c "DROP ROLE authz_apply_bypass" -c "ALTER ROLE authz_apply_web BYPASSRLS"
  [ "$(applint)" = "error|authz_apply_web|is a superuser or has BYPASSRLS: row-level security does not apply to it at all" ] &&
    ok "... and one that has BYPASSRLS itself" || bad "lint, an app role with BYPASSRLS" "$(applint)"
  SU -c "ALTER ROLE authz_apply_web NOBYPASSRLS"
  # ...nor for one that is a member of the policy's owner: its sessions are believed unsigned, and it may turn
  # row-level security off. (Only a superuser may give the owner's role to another, and to a role the owner didn't
  # make: one it made is its member, since PostgreSQL 16, and the grant would go round in a circle)
  SU -c "DROP ROLE IF EXISTS authz_apply_mine" -c "CREATE ROLE authz_apply_mine"
  sed 's/^app role app_user$/app role authz_apply_mine/' "$T/docs.authz" > "$T/mine.authz"
  run apply "$T/mine.authz"; [ $rc -eq 0 ] || bad "applying for authz_apply_mine" "$out"
  SU -c "GRANT \"$APPLIER\" TO authz_apply_mine"
  # (its row on being the owner's member: roles are the server's, and another suite's beside this one, which the owner
  # is a member of, may give it another, about that role)
  [ "$(PSQL -c "SELECT severity || '|' || object || '|' || problem FROM authz.lint() WHERE object = 'authz_apply_mine' AND problem LIKE 'is the policy''s owner %'")" = "error|authz_apply_mine|is the policy's owner $APPLIER, or a member of it: who is signed in is believed without a signature, and it may read rowstile's tables and turn row-level security off. The app role must be a role of its own: not the tables' owner or the policy's, nor a member of either" ] &&
    ok "lint reports an app role that is a member of the policy's owner: an error" || bad "lint, a member of the owner" "$(PSQL -c "SELECT * FROM authz.lint()")"
  run apply "$T/mine.authz" --force
  [ $rc -ne 0 ] && case "$out" in *"the app role authz_apply_mine is the role that applies the policy ($APPLIER), or a member of it: the rules would not hold for it [AZ624]"*) true;; *) false;; esac &&
    ok "... and applying refuses it, saying why" || bad "apply for a member of the owner" "$rc $out"
  run apply "$T/web.authz"; [ $rc -eq 0 ] || bad "applying for authz_apply_web again" "$out"
  SU -c "REVOKE \"$APPLIER\" FROM authz_apply_mine" -c "DROP ROLE authz_apply_mine"
else
  echo "skip  lint on an app role with BYPASSRLS: only a superuser may give it (PGSUPERUSER)"
fi
# the policy's owner as the app role: applying refuses it, before it changes anything
sed "s/^app role app_user\$/app role $APPLIER/" "$T/docs.authz" > "$T/self.authz"
run apply "$T/self.authz"
[ $rc -ne 0 ] && case "$out" in *"the app role $APPLIER is the role that applies the policy ($APPLIER), or a member of it: the rules would not hold for it [AZ624]"*) true;; *) false;; esac &&
  [ "$(PSQL -c "SELECT count(*) FROM pg_policy p JOIN pg_roles r ON r.oid = ANY (p.polroles) WHERE r.rolname = 'authz_apply_web'")" != 0 ] &&
  ok "applying refuses the policy's owner as the app role, and leaves the policy in force as it was" || bad "apply for the owner itself" "$rc $out"
# a policy whose app role is gone (renamed here, so it can come back): lint says so, and nothing more
psql -X -q -d postgres -c "ALTER ROLE authz_apply_web RENAME TO authz_apply_was" >/dev/null
[ "$(PSQL -c "SELECT severity || '|' || object || '|' || problem FROM authz.lint()")" = "error|authz_apply_web|the app role does not exist" ] &&
  ok "lint reports an app role that does not exist, and nothing more" || bad "lint, the app role gone" "$(PSQL -c "SELECT * FROM authz.lint()")"
psql -X -q -d postgres -c "ALTER ROLE authz_apply_was RENAME TO authz_apply_web" >/dev/null
run apply "$T/docs.authz"; [ $rc -eq 0 ] || bad "applying for app_user again" "$out"
psql -X -q -d postgres -c "DROP ROLE authz_apply_web" >/dev/null || bad "dropping the role the policy named for a while"
PGAPPNAME=authz_apply_holder psql -X -q -d "$DB" -c "BEGIN" -c "LOCK app.files IN ACCESS SHARE MODE" -c "SELECT pg_sleep(20)" -c "COMMIT" >/dev/null 2>&1 &
waits_on authz_apply_holder PgSleep; t=$SECONDS
run apply "$T/docs.authz" --force
# (the holder outlasts apply's 10 s; once apply has given up, it lets go)
PSQL -c "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE datname = '$DB' AND query = 'SELECT pg_sleep(20)'" >/dev/null
case "$out" in *"lock timeout"*) [ $((SECONDS - t)) -lt 18 ] && [ $rc -eq 1 ] && ok "a table in use makes applying give up after 10 s instead of queueing everyone" ||
  bad "lock_timeout" "took $((SECONDS - t)) s, exit $rc";; *) bad "applying while a table is in use" "$out";; esac
wait
[ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "... and the policy in force is untouched" || bad "state after lock timeout"
[ "$(PSQL -c "SELECT count(*) FROM authz.policy_versions WHERE action = 'apply'")" -ge 6 ] &&
  ok "every apply is kept in authz.policy_versions" || bad "policy_versions"

echo "-- tests"
# the policy's test section expects the data as it is before the scenario, plus the two shares it makes first
TDB=${DB}_tests
fresh "$TDB"
quiet -d "$TDB" -f example/app_schema.sql >/dev/null || exit 1
TCLI() { python3 cli/rowstile_cli.py --db "dbname=$TDB" "$@"; }
TCLI apply example/docs.authz >/dev/null 2>&1
# the run docs.test.authz's header gives, on the data app_schema.sql makes: no share made first
out=$(TCLI test example/docs.test.authz 2>&1); rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "policy tests passed" &&
  ok "rowstile test example/docs.test.authz passes on the example's own data ($(echo "$out" | grep -c 'ok '))" || bad "test" "$out"
sed 's/user 1 can edit file 11/user 1 cannot edit file 11/' example/docs.authz > "$T/failing.authz"
printf '\ntest "one that fails too"\n  user 1 cannot edit file 11\n' >> "$T/failing.authz"
applied=$(TCLI apply "$T/failing.authz" 2>&1); arc=$?
out=$(TCLI test 2>&1); rc=$?
case "$out" in *"FAIL"*"user 1 cannot edit file 11"*) [ $rc -eq 1 ] && ok "... and a failing test fails it" || bad "test exit" "$rc";; *) bad "failing test" "$out";; esac
# applying runs none of a policy's tests (named ones write): the one whose tests fail above applied
[ $arc -eq 0 ] && [ "$applied" = "$T/failing.authz: applied" ] &&
  ok "apply runs no test: that policy applied, its tests failing (the section's and a named one)" || bad "applying a policy whose tests fail" "$applied"
[ "$(psql -X -At -d "$TDB" -c "SELECT count(*) FROM pg_proc WHERE proname = 'authz_policy_tests'")" = 0 ] && ok "testing leaves nothing behind" || bad "test function left"
dropdb "$TDB"
# a policy without rules makes no row-level security policy to find the app role by: the tests switch to the
# policy's own, and an owner that only administers it (it made the role, as on managed Postgres) is told what to
# grant first. A switch refused while the tests run would pass a check that a statement is refused, unrun
N=${DB}_plain; R=${DB}_plain_app
dropdb --if-exists "$N" 2>/dev/null; psql -X -q -d postgres -c "DROP ROLE IF EXISTS $R" >/dev/null 2>&1
made+=("$N"); createdb "$N" || exit 1
PGOPTIONS="-c createrole_self_grant= -c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$N" \
  -c "CREATE ROLE $R" -c "CREATE SCHEMA app" -c "CREATE TABLE app.users (id bigint PRIMARY KEY)" \
  -c "CREATE TABLE app.notes (id bigint PRIMARY KEY, owner_id bigint NOT NULL REFERENCES app.users)" \
  -c "GRANT USAGE ON SCHEMA app TO $R" -c "GRANT SELECT ON ALL TABLES IN SCHEMA app TO $R" \
  -c "INSERT INTO app.users VALUES (1), (2)" -c "INSERT INTO app.notes VALUES (1, 1)" >/dev/null || exit 1
printf 'app role %s\ntype user = app.users\ntype note = app.notes\n  owner : user = owner_id\n  viewer : user shared\n  can share = owner\n  can view = owner or viewer\n' "$R" > "$T/norules.authz"
# a check that is false: user 1 owns note 1, and may share it
printf 'test "the owner may share"\n  as user 1 refused {SELECT authz.share(%s, %s, %s, %s, %s)}\n' "'note'" "'1'" "'viewer'" "'user'" "'2'" > "$T/norules.test.authz"
NCLI() { python3 cli/rowstile_cli.py --db "dbname=$N" "$@"; }
NCLI apply "$T/norules.authz" >/dev/null 2>&1 || bad "apply a policy without rules"
for flag in "" --coverage; do
  out=$(NCLI test $flag "$T/norules.test.authz" 2>&1); rc=$?
  case "$out" in *"may not switch to the app role $R (SET ROLE)"*"[AZ618]"*"GRANT \"$R\" TO"*) [ $rc -eq 1 ] &&
    ok "test${flag:+ $flag} on a policy without rules, as an owner that may not switch to the app role: what to grant, no check passed" ||
    bad "test${flag:+ $flag} without rules: exit" "$rc";; *) bad "test${flag:+ $flag} without rules, as a plain owner" "$out";; esac
done
psql -X -q -d "$N" -c "GRANT $R TO $PGUSER" >/dev/null
out=$(NCLI test "$T/norules.test.authz" 2>&1); rc=$?
case "$out" in *"FAIL"*"as user 1 refused"*"allowed (1 row(s))"*"1 policy test(s) failed"*) [ $rc -eq 1 ] &&
  ok "... and once it may, the check runs as the app role, and fails: the owner's share is allowed" || bad "test after the grant: exit" "$rc";;
  *) bad "test without rules, after the grant" "$out";; esac
dropdb "$N"; psql -X -q -d postgres -c "DROP ROLE IF EXISTS $R" >/dev/null 2>&1

echo "-- includes"
mkdir -p "$T/sub"
cp example/docs.authz "$T/sub/b.authz"
printf 'include "b.authz"\n' > "$T/sub/a.authz"
printf 'include "sub/a.authz"\n' > "$T/main.authz"
run apply "$T/main.authz"; [ "$out" = "$T/main.authz: applied" ] && ok "an include is relative to the file that includes it" || bad "nested include" "$out"
[ "$(PSQL -c "SELECT string_agg(k, ',' ORDER BY k) FROM jsonb_object_keys((SELECT files FROM authz.policy_versions ORDER BY id DESC LIMIT 1)) k")" = "sub/a.authz,sub/b.authz" ] &&
  ok "... and the included files are stored with it" || bad "stored files"
printf 'include "nothere.authz"\n' > "$T/missing.authz"
run apply "$T/missing.authz"; case "$out" in *"line 1: can't find nothere.authz"*) ok "a missing include names the line";; *) bad "missing include" "$out";; esac
printf 'app role app_user\nthis is not valid\n' > "$T/sub/bad.authz"; printf 'include "sub/bad.authz"\n' > "$T/bad.authz"
run apply "$T/bad.authz"; case "$out" in *"sub/bad.authz line 2"*) ok "a mistake in an included file names that file and line";; *) bad "error location" "$out";; esac
printf 'app role app_user\n' > "$T/x.authz"; printf 'include "x.authz"\ninclude "x.authz"\n' > "$T/twice.authz"
run apply "$T/twice.authz"; case "$out" in *"included twice"*) ok "including a file twice is refused";; *) bad "double include" "$out";; esac
[ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "... and a refused policy changes nothing" || bad "state after refused policies"

echo "-- previewing a change"
state() { PSQL -c "SELECT md5(string_agg(policyname || tablename || coalesce(qual, '') || coalesce(with_check, ''), ',' ORDER BY policyname, tablename)) FROM pg_policies" \
               -c "SELECT count(*) FROM authz.policy_versions" -c "SELECT count(*) FROM pg_proc WHERE pronamespace = 'authz_gen'::regnamespace OR pronamespace = 'authz_int'::regnamespace" | tr '\n' ' '; }
before=$(state)
sed -e '/or linked_into.view/d' -e '/^  linked_into : folder/d' example/docs.authz > "$T/nolinks.authz"
run diff "$T/nolinks.authz"; case "$out" in *" changes"*"loses"*) ok "diff: without links, people lose access";; *) bad "diff" "$out";; esac
[ "$(state)" = "$before" ] && [ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "... and nothing changed" || bad "diff changed something" "$(state) vs $before"
run diff example/docs.authz; case "$out" in *"0 changes (nobody gains"*) ok "diff of the policy in force: no changes";; *) bad "diff same policy" "$out";; esac
sed 's/not {confidential}/not {confidentail}/' example/docs.authz > "$T/bad_cond.authz"
run diff "$T/bad_cond.authz"
case "$out" in "policy line 63: the condition {confidentail} doesn't run: column \"confidentail\" does not exist [AZ613]"*)
  [ $rc -eq 1 ] && [ "$(state)" = "$before" ] && ok "diff names a condition Postgres refuses with its line, as applying does, and changes nothing" ||
  bad "diff with a condition that doesn't run: exit or state" "$rc";; *) bad "diff with a condition that doesn't run" "$out";; esac

echo "-- who may apply"
PSQL -c "DROP ROLE IF EXISTS authz_apply_other" -c "CREATE ROLE authz_apply_other LOGIN" -c "GRANT CREATE ON DATABASE $DB TO authz_apply_other" \
     -c "GRANT USAGE, CREATE ON SCHEMA authz TO authz_apply_other" >/dev/null
out=$(python3 cli/rowstile_cli.py --db "dbname=$DB user=authz_apply_other" apply example/docs.authz --force 2>&1); rc=$?
[ "$out" = "permission denied for table policy_versions" ] && [ $rc -eq 1 ] &&
  ok "a role that doesn't own the tables can't apply: Postgres refuses" || bad "non-owner apply" "$rc $out"
[ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "... and nothing changed" || bad "state after refused apply"
out=$(for q in "SELECT count(*) FROM authz.policy_versions" "INSERT INTO authz.policy_versions DEFAULT VALUES" \
           "UPDATE authz.policy_versions SET version = version" "DELETE FROM authz.policy_versions"; do
       psql -X -q -At -d "$DB" -c "SET ROLE app_user" -c "$q" 2>&1; done | sort | uniq -c | sed 's/^ *//')
[ "$out" = "4 ERROR:  permission denied for table policy_versions" ] && ok "the app role can't read or change the stored policies" ||
  bad "policy_versions access" "$out"
PSQL -c "REVOKE ALL ON SCHEMA authz FROM authz_apply_other" -c "REVOKE ALL ON DATABASE $DB FROM authz_apply_other" -c "DROP ROLE authz_apply_other" >/dev/null

echo "-- backup and restore"
access "$DB" > $T/access_before
counts="SELECT (SELECT count(*) FROM authz.shares), (SELECT count(*) FROM authz.audit), (SELECT count(*) FROM authz.policy_versions), (SELECT count(*) FROM authz.changes)"
orig=$(PSQL -c "$counts")
pg_dump -Fc -f $T/apply.dump "$DB" || bad "pg_dump"
fresh "${DB}_restored"
out=$(pg_restore --exit-on-error -d "${DB}_restored" $T/apply.dump 2>&1); [ -z "$out" ] && ok "pg_restore runs without errors" || bad "pg_restore" "$out"
[ "$(psql -X -At -d "${DB}_restored" -c "$counts")" = "$orig" ] &&
  ok "shares, audit trail, policy history and change feed are all restored ($orig)" || bad "restored rows" "$(psql -X -At -d "${DB}_restored" -c "$counts") vs $orig"
[ "$(psql -X -At -d "${DB}_restored" -c "SELECT authz.verify()")" = t ] && ok "the restored inheritance tables match a rebuild" || bad "verify after restore"
access "${DB}_restored" > $T/access_after
cmp -s $T/access_before $T/access_after &&
  ok "every user sees the same files and folders after the restore ($(wc -l < $T/access_after) users)" ||
  bad "access differs after restore" "$(diff $T/access_before $T/access_after | head -4)"
[ "$(psql -X -At -d "${DB}_restored" -c "SELECT nextval('authz.audit_id_seq') > (SELECT max(id) FROM authz.audit) AND nextval('authz.policy_versions_id_seq') > (SELECT max(id) FROM authz.policy_versions)")" = t ] &&
  ok "sequences carry on after the restore" || bad "sequences restart"
out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_restored" reapply 2>&1 && psql -X -At -d "${DB}_restored" -c "SELECT authz.verify()")
case "$out" in *t) ok "the restored database can apply its policy again";; *) bad "reapply after restore" "$out";; esac
# writes made with the triggers off (a bulk load) are not followed: verify() says so, and --force computes the trees again
R() { psql -X -q -At -d "${DB}_restored" "$@"; }
R -c "ALTER TABLE app.folders DISABLE TRIGGER USER" -c "UPDATE app.folders SET parent_id = 2 WHERE id = 4" -c "ALTER TABLE app.folders ENABLE TRIGGER USER" >/dev/null
[ "$(R -c "SELECT authz.verify()")" = f ] && ok "a move made with the triggers off leaves the inheritance tables behind: verify() is false" || bad "verify after a write without triggers"
out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_restored" reapply 2>&1 && R -c "SELECT authz.verify()")
case "$out" in *f) ok "... applying again keeps them as they are (unchanged tables are kept)";; *) bad "reapply rebuilt a kept tree" "$out";; esac
out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_restored" reapply --force 2>&1 && R -c "SELECT authz.verify()")
case "$out" in *t) ok "... reapply --force computes them again";; *) bad "reapply --force" "$out";; esac
# a delete with the triggers off leaves the gone folder's rows behind: verify() looks for them too
R -c "INSERT INTO app.folders (id, org_id, parent_id, name) SELECT 9001, org_id, 4, 'gone' FROM app.folders WHERE id = 4" \
  -c "SET authz.user_id = 5" -c "SELECT authz.share('folder', 9001, 'viewer', 'user', 3)" -c "RESET authz.user_id" \
  -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id, subject_relation)
      VALUES ('folder', '9001', 'viewer', 'user', '*', '')" \
  -c "ALTER TABLE app.folders DISABLE TRIGGER USER" -c "DELETE FROM app.folders WHERE id = 9001" \
  -c "ALTER TABLE app.folders ENABLE TRIGGER USER" >/dev/null
[ "$(R -c "SELECT authz.verify()")" = f ] && ok "a delete made with the triggers off leaves rows of a gone folder: verify() is false" ||
  bad "verify after a delete without triggers"
SWEPT="SELECT count(*) FROM authz.shares WHERE object_type = 'folder' AND object_id = '9001'"
[ "$(R -c "$SWEPT")" = 2 ] || bad "the two shares on folder 9001, before it is deleted unwatched" "$(R -c "$SWEPT")"
out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_restored" reapply --force 2>&1 && R -c "SELECT authz.verify()")
case "$out" in *t) ok "... and reapply --force takes them out";; *) bad "reapply --force after a delete" "$out";; esac
# (and the shares on it, to user:* too, as a policy that allowed it would have left: '*' is no row on the subject's
# side only)
[ "$(R -c "$SWEPT")" = 0 ] &&
  ok "... and the shares on the gone folder, the one to every signed-in user too" || bad "shares on a folder deleted unwatched"
R -c "ALTER TABLE app.folders DISABLE TRIGGER USER" -c "UPDATE app.folders SET parent_id = 3 WHERE id = 4" -c "ALTER TABLE app.folders ENABLE TRIGGER USER" >/dev/null
R -c "SELECT policy FROM authz.policy_versions ORDER BY id DESC LIMIT 1" > "$T/in_force.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_restored" apply "$T/in_force.authz" --force 2>&1 && R -c "SELECT authz.verify()")
case "$out" in *t) ok "... and so does apply --force";; *) bad "apply --force" "$out";; esac
dropdb "${DB}_restored"

echo "-- removing"
# an older command doesn't know all a newer one makes, and would leave some of it behind: refused, as apply is
PSQL -c "UPDATE authz.policy_versions SET version = '99.0.0' WHERE id = (SELECT max(id) FROM authz.policy_versions)" >/dev/null
run remove --yes
case "$out" in *"this database's policy was last written by rowstile 99.0.0, which is newer than this command ("*"): going on would put this older version's work back [AZ616]
HINT: upgrade the rowstile command; to go back to this version on purpose, add --downgrade")
  [ $rc -ne 0 ] && [ "$(PSQL -c "SELECT to_regnamespace('authz_int') IS NOT NULL, (SELECT action FROM authz.policy_versions ORDER BY id DESC LIMIT 1)")" = "t|apply" ] &&
  ok "remove refuses a policy a newer version applied, as apply does, and removes nothing" || bad "remove over a newer version: rc or what is left" "$rc";;
  *) bad "remove over a newer version" "$out";; esac
nshares=$(PSQL -c "SELECT count(*) FROM authz.shares")
run remove --yes --downgrade
[ $rc -eq 0 ] && ok "... unless asked: remove --yes --downgrade" || bad "remove --downgrade" "$out"
case "$out" in *"app.files was governed by the removed policy, and row-level security is still on"*) ok "remove warns that row-level security stays on";;
  *) bad "remove warning" "$out";; esac
[ "$(PSQL -c "SELECT count(*) FROM pg_namespace WHERE nspname IN ('authz_gen', 'authz_int')")" = 0 ] && ok "its schemas are gone" || bad "schemas left"
[ "$(PSQL -c "SELECT count(*) FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid WHERE c.relnamespace = 'app'::regnamespace")" = 0 ] && ok "its row-level security policies are gone" || bad "policies left"
[ "$(PSQL -c "SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid WHERE NOT t.tgisinternal AND p.pronamespace IN (SELECT oid FROM pg_namespace WHERE nspname LIKE 'authz%')")" = 0 ] &&
  ok "its triggers on app tables are gone" || bad "triggers left"
[ "$(PSQL -c "SELECT count(*) FROM pg_event_trigger WHERE evtname LIKE 'authz%'")" = 0 ] && ok "its event triggers are gone" || bad "event triggers left"
[ "$(PSQL -c "SELECT string_agg(proname, ',' ORDER BY proname) FROM pg_proc WHERE pronamespace = 'authz'::regnamespace")" = "ctx,link_hashes" ] &&
  ok "only the base functions are left in authz" || bad "functions left" "$(PSQL -c "SELECT string_agg(proname, ',') FROM pg_proc WHERE pronamespace = 'authz'::regnamespace")"
idx=$(PSQL -c "SELECT string_agg(indexrelid::regclass::text, ' ' ORDER BY indexrelid::regclass::text) FROM pg_index WHERE indrelid = 'authz.shares'::regclass")
[ "$idx" = "authz.shares_by_subject authz.shares_pkey" ] && ok "the indexes it made on authz.shares are gone, the base's stay" || bad "indexes left on authz.shares" "$idx"
[ "$(PSQL -c "SELECT count(*) FROM authz.shares")" = "$nshares" ] && ok "the $nshares shares are kept" || bad "shares lost"
run test; case "$out" in *"no policy is applied"*) ok "nothing to test once removed";; *) bad "test after remove" "$out";; esac
out=$(CLI apply example/docs.authz 2>&1 && PSQL -c "SELECT authz.verify()" && CLI remove --yes 2>/dev/null)
case "$out" in *"applied"*t*removed) ok "a removed policy can be applied again, and removed again";; *) bad "apply after remove" "$out";; esac

echo "-- the second policy: masks, UUIDs, caveats"
fresh "$DB"
quiet -d "$DB" -f tests/multi_schema.sql >/dev/null || exit 1
run apply tests/multi.authz; case "$out" in *"tests/multi.authz: applied") ok "rowstile apply multi.authz";; *) bad "apply multi" "$out";; esac
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f tests/multi_scenario.sql > $T/multi.log 2>&1
rc=$?; n=$(grep -c 'ok  ' $T/multi.log)
[ $rc -eq 0 ] && ok "its scenario passes ($n checks)" || bad "multi scenario" "$(grep 'FAIL\|ERROR' $T/multi.log | head -3)"
[ "$(PSQL -c "SELECT has_column_privilege('app_user', 'mt.docs', 'body', 'SELECT')")" = f ] && ok "the masked column isn't readable from the table" || bad "mask"
# a share to user:* names no row ('*' is every signed-in user): applying again must not sweep it away
PSQL -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id)
         SELECT 'project', id::text, 'viewer', 'user', '*' FROM mt.projects ORDER BY id LIMIT 1 ON CONFLICT DO NOTHING" >/dev/null
stars=$(PSQL -c "SELECT count(*) FROM authz.shares WHERE subject_id = '*'")
run apply tests/multi.authz --force
[ "$stars" -gt 0 ] && [ "$(PSQL -c "SELECT count(*) FROM authz.shares WHERE subject_id = '*'")" = "$stars" ] &&
  ok "applying again keeps the $stars shares to every signed-in user (user:*)" ||
  bad "user:* shares after applying again" "$stars before, $(PSQL -c "SELECT count(*) FROM authz.shares WHERE subject_id = '*'") after"
# the masked view is what the app reads, so the app may build on it: applying replaces it in place
PSQL -c "CREATE VIEW mt.my_docs AS SELECT id FROM mt.docs_visible" >/dev/null
run apply tests/multi.authz --force
case "$out" in *": applied") [ "$(PSQL -c "SELECT pg_get_viewdef('mt.docs_visible'::regclass) ~ 'WHERE false'")" = f ] &&
  [ "$(PSQL -c "SELECT count(*) FROM pg_views WHERE schemaname = 'mt' AND viewname = 'my_docs'")" = 1 ] &&
  ok "applying with a view of the app's on the masked view: replaced in place, the app's view stays" || bad "masked view after apply" "$out";;
  *) bad "apply with a view on the masked view" "$out";; esac
sed 's/  mask body : edit/  mask body : view/' tests/multi.authz > "$T/mask.authz"
run apply "$T/mask.authz"
case "$out" in *": applied") [ "$(PSQL -c "SELECT count(*) FROM pg_views WHERE schemaname = 'mt' AND viewname = 'my_docs'")" = 1 ] &&
  ok "... also when the mask changes" || bad "the app's view after a mask change";; *) bad "a mask change under the app's view" "$out";; esac
PSQL -c "ALTER TABLE mt.docs ADD COLUMN note text COLLATE \"C\"" >/dev/null
run apply "$T/mask.authz" --force
case "$out" in *": applied") [ "$(PSQL -c "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'mt' AND table_name = 'docs_visible' AND column_name = 'note'")" = 1 ] &&
  ok "... and when the table gets a column (the view gets it too)" || bad "new column in the masked view";; *) bad "a new column under the app's view" "$out";; esac
# emptied in place, the view keeps each column's collation (note's is C, not its type's)
run apply "$T/mask.authz" --force
case "$out" in *": applied") [ "$(PSQL -c "SELECT collation_name FROM information_schema.columns WHERE table_schema = 'mt' AND table_name = 'docs_visible' AND column_name = 'note'")" = C ] &&
  ok "... and again: a column with a collation of its own is emptied in place with it" || bad "the collated column after applying again";; *) bad "applying again with a collated column under the app's view" "$out";; esac
PSQL -c "ALTER TABLE mt.docs RENAME COLUMN note TO remark" >/dev/null
run apply "$T/mask.authz" --force
case "$out" in *"the masked view mt.docs_visible can't be replaced in place: the columns of mt.docs changed"*"[AZ617]"*"mt.my_docs"*)
  ok "a column renamed under the app's view: refused, naming what is built on the masked view";; *) bad "a renamed column under the app's view" "$out";; esac
PSQL -c "ALTER TABLE mt.docs RENAME COLUMN remark TO note" >/dev/null
grep -v "mask body" tests/multi.authz | sed 's/ view mt.docs_visible//' > "$T/nomask.authz"
before=$(PSQL -c "SELECT pg_get_viewdef('mt.docs_visible'::regclass)")
run apply "$T/nomask.authz"
case "$out" in *"no longer makes a masked view that something in the database is built on: mt.docs_visible ("*"mt.my_docs"*"[AZ617]"*)
  [ "$(PSQL -c "SELECT pg_get_viewdef('mt.docs_visible'::regclass)")" = "$before" ] &&
  ok "a policy without the masked view, while the app's view is on it: refused, naming it, nothing changed" || bad "the masked view after a refused apply";;
  *) bad "a masked view that goes under the app's view" "$out";; esac
PSQL -c "DROP VIEW mt.my_docs" -c "ALTER TABLE mt.docs DROP COLUMN note CASCADE" >/dev/null 2>&1
run apply tests/multi.authz --force
case "$out" in *": applied") ok "... and once the app's view is gone, a dropped column is no trouble";; *) bad "apply after the app's view is gone" "$out";; esac
# removing doesn't take the app's view along with the masked view it is built on
PSQL -c "CREATE VIEW mt.my_docs AS SELECT id FROM mt.docs_visible" >/dev/null
run remove --yes
case "$out" in *"cannot drop view mt.docs_visible because other objects depend on it"*"view mt.my_docs depends on view mt.docs_visible"*)
  [ $rc -eq 1 ] && [ "$(PSQL -c "SELECT to_regclass('mt.my_docs') IS NOT NULL, to_regclass('mt.docs_visible') IS NOT NULL, to_regnamespace('authz_int') IS NOT NULL")" = "t|t|t" ] &&
  ok "remove while the app's view is on the masked view: refused, naming it, nothing removed" || bad "remove under the app's view: exit $rc, or what is left";;
  *) bad "remove under the app's view" "$out";; esac
PSQL -c "DROP VIEW mt.my_docs" >/dev/null
CLI remove --yes >/dev/null 2>&1
[ "$(PSQL -c "SELECT has_table_privilege('app_user', 'mt.docs', 'SELECT')")" = t ] && ok "remove gives back the table-wide SELECT the mask replaced" || bad "mask privileges after remove"
cols="FROM pg_attribute WHERE attrelid = 'mt.docs'::regclass AND attnum > 0 AND NOT attisdropped AND attacl IS NOT NULL"
[ "$(PSQL -c "SELECT count(*) $cols")" = 0 ] && ok "... and takes back the SELECT on its other columns the mask gave instead" ||
  bad "column privileges after remove" "$(PSQL -c "SELECT string_agg(attname || ' ' || attacl::text, ', ') $cols")"
out=$(PSQL -c "GRANT SELECT ON mt.docs TO app_user" 2>&1); [ -z "$out" ] && ok "... and later grants aren't refused any more" || bad "mask guard left" "$out"
# the app dropped a masked table since: remove has no SELECT to give back on it, and forgets the mask
CLI apply tests/multi.authz >/dev/null 2>&1
PSQL -c "DROP TABLE mt.docs CASCADE" >/dev/null 2>&1
run remove --yes
[ $rc -eq 0 ] && [ "$(PSQL -c "SELECT count(*) FROM authz.masked_tables")" = 0 ] &&
  ok "remove after the app dropped a masked table: nothing to give back on it, the mask forgotten" || bad "remove without the masked table" "$rc $out"
# every privilege anyone but an object's owner holds, in the app's schemas and rowstile's: removing leaves them as
# they were before the first apply (the app role keeps no USAGE or EXECUTE in authz, a mask's columns are given back)
privs() { psql -X -q -At -d "$1" -c "
  WITH acl AS (
    SELECT 'schema ' || n.nspname AS what, a.grantee, a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a
     WHERE a.grantee <> n.nspowner
    UNION ALL
    SELECT 'relation ' || c.oid::regclass, a.grantee, a.privilege_type FROM pg_class c, aclexplode(c.relacl) a
     WHERE a.grantee <> c.relowner
    UNION ALL
    SELECT 'column ' || c.oid::regclass || '.' || att.attname, a.grantee, a.privilege_type
      FROM pg_class c JOIN pg_attribute att ON att.attrelid = c.oid, aclexplode(att.attacl) a
    UNION ALL
    SELECT 'routine ' || p.oid::regprocedure, a.grantee, a.privilege_type FROM pg_proc p, aclexplode(p.proacl) a
     WHERE a.grantee <> p.proowner
    UNION ALL
    SELECT 'default ' || d.defaclobjtype::text, a.grantee, a.privilege_type FROM pg_default_acl d, aclexplode(d.defaclacl) a)
  SELECT what || ' ' || CASE grantee WHEN 0 THEN 'PUBLIC' ELSE grantee::regrole::text END || ' ' || privilege_type
    FROM acl WHERE what !~ '^[a-z]+ (pg_|information_schema)' ORDER BY 1"; }
# (the third: the app role reaches the app's schema through PUBLIC, so it holds no grant on any schema but authz's)
for pair in "example/app_schema.sql example/docs.authz" "tests/multi_schema.sql tests/multi.authz" \
  "example/app_schema.sql example/docs.authz REVOKE USAGE ON SCHEMA app FROM app_user; GRANT USAGE ON SCHEMA app TO PUBLIC"; do
  set -- $pair
  fresh "${DB}_privs"
  quiet -d "${DB}_privs" -f "$1" >/dev/null || exit 1
  policy=$2 label=$2
  if [ $# -gt 2 ]; then
    shift 2
    quiet -d "${DB}_privs" -c "$*" >/dev/null || exit 1
    label="$policy, the app's schema used through PUBLIC"
  fi
  before=$(privs "${DB}_privs")
  out=$(python3 cli/rowstile_cli.py --db "dbname=${DB}_privs" apply "$policy" 2>&1 &&
        python3 cli/rowstile_cli.py --db "dbname=${DB}_privs" remove --yes 2>&1) || bad "apply and remove $label" "$out"
  left=$(diff <(echo "$before") <(privs "${DB}_privs") | grep '^[<>]' | tr '\n' ';')
  [ -n "$before" ] && [ -z "$left" ] && ok "$label: after remove, every privilege is as it was before the first apply" ||
    bad "$label: privileges after remove, against before the first apply" "$left"
done
dropdb "${DB}_privs"

echo "-- a condition Postgres refuses"
# rowstile check can't see these (they need the tables): applying names the condition's line
fresh "$DB"
quiet -d "$DB" -f example/app_schema.sql >/dev/null || exit 1
for cond in "confidential or nme = 'x'|column \"nme\" does not exist" "confidential or name = |syntax error at or near \")\"" "confidential or nosuchfn(name)|function nosuchfn(text) does not exist"; do
  sed "s/not {confidential}/not {${cond%%|*}}/" example/docs.authz > "$T/bad_cond.authz"
  run apply "$T/bad_cond.authz"
  case "$out" in "policy line 63: the condition {confidential or "*"} doesn't run: ${cond#*|} [AZ613]"*)
    ok "a condition that doesn't run names its line: {${cond%%|*}}";; *) bad "bad condition {${cond%%|*}}" "$out";; esac
done
# Postgres points at the condition's first letter (this. is r. there), and the statement holds another condition:
# the one pointed at (tried alone on its table, it would fail another way: column files.nme)
sed "s/not {confidential}/not {confidential} and {this.nme}/" example/docs.authz > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 63: the condition {this.nme} doesn't run: column r.nme does not exist [AZ613]"*)
  ok "... also where the error points at its first letter, beside another condition";; *) bad "a condition pointed at from its start" "$out";; esac
# a condition with authz.uid() is written another way in the compiled SQL: it is still the one named, not another one
sed "s/: folder.edit and owner$/: folder.edit and {ownr_id = authz.uid()}/" example/docs.authz > "$T/bad_cond.authz"
grep -q "ownr_id" "$T/bad_cond.authz" || bad "the example has no files insert rule (folder.edit and owner) to break"
run apply "$T/bad_cond.authz"
case "$out" in "policy line "*": the condition {ownr_id = authz.uid()} doesn't run: column \"ownr_id\" does not exist [AZ613]"*)
  ok "... also one that asks who is signed in";; *) bad "bad condition with authz.uid()" "$out";; esac
# in a select rule the error comes from row-level security's own expression, where Postgres says no position
sed "79s/: view$/: view and {nme = 'x'}/" example/docs.authz > "$T/bad_cond.authz"
grep -q "nme = 'x'" "$T/bad_cond.authz" || bad "the example's files select rule moved: line 79 is no longer it"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 79: the condition {nme = 'x'} doesn't run: column \"nme\" does not exist [AZ613]"*)
  ok "... also one in a select rule, where Postgres says no position";; *) bad "bad condition in a select rule" "$out";; esac
# Postgres points into a condition whose text holds another's: the one that fails is named, not the other ({inherit},
# lines 48 and 49, begins {inherit =}; and files have no column inherit)
sed 's/(parent.view and {inherit})/(parent.view and {inherit =})/' example/docs.authz > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 50: the condition {inherit =} doesn't run: syntax error at or near \")\" [AZ613]"*)
  ok "a condition another one's text begins: the one that fails is named, not the other";; *) bad "a condition another begins" "$out";; esac
sed 's/not {confidential}/not {confidential or inherit}/' example/docs.authz > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 63: the condition {confidential or inherit} doesn't run: column \"inherit\" does not exist [AZ613]"*)
  ok "... nor one whose text it holds";; *) bad "a condition that holds another" "$out";; esac
# a condition that isn't true or false: Postgres points before it, at what holds it, and it is the only one there (a
# test whose name has {} in it holds no condition)
{ sed 's/not {confidential}/not {name}/' example/docs.authz; printf '%s\n' 'test "a {} in its name"' '  user 1 can edit file 11'; } > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 63: the condition {name} doesn't run: COALESCE types text and boolean cannot be matched [AZ613]"*)
  ok "a condition that isn't true or false is named, where Postgres points before it";; *) bad "a condition that isn't true or false" "$out";; esac
# a parenthesis left open reads on into the SQL around the condition, where Postgres finds the syntax error
sed 's/({parent_id is null} and share)/({parent_id is null or (true} and share)/' example/docs.authz > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 74: the condition {parent_id is null or (true} doesn't run: syntax error at or near "*"[AZ613]"*)
  ok "... and one with a parenthesis left open, the error found after it";; *) bad "a parenthesis left open" "$out";; esac
[ "$(PSQL -c "SELECT to_regnamespace('authz_int') IS NULL")" = t ] && ok "... and nothing of it stays" || bad "a failed apply left something"
dropdb "$DB"

echo "-- conditions only a function reads"
# Postgres reads a PL/pgSQL function's queries when they first run: the where of a type that signs in (authz.uid(),
# authz_int."<type>__me"()) and a `shared ... if` (authz.share) are read when applying all the same, and one that
# doesn't run is refused with its line, not left to fail the app's every query, or every share
fresh "$DB"
quiet -d "$DB" -f tests/multi_schema.sql >/dev/null || exit 1
sed 's/^type user = mt.users (id uuid) where {this.active}/type user = mt.users (id uuid) where {this.activ}/' tests/multi.authz > "$T/bad_cond.authz"
grep -q '{this.activ}' "$T/bad_cond.authz" || bad "multi.authz's user type has no where {this.active} to break"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 5: the condition {this.activ} doesn't run: column u.activ does not exist [AZ613]"*'Perhaps you meant to reference the column "u.active"'*)
  [ $rc -eq 1 ] && [ "$(PSQL -c "SELECT to_regnamespace('authz_int') IS NULL")" = t ] &&
  ok "the user type's where that doesn't run (authz.uid() alone reads it): refused with its line, nothing applied" ||
  bad "a user type's where that doesn't run: exit or state" "$rc";;
  *) bad "a user type's where that doesn't run" "$out";; esac
sed "s/or subject_id = '\*'/or subject_idd = '*'/" tests/multi.authz > "$T/bad_cond.authz"
grep -q "subject_idd = '\*'" "$T/bad_cond.authz" || bad "multi.authz has no shared if with subject_id = '*' to break"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 33: the condition {subject_type <> 'user' or subject_idd = '*' or exists "*"} doesn't run: column \"subject_idd\" does not exist [AZ613]"*)
  ok "... a shared if that doesn't run (authz.share alone reads it), named by its relation's line";;
  *) bad "a shared if that doesn't run" "$out";; esac
# a caveat that reads what its share was made with (arg('ip'), which the compiled SQL writes another way): the
# caveat's own line, not the other caveat's, the one whose text the failing statement shows as written
sed "s/= arg('ip')}/= arg('ip') and ip_ok}/" tests/multi.authz > "$T/bad_cond.authz"
grep -q "arg('ip') and ip_ok" "$T/bad_cond.authz" || bad "multi.authz has no caveat = arg('ip') to break"
run apply "$T/bad_cond.authz"
case "$out" in "policy line 54: the condition {authz.ctx('ip') = arg('ip') and ip_ok} doesn't run: column \"ip_ok\" does not exist [AZ613]"*)
  ok "a caveat that doesn't run, reading arg(): named by its own line";; *) bad "a caveat that doesn't run" "$out";; esac
fresh "$DB"
quiet -d "$DB" -f example/app_schema.sql -c "CREATE TABLE app.bots (id bigint PRIMARY KEY, active boolean)" >/dev/null || exit 1
{ cat example/docs.authz; printf '\ntype bot = app.bots principal where {activ}\n'; } > "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
case "$out" in "policy line $(grep -c '' "$T/bad_cond.authz"): the condition {activ} doesn't run: column \"activ\" does not exist [AZ613]"*)
  ok "... and the where of another type that signs in";; *) bad "a bot type's where that doesn't run" "$out";; esac
sed -i 's/{activ}/{active}/' "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
[ $rc -eq 0 ] && ok "... which once right applies" || bad "a bot type's where" "$out"
# nothing depends on what such a condition reads, so the app may drop a column only it reads: apply reads them again
# and refuses it with its line, where it would say unchanged (and the app's every query, or share, fails)
PSQL -c "ALTER TABLE app.bots DROP COLUMN active" >/dev/null
run apply "$T/bad_cond.authz"
case "$out" in "policy line $(grep -c '' "$T/bad_cond.authz"): the condition {active} doesn't run: column \"active\" does not exist [AZ613]"*)
  [ $rc -eq 1 ] && ok "... a column it reads that the app dropped since: apply refuses it with its line, not unchanged" ||
  bad "apply after the app dropped a column a bot's where reads: exit" "$rc";;
  *) bad "apply after the app dropped a column a bot's where reads" "$out";; esac
PSQL -c "ALTER TABLE app.bots ADD COLUMN active boolean, ADD COLUMN note text" >/dev/null
printf '  helper : user shared if {exists (select 1 from app.bots b where b.id::text = subject_id and b.note is null)}\n  can use = helper\n  can share = use\n' >> "$T/bad_cond.authz"
run apply "$T/bad_cond.authz"
[ $rc -eq 0 ] || bad "a bot type's shared if" "$out"
PSQL -c "ALTER TABLE app.bots DROP COLUMN note" >/dev/null
run apply "$T/bad_cond.authz"
case "$out" in "policy line $(grep -n '^  helper : ' "$T/bad_cond.authz" | cut -d: -f1): the condition {exists (select 1 from app.bots b where b.id::text = subject_id and b.note is null)} doesn't run: column b.note does not exist [AZ613]"*)
  [ $rc -eq 1 ] && ok "... and a shared if's, the same" || bad "apply after the app dropped a column a shared if reads: exit" "$rc";;
  *) bad "apply after the app dropped a column a shared if reads" "$out";; esac
# a signing-in type's where whose subquery calls its table w, as the type's row is called where it is read: this.
# is still the row (app.users has no owner_id)
PSQL -c "CREATE TABLE app.agents (id bigint PRIMARY KEY, owner_id bigint)" >/dev/null
{ cat example/docs.authz; printf '\ntype agent = app.agents principal where {exists (select 1 from app.users w where w.id = this.owner_id)}\n'; } > "$T/agent.authz"
run apply "$T/agent.authz"; first=$out
run apply "$T/agent.authz"
case "$first|$out" in *"agent.authz: applied|"*"agent.authz: unchanged") ok "a signing-in type's where whose subquery calls its table w: applies, then is unchanged";;
  *) bad "a where whose subquery calls its table w" "$first | $out";; esac
dropdb "$DB"

echo "-- conditions naming a function without its schema"
# resolved on the search path in effect when applying, by the rules and by authz.can, list, perms, who, explain
fresh "$DB"
quiet -d "$DB" -f example/app_schema.sql >/dev/null || exit 1
PSQL -c "CREATE SCHEMA helpers" -c "GRANT USAGE ON SCHEMA helpers TO app_user" \
     -c "CREATE FUNCTION helpers.is_secret(boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT \$1'" \
     -c "CREATE FUNCTION helpers.inherits(boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT \$1'" \
     -c "ALTER DATABASE $DB SET search_path = public, helpers"
sed -e 's/not {confidential}/not {is_secret(confidential)}/' -e 's/(parent.view and {inherit})/(parent.view and {inherits(inherit)})/' \
    example/docs.authz > "$T/helpers.authz"
run apply "$T/helpers.authz"
[ "$out" = "$T/helpers.authz: applied" ] && ok "a policy whose conditions call helpers.is_secret(...) as is_secret(...) applies" || bad "apply with helpers" "$out"
got=$(psql -X -At -d "$DB" -c "SET authz.user_id = 1" \
  -c "SELECT authz.can('file', 11, 'view'), (SELECT count(*) FROM authz.list('file', 'view')), authz.perms('file', 11),
             (SELECT count(*) FROM authz.who('folder', 3, 'view')) > 0, (SELECT count(*) FROM authz.explain('file', 11, 'view')) > 0" \
  -c "SET ROLE app_user" -c "SELECT count(*) FROM app.files" 2>&1 | grep -v "^SET$" | tr '\n' ' ')
[ "$got" = "t|1|{share,edit,view}|t|t 1 " ] && ok "... and authz.can, list, perms, who and explain run them, agreeing with the rules" || bad "helpers at run time" "$got"
dropdb "$DB"

echo "-- applying as the tables' owner, not a superuser (as on managed Postgres)"
psql -X -q -d postgres -c "DROP ROLE IF EXISTS authz_apply_owner" -c "CREATE ROLE authz_apply_owner LOGIN NOSUPERUSER NOBYPASSRLS" >/dev/null
# a database with the example's tables, owned by authz_apply_owner
owned() {
  fresh "$1"
  quiet -d "$1" -f example/app_schema.sql >/dev/null || exit 1
  psql -X -q -d "$1" -c "GRANT CREATE ON DATABASE $1 TO authz_apply_owner" -c "ALTER SCHEMA app OWNER TO authz_apply_owner" \
       -c "DO \$o\$ DECLARE r record; BEGIN
             FOR r IN SELECT c.oid::regclass AS t FROM pg_class c WHERE c.relnamespace = 'app'::regnamespace AND c.relkind IN ('r', 'v', 'p') LOOP
               EXECUTE format('ALTER TABLE %s OWNER TO authz_apply_owner', r.t);
             END LOOP; END \$o\$" >/dev/null
}
OWNER() { db=$1; shift; python3 cli/rowstile_cli.py --db "dbname=$db user=authz_apply_owner" "$@"; }
owned "$DB"
out=$(OWNER "$DB" apply example/docs.authz 2>&1); rc=$?
case "$out" in *"example/docs.authz: applied"*) [ $rc -eq 0 ] && ok "the owner applies the policy, with no superuser" || bad "owner apply exit" "$rc";; *) bad "owner apply" "$out";; esac
[ "$(PSQL -c "SELECT authz.verify()")" = t ] && [ "$(PSQL -c "SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'authz_int'")" = authz_apply_owner ] &&
  ok "... and owns what it made" || bad "owner's objects"
scenario > $T/owner.log 2>&1
rc=$?; n=$(grep -c 'ok  ' $T/owner.log)
[ $rc -eq 0 ] && ok "the end-to-end scenario passes on it ($n checks)" || bad "owner scenario" "$(grep 'FAIL\|ERROR' $T/owner.log | head -3)"
dropdb "$DB"
owned "$TDB"
OWNER "$TDB" apply example/docs.authz >/dev/null 2>&1
out=$(OWNER "$TDB" test 2>&1); rc=$?
[ $rc -eq 0 ] && ok "the owner runs the policy's tests" || bad "owner test" "$(echo "$out" | grep -A 3 FAIL | head -12)"
out=$(OWNER "$TDB" remove --yes 2>&1); rc=$?
[ $rc -eq 0 ] && ok "... and removes it" || bad "owner remove" "$out"
dropdb "$TDB"
psql -X -q -d postgres -c "DROP ROLE authz_apply_owner" >/dev/null

echo "-- a condition names its row: this.column"
# memberships have an id of their own, as most tables do: a bare `id` in the subquery is the membership's
CDB=authz_apply_this
fresh "$CDB"
quiet -d "$CDB" -c "CREATE SCHEMA app" -c "CREATE TABLE app.users (id bigint PRIMARY KEY)" \
  -c "CREATE TABLE app.projects (id bigint PRIMARY KEY, owner_id bigint)" \
  -c "CREATE TABLE app.memberships (id bigint PRIMARY KEY, project_id bigint, user_id bigint)" \
  -c "GRANT USAGE ON SCHEMA app TO app_user" -c "GRANT SELECT ON ALL TABLES IN SCHEMA app TO app_user" \
  -c "INSERT INTO app.users VALUES (1), (2)" -c "INSERT INTO app.projects VALUES (10, 1), (11, 1)" \
  -c "INSERT INTO app.memberships VALUES (1, 10, 2), (7, 7, 2)" >/dev/null || exit 1
members() {  # the policy, its condition naming the project's id as $1
  printf '%s\n' "app role app_user" "type user = app.users" "type project = app.projects" "  owner : user = owner_id" \
    "  can view = owner or {exists (select 1 from app.memberships m where m.project_id = $1 and m.user_id = authz.uid())}" \
    "rules app.projects" "  select : view" > "$T/members.authz"
}
seen() { psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
           -c "SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM app.projects" | tail -n 1; }
members id
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/members.authz" 2>&1)
case "$out" in *"names id, a column of app.projects's rows, but reads it from another table"*"this.id"*)
  ok "a bare column a subquery's table takes is warned about when applying, with this.id to write" ;;
  *) bad "the capture warning" "$out";; esac
members this.id
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/members.authz" 2>&1)
case "$out" in *"names id"*) bad "this.id is warned about" "$out";;
  *) [ "$(seen)" = 10 ] && ok "this.id is the row's: user 2 sees the project they are a member of, and only that" ||
       bad "this.id" "user 2 sees $(seen)";; esac
members projects.id
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/members.authz" 2>&1); rc=$?
case "$out" in *"[AZ613]"*"for the row the condition is about, write this.id"*) [ $rc -ne 0 ] &&
  ok "the table's name for the row is refused, saying to write this.id" || bad "projects.id exit" "$rc";;
  *) bad "projects.id" "$out";; esac

echo "-- a condition reads with the policy's rights, wherever it is checked"
# the memberships have rules: the app role sees only its own, the policy sees them all
printf '%s\n' "app role app_user" "type user = app.users" "type project = app.projects" "  owner : user = owner_id" \
  "  can view = owner or {exists (select 1 from app.memberships m where m.project_id = this.id)}" \
  "type membership = app.memberships" "rules app.projects" "  select : view" \
  "rules app.memberships" "  select : {user_id = authz.uid()}" > "$T/members.authz"
quiet -d "$CDB" -c "INSERT INTO app.projects VALUES (12, 1)" -c "INSERT INTO app.memberships VALUES (12, 12, 1)" >/dev/null
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/members.authz" 2>&1)
listed=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
  -c "SELECT coalesce(string_agg(x, ',' ORDER BY x), '') FROM authz.list('project', 'view') x" | tail -n 1)
[ "$(seen)" = "10,12" ] && [ "$listed" = "10,12" ] &&
  ok "a condition in a permission sees every membership in its table's rules too: SELECT says what authz.list says" ||
  bad "the condition's rights" "select $(seen), list $listed: $out"
# ... and so does a function the condition calls, however its name is written
quiet -d "$CDB" -c "CREATE FUNCTION app.\"Member\"(p bigint) RETURNS boolean LANGUAGE sql STABLE
  AS 'SELECT exists (SELECT 1 FROM app.memberships m WHERE m.project_id = p)'" \
  -c "GRANT EXECUTE ON FUNCTION app.\"Member\"(bigint) TO app_user" \
  -c "CREATE OPERATOR public.=!= (FUNCTION = app.\"Member\", RIGHTARG = bigint)" \
  -c "CREATE FUNCTION public.filter(p bigint) RETURNS boolean LANGUAGE sql STABLE AS 'SELECT app.\"Member\"(p)'" \
  -c "CREATE FUNCTION public.within(p bigint) RETURNS boolean LANGUAGE sql STABLE AS 'SELECT app.\"Member\"(p)'" \
  -c "GRANT EXECUTE ON FUNCTION public.filter(bigint), public.within(bigint) TO app_user" >/dev/null || exit 1
for call in 'app."Member"(this.id)' '"app"."Member"(this.id)' 'app . "Member" /* c */ (this.id)' '=!= this.id' \
    "$CDB.app.\"Member\"(this.id)" 'filter(this.id)' 'within(this.id)'; do
  sed "s|{exists .*}|{$call}|" "$T/members.authz" > "$T/members_fn.authz"
  out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/members_fn.authz" 2>&1)
  [ "$out" = "$T/members_fn.authz: applied" ] && [ "$(seen)" = "10,12" ] && ok "... and a function it calls however its name is written (quoted, after its database's, like SQL's words) or as an operator: {$call}" ||
    bad "a quoted function's rights" "{$call}: select $(seen): $out"
done
# ... and where a view reads the permission: another type's rule through an arrow, a masked view. A view reads its
# tables as its owner but runs what it calls as its reader: under a not, a call with the app role's rights would
# let user 2 through where the membership they can't see blocks it (project 12)
quiet -d "$CDB" -c "CREATE TABLE app.tasks (id bigint PRIMARY KEY, project_id bigint, note text)" \
  -c "INSERT INTO app.tasks VALUES (100, 10, 'a'), (110, 11, 'b'), (120, 12, 'c')" \
  -c "GRANT SELECT ON app.tasks TO app_user" >/dev/null || exit 1
for call in 'app."Member"(this.id)' '=!= this.id' "$CDB.app.\"Member\"(this.id)" 'filter(this.id)'; do
  printf '%s\n' "app role app_user" "type user = app.users" "type project = app.projects" \
    "  can open = signed_in and not {$call}" "type task = app.tasks" "  project : project = project_id" \
    "  can open = project.open" "type membership = app.memberships" "rules app.tasks view app.tasks_seen" \
    "  mask note : open" "  select : open" "rules app.memberships" "  select : {user_id = authz.uid()}" > "$T/tasks.authz"
  out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/tasks.authz" 2>&1)
  got=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
    -c "SELECT (SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM app.tasks) || ' ' ||
               (SELECT coalesce(string_agg(id || ':' || coalesce(note, '-'), ',' ORDER BY id), '') FROM app.tasks_seen) || ' ' ||
               (SELECT string_agg(authz.can('task', x::text, 'open')::text, ',' ORDER BY x) FROM unnest('{100,110,120}'::int[]) x)" | tail -n 1)
  [ "$got" = "110 110:b false,true,false" ] &&
    ok "a function a condition calls runs with the policy's rights where a view reads it too (an arrow, a masked view): {$call}" ||
    bad "a called function's rights in the views" "{$call}: $got: $out"
done
# one such condition, the same words, on two link tables of a type: each table's rows are read by a function of its own
quiet -d "$CDB" -c "CREATE TABLE app.leads (project_id bigint, user_id bigint)" -c "INSERT INTO app.leads VALUES (11, 2), (12, 2)" \
  -c "GRANT SELECT ON app.leads TO app_user" >/dev/null || exit 1
printf '%s\n' "app role app_user" "type user = app.users" "type project = app.projects" \
  '  member : user = app.memberships(project_id -> user_id) where {app."Member"(project_id)}' \
  '  lead   : user = app.leads(project_id -> user_id) where {app."Member"(project_id)}' \
  "  can view = member or lead" "rules app.projects" "  select : view" > "$T/two_links.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/two_links.authz" 2>&1)
case "$out" in *"$T/two_links.authz: applied") true;; *) false;; esac && [ "$(seen)" = "10,12" ] &&
  ok "one condition that calls a function, on two link tables: applied, and each table's rows read as they are" ||
  bad "one condition on two link tables" "select $(seen): $out"
# ... and a caveat that calls one, by name or as an operator: a view reads the shares, and their caveats with
# them. User 2's share of project 10 counts while project 12 has members, their share of 11 while it has none:
# the app role sees none of 12's, the policy sees one
printf '%s\n' "app role app_user" "caveat has = {app.\"Member\"((arg('p'))::bigint)}" \
  "caveat lacks = {not =!= (arg('p'))::bigint}" "type user = app.users" "type project = app.projects" \
  "  owner : user = owner_id" "  viewer : user shared" "  can share = owner" "  can view = owner or viewer" \
  "type membership = app.memberships" "rules app.projects" "  select : view" \
  "rules app.memberships" "  select : {user_id = authz.uid()}" > "$T/caveats.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/caveats.authz" 2>&1)
quiet -d "$CDB" -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id, caveat, caveat_args)
  VALUES ('project', '10', 'viewer', 'user', '2', 'has', '{\"p\": 12}'),
         ('project', '11', 'viewer', 'user', '2', 'lacks', '{\"p\": 12}')" >/dev/null || exit 1
listed=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
  -c "SELECT coalesce(string_agg(x, ',' ORDER BY x), '') || ' ' ||
             (SELECT string_agg(authz.can('project', y::text, 'view')::text, ',' ORDER BY y) FROM unnest('{10,11}'::int[]) y)
      FROM authz.list('project', 'view') x" | tail -n 1)
[ "$(seen)" = 10 ] && [ "$listed" = "10 true,false" ] &&
  ok "a function a caveat calls runs with the policy's rights where a view reads the share: SELECT says what authz.list and authz.can say" ||
  bad "a caveat's call's rights" "select $(seen), list and can $listed: $out"
dropdb "$CDB"
# a write rule that follows a relation kept in shares or a link table: the app role may not read authz.shares
fresh "$CDB"
quiet -d "$CDB" -f tests/alt_schema.sql >/dev/null || exit 1
python3 cli/rowstile_cli.py --db "dbname=$CDB" apply tests/alt.authz >/dev/null 2>&1
quiet -d "$CDB" -c "INSERT INTO alt.users VALUES (1), (2)" -c "INSERT INTO alt.docs (doc_no, owner_id) VALUES (10, 1)" >/dev/null
out=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 1" \
        -c "UPDATE alt.docs SET locked = true WHERE doc_no = 10 RETURNING doc_no" 2>&1)
[ "$out" = 10 ] && ok "an update whose rule follows shares and link tables passes for the doc's owner" ||
  bad "an update through shares" "$out"
out=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
        -c "UPDATE alt.docs SET locked = false WHERE doc_no = 10 RETURNING doc_no" 2>&1)
[ -z "$out" ] && ok "... and changes nothing for someone else" || bad "an update by someone else" "$out"
dropdb "$CDB"

echo "-- a write rule sees the table as the statement found it"
# a room holds two seats, by a condition that counts them: Postgres checks each row before the statement's
# other rows are there, so the count misses them (docs/reference/limits.md says so, and what to do instead)
fresh "$CDB"
quiet -d "$CDB" -c "CREATE SCHEMA app" -c "CREATE TABLE app.users (id bigint PRIMARY KEY)" \
  -c "CREATE TABLE app.seats (room_id bigint, user_id bigint, PRIMARY KEY (room_id, user_id))" \
  -c "GRANT USAGE ON SCHEMA app TO app_user" -c "GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA app TO app_user" \
  -c "INSERT INTO app.users VALUES (1), (2), (3)" >/dev/null || exit 1
printf '%s\n' "app role app_user" "type user = app.users" "type seat = app.seats (room_id, user_id)" \
  "rules app.seats" "  select : anyone" \
  "  insert : {(select count(*) from app.seats s where s.room_id = this.room_id) < 2}" > "$T/seats.authz"
python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/seats.authz" >/dev/null 2>&1
seat() { psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 1" -c "$1" 2>&1; }
seats() { psql -X -q -At -d "$CDB" -c "SELECT count(*) FROM app.seats WHERE room_id = $1"; }
seat "INSERT INTO app.seats VALUES (10, 1)" >/dev/null; seat "INSERT INTO app.seats VALUES (10, 2)" >/dev/null
out=$(seat "INSERT INTO app.seats VALUES (10, 3)")
case "$out" in *"permission denied: user 1 may not insert this row into app.seats"*)
  [ "$(seats 10)" = 2 ] && ok "a rule that counts the rows already there refuses the third seat added alone" ||
    bad "the third seat alone" "$(seats 10) seats";;
  *) bad "the third seat alone" "$out";; esac
out=$(seat "INSERT INTO app.seats VALUES (11, 1), (11, 2), (11, 3)")
[ -z "$out" ] && [ "$(seats 11)" = 3 ] &&
  ok "... but not three seats in one statement: each row's check sees none of the statement's other rows" ||
  bad "three seats in one statement" "$(seats 11) seats: $out"
out=$(seat "WITH a AS (INSERT INTO app.seats VALUES (12, 1), (12, 2)) INSERT INTO app.seats VALUES (12, 3)")
[ -z "$out" ] && [ "$(seats 12)" = 3 ] &&
  ok "... nor the rows a WITH query of the same statement writes" || bad "a WITH query's seats" "$(seats 12) seats: $out"
dropdb "$CDB"

echo "-- a group that fails its type's where passes nothing on, nor through the group it is in"
# team 911 is inside team 910, which may view folder 9100; user 902 is in team 911 only, user 901 in team 910. The walk
# through sub-teams is written two ways: through tables alone, and with shares among its sources
fresh "$CDB"
quiet -d "$CDB" -f example/app_schema.sql -c "INSERT INTO app.users VALUES (901, 'a'), (902, 'b')" \
  -c "INSERT INTO app.orgs VALUES (901, 'o')" -c "INSERT INTO app.teams VALUES (910, 901, NULL, 'top'), (911, 901, 910, 'sub')" \
  -c "INSERT INTO app.team_members VALUES (910, 901), (911, 902)" -c "INSERT INTO app.folders (id, org_id, name) VALUES (9100, 901, 'f')" \
  -c "INSERT INTO app.folder_team_access VALUES (9100, 910, 'view')" >/dev/null || exit 1
printf '%s\n' "app role app_user" "type user = app.users" "type team = app.teams where {name <> 'disbanded'}" \
  "  member : user        = app.team_members(team_id -> user_id)" "  member : team#member = app.teams(parent_id -> id)" \
  "type folder = app.folders" "  viewer : team#member = app.folder_team_access(folder_id -> team_id)" \
  "  can view = viewer" "rules app.folders" "  select : view" > "$T/teams.authz"
sed 's|^type folder|  member : team#member  shared\n  can share = member\ntype folder|' "$T/teams.authz" > "$T/teams_shared.authz"
sees() { psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = $1" \
           -c "SELECT coalesce(string_agg(id::text, ','), '') FROM app.folders" | tail -n 1; }
for policy in teams teams_shared; do
  quiet -d "$CDB" -c "UPDATE app.teams SET name = 'sub' WHERE id = 911" >/dev/null
  out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/$policy.authz" 2>&1)
  before="$(sees 902)"
  quiet -d "$CDB" -c "UPDATE app.teams SET name = 'disbanded' WHERE id = 911" >/dev/null
  [ "$out" = "$T/$policy.authz: applied" ] && [ "$before" = 9100 ] && [ "$(sees 902)" = "" ] && [ "$(sees 901)" = 9100 ] &&
    ok "$policy.authz: a member of a disbanded sub-team no longer sees what the team above it may; its own members still do" ||
    bad "$policy.authz: a disbanded sub-team" "user 902 saw '$before', then '$(sees 902)'; user 901 '$(sees 901)': $out"
done
dropdb "$CDB"

echo "-- a policy whose user ids have another type than the one applied before (bigint, then uuid)"
UDB="${DB}_uid"
fresh "$UDB"
quiet -d "$UDB" -f example/app_schema.sql -f tests/multi_schema.sql >/dev/null &&
  python3 compile_policy.py example/docs.authz | quiet -d "$UDB" >/dev/null || bad "applying the docs policy"
out=$(python3 compile_policy.py tests/multi.authz | psql -X -q -v ON_ERROR_STOP=1 -d "$UDB" 2>&1)
case "$out" in *"authz.uid() returns another type than this policy's user ids (uuid); drop it first"*"[AZ606]"*)
  ok "applying is refused, and says what to drop first";; *) bad "user ids of another type" "$out";; esac
dropdb "$UDB"

echo "-- a type whose key changes type (text, then bigint)"
# a share's ids are stored as the canonical text of the type's key, which changes with the key's type: applying
# again makes the shares stored before canonical for the new one (two spellings of one share kept once, whether
# one of them is canonical or neither), so the sweep of shares on rows that are gone, which compares text, keeps
# them. (rowstile's triggers on the key stop its type from changing: the policy is removed first, and applied
# again after.)
KDB="${DB}_key"
fresh "$KDB"
quiet -d "$KDB" >/dev/null <<'SQL' || exit 1
CREATE SCHEMA app;
CREATE TABLE app.users (id bigint PRIMARY KEY);
CREATE TABLE app.tags (id text PRIMARY KEY);
INSERT INTO app.users VALUES (3), (4);
INSERT INTO app.tags VALUES ('012'), ('0013');
SQL
printf 'app role app_user\n\ntype user = app.users\n\ntype tag = app.tags\n  viewer : user shared\n  can share = viewer\n  can view = viewer\n' > "$T/tags.authz"
sed 's/^type tag = app.tags$/type tag = app.tags (id text)/' "$T/tags.authz" > "$T/tags_text.authz"
K() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$KDB" "$@"; }
tagged() { K -c "SELECT string_agg(object_id || '>' || subject_id, ' ' ORDER BY object_id, subject_id) FROM authz.shares WHERE object_type = 'tag'"; }
out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags_text.authz" 2>&1) &&
  K -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES
          ('tag', '012', 'viewer', 'user', '04'), ('tag', '0013', 'viewer', 'user', '3'), ('tag', '013', 'viewer', 'user', '03')" >/dev/null &&
  out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" remove --yes 2>&1) &&
  K -c "ALTER TABLE app.tags ALTER COLUMN id TYPE bigint USING id::bigint" \
    -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('tag', '12', 'viewer', 'user', '4'), ('tag', 'gone', 'viewer', 'user', '3')" >/dev/null ||
  bad "a policy over tags" "$out"
# a share on a row gone before, whose id no bigint reads ('gone'), stops the shares being indexed by the new key
out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags.authz" 2>&1)
case "$out" in *"line 5: 1 shares of tag name ids a bigint can't read (their rows are gone): delete them first, as rowstile help AZ627 says [AZ627]"*)
  ok "applying after a key's type changed is refused while shares name ids it can't read, and says where to read what to do";;
  *) bad "shares whose ids the new key can't read" "$out";; esac
# deleted as AZ627 says, while a transaction open since before still sees them: an index Postgres builds reads them
# too, so applying is refused again, and says to wait for it
RACE_DB=$KDB race
PGAPPNAME=key_snapshot K -c "BEGIN ISOLATION LEVEL REPEATABLE READ" -c "SELECT count(*) FROM authz.shares" -c "$HOLD" \
  -c "COMMIT" >/dev/null &
RACE_DB=$KDB held key_snapshot
K -c "DELETE FROM authz.shares WHERE object_type = 'tag' AND NOT pg_input_is_valid(object_id, 'bigint')" >/dev/null
out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags.authz" 2>&1)
RACE_DB=$KDB go
wait $!
case "$out" in *"line 5: shares of tag whose ids a bigint can't read were deleted, but a transaction open since before still sees them, and so does the index applying makes of their ids: apply again once it ends, as rowstile help AZ627 says [AZ627]"*)
  ok "... and while a transaction open since before they were deleted still sees them, it says to apply once that ends";;
  *) bad "shares deleted while a transaction still sees them" "$out";; esac
# (the server's other sessions, the suites beside this one, can see them as long: the table is written again,
# without them)
K -c "CREATE TEMP TABLE kept AS SELECT * FROM authz.shares" -c "TRUNCATE authz.shares" \
  -c "INSERT INTO authz.shares SELECT * FROM kept" >/dev/null
before=$(tagged)
out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags.authz" 2>&1)
[ "$before" = "0013>3 012>4 013>3 12>4" ] && [ "$out" = "$T/tags.authz: applied" ] && [ "$(tagged)" = "12>4 13>3" ] &&
  [ "$(K -c "SET authz.user_id = 3" -c "SELECT authz.can('tag', 13, 'view')")" = t ] &&
  ok "applying after a key's type changed makes the shares' ids canonical for it, keeping one of two spellings, or of two not canonical" ||
  bad "a key whose type changed" "$out: $before, then $(tagged)"
# the warning of a table left with no rules, when its rule was the only one: no other policy of rowstile's is there
printf '\nrules app.tags\n  select : view\n' | cat "$T/tags.authz" - > "$T/tags_rules.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags_rules.authz" 2>&1 &&
      python3 cli/rowstile_cli.py --db "dbname=$KDB" apply "$T/tags.authz" 2>&1)
case "$out" in *"tags_rules.authz: applied"*"app.tags has no rules any more, and row-level security is still on"*"$T/tags.authz: applied")
  ok "re-applying warns of a table that lost the only rule there was";; *) bad "a table that lost the only rule" "$out";; esac
dropdb "$KDB"

echo "-- shares for subjects a policy no longer shares with"
# a share's subject is the policy's word for it (user, team#member, user:*, anyone): authz.share asks for it, and
# applying counts the shares no shared relation takes any more
SDB="${DB}_shared"
fresh "$SDB"
quiet -d "$SDB" -f example/app_schema.sql >/dev/null || exit 1
sed 's/^\(  viewer      : user, team#member, org#member\) shared/\1, user:*, anyone shared/' example/docs.authz > "$T/wide.authz"
SQ() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$SDB" -c "SET authz.user_id = '5'" "$@"; }
out=$(python3 cli/rowstile_cli.py --db "dbname=$SDB" apply "$T/wide.authz" 2>&1) &&
  SQ -c "SELECT authz.share('folder', '1', 'viewer', 'user', '2')" -c "SELECT authz.share('folder', '1', 'viewer', 'team', '10', 'member')" \
     -c "SELECT authz.share('folder', '1', 'viewer', 'user', '*')" -c "SELECT authz.share('folder', '1', 'viewer', 'anyone', '')" >/dev/null ||
  bad "sharing with user:* and anyone" "$out"
# anyone is one subject, whatever id a share names it with: stored as '*', and unshared with any id
anyone_ids() { psql -X -q -At -d "$SDB" -c "SELECT string_agg(quote_literal(subject_id), ' ' ORDER BY object_id, subject_id COLLATE \"C\") FROM authz.shares WHERE subject_type = 'anyone'"; }
public() { psql -X -q -At -d "$SDB" -c "SELECT authz.can('folder', '1', 'view')"; }
everyone() { SQ -c "SELECT (SELECT count(*) FROM authz.who('folder', '1', 'view')) = (SELECT count(*) FROM app.users)"; }
got="$(anyone_ids) $(everyone)"
got="$got / $(SQ -c "SELECT authz.share('folder', '1', 'viewer', 'anyone', '*')" >/dev/null && echo "$(anyone_ids) $(public)")"
got="$got / $(SQ -c "SELECT authz.unshare('folder', '1', 'viewer', 'anyone', 'x')" >/dev/null && echo "$(anyone_ids) $(public)")"
[ "$got" = "'*' t / '*' t /  f" ] &&
  ok "a share with anyone is one share, whatever id it is made with: authz.who counts it, and it is unshared with any id" ||
  bad "anyone's ids" "$got"
# ... nor by the relation it names after the id (the policy writes no anyone#...): stored as ''
got=$(SQ -c "SELECT authz.share('folder', '1', 'viewer', 'anyone', '*', 'member')" >/dev/null && echo "$(anyone_ids) $(public)")
got="$got / $(SQ -c "SELECT authz.unshare('folder', '1', 'viewer', 'anyone', '')" >/dev/null && echo "$(anyone_ids) $(public)")"
[ "$got" = "'*' t /  f" ] && ok "a share with anyone names no relation of anyone: one made with one is unshared without it" ||
  bad "anyone's relation" "$got"
# ... and shares stored with another id before take '*' when applying, the one with '*' staying
SQ -c "SELECT authz.share('folder', '1', 'viewer', 'anyone', '')" -c "ALTER TABLE authz.shares DISABLE TRIGGER authz_shares_canon" \
   -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id, subject_relation, created_by) VALUES
         ('folder', '1', 'viewer', 'anyone', '', '', 'the later one'), ('folder', '2', 'viewer', 'anyone', '', '', NULL),
         ('folder', '2', 'viewer', 'anyone', 'x', '', NULL), ('folder', '2', 'viewer', 'anyone', '', 'member', NULL)" >/dev/null
before=$(anyone_ids)
out=$(python3 cli/rowstile_cli.py --db "dbname=$SDB" apply "$T/wide.authz" --force 2>&1)
got=$(psql -X -q -At -d "$SDB" -c "SELECT string_agg(object_id || ':' || subject_id || ':' || subject_relation, ' ' ORDER BY object_id) FROM authz.shares WHERE subject_type = 'anyone'")
got="$got $(psql -X -q -At -d "$SDB" -c "SELECT count(*) FROM authz.shares WHERE subject_type = 'anyone' AND created_by = 'the later one'")"
[ "$before" = "'' '*' '' '' 'x'" ] && [ "$out" = "$T/wide.authz: applied" ] && [ "$got" = "1:*: 2:*: 0" ] &&
  ok "applying gives shares with anyone stored with another id the id '*' and no relation, two of one share kept once (the one with '*')" ||
  bad "anyone's ids stored before" "$before, then $got: $out"
SQ -c "DELETE FROM authz.shares WHERE object_id = '2' AND subject_type = 'anyone'" >/dev/null
out=$(python3 cli/rowstile_cli.py --db "dbname=$SDB" apply example/docs.authz 2>&1)
[ "$out" = "WARNING: 2 shares are for relations this policy does not declare as shared; they are kept, but grant nothing
example/docs.authz: applied" ] && ok "applying warns of the shares with user:* and anyone a policy no longer takes, not of a user's or a team's" ||
  bad "shares no relation takes" "$out"
# a share with anyone is unshared with any id after the policy stopped naming anyone too
SQ -c "SELECT authz.unshare('folder', '1', 'viewer', 'anyone', '')" >/dev/null
[ "$(anyone_ids)" = "" ] && ok "a share with anyone is unshared with any id after the policy stopped sharing with anyone" ||
  bad "unsharing anyone under a policy that doesn't name it" "$(anyone_ids)"
refused() { SQ -c "SELECT authz.share('folder', '1', 'viewer', $1)" 2>&1 | head -1; }
got="$(refused "'user', '*'") / $(refused "'anyone', ''") / $(refused "'team', '10', 'admin'")"
[ "$got" = "ERROR:  the policy does not allow sharing folder.viewer with user:* / ERROR:  the policy does not allow sharing folder.viewer with anyone / ERROR:  the policy does not allow sharing folder.viewer with team#admin" ] &&
  ok "authz.share names the subject it refuses as the policy would: user:*, anyone, team#admin" || bad "a refused subject's name" "$got"
dropdb "$SDB"

echo "-- a permission named like what a view's name says of it"
# the view of r's sources other than columns, and the arrow r.ext to a permission named ext: two views, two names.
# User 2 owns doc 10 and has user 1 as their vip; user 1 reads doc 11 only (the permissions themselves, asked as the
# owner: authz.can answers user 1 only for doc 11, which they may select)
fresh "$CDB"
quiet -d "$CDB" -c "CREATE SCHEMA app" -c "CREATE TABLE app.users (id bigint PRIMARY KEY, vip_id bigint)" \
  -c "CREATE TABLE app.docs (id bigint PRIMARY KEY, owner_id bigint)" \
  -c "CREATE TABLE app.doc_readers (doc_id bigint, user_id bigint, PRIMARY KEY (doc_id, user_id))" \
  -c "GRANT USAGE ON SCHEMA app TO app_user" -c "GRANT SELECT ON ALL TABLES IN SCHEMA app TO app_user" \
  -c "INSERT INTO app.users VALUES (1, NULL), (2, 1), (3, NULL)" -c "INSERT INTO app.docs VALUES (10, 2), (11, 3)" \
  -c "INSERT INTO app.doc_readers VALUES (11, 1)" >/dev/null || exit 1
printf '%s\n' "app role app_user" "type user = app.users" "  vip : user = vip_id" "  can ext = vip" \
  "type doc = app.docs" "  r : user = owner_id" "  r : user = app.doc_readers(doc_id -> user_id)" \
  "  can view = r" "  can promo = r.ext" "rules app.docs" "  select : view" > "$T/ext.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/ext.authz" 2>&1)
got=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 1" \
  -c "SELECT string_agg(id::text, ',' ORDER BY id) FROM app.docs" \
  -c "SELECT authz.can('doc', '11', 'promo'), authz.can('user', '2', 'ext'), authz.can('user', '3', 'ext'), authz.can('user', 'x', 'ext')" \
  -c "SELECT (SELECT string_agg(x, ',' ORDER BY x) FROM authz.list('doc', 'promo') x), (SELECT string_agg(x, ',' ORDER BY x) FROM authz.list('user', 'ext') x)" \
  -c "SELECT array_to_string(authz.perms('doc', '11'), ','), array_to_string(authz.perms('user', '2'), ',')" \
  -c "RESET ROLE" -c "SELECT authz_int.can('doc', '10', 'view'), authz_int.can('doc', '10', 'promo'), authz_int.can('doc', '11', 'promo')" \
  2>&1 | tr '\n' ' ')
# and who and explain, as the tables' owner (who may ask of any object)
got="$got$(psql -X -q -At -d "$CDB" -c "SELECT (SELECT string_agg(x, ',') FROM authz.who('doc', '10', 'promo') x),
  (SELECT string_agg(x, ',') FROM authz.who('user', '2', 'ext') x), (SELECT count(*) FROM authz.explain('doc', '10', 'promo', '1')) > 0,
  (SELECT count(*) FROM authz.explain('user', '2', 'ext', '1')) > 0" 2>&1)"
# (user 1 lists no doc with promo: doc 10, where they hold it, is a row they may not select)
[ "$out" = "$T/ext.authz: applied" ] && [ "$got" = "11 f|t|f|f |2 view|ext f|t|f 1|1|t|t" ] &&
  ok "a permission named ext is its own view: a reader sees what they read, not what the arrow r.ext reaches" ||
  bad "a permission named ext" "$out: $got"
dropdb "$CDB"

# a closure table is named for its type and link, then tree, and an arrow to a permission named tree (or tree_links,
# a name the table's own views take) names a view the same: the table takes another. Folder 2 is in folder 1, which
# user 1 owns; folder 3 is user 2's alone
fresh "$CDB"
quiet -d "$CDB" -c "CREATE SCHEMA app" -c "CREATE TABLE app.users (id bigint PRIMARY KEY)" \
  -c "CREATE TABLE app.folders (id bigint PRIMARY KEY, parent_id bigint, owner_id bigint)" \
  -c "GRANT USAGE ON SCHEMA app TO app_user" -c "GRANT SELECT ON ALL TABLES IN SCHEMA app TO app_user" \
  -c "INSERT INTO app.users VALUES (1), (2)" -c "INSERT INTO app.folders VALUES (1, NULL, 1), (2, 1, NULL), (3, NULL, 2)" \
  >/dev/null || exit 1
printf '%s\n' "app role app_user" "type user = app.users" "type folder = app.folders" "  parent : folder = parent_id" \
  "  owner : user = owner_id" "  can view = owner or parent.view" "  can tree = owner" "  can tree_links = owner" \
  "  can see = parent.tree or parent.tree_links" "rules app.folders" "  select : view or see" > "$T/tree.authz"
out=$(python3 cli/rowstile_cli.py --db "dbname=$CDB" apply "$T/tree.authz" 2>&1)
got=$(psql -X -q -At -d "$CDB" -c "SET ROLE app_user" -c "SET authz.user_id = 1" \
  -c "SELECT string_agg(id::text, ',' ORDER BY id) FROM app.folders" \
  -c "SELECT authz.can('folder', '2', 'see'), authz.can('folder', '2', 'tree'), authz.can('folder', '1', 'tree_links'),
             authz.can('folder', '3', 'view')" 2>&1 | tr '\n' ' ')
[ "$out" = "$T/tree.authz: applied" ] && [ "$got" = "1,2 t|f|t|f " ] &&
  ok "a permission named tree is its own view, apart from the closure table: applied, and each reads what it says" ||
  bad "a permission named tree" "$out: $got"
dropdb "$CDB"

rm -rf "$T"
if [ $fails -eq 0 ]; then echo "apply: all passed"; else echo "apply: $fails failed"; exit 1; fi
