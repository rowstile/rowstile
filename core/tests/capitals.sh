#!/bin/bash
# capitals.sh: the command over tables named as Prisma names them (tests/prisma_schema.sql, tests/prisma.authz):
# capital letters in the tables' names and the columns', in public. Wherever a table is looked up by its name,
# the name has to be quoted, or Postgres reads "Folder" as folder and finds nothing. Last, names past ASCII that
# Postgres reads unquoted (archivé).
#   PGHOST=... PGUSER=authz_owner PGSUPERUSER=postgres tests/capitals.sh
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
DB=authz_capitals
DB2=authz_capitals_2
fails=0
PSQL() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB" "$@"; }
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1${2:+: $2}"; fails=$((fails + 1)); }
schema() { PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$1" -f tests/prisma_schema.sql >/dev/null; }
T=$(mktemp -d)
# whatever way the suite ends: its databases, the role it made, its files
cleanup() {
  if [ -z "${KEEP:-}" ]; then
    for d in "$DB" "$DB2" authz_capitals_link authz_capitals_approle authz_capitals_roles authz_capitals_accents authz_capitals_cross authz_capitals_sync authz_capitals_moved authz_capitals_trees authz_capitals_board; do
      dropdb --force --if-exists "$d" 2>/dev/null
    done
    psql -X -q -d postgres -c 'DROP ROLE IF EXISTS "AppUser"' >/dev/null 2>&1
    psql -X -q -d postgres -c 'DROP ROLE IF EXISTS authz_capitals_sync' >/dev/null 2>&1
  fi
  rm -rf "$T"
}
trap cleanup EXIT
# runs the command in the project; sets $out (stdout and stderr) and $rc
run() { out=$(cd "$T" && python3 "$ROOT/cli/rowstile_cli.py" "$@" 2>&1); rc=$?; }
as() { PSQL -c "SET authz.user_id = $1" -c "$2"; }
# whether the command's last line says this of the policy ("…policy.authz: unchanged")
is() { case "$out" in *"policy.authz: $1") return 0;; *) return 1;; esac; }

for d in "$DB" "$DB2"; do dropdb --if-exists "$d" 2>/dev/null; createdb "$d" || exit 1; schema "$d" || exit 1; done
mkdir -p "$T/db"
cp tests/prisma.authz "$T/db/policy.authz"
printf 'policy   = "db/policy.authz"\ndatabase = "dbname=%s"\n[migrations]\ntool = "sql"\ndir  = "db/migrations"\n' "$DB" > "$T/rowstile.toml"

echo "-- apply, and what it made is found again"
run apply; [ $rc -eq 0 ] && is applied && ok "apply" || bad "apply" "$out"
run apply; is unchanged && ok "... again: unchanged (its policies and triggers are found by their quoted names)" || bad "apply again" "$out"
run push --development; is unchanged && ok "push: unchanged too" || bad "push" "$out"
[ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "the inheritance tables are right" || bad "verify"
run test; case "$out" in *"policy tests passed (12 checks)") ok "the policy's tests pass, a named test that writes to the tables among them";; *) bad "test" "$out";; esac

sed 's/^type user = public.User (id int)$/type user = public.User/' tests/prisma.authz > "$T/nokey.authz"
run apply "$T/nokey.authz"
case "$out" in *"public.User.id is integer, not bigint: write its type after the key, (id integer) [AZ602]"*) ok "a key Prisma made an Int: applying says what to write after the key";; *) bad "AZ602" "$out";; esac
[ "$(PSQL -c "SELECT problem FROM authz.lint() WHERE object = 'public.\"TeamMember\"'")" = "app_user may read every row, and the policy reads it for team.member: who is linked to what is readable. Fine where that is no secret, otherwise give it a type and rules" ] &&
  ok "lint says of the link table that the app role reads it in full, and for which relation" || bad "lint, the link table" "$(PSQL -c "SELECT object, problem FROM authz.lint()")"

echo "-- lint and indexes"
[ "$(PSQL -c "SELECT count(*) FROM authz.lint() WHERE severity IN ('error', 'warning')")" = 0 ] && ok "lint: no error, no warning" || bad "lint" "$(PSQL -c "SELECT * FROM authz.lint()")"
[ "$(PSQL -c "SELECT string_agg(object, ' ' ORDER BY object) FROM authz.lint() WHERE problem LIKE '%may read every row%'")" = 'public."Team" public."TeamMember" public."User"' ] &&
  ok "lint names the tables read in full as Postgres writes them (the link table too), and not Prisma's own" || bad "lint, tables read in full" "$(PSQL -c "SELECT object, problem FROM authz.lint()")"
[ "$(PSQL -c "SELECT string_agg(object, ' ' ORDER BY object) FROM authz.lint() WHERE severity = 'info' AND problem LIKE 'the primary key of public.\"%\", which app_user may choose:%'")" = 'public."Folder_pkey" public."Note_pkey"' ] &&
  ok "lint finds the keys the app role may choose, on the tables with rules, found by their quoted names" ||
  bad "lint, the keys the app role may choose" "$(PSQL -c "SELECT object, problem FROM authz.lint() WHERE severity = 'info'")"
# a table beside the policy's that it doesn't name, and a view of Folder that runs with its owner's rights: lint finds
# both from the policy's tables, by their quoted names
PSQL -c 'CREATE TABLE "Lookup" (id int)' -c 'CREATE VIEW "FolderView" AS SELECT id FROM "Folder"' \
     -c 'GRANT SELECT ON "Lookup", "FolderView" TO app_user'
got=$(PSQL -c "SELECT string_agg(object || ' ' || severity, ', ' ORDER BY object) FROM authz.lint() WHERE object LIKE '%Lookup%' OR object LIKE '%FolderView%'")
[ "$got" = 'public."FolderView" error, public."Lookup" info' ] &&
  ok "lint: a table beside Folder that no rule names, and a view of Folder that skips its rules" || bad "lint, beside and views" "$got"
PSQL -c 'DROP VIEW "FolderView"'
# a view that reads no governed table, whose rule's oid a dependency of another catalog has as its objid, and one
# that is a rule's on an object of another catalog with Folder's oid: oids repeat across catalogs (after the counter
# wraps around), so lint goes by the catalogs too. Made by hand (a superuser may write pg_depend), as a server whose
# counter wrapped would have them
if [ -n "${PGSUPERUSER:-}" ]; then
  PSQL -c 'CREATE VIEW "LookupView" AS SELECT id FROM "Lookup"' -c 'GRANT SELECT ON "LookupView" TO app_user'
  RULE="(SELECT oid FROM pg_rewrite WHERE ev_class = 'public.\"LookupView\"'::regclass)"
  DEPS="SELECT count(*) FROM pg_depend WHERE refobjid = 'public.\"Folder\"'::regclass"
  deps=$(PSQL -c "$DEPS")
  psql -X -q -At -U "$PGSUPERUSER" -d "$DB" -v ON_ERROR_STOP=1 \
    -c "INSERT INTO pg_depend VALUES ('pg_constraint'::regclass, $RULE, 0, 'pg_class'::regclass, 'public.\"Folder\"'::regclass, 0, 'n')" \
    -c "INSERT INTO pg_depend VALUES ('pg_rewrite'::regclass, $RULE, 0, 'pg_proc'::regclass, 'public.\"Folder\"'::regclass, 0, 'n')"
  got=$(PSQL -c "SELECT count(*) FROM authz.lint() WHERE object LIKE '%LookupView%'")
  psql -X -q -At -U "$PGSUPERUSER" -d "$DB" -c "DELETE FROM pg_depend WHERE objid = $RULE AND refobjid = 'public.\"Folder\"'::regclass AND deptype = 'n'
    AND (classid, refclassid) IN (('pg_constraint'::regclass, 'pg_class'::regclass), ('pg_rewrite'::regclass, 'pg_proc'::regclass))"
  [ "$got" = 0 ] && ok "lint: an oid another catalog's dependency shares with a view's rule, or with Folder, names no view" ||
    bad "lint, oids of other catalogs" "$got"
  # (and the two rows made up for it are all the cleanup took: Folder's own, its foreign keys', stay)
  [ "$(PSQL -c "$DEPS")" = "$deps" ] && ok "... and the rows made up for it are gone, Folder's own left" ||
    bad "pg_depend after the made-up rows" "$deps before, $(PSQL -c "$DEPS") after"
  PSQL -c 'DROP VIEW "LookupView"'
else
  echo "skip  lint on oids another catalog shares: only a superuser may write pg_depend (PGSUPERUSER)"
fi
PSQL -c 'DROP TABLE "Lookup"'
# a policy on Folder that rowstile didn't make: lint finds it on the table by its quoted name
PSQL -c 'CREATE POLICY mine ON "Folder" FOR SELECT TO app_user USING (true)'
got=$(PSQL -c "SELECT severity || ' ' || object FROM authz.lint() WHERE problem LIKE 'the policy mine (select) on it is not rowstile''s:%'")
PSQL -c 'DROP POLICY mine ON "Folder"'
[ "$got" = 'error public."Folder"' ] && ok "lint: a policy on Folder that isn't rowstile's" || bad "lint, a policy on Folder not rowstile's" "$got"
# the app's own check of its connection finds the tables by their quoted names too
PSQL -c 'ALTER TABLE "Folder" DISABLE ROW LEVEL SECURITY'
got=$(PSQL -c "SET ROLE app_user" -c "SELECT problem FROM authz.connection_check() WHERE problem LIKE 'row-level security%'")
PSQL -c 'ALTER TABLE "Folder" ENABLE ROW LEVEL SECURITY'
[ "$got" = "row-level security is off on public.\"Folder\": the policy's rules don't apply to it" ] &&
  ok "connection_check: a table with rules and row-level security off, named as Postgres writes it" || bad "connection_check" "$got"
run indexes; [ "$out" = "every lookup the policy makes into the app's tables has an index" ] && ok "indexes: Prisma's indexes are found" || bad "indexes" "$out"
PSQL -c 'DROP INDEX "Note_folderId_idx"'
run indexes --check; case "$out" in *'public.Note'*'folderId'*) [ $rc -eq 1 ] && ok "... and one that is missing is named" || bad "indexes --check exit" "$rc";; *) bad "a missing index" "$out";; esac
[ "$(PSQL -c "SELECT count(*) FROM authz.lint() WHERE severity = 'performance' AND object = 'public.\"Note\".folderId'")" = 1 ] &&
  ok "... and lint names it too, its table found by its quoted name" || bad "lint, a missing index" "$(PSQL -c "SELECT object, problem FROM authz.lint() WHERE severity = 'performance'")"
PSQL -c 'CREATE INDEX "Note_folderId_idx" ON "Note" ("folderId")'

echo "-- conditions on a table named with a word SQL reserves (User)"
# a select rule's condition that doesn't run: Postgres gives no position there, so the condition is tried alone on
# its table, named as Postgres writes it ("public"."User" AS "User")
{ cat tests/prisma.authz; printf '\nrules public.User\n  select : {nme is not null}\n'; } > "$T/user_rule.authz"
run apply "$T/user_rule.authz"
case "$out" in "policy line $(grep -c '' "$T/user_rule.authz"): the condition {nme is not null} doesn't run: column \"nme\" does not exist [AZ613]"*)
  [ $rc -eq 1 ] && ok "a select rule's condition on User that doesn't run: refused with its line" || bad "a select rule on User: exit" "$rc";;
  *) bad "a select rule's condition on User that doesn't run" "$out";; esac
# a bare column name a subquery's table takes: Postgres is asked which columns the condition reads from User's rows
sed 's/^type user = public.User (id int)$/type user = public.User (id int)\n  can see = {exists (select 1 from public."Folder" f where f."ownerId" = id)}/' tests/prisma.authz > "$T/user_captured.authz"
run apply "$T/user_captured.authz"
case "$out" in *'the condition {exists (select 1 from public."Folder" f where f."ownerId" = id)} names id, a column of public.User'"'"'s rows, but reads it from another table the condition names'*"for the row's, write this.id"*)
  [ $rc -eq 0 ] && ok "... and one with a bare id that Folder takes: applied, with the warning" || bad "the captured id on User: exit" "$rc";;
  *) bad "the captured id on User" "$out";; esac
# a select rule on User whose condition reads another table: a function checks it, reading the row as "User"; and
# plans reads User, a table with a select rule alone
{ cat tests/prisma.authz; printf '\nrules public.User\n  select : {exists (select 1 from public."Folder" f where f."ownerId" = this.id)}\n'; } > "$T/user_reads.authz"
run apply "$T/user_reads.authz"
[ $rc -eq 0 ] && [ "$(as 2 "SET ROLE app_user; SELECT string_agg(id::text, ',' ORDER BY id) FROM \"User\"")" = "1,2,4" ] &&
  ok "a select rule on User whose condition reads Folder: applied, and the users who own a folder are read" || bad "a select rule on User reading Folder" "$out"
run plans --as user:1
case "$out" in *failed*) bad "plans, User" "$out";; *$'\n'"  public.User: "[0-9]*" ms"*) ok "plans: User, whose rules are a select rule alone, is read too";; *) bad "plans, User" "$out";; esac
run apply; is applied || bad "applying the policy again" "$out"

echo "-- asking, reading and writing as someone"
run who folder 3 view; [ "$out" = 1 ] && ok "who" || bad "who" "$out"
run list --as user:2 folder view; [ "$out" = 4 ] && ok "list" || bad "list" "$out"
run why --as user:2 folder 3 edit; case "$out" in *"would be granted by:"*"share editor on folder 3 with user 2"*"set ownerId of folder 3 to 2"*) ok "why: the shares and the column that would grant it";; *) bad "why" "$out";; esac
run plans --as user:1
case "$out" in *failed*) bad "plans" "$out";; "as user:1:"$'\n'"  public.Folder: "[0-9]*" ms"*$'\n'"  public.Note: "[0-9]*" ms"*) ok "plans: each table read as the app, by its quoted name";; *) bad "plans" "$out";; esac
run plans
case "$out" in *failed*) bad "plans, as the first user" "$out";; "as user:1:"$'\n'*) ok "... and as the first user, found in a table named with capitals";; *) bad "plans, as the first user" "$out";; esac
as 1 "SELECT authz.share('folder', 1, 'viewer', 'user', 2)" >/dev/null
[ "$(as 2 'SET ROLE app_user; SELECT id FROM "Folder" ORDER BY id' | tr '\n' ' ')" = "1 2 3 4 " ] && ok "a share on the top folder shows what is under it" || bad "rows after a share"
[ "$(as 2 'SET ROLE app_user; SELECT count(*), count(body) FROM "NoteShown" WHERE id IN (1, 2)')" = "2|0" ] && ok "the masked view shows a viewer the notes without their text" || bad "the masked view"
[ "$(PSQL -c "SELECT has_column_privilege('app_user', 'public.\"Note\"', 'body', 'SELECT'), has_column_privilege('app_user', 'public.\"Note\"', 'title', 'SELECT')")" = "f|t" ] &&
  ok "... and the table doesn't give the masked column" || bad "column privileges"
run explain-rule --as user:2 public.Note update 2; case "$out" in *"no   update"*": edit"*) ok "explain-rule: why a viewer may not update";; *) bad "explain-rule" "$out";; esac
run explain-rule --as user:2 public.Note insert --row '{"folderId": 3, "authorId": 2}'
case "$out" in *"no   insert : folder.edit and author"*) ok "... and why one may not insert this row: the row read as a Note";; *) bad "explain-rule insert" "$out";; esac
run sql --as user:1 'UPDATE "Note" SET "authorId" = 2 WHERE id = 2'
case "$out" in "changing authorId of public.Note 2 needs: nobody"*) ok "a column's rule refuses, naming the column";; *) bad "a column rule" "$out";; esac
out=$(as 2 'SET ROLE app_user; INSERT INTO "Note" (title, "folderId", "authorId") VALUES ($$n$$, 3, 2)' 2>&1)
case "$out" in *"permission denied: user 2 may not insert this row into public.Note"*) ok "a refused insert says who and where";; *) bad "a refused insert" "$out";; esac
out=$(PSQL -c "SELECT added || '|' || removed FROM authz.sync_members('team', '1', 'member', ARRAY['3', '4'])" \
           -c 'SELECT string_agg("userId"::text, $$,$$ ORDER BY "userId") FROM "TeamMember"' \
           -c "SELECT added || '|' || removed FROM authz.sync_members('team', '1', 'member', ARRAY['3'])" 2>&1 | paste -sd' ')
[ "$out" = "1|0 3,4 0|1" ] && ok "group sync writes the link table by its quoted name" || bad "sync_members on TeamMember" "$out"

echo "-- moves"
PSQL -c 'UPDATE "Folder" SET "parentId" = 4 WHERE id = 3'
run who folder 3 view; [ "$(echo "$out" | sort | tr '\n' ' ')" = "1 2 " ] && [ "$(PSQL -c "SELECT authz.verify()")" = t ] && ok "a folder moved under another's: its owner sees it" || bad "after a move" "$out"
run who note 2 view; [ "$(echo "$out" | sort | tr '\n' ' ')" = "1 2 " ] && ok "... and the note in it" || bad "the note after a move" "$out"

echo "-- push and diff"
printf '\n-- a comment\n' >> "$T/db/policy.authz"
run push; is pushed && ok "a comment: pushed, nothing applied whole" || bad "push a comment" "$out"
sed -i 's/^  can view = folder.view$/  can view = folder.view\n  can comment = view/' "$T/db/policy.authz"
run diff; case "$out" in *"note  permission comment  gains"*) ok "diff: who gains the new permission";; *) bad "diff" "$out";; esac
run push; is pushed && [ "$(as 2 "SELECT authz.can('note', 3, 'comment')")" = t ] && ok "a new permission: pushed, and held" || bad "push a permission" "$out"
run apply; is unchanged && ok "apply after it: unchanged" || bad "apply after push" "$out"
# a table made since that inherits from a table with rules (named with capitals): apply sees it, so applies again
PSQL -c 'CREATE TABLE "FolderArchive" () INHERITS ("Folder")'
run apply; is applied && [ "$(PSQL -c "SELECT relrowsecurity FROM pg_class WHERE oid = '\"FolderArchive\"'::regclass")" = t ] &&
  ok "... until a table inherits from Folder: applied again, its rows under row-level security" || bad "apply after a child table" "$out"
# lint finds the tables under a governed table by its quoted name: one the app role may make foreign keys to
PSQL -c 'GRANT REFERENCES ON "FolderArchive" TO app_user'
[ "$(PSQL -c "SELECT count(*) FROM authz.lint() WHERE severity = 'info' AND object = 'public.\"FolderArchive\"' AND problem LIKE 'is a partition of public.\"Folder\" (or inherits from it), and app_user may make foreign keys to it %'")" = 1 ] &&
  ok "... and lint says the app role may make foreign keys to it, under Folder as Postgres writes it" ||
  bad "lint, a table under Folder" "$(PSQL -c "SELECT object, problem FROM authz.lint() WHERE object LIKE '%Archive%'")"
# ... and one it may empty: said once, Folder being one table above it, with rules (not also one rowstile only watches)
PSQL -c 'GRANT TRUNCATE ON "FolderArchive" TO app_user'
[ "$(PSQL -c "SELECT count(*) FROM authz.lint() WHERE severity = 'error' AND object = 'public.\"FolderArchive\"' AND problem LIKE 'is a partition of public.\"Folder\" (or inherits from it), and app_user may TRUNCATE it, %'")" = 1 ] &&
  ok "... and that it may empty it, once" ||
  bad "lint, a table under Folder the app role may empty" "$(PSQL -c "SELECT object, problem FROM authz.lint() WHERE object LIKE '%Archive%'")"
PSQL -c 'DROP TABLE "FolderArchive"'

echo "-- migrations: a second database takes them, and holds what this one holds"
cp tests/prisma.authz "$T/db/policy.authz"
run push >/dev/null
run migrate; case "$out" in *"the whole policy"*"wrote db/migrations/"*) ok "migrate: the whole policy first";; *) bad "migrate" "$out";; esac
sed -i 's/^  can view = folder.view$/  can view = folder.view\n  can comment = view/' "$T/db/policy.authz"
run migrate --name note_comment; case "$out" in *"+ type note: can comment = view"*"_authz_note_comment.sql"*) ok "... then only the new permission";; *) bad "migrate a permission" "$out";; esac
sed -i "s/^  can view   = edit or viewer or parent.view$/  can view   = edit or viewer or (parent.view and {name <> 'sealed'})/" "$T/db/policy.authz"
run migrate --name sealed; case "$out" in *"_authz_sealed"*) ok "... then a change to what a folder inherits";; *) bad "migrate a tree" "$out";; esac
run push; is pushed || bad "push the last policy" "$out"
PSQL -c "UPDATE \"Folder\" SET name = 'sealed' WHERE id = 2"
applied=0
for f in "$T"/db/migrations/*.sql; do
  psql -X -q -1 -v ON_ERROR_STOP=1 -d "$DB2" -f "$f" >/dev/null 2>"$T/err" || { bad "$(basename "$f")" "$(cat "$T/err")"; break; }
  applied=$((applied + 1))
done
[ "$applied" -ge 3 ] && ok "$applied migration files apply in order" || bad "migrations applied" "$applied"
psql -X -q -At -d "$DB2" -c "SET authz.user_id = 1" -c "SELECT authz.share('folder', 1, 'viewer', 'user', 2)" >/dev/null
psql -X -q -d "$DB2" -c 'UPDATE "Folder" SET "parentId" = 4 WHERE id = 3' -c "UPDATE \"Folder\" SET name = 'sealed' WHERE id = 2"
run snapshot --out "$T/a.snapshot"; a=$rc
run --db "dbname=$DB2" snapshot --out "$T/b.snapshot"
[ $a -eq 0 ] && [ $rc -eq 0 ] && cmp -s "$T/a.snapshot" "$T/b.snapshot" && [ "$(psql -X -q -At -d "$DB2" -c "SELECT authz.verify()")" = t ] &&
  ok "the database that took the migrations answers as the one that was pushed to" || bad "the two databases differ" "$(diff "$T/a.snapshot" "$T/b.snapshot" | head -n 10)"
run who folder 2 view; [ "$out" = 1 ] && ok "... and the sealed folder stops what comes from above" || bad "sealed" "$out"

echo "-- a column the app adds to a masked table"
PSQL -c 'ALTER TABLE "Note" ADD COLUMN "dueAt" date'
run reapply
[ $rc -eq 0 ] && [ "$(PSQL -c "SELECT has_column_privilege('app_user', 'public.\"Note\"', 'dueAt', 'SELECT'), has_column_privilege('app_user', 'public.\"Note\"', 'body', 'SELECT')")" = "t|f" ] &&
  ok "reapply gives the app role the new column, and still not the masked one" || bad "a new column of a masked table" "$out"
PSQL -c 'ALTER TABLE "Note" RENAME COLUMN "dueAt" TO "dueOn"'
run reapply
[ $rc -eq 0 ] && [ "$(PSQL -c "SELECT string_agg(attname, ',') FROM pg_attribute WHERE attrelid = 'public.\"NoteShown\"'::regclass AND attname LIKE 'due%'")" = dueOn ] &&
  ok "... and a column renamed: the masked view, which can't rename one in place, is made anew" || bad "a column renamed under a masked view" "$out"
# something of the app's built on the masked view: it can't be made anew, and applying says so, naming it
PSQL -c 'CREATE VIEW "NoteTitles" AS SELECT id, title FROM "NoteShown"' -c 'ALTER TABLE "Note" RENAME COLUMN "dueOn" TO "dueBy"'
run reapply
case "$out" in *'the masked view public.NoteShown can'"'"'t be replaced in place'*'[AZ617]'*'NoteTitles'*) [ $rc -ne 0 ] &&
  ok "... unless something is built on it: refused, naming what" || bad "AZ617 on NoteShown: rc" "$rc";;
  *) bad "a column renamed under a masked view something is built on" "$out";; esac
PSQL -c 'DROP VIEW "NoteTitles"'
run reapply; [ $rc -eq 0 ] || bad "reapply after the view built on it is gone" "$out"

echo "-- without the mask, then removed"
sed -i '/^  mask body/d; s/^rules public.Note view public.NoteShown$/rules public.Note/' "$T/db/policy.authz"
run push; is pushed || bad "push the policy without the mask" "$out"
[ "$(PSQL -c "SELECT has_column_privilege('app_user', 'public.\"Note\"', 'body', 'SELECT'), to_regclass('public.\"NoteShown\"') IS NULL, (SELECT count(*) FROM authz.masked_tables)")" = "t|t|0" ] &&
  ok "the mask taken out: the column is the app role's again, the view is gone" || bad "without the mask" "$out $(PSQL -c "SELECT * FROM authz.masked_tables")"
# the app role reading the table by a grant of each column instead: the masked one's is taken away, and given back
PSQL -c 'REVOKE SELECT ON "Note" FROM app_user' \
  -c "GRANT SELECT ($(PSQL -c "SELECT string_agg(format('%I', attname), ', ') FROM pg_attribute WHERE attrelid = 'public.\"Note\"'::regclass AND attnum > 0 AND NOT attisdropped")) ON \"Note\" TO app_user"
cp "$T/db/policy.authz" "$T/unmasked.authz"; cp tests/prisma.authz "$T/db/policy.authz"
run push; is pushed && [ "$(PSQL -c "SELECT has_column_privilege('app_user', 'public.\"Note\"', 'body', 'SELECT'), has_column_privilege('app_user', 'public.\"Note\"', 'title', 'SELECT')")" = "f|t" ] &&
  ok "a masked column the app role read by a grant of its own: that grant is taken away" || bad "a mask over column grants" "$out"
cp "$T/unmasked.authz" "$T/db/policy.authz"
run push; is pushed && [ "$(PSQL -c "SELECT has_column_privilege('app_user', 'public.\"Note\"', 'body', 'SELECT'), has_table_privilege('app_user', 'public.\"Note\"', 'SELECT')")" = "t|f" ] &&
  ok "... and given back, alone, once the mask is taken out" || bad "the column grant after the mask" "$out"
run remove --yes
case "$out" in *'"Folder" was governed by the removed policy, and row-level security is still on'*'"Note" was governed'*removed)
  ok "remove says which tables keep row-level security on, as Postgres writes their names";; *) bad "remove" "$out";; esac
[ "$(PSQL -c "SELECT to_regnamespace('authz_gen') IS NULL, (SELECT count(*) FROM pg_policy), (SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN ('public.\"Folder\"'::regclass, 'public.\"Note\"'::regclass, 'public.\"TeamMember\"'::regclass))")" = "t|0|0" ] &&
  ok "... and leaves no policy and no trigger on them" || bad "after remove"

echo "-- a tree across two types, through a link table named with capitals"
# a folder may be filed inside a note (a row of "FolderInNote"), a note sits in a folder: view goes down through
# both types at once, one closure table for the two, kept by triggers on the link table too
DB3=authz_capitals_link
L() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB3" "$@"; }
dropdb --if-exists "$DB3" 2>/dev/null; createdb "$DB3" || exit 1
L >/dev/null <<'SQL' || exit 1
CREATE TABLE "User" (id serial PRIMARY KEY);
CREATE TABLE "Folder" (id serial PRIMARY KEY, "ownerId" integer NOT NULL REFERENCES "User");
CREATE TABLE "Note" (id serial PRIMARY KEY, "folderId" integer NOT NULL REFERENCES "Folder");
CREATE TABLE "FolderInNote" (
  "folderId" integer NOT NULL REFERENCES "Folder", "noteId" integer NOT NULL REFERENCES "Note",
  PRIMARY KEY ("folderId", "noteId"));
CREATE INDEX "FolderInNote_noteId_idx" ON "FolderInNote" ("noteId");
CREATE INDEX "Note_folderId_idx" ON "Note" ("folderId");
GRANT SELECT ON "User", "Folder", "Note", "FolderInNote" TO app_user;
INSERT INTO "User" (id) VALUES (1), (2);
INSERT INTO "Folder" (id, "ownerId") VALUES (1, 1), (2, 2);
INSERT INTO "Note" (id, "folderId") VALUES (1, 1), (2, 2);
SQL
cat > "$T/link.authz" <<'EOF'
app role app_user

type user = public.User (id int)

type folder = public.Folder (id int)
  owner : user = ownerId
  in    : note = public.FolderInNote(folderId -> noteId)   -- a folder filed inside a note
  can view = owner or in.view

type note = public.Note (id int)
  folder : folder = folderId
  can view = folder.view
EOF
run --db "dbname=$DB3" apply "$T/link.authz"
case "$out" in *"link.authz: applied") [ "$(L -c "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid = 'public.\"FolderInNote\"'::regclass AND tgname LIKE '%tree%'")" -ge 2 ] &&
  ok "apply: the closure table's triggers are on the link table, by its quoted name" || bad "triggers on the link table";; *) bad "apply, a link table named with capitals" "$out";; esac
can_1() { L -c "SET authz.user_id = 1" -c "SELECT authz.can('note', '2', 'view')"; }
[ "$(can_1)" = f ] && ok "ann may not view bo's note" || bad "before the link" "$(can_1)"
L -c 'INSERT INTO "FolderInNote" ("folderId", "noteId") VALUES (2, 1)'
[ "$(can_1)" = t ] && [ "$(L -c "SELECT authz.verify()")" = t ] &&
  ok "... until bo's folder is filed in her note: through her folder, her note, his folder" || bad "a link row added" "$(can_1)"
[ "$(L -c "SELECT count(*) FROM authz.lint() WHERE severity IN ('error', 'warning')")" = 0 ] && ok "... lint: no error, no warning" ||
  bad "lint, the two-type tree" "$(L -c "SELECT * FROM authz.lint() WHERE severity IN ('error', 'warning')")"
L -c 'DELETE FROM "FolderInNote"'
[ "$(can_1)" = f ] && [ "$(L -c "SELECT authz.verify()")" = t ] && ok "... and the link row deleted, the access is gone" || bad "a link row deleted" "$(can_1)"
# a note moved by its column ("folderId"): the trigger that sees the move names the column quoted
L -c 'UPDATE "Note" SET "folderId" = 1 WHERE id = 2' >/dev/null
[ "$(can_1)" = t ] && [ "$(L -c "SELECT authz.verify()")" = t ] && ok "... and bo's note moved into her folder by its column: hers to view" ||
  bad "a note moved by its column" "$(can_1)"
L -c 'UPDATE "Note" SET "folderId" = 2 WHERE id = 2' >/dev/null
# a condition on the tree's links that reads another table (User): what watches that table is found by its quoted name
sed 's/^  can view = owner or in.view$/  can view = owner or (in.view and {exists (select 1 from public."User" u where u.id = this."ownerId")})/' \
  "$T/link.authz" > "$T/link_reads.authz"
run --db "dbname=$DB3" apply "$T/link_reads.authz"
case "$out" in *"link_reads.authz: applied") [ "$(L -c "SELECT authz.verify()")" = t ] &&
  ok "a condition on the links that reads another table: applied, the tree right" || bad "verify, a condition that reads User";;
  *) bad "apply, a condition on the links that reads User" "$out";; esac
# what those conditions gave is kept beside the tree, and verify() compares it too: a row of it missing is found
cache=$(L -c "SELECT relname FROM pg_class WHERE relnamespace = 'authz_int'::regnamespace AND relname LIKE '%\_cond\_cache'")
[ "$(L -c "BEGIN" -c "DELETE FROM authz_int.\"$cache\" WHERE ctid = (SELECT ctid FROM authz_int.\"$cache\" LIMIT 1)" \
  -c "SELECT authz.verify()" -c "ROLLBACK")" = f ] && ok "... and verify() finds a condition's kept answer missing ($cache)" ||
  bad "verify, the kept conditions" "$cache"

echo "-- types named with capitals: explain finds their views by their quoted names"
cat > "$T/types.authz" <<'EOF'
app role app_user

type user = public.User (id int)

type Folder = public.Folder (id int)
  owner : user = ownerId
  can view = owner

type Note = public.Note (id int)
  folder : Folder       = folderId
  keeper : Folder#owner = folderId   -- a column naming a group: the owners of the note's folder
  holder : Folder#owner = public.Note(id -> folderId)   -- ... and a table's rows naming one
  can view = folder.view
  can keep = keeper
  can hold = holder
EOF
run --db "dbname=$DB3" apply "$T/types.authz"
case "$out" in *"types.authz: applied") ok "apply: types named with capitals";; *) bad "apply, types named with capitals" "$out";; esac
got=$(L -c "SELECT string_agg(e, '|' ORDER BY n) FROM authz.explain('Note', '1', 'view', '1') WITH ORDINALITY x(e, n)")
[ "$got" = "yes  user 1 holds view on Note 1|  Note.view = folder.view|  yes  folder.view|    yes  folder is Folder 1, which has view|      Folder.view = owner|      yes  owner|        yes  owner: ownerId is them" ] &&
  ok "explain follows a relation to a type named with capitals" || bad "explain through folder.view" "$got"
got=$(L -c "SELECT string_agg(e, '|' ORDER BY n) FROM authz.explain('Note', '1', 'keep', '1') WITH ORDINALITY x(e, n)")
[ "$got" = "yes  user 1 holds keep on Note 1|  Note.keep = keeper|  yes  keeper|    yes  keeper: folderId is Folder 1, and they are owner there|      yes  owner: ownerId is them" ] &&
  ok "... and a column naming the group of one" || bad "explain through Folder#owner" "$got"
got=$(L -c "SELECT string_agg(e, '|' ORDER BY n) FROM authz.explain('Note', '1', 'hold', '1') WITH ORDINALITY x(e, n)")
[ "$got" = "yes  user 1 holds hold on Note 1|  Note.hold = holder|  yes  holder|    yes  holder: a row in public.Note names Folder 1, and they are owner there|      yes  owner: ownerId is them" ] &&
  ok "... and a table's row naming the group of one" || bad "explain through a table naming Folder#owner" "$got"
[ -z "${KEEP:-}" ] && dropdb "$DB3"

echo "-- an app role named with capitals"
# app role AppUser names the role as written, "AppUser", as a table's name is: every GRANT, policy, SET ROLE and
# lookup of the role quotes it, or Postgres reads AppUser as appuser
DB5=authz_capitals_approle
A() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB5" "$@"; }
psql -X -q -d postgres -c 'DO $o$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = $$AppUser$$) THEN CREATE ROLE "AppUser" NOLOGIN; END IF;
  END $o$' >/dev/null
dropdb --if-exists "$DB5" 2>/dev/null; createdb "$DB5" || exit 1
sed '/^DO \$r\$/,/^END \$r\$;/d; s/app_user/"AppUser"/g' tests/prisma_schema.sql |
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$DB5" >/dev/null || exit 1
# (and a rule on a whole note after an update, whose policy names the role and the table too)
sed -e 's/^app role app_user$/app role AppUser/' \
    -e 's/^  update folderId after : folder.edit$/&\n  update after          : folder.view/' tests/prisma.authz > "$T/approle.authz"
grep -q '^  update after          : folder.view$' "$T/approle.authz" || bad "prisma.authz has no rule on Note's folderId after to add one beside"
run --db "dbname=$DB5" apply "$T/approle.authz"
case "$out" in *"approle.authz: applied")
  [ "$(A -c "SELECT string_agg(DISTINCT r.rolname, ' ') FROM pg_policy p CROSS JOIN unnest(p.polroles) o JOIN pg_roles r ON r.oid = o")" = AppUser ] &&
    ok "apply: the rules apply to the role AppUser, as written" || bad "the rules' role" "$(A -c "SELECT polroles::regrole[] FROM pg_policy")";;
  *) bad "apply with app role AppUser" "$out";; esac
run --db "dbname=$DB5" test
case "$out" in *"policy tests passed (12 checks)") ok "... its named tests run as AppUser";; *) bad "test with app role AppUser" "$out";; esac
run --db "dbname=$DB5" sql --as user:1 'SELECT count(body) AS bodies FROM "NoteShown"'
case "$out" in "bodies"$'\n'"------"$'\n'"2"$'\n'"(1 row, as user:1; rolled back)") ok "... a statement as AppUser reads the masked view";; *) bad "sql as AppUser" "$out";; esac
[ "$(A -c "SELECT has_column_privilege('AppUser', 'public.\"Note\"', 'body', 'SELECT'), has_column_privilege('AppUser', 'public.\"Note\"', 'title', 'SELECT')")" = "f|t" ] &&
  ok "... and the table doesn't give AppUser the masked column" || bad "AppUser's column privileges"
[ "$(A -c "SELECT count(*) FROM authz.lint() WHERE severity IN ('error', 'warning')")" = 0 ] &&
  ok "lint: AppUser is found, and the policy's own grants to it are no extra privilege" || bad "lint with app role AppUser" "$(A -c "SELECT * FROM authz.lint()")"
[ "$(A -c "SELECT problem FROM authz.lint() WHERE object = 'public.\"User\"'")" = "AppUser may read every row (the policy has no rules for this table): fine for a directory, otherwise add rules" ] &&
  ok "... and names it as written" || bad "lint's words for AppUser" "$(A -c "SELECT object, problem FROM authz.lint()")"
got=$(A -c 'SET ROLE "AppUser"' -c "SELECT problem FROM authz.connection_check()")
[ "$got" = "this connection logs in as authz_owner, a superuser, BYPASSRLS or the policy's owner, and switched to \"AppUser\": RESET ROLE leaves row-level security, and who is signed in is believed without a signature. Log in as the app role" ] &&
  ok "connection_check finds AppUser, switched to from the owner's login, and says only that" || bad "connection_check as AppUser" "$got"
run --db "dbname=$DB5" plans --as user:1
case "$out" in *failed*) bad "plans as AppUser" "$out";; "as user:1:"$'\n'"  public.Folder: "[0-9]*" ms"*) ok "plans: read as AppUser";; *) bad "plans as AppUser" "$out";; esac
run --db "dbname=$DB5" bench --people 1 --rounds 1
case "$rc $out" in *failed*|*"does not exist"*) bad "bench as AppUser" "$out";; "0 "*"read public.Folder"*) ok "bench: reads as AppUser";; *) bad "bench as AppUser" "$out";; esac
[ -z "${KEEP:-}" ] && dropdb "$DB5"

echo "-- custom roles of the org a folder is in, by a column or a link table; a type named with a capital"
# whose roles count on a folder is read from the folder's table and from the link table, by their quoted names; a
# folder filed inside another through a link table checks the one above with the type's own function, by its name
DB4=authz_capitals_roles
R() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB4" "$@"; }
dropdb --if-exists "$DB4" 2>/dev/null; createdb "$DB4" || exit 1
R >/dev/null <<'SQL' || exit 1
CREATE TABLE "User" (id serial PRIMARY KEY);
CREATE TABLE "Org" (id serial PRIMARY KEY, "adminId" integer NOT NULL REFERENCES "User");
CREATE TABLE "Folder" (id serial PRIMARY KEY, "ownerId" integer NOT NULL REFERENCES "User", "orgId" integer REFERENCES "Org");
CREATE TABLE "FolderOrg" (
  "folderId" integer NOT NULL REFERENCES "Folder", "orgId" integer NOT NULL REFERENCES "Org",
  PRIMARY KEY ("folderId", "orgId"));
CREATE TABLE "FolderIn" (
  "folderId" integer NOT NULL REFERENCES "Folder", "parentId" integer NOT NULL REFERENCES "Folder",
  PRIMARY KEY ("folderId", "parentId"));
GRANT SELECT ON "User", "Org", "Folder", "FolderOrg", "FolderIn" TO app_user;
INSERT INTO "User" (id) VALUES (1), (2), (3), (4);
INSERT INTO "Org" (id, "adminId") VALUES (1, 1), (2, 1);
INSERT INTO "Folder" (id, "ownerId", "orgId") VALUES (1, 4, 1), (2, 4, NULL), (3, 4, NULL);
INSERT INTO "FolderIn" VALUES (2, 1);
INSERT INTO "FolderOrg" VALUES (3, 2);
SQL
cat > "$T/roles.authz" <<'EOF'
app role app_user

type user = public.User (id int)

type org = public.Org (id int)
  admin : user = adminId
  can manage_roles = admin

type Folder = public.Folder (id int)
  owner  : user   = ownerId
  org    : org    = orgId
  org    : org    = public.FolderOrg(folderId -> orgId)
  parent : Folder = public.FolderIn(folderId -> parentId)
  roles  : user from org
  can share = owner or org.admin
  can view  = owner or org.admin or roles or parent.view
EOF
run --db "dbname=$DB4" apply "$T/roles.authz"
case "$out" in *"roles.authz: applied") ok "apply: roles from an org named by a column and by a link table";; *) bad "apply, roles from a column and a link table" "$out";; esac
R -c "SET authz.user_id = 1" -c "SELECT authz.create_role('org', 1, 'Folder', 'reader', ARRAY['view'])" \
  -c "SELECT authz.create_role('org', 2, 'Folder', 'reader', ARRAY['view'])" >/dev/null || bad "create the roles"
R -c "SET authz.user_id = 1" \
  -c "SELECT authz.share('Folder', 1, 'role:' || (SELECT id FROM authz.roles WHERE owner_id = '1'), 'user', 2)" \
  -c "SELECT authz.share('Folder', 3, 'role:' || (SELECT id FROM authz.roles WHERE owner_id = '2'), 'user', 3)" >/dev/null ||
  bad "give the roles"
views() { R -c "SET authz.user_id = $1" -c "SELECT string_agg(f::text || ':' || authz.can('Folder', f, 'view'), ' ' ORDER BY f) FROM generate_series(1, 3) f"; }
[ "$(views 2)" = "1:true 2:true 3:false" ] &&
  ok "a role of the org in the folder's column counts there, and in the folder filed inside it" || bad "a role through the column" "$(views 2)"
[ "$(views 3)" = "1:false 2:false 3:true" ] &&
  ok "a role of the org the link table puts a folder in counts there" || bad "a role through the link table" "$(views 3)"
# what reads the tree of folders filed in folders, Folder__parent__tree, by its quoted name
run --db "dbname=$DB4" who Folder 2 view
[ "$(echo "$out" | sort | tr '\n' ' ')" = "1 2 4 " ] && ok "who: through the tree of a type named with a capital" || bad "who on Folder" "$out"
tree() { R -c "SELECT 'authz_int.\"Folder__parent__tree\"'::regclass::oid"; }
before=$(tree)
sed 's/^  can share = owner or org.admin$/  can share = owner or org.admin\n  can look  = owner/' "$T/roles.authz" > "$T/roles_look.authz"
run --db "dbname=$DB4" apply "$T/roles_look.authz"
case "$out" in *"roles_look.authz: applied") [ "$(tree)" = "$before" ] && ok "a permission added: the tree is kept, the same table" ||
  bad "the tree kept" "$before then $(tree)";; *) bad "apply, a permission added" "$out";; esac
# the link table made anew between applies: the tree is built again, even with the same definition
R >/dev/null <<'SQL'
SET client_min_messages = warning;
ALTER TABLE "FolderIn" RENAME TO "FolderInOld";
CREATE TABLE "FolderIn" (LIKE "FolderInOld" INCLUDING ALL);
INSERT INTO "FolderIn" SELECT * FROM "FolderInOld";
DROP TABLE "FolderInOld" CASCADE;
GRANT SELECT ON "FolderIn" TO app_user;
SQL
before=$(tree)
run --db "dbname=$DB4" apply "$T/roles_look.authz" --force
[ "$(tree)" != "$before" ] && [ "$(R -c "SELECT authz.verify()")" = t ] && ok "... and the link table made anew: the tree is built again" ||
  bad "the tree after its table was made anew" "$out"
run --db "dbname=$DB4" reapply --force
[ $rc -eq 0 ] && [ "$(views 2)" = "1:true 2:true 3:false" ] && [ "$(R -c "SELECT authz.verify()")" = t ] &&
  ok "reapply --force computes the tree again, by its quoted name" || bad "reapply --force" "$out"
# teams in teams, named with a capital: explain says which sub-team a member is in
R >/dev/null <<'SQL' || bad "the teams"
CREATE TABLE "Team" (id serial PRIMARY KEY, "parentId" integer REFERENCES "Team");
CREATE TABLE "TeamMember" ("teamId" integer REFERENCES "Team", "userId" integer REFERENCES "User", PRIMARY KEY ("teamId", "userId"));
GRANT SELECT ON "Team", "TeamMember" TO app_user;
INSERT INTO "Team" (id, "parentId") VALUES (1, NULL), (2, 1);
INSERT INTO "TeamMember" VALUES (2, 2);
CREATE TABLE "FolderBacking" ("folderId" integer REFERENCES "Folder", "backerType" text, "backerId" integer);
GRANT SELECT ON "FolderBacking" TO app_user;
SQL
{ sed 's/^  can view  = owner or org.admin or roles or parent.view$/  viewer : Team#member shared by share\n  can see   = owner or viewer or backer\n  can view  = owner or org.admin or roles or viewer or parent.view/' "$T/roles_look.authz"
  printf '\ntype Team = public.Team (id int)\n  member : user        = public.TeamMember(teamId -> userId)\n  member : Team#member = public.Team(parentId -> id)\n'
} | sed 's/^  viewer : Team#member shared by share$/&\n  backer : user, Team  = public.FolderBacking(folderId -> (backerType, backerId))/' > "$T/teams.authz"
run --db "dbname=$DB4" apply "$T/teams.authz"; case "$out" in *"teams.authz: applied") ;; *) bad "apply, teams" "$out";; esac
R -c "SET authz.user_id = 4" -c "SELECT authz.share('Folder', 3, 'viewer', 'Team', 1, 'member')" >/dev/null || bad "share with a team"
got=$(R -c "SELECT string_agg(btrim(e), '|') FROM authz.explain('Folder', '3', 'see', '2') e WHERE e LIKE '%through Team%'")
[ "$got" = "yes  through Team 2, whose member count here too" ] && ok "explain: a member of a sub-team, through Team 2" || bad "explain through a sub-team" "$got"
# a link table naming users or teams by a pair of columns: each row is in the audit trail, its subject read by its column
# (one naming a type the policy hasn't too: it gives nothing, and the trail still says what it names)
R -c "INSERT INTO \"FolderBacking\" VALUES (3, 'user', 2), (3, 'Team', 1), (3, 'robot', 9)" >/dev/null || bad "rows of a link table with a type column"
[ "$(R -c "SELECT string_agg(subject_type || ':' || coalesce(subject_id, '?'), ' ' ORDER BY subject_type COLLATE \"C\") FROM authz.audit WHERE action = 'relate' AND relation = 'backer'")" = "Team:1 robot:9 user:2" ] &&
  ok "... the audit trail names who each row of a link table with a type column names" || bad "the audit of a link table with a type column"
# two types whose names differ only in case, each a tree: each has functions of its own
{ cat "$T/teams.authz"
  printf '\ntype folder = public.Team (id int)\n  member : user   = public.TeamMember(teamId -> userId)\n  parent : folder = parentId\n  can view = member or parent.view\n'
} > "$T/cases.authz"
run --db "dbname=$DB4" apply "$T/cases.authz"
case "$out" in *"cases.authz: applied")
  run --db "dbname=$DB4" who folder 2 view; a=$out; run --db "dbname=$DB4" who Folder 2 view
  [ "$a" = 2 ] && [ "$(echo "$out" | sort | tr '\n' ' ')" = "1 2 4 " ] && ok "folder and Folder, each its own tree: who asks each" ||
    bad "who on folder and Folder" "$a / $out";;
  *) bad "apply, folder and Folder" "$out";; esac
# invariants, a principal type and a team linked through a table, each named with a capital: who, explain, the
# invariants' list of everyone, the principal signed in and the benchmark's people find them by their quoted names
R >/dev/null <<'SQL' || bad "the bots and the folders' teams"
CREATE TABLE "Bot" (id serial PRIMARY KEY);
CREATE TABLE "FolderTeam" ("folderId" integer REFERENCES "Folder", "teamId" integer REFERENCES "Team");
GRANT SELECT ON "Bot", "FolderTeam" TO app_user;
INSERT INTO "Bot" (id) VALUES (1);
INSERT INTO "FolderTeam" VALUES (3, 1);
CREATE TABLE "Log" (id integer PRIMARY KEY, "ownerId" integer REFERENCES "User") PARTITION BY RANGE (id);
CREATE TABLE "LogOld" PARTITION OF "Log" FOR VALUES FROM (0) TO (100);
GRANT SELECT ON "Log", "LogOld" TO app_user;
CREATE TABLE "Squad" ("orgId" integer, slug text, PRIMARY KEY ("orgId", slug));
CREATE TABLE "SquadMember" ("orgId" integer, "squadSlug" text, "userId" integer REFERENCES "User",
  PRIMARY KEY ("orgId", "squadSlug", "userId"));
GRANT SELECT ON "Squad", "SquadMember" TO app_user;
INSERT INTO "Squad" VALUES (1, 'red');
CREATE TABLE "Watch" ("orgId" integer, "squadSlug" text, "userId" integer, "isActive" boolean, "isBanned" boolean);
GRANT SELECT ON "Watch" TO app_user;
INSERT INTO "Watch" VALUES (1, 'red', 4, true, true), (1, 'red', 1, true, false);
CREATE TABLE "Desk" (id integer PRIMARY KEY, "ownerType" text, "ownerId" integer);
GRANT SELECT ON "Desk" TO app_user;
INSERT INTO "Desk" VALUES (1, 'Team', 1), (2, 'Team', 1);
CREATE TABLE "DeskIn" ("deskId" integer, "parentId" integer);   -- a desk on another; the other end may be missing
GRANT SELECT ON "DeskIn" TO app_user;
INSERT INTO "DeskIn" VALUES (2, NULL), (2, 1);
SQL
{ sed 's/^  backer : user, Team .*$/&\n  crew   : Team#member  = public.FolderTeam(folderId -> teamId)\n  can muster = crew/' "$T/teams.authz"
  printf '\ntype Bot = public.Bot (id int) principal\n\ntype Log = public.Log (id int)\n  owner : user = ownerId\n  can view = owner\n'
  printf '\ntype Squad = public.Squad (orgId int, slug text)\n  member : user = public.SquadMember([orgId, squadSlug] -> userId)\n  can gather = member\n'
  printf '  watcher : user = public.Watch([orgId, squadSlug] -> userId) where {"isActive" and not "isBanned"}\n  can see = watcher\n  can peek = watcher and member\n'
  printf '\ntype Desk = public.Desk (id int)\n  owner  : user, Team = (ownerType, ownerId)\n  parent : Desk = public.DeskIn(deskId -> parentId)\n'
  printf '  can use = owner or parent.use\n'
  printf '\nrules public.Log\n  select : view\n\ninvariants\n  never Folder: look and not share\n'
} > "$T/more.authz"
run --db "dbname=$DB4" apply "$T/more.authz"
case "$out" in *"more.authz: applied")
  run --db "dbname=$DB4" who Folder 3 muster
  [ "$out" = 2 ] && ok "who: through a team a link table names, and the teams in it" || bad "who through FolderTeam" "$out"
  got=$(R -c "SELECT string_agg(btrim(e), '|') FROM authz.explain('Folder', '3', 'muster', '2') e WHERE e LIKE '%through Team%'")
  [ "$got" = "yes  through Team 2, whose member count here too" ] && ok "explain: through the team the link table names, and the team in it" ||
    bad "explain through FolderTeam" "$got"
  [ "$(R -c "SELECT count(*) FROM authz.check_invariants()")" = 0 ] && ok "the invariants, asked as every user and bot: kept" ||
    bad "check_invariants" "$(R -c "SELECT * FROM authz.check_invariants()" 2>&1)"
  got=$(R -c "SELECT authz.act_as('Bot', '1'); SELECT principal_type || ':' || principal_id FROM authz.principal()" 2>&1 | tail -n 1)
  [ "$got" = "Bot:1" ] && ok "a Bot signed in is who authz.principal() says" || bad "authz.principal(), a Bot" "$got"
  run --db "dbname=$DB4" bench --people 1 --rounds 1
  case "$rc $out" in *failed*|*"does not exist"*) bad "bench" "$out";;
    "0 1 rounds as 1 people"*"authz.list Folder view "*"read public.Log "*) ok "bench: its people read from tables named with capitals";; *) bad "bench" "$out";; esac
  got=$(R -c "SELECT added || '|' || removed FROM authz.sync_members('Squad', '(1,red)', 'member', ARRAY['2', '3'])" \
         -c "SELECT string_agg(\"userId\"::text, ' ' ORDER BY \"userId\") FROM \"SquadMember\"" | paste -sd' ')
  [ "$got" = "2|0 2 3" ] && ok "sync a squad keyed by two columns named with capitals: its members are the list" || bad "sync_members, Squad" "$got"
  run --db "dbname=$DB4" why --as user:4 Squad '(1,red)' gather
  case "$out" in *"would be granted by:"*"add user 4 to public.SquadMember for Squad (1,red)"*) ok "why: a row of SquadMember, the squad's key by its columns";;
    *) bad "why on a squad keyed by two columns" "$out";; esac
  # user 4's row of Watch is active but banned: the where asks both, so both are set, on the row that is there
  run --db "dbname=$DB4" why --as user:4 Squad '(1,red)' see
  case "$out" in *"would be granted by:"*"set isActive = true, isBanned = false on user 4's row of public.Watch for Squad (1,red)"*)
    ok "why: a row of a link table that its where leaves out, its columns set as the where asks";; *) bad "why through Watch" "$out";; esac
  # user 1's row of Watch holds what the where asks already: peek needs the squad's row alone, and Watch is left as it is
  run --db "dbname=$DB4" why --as user:1 Squad '(1,red)' peek
  case "$out" in *Watch*) bad "why through Watch, a row that holds what the where asks" "$out";;
    *"would be granted by:"*"add user 1 to public.SquadMember for Squad (1,red)"*)
      ok "why: a link table's row that holds what its where asks already is no change to make";;
    *) bad "why through Watch, a row that holds what the where asks" "$out";; esac
  # a desk owned by a team (the pair names users or teams): making user 4 its owner sets both columns, and takes the
  # desk from no person (a team is no one who signs in)
  run --db "dbname=$DB4" why --as user:4 Desk 1 use
  case "$out" in *"could not be tried"*) bad "why through a pair, a team its owner now" "$out";;
    *"would be granted by:"*"set ownerType, ownerId of Desk 1 to user 4"*) ok "why: a desk a team owns, given to user 4 by its pair of columns";;
    *) bad "why through a pair, a team its owner now" "$out";; esac
  # desk 2 sits on desk 1 by one row of DeskIn, and on nothing by another: why follows the first only
  run --db "dbname=$DB4" why --as user:4 Desk 2 use
  case "$out" in *None*) bad "why through a link with no other end" "$out";;
    *"would be granted by:"*"set ownerType, ownerId of Desk 1 to user 4"*) ok "why: through the desk below, a row of DeskIn with no other end followed nowhere";;
    *) bad "why through a link with no other end" "$out";; esac
  # a partition made since, of a table with rules named with a capital: apply finds it without row-level security
  R -c 'CREATE TABLE "LogNew" PARTITION OF "Log" FOR VALUES FROM (100) TO (200)' -c 'GRANT SELECT ON "LogNew" TO app_user' >/dev/null
  run --db "dbname=$DB4" apply "$T/more.authz"
  case "$out" in *"more.authz: applied") [ "$(R -c "SELECT relrowsecurity FROM pg_class WHERE oid = '\"LogNew\"'::regclass")" = t ] &&
    ok "a partition of Log made since: applied again, its rows under row-level security" || bad "the new partition's row-level security";;
    *) bad "apply after a partition of Log was made" "$out";; esac
  # a partition of it whose row-level security was turned off since (its triggers all there): found the same way
  R -c 'ALTER TABLE "LogOld" DISABLE ROW LEVEL SECURITY' >/dev/null
  run --db "dbname=$DB4" apply "$T/more.authz"
  case "$out" in *"more.authz: applied") [ "$(R -c "SELECT relrowsecurity FROM pg_class WHERE oid = '\"LogOld\"'::regclass")" = t ] &&
    ok "a partition of Log whose row-level security was turned off: applied again, and on again" || bad "the partition's row-level security, on again";;
    *) bad "apply after a partition of Log lost its row-level security" "$out";; esac;;
  *) bad "apply, the policy with invariants and bots" "$out";; esac
[ -z "${KEEP:-}" ] && dropdb "$DB4"

echo "-- names past ASCII, unquoted (Postgres reads é as a letter): in conditions, their warnings and hints, a named test's SQL"
DB5=authz_capitals_accents
A() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB5" "$@"; }
dropdb --if-exists "$DB5" 2>/dev/null; createdb "$DB5" || exit 1
A >/dev/null <<'SQL'
CREATE TABLE person (id bigint PRIMARY KEY);
CREATE TABLE doc (id bigint PRIMARY KEY, owner_id bigint REFERENCES person, archivé boolean NOT NULL DEFAULT false,
                  année int, étage int, ÉTAT text);   -- ÉTAT is État: Postgres folds ASCII letters alone
CREATE TABLE note (id bigint PRIMARY KEY, doc_id bigint REFERENCES doc, archivé boolean, ÉTAT text);
GRANT SELECT, UPDATE ON person, doc, note TO app_user;
INSERT INTO person VALUES (1);
INSERT INTO doc VALUES (1, 1, false, 2025), (2, 1, true, 2024);
SQL
mkdir -p "$T/accents/db"
printf 'policy   = "db/policy.authz"\ndatabase = "dbname=%s"\ntests    = ["db/tests.authz"]\n[migrations]\ntool = "sql"\ndir  = "db/migrations"\n' "$DB5" > "$T/accents/rowstile.toml"
printf 'app role app_user\n\ntype user = public.person\n\ntype doc = public.doc\n  owner : user = owner_id\n\n  can view = owner and {not archivé and this.étage is null}\n  can peek = {exists (select 1 from note n where n.doc_id = this.id and archivé and ÉTAT = '"'"'x'"'"')}\n\nrules public.doc\n  select : view\n  update : owner and {année > 2000}\n' > "$T/accents/db/policy.authz"
printf 'test "an archived doc is hidden"\n  as user 1 sees 1 {SELECT année FROM doc WHERE année > 2000}\n' > "$T/accents/db/tests.authz"
in_accents() { out=$(cd "$T/accents" && python3 "$ROOT/cli/rowstile_cli.py" "$@" 2>&1); rc=$?; }
in_accents apply
[ $rc -eq 0 ] && is applied && ok "apply: a condition on archivé, and this.étage" || bad "apply, a condition on archivé" "$out"
case "$out" in *"names archivé, a column of public.doc's rows, but reads it from another table the condition names"*"HINT: for the row's, write this.archivé"*)
  ok "... with the warning that the bare archivé in peek is the note's";; *) bad "the warning on a bare archivé" "$out";; esac
case "$out" in *"names État, a column of public.doc's rows, but reads it from another table the condition names"*"HINT: for the row's, write this.État"*)
  ok "... and ÉTAT's, the column État";; *) bad "the warning on a bare ÉTAT" "$out";; esac
in_accents apply; is unchanged && ok "... again: unchanged" || bad "apply again, archivé" "$out"
[ "$(A -c "SET authz.user_id = 1" -c "SET ROLE app_user" -c "SELECT string_agg(id::text, ' ') FROM doc")" = 1 ] &&
  ok "the archived doc is hidden from its owner" || bad "the rows as user 1" "$(A -c "SET authz.user_id = 1" -c "SET ROLE app_user" -c "SELECT * FROM doc" 2>&1)"
in_accents test; case "$out" in *"policy tests passed (1 checks)") ok "test: a named test whose SQL reads année";; *) bad "test, année" "$out";; esac
in_accents migrate; case "$out" in *"the whole policy"*"wrote db/migrations/"*) ok "migrate: the policy, read back statement by statement";; *) bad "migrate, archivé" "$out";; esac
sed 's/{not archivé and this.étage is null}/{not d.archivé}/' "$T/accents/db/policy.authz" > "$T/accents/db/alias.authz"
in_accents apply db/alias.authz
case "$out" in *"HINT: d.archivé names a table only where the query reads one by that name: for the row the condition is about, write this.archivé")
  ok "a condition naming d.archivé: refused, the hint names archivé whole";; *) bad "the hint on d.archivé" "$out";; esac
[ -z "${KEEP:-}" ] && dropdb "$DB5"

echo "-- types named with capitals, inside each other (one inheritance table for the two)"
DB6=authz_capitals_cross
dropdb --if-exists "$DB6" 2>/dev/null; createdb "$DB6" || exit 1; schema "$DB6" || exit 1
printf '%s\n' "app role app_user" "type user = public.User (id int)" "type Folder = public.Folder (id int)" "  owner  : user = ownerId" \
  "  within : Team shared by view" "  can view = owner or within.view" "type Team = public.Team (id int)" \
  "  within : Folder shared by view" "  can view = within.view" > "$T/cross.authz"
run --db "dbname=$DB6" apply "$T/cross.authz"
psql -X -q -At -d "$DB6" -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('Team', '1', 'within', 'Folder', '4')" >/dev/null
got=$(psql -X -q -At -d "$DB6" -c "SELECT string_agg(w, ',') FROM authz.who('Team', '1', 'view') w" 2>&1)
[ $rc -eq 0 ] && [ "$got" = 2 ] && ok "who: Team 1, inside Bo's folder, is viewed by bo, through the table of Folder and Team" || bad "who across Folder and Team" "$got: $out"
got=$(psql -X -q -At -d "$DB6" -c "SET authz.user_id = 2" -c "SELECT concat_ws(',', authz.can('Folder', '4', 'view'), authz.can('Team', '1', 'view'), authz.can('Team', '2', 'view'))" 2>&1)
[ "$got" = "t,t,f" ] && ok "can: bo views her folder and Team 1 inside it, not Team 2" || bad "can across Folder and Team" "$got"
[ -z "${KEEP:-}" ] && dropdb "$DB6"

echo "-- a rule on the row after, on a partitioned table named with a capital"
# Job has a generated column, so the rule's trigger runs after the update; a row the update puts in another partition
# has no AFTER UPDATE row trigger, and the statement's trigger asks the rule of it, finding Job by its quoted name
DB8=authz_capitals_moved
dropdb --if-exists "$DB8" 2>/dev/null; createdb "$DB8" || exit 1; schema "$DB8" || exit 1
psql -X -q -v ON_ERROR_STOP=1 -d "$DB8" \
  -c "CREATE TABLE \"Job\" (id integer NOT NULL, state text NOT NULL DEFAULT 'open', \"ownerId\" integer REFERENCES \"User\",
        done boolean GENERATED ALWAYS AS (state = 'done') STORED, PRIMARY KEY (id, state)) PARTITION BY LIST (state)" \
  -c "CREATE TABLE \"Job_open\" PARTITION OF \"Job\" FOR VALUES IN ('open', 'late')" \
  -c "CREATE TABLE \"Job_done\" PARTITION OF \"Job\" FOR VALUES IN ('done')" \
  -c 'GRANT SELECT, UPDATE ON "Job" TO app_user' -c "INSERT INTO \"Job\" (id, \"ownerId\") VALUES (1, 1), (2, 1)" >/dev/null
printf '%s\n' "type job = public.Job (id int)" "  owner  : user = ownerId" "  viewer : user shared by manage" "  can manage = owner" \
  "  can view = manage or viewer" "rules public.Job" "  select : view" "  update : view" "  update state after : manage" |
  cat tests/prisma.authz - > "$T/moved.authz"
run --db "dbname=$DB8" apply "$T/moved.authz"
case "$out" in *"moved.authz: applied") ;; *) bad "apply with Job" "$out";; esac
psql -X -q -d "$DB8" -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('job', '1', 'viewer', 'user', '2')" >/dev/null
got=$(psql -X -q -At -d "$DB8" -c "SET ROLE app_user" -c "SET authz.user_id = 2" -c "UPDATE \"Job\" SET state = 'done' WHERE id = 1" 2>&1 | head -1)
[ "$got" = "ERROR:  changing state of public.Job 1 needs: manage" ] &&
  ok "a row put in another partition of Job: the rule on the row after is asked of it, and refuses" || bad "the moved row's rule on Job" "$got"
got=$(psql -X -q -At -d "$DB8" -c "SET ROLE app_user" -c "SET authz.user_id = 1" -c "WITH u AS (UPDATE \"Job\" SET state = 'done' WHERE id = 2 RETURNING 1) SELECT count(*) FROM u" \
  -c "SELECT tableoid::regclass FROM \"Job\" WHERE id = 2" 2>&1 | paste -sd' ')
[ "$got" = '1 "Job_done"' ] && ok "... and lets its owner move it" || bad "the owner's move of a Job" "$got"
[ -z "${KEEP:-}" ] && dropdb "$DB8"

echo "-- a type named with a capital, with two trees: one trigger function for a statement on its table"
# edit comes down from the parent alone, view from the parent and from the folders a folder is shown in: two trees,
# whose row triggers call the type's one function by its quoted name
DB9=authz_capitals_trees
dropdb --if-exists "$DB9" 2>/dev/null; createdb "$DB9" || exit 1; schema "$DB9" || exit 1
printf '%s\n' "app role app_user" "type user = public.User (id int)" "type Folder = public.Folder (id int)" "  owner  : user = ownerId" \
  "  parent : Folder = parentId" "  shown  : Folder shared by edit" "  can edit = owner or parent.edit" \
  "  can view = edit or parent.view or shown.view" > "$T/trees.authz"
run --db "dbname=$DB9" apply "$T/trees.authz"
case "$out" in *"trees.authz: applied") ;; *) bad "apply with two trees of Folder" "$out";; esac
psql -X -q -v ON_ERROR_STOP=1 -d "$DB9" -c "INSERT INTO \"Folder\" (id, name, \"ownerId\") VALUES (11, 'top', 1), (13, 'side', 3)" \
  -c "INSERT INTO \"Folder\" (id, name, \"ownerId\", \"parentId\") VALUES (12, 'sub', 2, 11)" \
  -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('Folder', '12', 'shown', 'Folder', '13')" >/dev/null
seen() { psql -X -q -At -d "$DB9" -c "SELECT string_agg(w, ',' ORDER BY w) FROM authz.who('Folder', '12', 'view') w" 2>&1; }
before=$(seen)
psql -X -q -d "$DB9" -c "UPDATE \"Folder\" SET \"parentId\" = NULL WHERE id = 12" -c "DELETE FROM \"Folder\" WHERE id = 13" >/dev/null 2>&1
got="$before / $(seen) / $(psql -X -q -At -d "$DB9" -c "SELECT authz.verify()" 2>&1)"
[ "$got" = "1,2,3 / 2 / t" ] && ok "Folder's two trees follow a move and a delete, through the type's one trigger function" ||
  bad "two trees of Folder" "$got: $out"
[ -z "${KEEP:-}" ] && dropdb "$DB9"

echo "-- a team's members by a column named with a capital, and a refusal through a link table named with capitals"
# who reads a board: its owner, and the members of the team its column teamId names (read from Board by its quoted
# name); a change refused says why, following the link table BoardFolder to the folders (read by its quoted name)
DB10=authz_capitals_board
dropdb --if-exists "$DB10" 2>/dev/null; createdb "$DB10" || exit 1; schema "$DB10" || exit 1
psql -X -q -v ON_ERROR_STOP=1 -d "$DB10" \
  -c 'CREATE TABLE "Board" (id integer PRIMARY KEY, "ownerId" integer NOT NULL REFERENCES "User", "teamId" integer REFERENCES "Team")' \
  -c 'CREATE TABLE "BoardFolder" ("boardId" integer REFERENCES "Board", "folderId" integer REFERENCES "Folder", PRIMARY KEY ("boardId", "folderId"))' \
  -c 'GRANT SELECT, UPDATE ON "Board" TO app_user' -c 'GRANT SELECT ON "BoardFolder" TO app_user' \
  -c 'INSERT INTO "Board" VALUES (1, 1, 1)' -c 'INSERT INTO "BoardFolder" VALUES (1, 4)' \
  -c 'CREATE TABLE "BoardArchive" () INHERITS ("Board")' -c 'INSERT INTO "BoardArchive" VALUES (2, 1, NULL)' >/dev/null
# (a policy of its own, small: each permission it has is asked below, through authz.can, authz.explain and authz.who)
printf '%s\n' "app role app_user" "type user = public.User (id int)" "type team = public.Team (id int)" \
  "  member : user = public.TeamMember(teamId -> userId)" "type folder = public.Folder (id int)" "  owner : user = ownerId" \
  "  can edit = owner" "type board = public.Board (id int)" "  owner  : user = ownerId" "  crew   : team#member = teamId" \
  "  folder : folder = public.BoardFolder(boardId -> folderId)" "  viewer : user shared by view" \
  "  can view = owner or crew or folder.edit or viewer" \
  "rules public.Board" "  select : view" "  update : owner or folder.edit" > "$T/board.authz"
run --db "dbname=$DB10" apply "$T/board.authz"
case "$out" in *"board.authz: applied") ;; *) bad "apply with Board" "$out";; esac
got=$(psql -X -q -At -d "$DB10" -c "SELECT string_agg(w, ',' ORDER BY w) FROM authz.who('board', '1', 'view') w" \
  -c "SELECT string_agg(w, ',' ORDER BY w) FROM authz.who('folder', '4', 'edit') w" \
  -c "SET ROLE app_user" -c "SET authz.user_id = 3" -c "SELECT authz.can('board', '1', 'view') AND NOT authz.can('folder', '4', 'edit')" \
  -c "SELECT string_agg(left(l, 3), ',') FROM ((SELECT l FROM authz.explain('board', '1', 'view') l LIMIT 1) UNION ALL (SELECT l FROM authz.explain('folder', '4', 'edit') l LIMIT 1)) x" 2>&1 | paste -sd' ')
[ "$got" = "1,2,3 2 t yes,no " ] && ok "who reads a board: its owner, the members of the team its column teamId names, and who edits its folder" ||
  bad "who of a board" "$got"
got=$(psql -X -q -d "$DB10" -c "SET ROLE app_user" -c "SET authz.user_id = 1" -c 'UPDATE "Board" SET "ownerId" = 2 WHERE id = 1' 2>&1)
case "$got" in *"no explanation"*) bad "a refused change to a board, explained" "$got";;
  *"folder.edit"*) ok "... its owner giving it away is refused, and the refusal follows BoardFolder to the folder";;
  *) bad "a refused change to a board, explained" "$got";; esac
got=$(psql -X -q -At -d "$DB10" -c "SET ROLE app_user" -c "SET authz.user_id = 2" \
  -c "SELECT '  yes  folder.edit' = ANY (authz.explain_rule('public.Board', 'update', '1'))" 2>&1)
[ "$got" = t ] && ok "... and the folder's owner may update it: explain_rule says so, through BoardFolder" || bad "explain_rule of a board's update" "$got"
# a pending request for the board stored in BoardArchive, emptied: it is cancelled. BoardArchive is the only table
# under another here (nothing is partitioned, whose indexes would be too), so the trigger finds it by Board's oid alone
got=$(psql -X -q -At -d "$DB10" -c "SET ROLE app_user" -c "SET authz.user_id = 3" -c "SELECT authz.request_access('board', '2', 'viewer', 'to see it')" \
  -c "RESET ROLE" -c "SELECT count(*) FROM authz.requests WHERE status = 'pending'" -c 'TRUNCATE "BoardArchive"' \
  -c "SELECT count(*) FROM authz.requests WHERE status = 'pending'" 2>&1 | tail -2 | paste -sd' ')
[ "$got" = "1 0" ] && ok "... the table under Board emptied: the pending request for a board stored there is cancelled" ||
  bad "a request for a board in an emptied table under Board" "$got"
[ -z "${KEEP:-}" ] && dropdb "$DB10"

echo "-- the sync index over a table named with capitals"
# lint finds the governed tables by their quoted names: Folder, given to the sync role (by the superuser: the owner
# may give a table only to a role it may act as)
DB7=authz_capitals_sync
psql -X -q -d postgres -c 'DO $o$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = $$authz_capitals_sync$$) THEN CREATE ROLE authz_capitals_sync NOLOGIN; END IF;
  END $o$' >/dev/null
dropdb --if-exists "$DB7" 2>/dev/null; createdb "$DB7" || exit 1; schema "$DB7" || exit 1
# Tag, keyed by a column named with a capital, is mirrored (for PowerSync): its rows, each with its readers
psql -X -q -v ON_ERROR_STOP=1 -d "$DB7" -c 'CREATE TABLE "Tag" ("tagId" integer PRIMARY KEY, "ownerId" integer NOT NULL REFERENCES "User")' \
  -c 'CREATE INDEX ON "Tag" ("ownerId")' -c 'GRANT SELECT, INSERT, UPDATE, DELETE ON "Tag" TO app_user' \
  -c 'INSERT INTO "Tag" VALUES (7, 1), (8, 2)' \
  -c 'CREATE TABLE "TagFolder" ("tagId" integer REFERENCES "Tag", "folderId" integer REFERENCES "Folder", PRIMARY KEY ("tagId", "folderId"))' \
  -c 'CREATE INDEX ON "TagFolder" ("folderId")' -c 'GRANT SELECT ON "TagFolder" TO app_user' >/dev/null
printf '%s\n' "type tag = public.Tag (tagId int)" "  owner : user = ownerId" "  folder : folder = public.TagFolder(tagId -> folderId)" \
  "  can view = owner or folder.view" "rules public.Tag" "  select : view" \
  "sync role authz_capitals_sync" "sync public.Folder : view" "sync public.Note : view" "sync public.Tag : view mirrored" | cat tests/prisma.authz - > "$T/synced.authz"
run --db "dbname=$DB7" apply "$T/synced.authz"
case "$out" in *"synced.authz: applied") ;; *) bad "apply with Folder synced" "$out";; esac
got=$(psql -X -q -At -d "$DB7" -c 'SELECT string_agg("tagId" || $$ $$ || "ownerId" || $$ $$ || readers, $$, $$ ORDER BY "tagId") FROM authz_sync.tag__mirror' 2>&1)
[ "$got" = '7 1 ["user:1"], 8 2 ["user:2"]' ] && ok "a mirrored table keyed by a column named with a capital: its mirror holds its rows, each with its readers" ||
  bad "the mirror of Tag" "$got"
psql -X -q -d "$DB7" -c 'UPDATE "Tag" SET "ownerId" = 3 WHERE "tagId" = 8' >/dev/null
got=$(psql -X -q -At -d "$DB7" -c 'SELECT readers FROM authz_sync.tag__mirror WHERE "tagId" = 8' -c "SELECT authz.sync_verify()" 2>&1 | paste -sd' ')
[ "$got" = '["user:3"] t' ] && ok "... its owner changed: the mirror row's readers follow, and the index matches a rebuild (sync_verify reads Tag by its quoted name)" ||
  bad "the mirror of Tag after a change, and sync_verify" "$got"
# a folder shared: the notes in it, which name it in a column of Note's, are worked out again (Note read by its quoted
# name), and the tags in it, which TagFolder links to it (TagFolder read by its quoted name)
psql -X -q -d "$DB7" -c 'INSERT INTO "TagFolder" VALUES (7, 4)' >/dev/null
got=$(psql -X -q -At -d "$DB7" -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('folder', '4', 'viewer', 'user', '3')" \
  -c "SELECT EXISTS (SELECT 1 FROM authz_sync.note__readers r JOIN authz_sync.keys k ON k.key = r.key WHERE r.id = 3 AND k.principal_type = 'user' AND k.principal_id = '3')" \
  -c "SELECT readers::jsonb ? 'user:3' FROM authz_sync.tag__mirror WHERE \"tagId\" = 7" -c "SELECT authz.sync_verify()" 2>&1 | paste -sd' ')
[ "$got" = 't t t' ] && ok "a folder shared: the readers of the notes in it follow, through the column that names it, and of the tags, through the link table" ||
  bad "a note's and a tag's readers after its folder is shared" "$got"
# a table that inherits from Tag, emptied: the rows stored there leave the mirror (found by the key named with a capital)
got=$(psql -X -q -At -d "$DB7" -c 'CREATE TABLE "TagArchive" () INHERITS ("Tag")' 2>&1)
run --db "dbname=$DB7" apply "$T/synced.authz"
got="$got$(psql -X -q -At -d "$DB7" -c 'INSERT INTO "TagArchive" VALUES (9, 1)' -c 'TRUNCATE "TagArchive"' \
  -c 'SELECT string_agg("tagId"::text, $$ $$ ORDER BY "tagId") FROM authz_sync.tag__mirror' -c "SELECT authz.sync_verify()" 2>&1 | paste -sd' ')"
[ "$got" = '7 8 t' ] && ok "... a table that inherits from Tag emptied: its rows leave the mirror" || bad "TRUNCATE of a table under Tag" "$got: $out"
if [ -n "${PGSUPERUSER:-}" ]; then
  psql -X -q -U "$PGSUPERUSER" -d "$DB7" -c 'ALTER TABLE "Folder" OWNER TO authz_capitals_sync' >/dev/null
  got=$(psql -X -q -At -d "$DB7" -c "SELECT object FROM authz.lint() WHERE severity = 'error' AND problem LIKE 'is owned by the sync role%'")
  [ "$got" = 'public."Folder"' ] && ok "lint finds Folder, synced and owned by the sync role, by its quoted name" ||
    bad "lint, Folder owned by the sync role" "$got"
else
  ok "lint finds Folder, synced and owned by the sync role, by its quoted name (skipped: needs PGSUPERUSER)"
fi
[ -z "${KEEP:-}" ] && dropdb "$DB7"

rm -rf "$T"
[ -z "${KEEP:-}" ] && dropdb "$DB" && dropdb "$DB2"
if [ $fails -eq 0 ]; then echo "capitals: all passed"; else echo "capitals: $fails failed"; exit 1; fi
