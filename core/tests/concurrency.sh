#!/bin/bash
# concurrency.sh: two sessions changing the folder tree at the same time.
#   PGHOST=... PGPORT=... PGUSER=... tests/concurrency.sh [database]
# Each case resets the example app, races two psql sessions, then checks that
# the closure tables still match a rebuild and that no loop slipped through. The last cases, each in a database of
# its own, check what a write waits on and when: a write to another tree (it doesn't wait), a statement that changes
# no row of a tree of several types (it takes no lock), conditions that read their tree's own table (checked again
# after a write there), and a role changed while it is given.
set -u
cd "$(dirname "$0")/.."
DB=${1:-authz_concurrency}
T=$(mktemp -d)
. tests/races.sh
# whatever way the suite ends: the sessions it left running, its databases and its files
cleanup() { stop_sessions; for d in "$DB" "${DB}_cross" "${DB}_two" "${DB}_both" "${DB}_self" "${DB}_roles"; do dropdb --force --if-exists "$d" 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
dropdb --if-exists "$DB" 2>/dev/null; createdb "$DB" || exit 1
fails=0
out=$T/out
python3 compile_policy.py example/docs.authz > "$T/docs.sql" || exit 1

reset() {
  psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f example/app_schema.sql >/dev/null 2>&1 &&
  psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f "$T/docs.sql" >/dev/null 2>&1 && race || { echo "setup failed"; exit 1; }
}
check() {   # $1 = label, $2 = SQL that must return t
  if [ "$(psql -X -Atq -d "$DB" -c "$2")" = "t" ]; then echo "ok    $1"; else echo "FAIL  $1"; fails=$((fails + 1)); fi
}
expect_in_a() {   # $1 = label, $2 = text session A must have printed
  if grep -q "$2" "$out"; then echo "ok    $1"; else echo "FAIL  $1 (session A said: $(tr '\n' ' ' < "$out"))"; fails=$((fails + 1)); fi
}

echo "-- 1. REPEATABLE READ: add a folder under a folder someone else just moved"
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT count(*) FROM app.folders;   -- snapshot taken here
$HOLD;
INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES (60, 1, 4, 1, 'under Design');
COMMIT;
SQL
held authz_conc_a
psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = 20 WHERE id = 4"   # Design into Globex
go; wait
expect_in_a "the late writer gets a serialization error (the app retries)" "could not serialize access"
check "inheritance tables match a rebuild" "SELECT authz.verify()"
check "no stale folder 60" "SELECT NOT EXISTS (SELECT 1 FROM app.folders WHERE id = 60)"
# ... moved by a write that takes the whole type (the limit at 0, in its own transaction alone): it updates the type's
# row, which the one row's write shares at this level, so the late writer fails the same way
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT count(*) FROM app.folders;   -- snapshot taken here
$HOLD;
INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES (60, 1, 4, 1, 'under Design');
COMMIT;
SQL
held authz_conc_a
psql -X -q -d "$DB" -c "BEGIN" -c "INSERT INTO authz.settings VALUES ('tree_lock_limit', '0')" \
  -c "UPDATE app.folders SET parent_id = 20 WHERE id = 4" -c "DELETE FROM authz.settings WHERE key = 'tree_lock_limit'" -c "COMMIT"
go; wait
expect_in_a "... and so after a move that took the whole type" "could not serialize access"
check "inheritance tables match a rebuild" "SELECT authz.verify()"

echo "-- 2. REPEATABLE READ: two moves that together would make a loop"
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT count(*) FROM app.folders;
$HOLD;
UPDATE app.folders SET parent_id = 2 WHERE id = 4;   -- Design into Handbook
COMMIT;
SQL
held authz_conc_a
psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = 4 WHERE id = 2"   # Handbook into Design
go; wait
expect_in_a "the late writer gets a serialization error" "could not serialize access"
check "inheritance tables match a rebuild" "SELECT authz.verify()"
check "no loop" "SELECT NOT (EXISTS (SELECT 1 FROM app.folders WHERE id = 4 AND parent_id = 2)
                             AND EXISTS (SELECT 1 FROM app.folders WHERE id = 2 AND parent_id = 4))"

echo "-- 3. READ COMMITTED: the same two moves"
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN;
UPDATE app.folders SET parent_id = 2 WHERE id = 4;
$HOLD;
COMMIT;
SQL
held authz_conc_a
PGAPPNAME=authz_conc_b psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = 4 WHERE id = 2" > "$out.b" 2>&1 &
blocked authz_conc_b
go; wait
if grep -q "cannot be moved inside itself" "$out.b"; then echo "ok    the second move waits, then is refused"; else echo "FAIL  second move: $(cat "$out.b")"; fails=$((fails + 1)); fi
check "inheritance tables match a rebuild" "SELECT authz.verify()"

echo "-- 4. READ COMMITTED: unrelated moves at the same time both succeed"
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN;
UPDATE app.folders SET parent_id = 2 WHERE id = 4;
$HOLD;
COMMIT;
SQL
held authz_conc_a
# the second move touches nothing the first does, so it doesn't wait for it (a wait would end it: lock_timeout)
PGAPPNAME=authz_conc_b PGOPTIONS="-c lock_timeout=5s" psql -X -q -d "$DB" \
  -c "UPDATE app.folders SET parent_id = 20 WHERE id = 6" > "$out.b" 2>&1
if [ ! -s "$out.b" ] && until_waits authz_conc_a PgSleep; then
  echo "ok    the second move is done while the first one's transaction is still open"
else
  echo "FAIL  a move waited for a move to another part of the tree: $(head -c 300 "$out.b")"; fails=$((fails + 1))
fi
go; wait
check "both moves are in" "SELECT (SELECT parent_id FROM app.folders WHERE id = 4) = 2 AND (SELECT parent_id FROM app.folders WHERE id = 6) = 20"
check "inheritance tables match a rebuild" "SELECT authz.verify()"

echo "-- 4b. a move finds a folder made under it while it waited, and that folder's lock row is held"
# The move must not wait for a lock row below ones it holds (two writes could then wait for each other): it lets go
# of all it took and takes them again in order. Folders are chosen by where their lock rows stand: the new folder's
# first, then the moved folder's, its two folders' and the target's.
reset
LOCKS=$(psql -X -Atq -d "$DB" -c "SELECT c.oid::regclass FROM pg_class c WHERE c.relnamespace = 'authz_int'::regnamespace AND c.relkind = 'r' AND c.relname LIKE 'tree\_locks\_%'")
nk=${LOCKS##*tree_locks_}; STRIPES=${nk%_*}; BORN=${nk#*_}
read -r y m p q t <<< "$(psql -X -Atq -F ' ' -d "$DB" -c "SELECT x.ids[1], x.ids[2], x.ids[3], x.ids[4], x.ids[5] FROM (
  SELECT array_agg(c.id ORDER BY c.s) AS ids FROM (SELECT DISTINCT ON (s) g AS id, hashtext(g::text) & ($STRIPES - 1) AS s
    FROM generate_series(1000, 1999) g ORDER BY s, g LIMIT 5) c) x")"
slot() { psql -X -Atq -d "$DB" -c "SELECT (hashtext('$1') & ($STRIPES - 1)) * ($BORN + 1)"; }
# a session of the suite's that holds a lock row until its end ($1 its name and its pipe, $2 the slot; RACE_DB the
# database, else DB, and LOCK_TYPE the type, else folder)
holds() {
  mkfifo "$T/$1"
  PGAPPNAME=authz_conc_$1 psql -X -q -d "${RACE_DB:-$DB}" < "$T/$1" > /dev/null 2>&1 &
  eval "exec $3> \"$T/$1\""
  echo "BEGIN; SELECT 1 FROM $LOCKS WHERE type = '${LOCK_TYPE:-folder}' AND slot = $2 FOR UPDATE;" >&"$3"
  for _ in $(seq 240); do
    [ "$(psql -X -Atq -d "${RACE_DB:-$DB}" -c "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
          AND application_name = 'authz_conc_$1' AND state = 'idle in transaction'")" = 1 ] && return 0
    sleep 0.25
  done
  echo "FAIL  the session $1 didn't take its lock row within a minute"; fails=$((fails + 1))
}
# ...and lets it go ($1 its name, $2 its pipe's number): told to end (the sessions started since hold the pipe open
# too, so closing it here would not), and gone from the server before the suite goes on
lets_go() {
  printf 'ROLLBACK;\n\\q\n' >&"$2"
  eval "exec $2>&-"
  for _ in $(seq 240); do
    [ "$(psql -X -Atq -d "${RACE_DB:-$DB}" -c "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
          AND application_name = 'authz_conc_$1'")" = 0 ] && return 0
    sleep 0.25
  done
  echo "FAIL  the session $1 didn't end within a minute"; fails=$((fails + 1))
}
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES
  ($m, 1, 1, 1, 'moved'), ($p, 1, $m, 1, 'in it'), ($q, 1, $m, 1, 'in it too'), ($t, 1, 1, 1, 'target')" || fails=$((fails + 1))
holds h1 "$(slot "$p")" 7
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = $t WHERE id = $m" > "$out" 2>&1 &
blocked authz_conc_a            # it holds its own lock row, and waits for the first folder's in it
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES ($y, 1, $q, 1, 'late')" || fails=$((fails + 1))
holds h2 "$(slot "$y")" 8
lets_go h1 7
blocked authz_conc_a            # its walk found the late folder, whose lock row is held
free=$(psql -X -Atq -d "$DB" -c "SELECT count(*) FROM (SELECT 1 FROM $LOCKS WHERE type = 'folder'
  AND slot IN ($(slot "$m"), $(slot "$p"), $(slot "$q")) FOR UPDATE NOWAIT) x" 2>&1)
[ "$free" = 3 ] && echo "ok    a move that waits for the lock row of a folder made under it meanwhile holds none of those it had taken" ||
  { echo "FAIL  the move waits holding lock rows it took before: $(echo "$free" | head -c 200)"; fails=$((fails + 1)); }
lets_go h2 8
wait
check "the move is in, with the late folder below it, and the inheritance tables match a rebuild" \
  "SELECT (SELECT parent_id FROM app.folders WHERE id = $m) = $t AND authz.verify()
     AND EXISTS (SELECT 1 FROM authz_int.\"folder__parent__tree\" WHERE descendant = $y AND ancestor = $t)"

echo "-- 4c. READ COMMITTED: a write to the whole type, waiting, is not passed by writes that come after it"
# A write of more objects than the limit locks every stripe of the type to update. Postgres gives a row shared to a
# session that asks while another waits to update it, so writes that share a stripe one after another, each before
# the last ends, would keep the whole type's write waiting for ever (the nightly of 2026-12-02: 552 s, and one
# stopped at 600). A write that comes after it waits for it. Folders are chosen by where their lock rows stand: the
# third write's own stripe after the first's and its folder's, so that the whole type's write hasn't reached it yet
reset
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "INSERT INTO authz.settings VALUES ('tree_lock_limit', '1')" || fails=$((fails + 1))
read -r x a b <<< "$(psql -X -Atq -F ' ' -d "$DB" -c "WITH s AS (
    SELECT g AS id, hashtext(g::text) & ($STRIPES - 1) AS s, (hashtext(g::text) >> 12) & ($BORN - 1) AS born
    FROM generate_series(2000, 2999) g)
  SELECT x.id, a.id, b.id FROM s x, s a, s b
  WHERE x.s < 300 AND a.s < 300 AND x.s <> a.s AND b.s > 600 AND a.born <> b.born
  ORDER BY x.id, a.id, b.id LIMIT 1")"
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES
  ($x, 1, 1, 1, 'shared'), (3001, 1, 1, 1, 'moved whole'), (3002, 1, 3001, 1, 'in it'), (3003, 1, 1, 1, 'target')" ||
  fails=$((fails + 1))
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN;
INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES ($a, 1, $x, 1, 'first');
$HOLD;
COMMIT;
SQL
held authz_conc_a
PGAPPNAME=authz_conc_w psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = 3003 WHERE id = 3001" > "$out.w" 2>&1 &
blocked authz_conc_w            # two folders, over the limit: the whole type, behind the first write
PGAPPNAME=authz_conc_b psql -X -q -d "$DB" \
  -c "INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES ($b, 1, $x, 1, 'third')" > "$out.b" 2>&1 &
third=$!
until_waits authz_conc_b Lock & waiting=$!
while kill -0 "$waiting" 2>/dev/null && kill -0 "$third" 2>/dev/null; do sleep 0.1; done
# (the third write done first: it didn't wait, and the wait for it to is over)
kill -0 "$waiting" 2>/dev/null && kill "$waiting" 2>/dev/null
if wait "$waiting"; then
  echo "ok    a write that comes after a write to the whole type waits for it"
else
  echo "FAIL  a write passed a write to the whole type waiting before it: $(head -c 300 "$out.b")"; fails=$((fails + 1))
fi
go; wait
check "the three writes are in, and the inheritance tables match a rebuild" \
  "SELECT (SELECT count(*) FROM app.folders WHERE id IN ($a, $b)) = 2
     AND (SELECT parent_id FROM app.folders WHERE id = 3001) = 3003 AND authz.verify()"
psql -X -q -d "$DB" -c "DELETE FROM authz.settings WHERE key = 'tree_lock_limit'"

echo "-- 5. sharing a file while someone deletes it"
reset
psql -X -q -d "$DB" -c "INSERT INTO app.files (id, folder_id, owner_id, name) VALUES (40, 4, 1, 'doomed.md')"
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN;
DELETE FROM app.files WHERE id = 40;
$HOLD;
COMMIT;
SQL
held authz_conc_a
PGAPPNAME=authz_conc_b psql -X -q -d "$DB" -c "SET ROLE app_user; SET authz.user_id = 1; SELECT authz.share('file', 40, 'viewer', 'user', 4)" > "$out.b" 2>&1 &
blocked authz_conc_b
go; wait
if grep -q "you cannot share file 40" "$out.b"; then echo "ok    the share waits for the delete, then is refused"; else echo "FAIL  share: $(cat "$out.b")"; fails=$((fails + 1)); fi
check "no share is left on the deleted id" "SELECT NOT EXISTS (SELECT 1 FROM authz.shares WHERE object_type = 'file' AND object_id = '40')"

# A transaction at level $1 takes its snapshot, then waits while another session runs $3 (and commits), then
# runs $2 and commits. Its snapshot can't see the other's share: it must fail to serialize (and change nothing), never
# commit and leave the share on a row that is gone. $4: what the check is called.
stale() {
  PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN ISOLATION LEVEL $1;
SELECT count(*) FROM app.orgs;
$HOLD;
$2;
COMMIT;
SQL
  held authz_conc_a
  psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -c "SET ROLE app_user" -c "SET authz.user_id = 1" -c "$3" > "$out.b" 2>&1 \
    || { echo "FAIL  $4: the share: $(tr '\n' ' ' < "$out.b")"; fails=$((fails + 1)); }
  go; wait
  expect_in_a "$4: the writer with the older snapshot gets a serialization error" "could not serialize access due to concurrent update"
  check "$4: no share is left on a row that is gone" "SELECT NOT EXISTS (SELECT 1 FROM authz.shares g
    WHERE (g.object_type = 'file' AND NOT EXISTS (SELECT 1 FROM app.files x WHERE x.id::text = g.object_id))
       OR (g.subject_type = 'user' AND NOT EXISTS (SELECT 1 FROM app.users x WHERE x.id::text = g.subject_id)))"
}

echo "-- 6. REPEATABLE READ: a file deleted while it is shared"
reset
psql -X -q -d "$DB" -c "INSERT INTO app.files (id, folder_id, owner_id, name) VALUES (40, 4, 1, 'doomed.md')"
stale "REPEATABLE READ" "DELETE FROM app.files WHERE id = 40" "SELECT authz.share('file', 40, 'viewer', 'user', 4)" \
  "a delete with an older snapshot"
check "the file and its share are both still there" "SELECT EXISTS (SELECT 1 FROM app.files WHERE id = 40)
  AND EXISTS (SELECT 1 FROM authz.shares WHERE object_type = 'file' AND object_id = '40' AND subject_id = '4')"

echo "-- 7. REPEATABLE READ: a file given a new id while it is shared"
reset
psql -X -q -d "$DB" -c "INSERT INTO app.files (id, folder_id, owner_id, name) VALUES (40, 4, 1, 'doomed.md')"
stale "REPEATABLE READ" "UPDATE app.files SET id = 41 WHERE id = 40" "SELECT authz.share('file', 40, 'viewer', 'user', 4)" \
  "a new id with an older snapshot"

echo "-- 8. SERIALIZABLE: a user deleted while a file is shared with them, by a session in READ COMMITTED"
reset
psql -X -q -d "$DB" -c "INSERT INTO app.users VALUES (8, 'hal')"
stale "SERIALIZABLE" "DELETE FROM app.users WHERE id = 8" "SELECT authz.share('file', 11, 'viewer', 'user', 8)" \
  "the user deleted with an older snapshot"

echo "-- 9. REPEATABLE READ: the files emptied while one is shared"
reset
stale "REPEATABLE READ" "TRUNCATE app.files" "SELECT authz.share('file', 11, 'viewer', 'user', 4)" \
  "TRUNCATE with an older snapshot"

echo "-- 10. READ COMMITTED: breaking the glass on a folder while it is deleted"
reset
psql -X -q -d "$DB" -c "INSERT INTO app.folders (id, org_id, parent_id, owner_id, name) VALUES (40, 1, 4, 1, 'doomed')"
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN;
DELETE FROM app.folders WHERE id = 40;
$HOLD;
COMMIT;
SQL
held authz_conc_a
PGAPPNAME=authz_conc_b psql -X -q -d "$DB" -c "SET ROLE app_user" -c "SET authz.user_id = 3" \
  -c "SELECT authz.break_glass('folder', 40, 'viewer', 'an outage')" > "$out.b" 2>&1 &
blocked authz_conc_b
go; wait
if grep -q "you cannot break the glass on folder 40" "$out.b"; then echo "ok    breaking the glass waits for the delete, then is refused"; else echo "FAIL  break_glass: $(tr '\n' ' ' < "$out.b")"; fails=$((fails + 1)); fi
check "no share is left on the deleted folder" "SELECT NOT EXISTS (SELECT 1 FROM authz.shares WHERE object_type = 'folder' AND object_id = '40')"

echo "-- 11. REPEATABLE READ: a folder renamed while another is moved"
# a write that changes nothing the tree follows takes no tree lock: the older snapshot is no reason to fail
reset
PGAPPNAME=authz_conc_a psql -X -q -d "$DB" > "$out" 2>&1 <<SQL &
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT count(*) FROM app.folders;   -- snapshot taken here
$HOLD;
UPDATE app.folders SET name = 'Design 2' WHERE id = 4;
COMMIT;
SQL
held authz_conc_a
psql -X -q -d "$DB" -c "UPDATE app.folders SET parent_id = 20 WHERE id = 6"
go; wait
check "the rename commits beside the move, with no serialization error" \
  "SELECT (SELECT name FROM app.folders WHERE id = 4) = 'Design 2' AND (SELECT parent_id FROM app.folders WHERE id = 6) = 20"
check "inheritance tables match a rebuild" "SELECT authz.verify()"

echo "-- a write to one tree doesn't wait for a write to another's (each takes its own types' lock)"
X="${DB}_cross"
dropdb --if-exists "$X" 2>/dev/null; createdb "$X" || exit 1
python3 compile_policy.py tests/cross.authz > "$T/cross.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -f tests/cross_schema.sql >/dev/null &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -f "$T/cross.sql" >/dev/null &&
  psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "INSERT INTO cx.users VALUES (1, 'a')" -c "INSERT INTO cx.regions (id, chief_id) VALUES (1, 1), (2, 1)" \
    -c "INSERT INTO cx.folders (id, owner_id) VALUES (1, 1), (2, 1)" >/dev/null || { echo "setup failed (cross)"; exit 1; }
# session A links region 2 under region 1 and holds its transaction open; B moves a folder meanwhile
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "INSERT INTO cx.region_links VALUES (2, 1)" -c "$HOLD" -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
got=$(psql -X -q -At -d "$X" -c "SET lock_timeout = '1s'" -c "UPDATE cx.folders SET parent_type = 'folder', parent_id = 1 WHERE id = 2" 2>&1)
RACE_DB=$X go; wait
if [ -z "$got" ]; then echo "ok    a folder moved while a region's link is written, without waiting"
else echo "FAIL  a folder moved while a region's link is written: $got"; fails=$((fails + 1)); fi
[ "$(psql -X -Atq -d "$X" -c "SELECT authz.verify()")" = t ] && echo "ok    ... and both trees match a rebuild" ||
  { echo "FAIL  the trees after the two writes"; fails=$((fails + 1)); }
# the folders' conditions read another table (cx.frozen), not cx.folders: a write to a folder that changes nothing
# the tree follows checks them again on no row, so it takes no lock of the tree
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "UPDATE cx.folders SET parent_type = NULL, parent_id = NULL WHERE id = 2" -c "$HOLD" \
  -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
got=$(psql -X -q -At -d "$X" -c "SET lock_timeout = '1s'" -c "UPDATE cx.folders SET owner_id = NULL WHERE id = 1" 2>&1)
RACE_DB=$X go; wait
if [ -z "$got" ]; then echo "ok    a folder given another owner while a folder's move is held open, without waiting"
else echo "FAIL  a folder given another owner while a folder's move is held open: $got"; fails=$((fails + 1)); fi
# a placement moved to another folder: one refresh of its old and new folders' contents, so one entry in the feed
# for each of the two trees the placements are links of
psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "INSERT INTO cx.projects (id, lead_id) VALUES (1, 1)" \
  -c "INSERT INTO cx.placements VALUES (1, 1)" >/dev/null
pos=$(psql -X -Atq -d "$X" -c "SELECT max(pos) FROM authz.changes")
psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "UPDATE cx.placements SET folder_id = 2 WHERE project_id = 1"
got=$(psql -X -Atq -d "$X" -c "SELECT string_agg(object_type || ' ' || array_to_string(object_ids, ','), '; ' ORDER BY pos)
                                FROM authz.changes WHERE pos > $pos AND cause = 'inheritance'")
[ "$got" = "project 1; project 1" ] && echo "ok    a placement moved to another folder: one feed entry for each tree" ||
  { echo "FAIL  a placement moved to another folder, the feed's entries: $got"; fails=$((fails + 1)); }
dropdb "$X"; rm -f "$T/cross.sql"

echo "-- a statement that changes no row of a tree of several types takes no lock of it"
# folders in folders or in projects, projects in folders: one tree of two types, and no other tree on them. A
# project updated by a statement that matches none doesn't wait for a folder's move held open
X="${DB}_two"
dropdb --if-exists "$X" 2>/dev/null; createdb "$X" || exit 1
cat > "$T/two.authz" <<'POLICY'
app role app_user
type user = ms.users
type project = ms.projects
  parent : folder = folder_id
  owner  : user   = owner_id
  can view = owner or parent.view
type folder = ms.folders
  parent : folder, project = (parent_type, parent_id)
  owner  : user = owner_id
  can view = owner or parent.view
rules ms.folders
  select : view
POLICY
python3 compile_policy.py "$T/two.authz" > "$T/two.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "CREATE SCHEMA ms" \
    -c "CREATE TABLE ms.users (id bigint PRIMARY KEY)" \
    -c "CREATE TABLE ms.folders (id bigint PRIMARY KEY, parent_type text, parent_id bigint, owner_id bigint)" \
    -c "CREATE TABLE ms.projects (id bigint PRIMARY KEY, folder_id bigint, owner_id bigint)" \
    -c "INSERT INTO ms.users VALUES (1)" -c "INSERT INTO ms.folders (id, owner_id) VALUES (1, 1), (2, 1)" \
    -c "INSERT INTO ms.projects VALUES (1, NULL, 1)" -f "$T/two.sql" >/dev/null || { echo "setup failed (two)"; exit 1; }
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "UPDATE ms.folders SET parent_type = 'folder', parent_id = 1 WHERE id = 2" -c "$HOLD" \
  -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
got=$(psql -X -q -At -d "$X" -c "SET lock_timeout = '1s'" -c "UPDATE ms.projects SET owner_id = owner_id WHERE id = 99" 2>&1)
RACE_DB=$X go; wait
if [ -z "$got" ]; then echo "ok    a project update that changes none doesn't wait for a folder's move"
else echo "FAIL  a project update that changes none, while a folder is moved: $got"; fails=$((fails + 1)); fi
dropdb "$X"; rm -f "$T/two.authz" "$T/two.sql"

echo "-- two trees of one type whose links differ: a statement's one trigger asks for the lock rows of both, once"
# A node's edit comes down from its parent; its view from its parent and from the nodes it is shown in. So the
# type has two trees, and the type's trigger runs the one through parent alone first (by their names), whose
# refresh takes the lock rows of both. A move of m, which s is shown in, writes m in the first tree, and m and s in
# the second. Were each tree to ask for its own lock rows, the move would take m's and then wait for s's, which
# stands before it: two such statements could wait for each other. Nodes are chosen by where their lock rows stand: s first, then m, then the target.
X="${DB}_both"
dropdb --if-exists "$X" 2>/dev/null; createdb "$X" || exit 1
cat > "$T/both.authz" <<'POLICY'
app role app_user
type user = bt.users
type node = bt.nodes
  owner  : user = owner_id
  parent : node = parent_id
  shown  : node = bt.shown(node_id -> in_id)
  can edit = owner or parent.edit
  can view = edit or parent.view or shown.view
rules bt.nodes
  select : view
POLICY
read -r s m t <<< "$(psql -X -Atq -F ' ' -d "$DB" -c "SELECT x.ids[1], x.ids[2], x.ids[3] FROM (
  SELECT array_agg(c.id ORDER BY c.s) AS ids FROM (SELECT DISTINCT ON (s) g AS id, hashtext(g::text) & ($STRIPES - 1) AS s
    FROM generate_series(1000, 1999) g ORDER BY s, g LIMIT 3) c) x")"
python3 compile_policy.py "$T/both.authz" > "$T/both.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "CREATE SCHEMA bt" \
    -c "CREATE TABLE bt.users (id bigint PRIMARY KEY)" \
    -c "CREATE TABLE bt.nodes (id bigint PRIMARY KEY, parent_id bigint, owner_id bigint)" \
    -c "CREATE TABLE bt.shown (node_id bigint NOT NULL, in_id bigint NOT NULL)" \
    -c "INSERT INTO bt.users VALUES (1)" -f "$T/both.sql" \
    -c "INSERT INTO bt.nodes (id, owner_id) VALUES ($s, 1), ($m, 1), ($t, 1)" \
    -c "INSERT INTO bt.shown VALUES ($s, $m)" >/dev/null || { echo "setup failed (both)"; exit 1; }
first=$(psql -X -Atq -d "$X" -c "SELECT string_agg(tgname, ' ' ORDER BY tgname) FROM pg_trigger
  WHERE tgrelid = 'bt.nodes'::regclass AND tgname ~ '_tree[0-9]*_upd$|_trees_upd$'")
[ "$first" = authz_node__trees_upd ] && echo "ok    one trigger runs the type's trees, the tree through parent alone first" ||
  { echo "FAIL  the tree triggers on bt.nodes are $first: this check is of one trigger for the type"; fails=$((fails + 1)); }
RACE_DB=$X LOCK_TYPE=node holds h3 "$(slot "$s")" 9
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "UPDATE bt.nodes SET parent_id = $t WHERE id = $m" > "$out" 2>&1 &
RACE_DB=$X blocked authz_conc_a            # it waits for the lock row of s, which only the second tree's write is of
free=$(psql -X -Atq -d "$X" -c "SELECT count(*) FROM (SELECT 1 FROM $LOCKS WHERE type = 'node'
  AND slot IN ($(slot "$m"), $(slot "$t")) FOR UPDATE NOWAIT) x" 2>&1)
[ "$free" = 2 ] && echo "ok    a move that waits for a lock row only its second tree needs holds none that stand after it" ||
  { echo "FAIL  the move waits for a lock row of its second tree holding its first tree's: $(echo "$free" | head -c 200)"; fails=$((fails + 1)); }
RACE_DB=$X lets_go h3 9
wait
got=$(psql -X -Atq -d "$X" -c "SELECT (SELECT parent_id FROM bt.nodes WHERE id = $m) = $t AND authz.verify()
  AND EXISTS (SELECT 1 FROM authz_int.\"node__parent_shown__tree\" WHERE descendant = $s AND ancestor = $t)
  AND NOT EXISTS (SELECT 1 FROM authz_int.\"node__parent__tree\" WHERE descendant = $s AND ancestor = $t)")
[ "$got" = t ] && echo "ok    the move is in: what is shown in the moved node views through the target, and both trees match a rebuild" ||
  { echo "FAIL  the trees after the move ($(head -c 200 "$out"))"; fails=$((fails + 1)); }
got=$(psql -X -Atq -d "$X" -c "SET authz.user_id = '1'" -c "SELECT bool_or(x::text LIKE '%yes  user 1 holds view on node $s%')
  FROM authz.explain('node', '$s', 'view') x")
[ "$got" = t ] && echo "ok    ... and authz.explain says user 1 views what is shown in the moved node" ||
  { echo "FAIL  authz.explain of the node shown in the moved one: $got"; fails=$((fails + 1)); }
dropdb "$X"; rm -f "$T/both.authz" "$T/both.sql"

echo "-- conditions that read their tree's own table: checked again after a statement there that writes a row"
# a folder inherits from the folder above unless that one is sealed; a shelf from its box unless the box is sealed,
# and boxes sit in boxes or on shelves (a tree of two types, whose condition reads the other type's table)
X="${DB}_self"
dropdb --if-exists "$X" 2>/dev/null; createdb "$X" || exit 1
cat > "$T/self.authz" <<'POLICY'
app role app_user
type user = sr.users
type folder = sr.folders
  parent : folder = parent_id
  owner  : user   = owner_id
  can view = owner or (parent.view and {not exists (select 1 from sr.folders p where p.id = this.parent_id and p.sealed)})
type shelf = sr.shelves
  box : box = box_id
  can view = box.view and {not exists (select 1 from sr.boxes b where b.id = this.box_id and b.sealed)}
type box = sr.boxes
  parent : box, shelf = (parent_type, parent_id)
  owner  : user = owner_id
  can view = owner or parent.view
POLICY
python3 compile_policy.py "$T/self.authz" > "$T/self.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "CREATE SCHEMA sr" \
    -c "CREATE TABLE sr.users (id bigint PRIMARY KEY)" \
    -c "CREATE TABLE sr.folders (id bigint PRIMARY KEY, parent_id bigint, owner_id bigint, sealed boolean NOT NULL DEFAULT false)" \
    -c "CREATE TABLE sr.boxes (id bigint PRIMARY KEY, parent_type text, parent_id bigint, owner_id bigint,
                               sealed boolean NOT NULL DEFAULT false)" \
    -c "CREATE TABLE sr.shelves (id bigint PRIMARY KEY, box_id bigint)" -c "INSERT INTO sr.users VALUES (1)" \
    -c "INSERT INTO sr.folders (id, parent_id, owner_id) VALUES (1, NULL, 1), (2, 1, NULL), (3, 2, NULL), (4, NULL, 1)" \
    -c "INSERT INTO sr.boxes (id, owner_id) VALUES (1, 1), (3, 1)" -c "INSERT INTO sr.shelves VALUES (1, 1)" \
    -c "INSERT INTO sr.boxes (id, parent_type, parent_id) VALUES (2, 'shelf', 1)" \
    -f "$T/self.sql" >/dev/null || { echo "setup failed (self)"; exit 1; }
F='authz_int."folder__parent__tree"'
B='authz_int."box_shelf__box_parent__tree"'
inx() {   # $1 = label, $2 = SQL that must return t, in the database $X
  if [ "$(psql -X -Atq -d "$X" -c "$2")" = "t" ]; then echo "ok    $1"; else echo "FAIL  $1"; fails=$((fails + 1)); fi
}
inx "below folder 1 and box 1, what inherits from them" \
  "SELECT (SELECT array_agg(descendant ORDER BY descendant) FROM $F WHERE ancestor = 1) = '{1,2,3}'
      AND (SELECT array_agg(dtype || ' ' || did ORDER BY dtype, did) FROM $B WHERE atype = 'box' AND aid = '1')
          = '{\"box 1\",\"box 2\",\"shelf 1\"}'"
psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "UPDATE sr.folders SET sealed = true WHERE id = 1" -c "UPDATE sr.boxes SET sealed = true WHERE id = 1"
inx "a folder sealed: the folders below it inherit from it no longer" \
  "SELECT (SELECT array_agg(descendant ORDER BY descendant) FROM $F WHERE ancestor = 1) = '{1}' AND authz.verify()"
inx "a box sealed: the shelf in it, and the box on that, inherit from it no longer (a tree of two types)" \
  "SELECT (SELECT array_agg(dtype || ' ' || did ORDER BY dtype, did) FROM $B WHERE atype = 'box' AND aid = '1') = '{\"box 1\"}'"
# a statement that writes no row checks nothing again: it doesn't wait for a move held open
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "UPDATE sr.folders SET parent_id = 1 WHERE id = 4" \
  -c "UPDATE sr.boxes SET parent_type = 'box', parent_id = 1 WHERE id = 3" -c "$HOLD" -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
got=$(psql -X -q -At -d "$X" -c "SET lock_timeout = '1s'" -c "UPDATE sr.folders SET sealed = false WHERE id = 99" 2>&1)
got2=$(psql -X -q -At -d "$X" -c "SET lock_timeout = '1s'" -c "UPDATE sr.boxes SET sealed = false WHERE id = 99" 2>&1)
RACE_DB=$X go; wait
if [ -z "$got" ]; then echo "ok    a folder update that writes none doesn't wait for a folder's move"
else echo "FAIL  a folder update that writes none, while a folder is moved: $got"; fails=$((fails + 1)); fi
if [ -z "$got2" ]; then echo "ok    a box update that writes none doesn't wait for a box's move"
else echo "FAIL  a box update that writes none, while a box is moved: $got2"; fails=$((fails + 1)); fi
dropdb "$X"; rm -f "$T/self.authz" "$T/self.sql"

echo "-- a role changed while it is given: what it gives more is weighed where it is given, whichever goes first"
# alice (an admin of org 1, owner of folder 1) adds archive to a role given on folder 1, while bob (an editor of
# folder 2, who doesn't hold archive) gives it on folder 2: the second waits for the first, then sees what it did
X="${DB}_roles"
dropdb --if-exists "$X" 2>/dev/null; createdb "$X" || exit 1
cat > "$T/roles.authz" <<'POLICY'
app role app_user
type user = rr.users
type org = rr.orgs
  admin : user = rr.admins(org_id -> user_id)
  can manage_roles = admin
type folder = rr.folders
  org    : org  = org_id
  owner  : user = owner_id
  editor : user shared by edit
  roles  : user from org
  can edit    = owner or editor or roles
  can archive = owner or roles
  can share   = edit
POLICY
AS_ALICE="SET ROLE app_user; SET authz.user_id = 1;"
AS_BOB="SET ROLE app_user; SET authz.user_id = 2;"
python3 compile_policy.py "$T/roles.authz" > "$T/roles.sql" &&
  PGOPTIONS="-c client_min_messages=error" psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "CREATE SCHEMA rr" \
    -c "CREATE TABLE rr.users (id bigint PRIMARY KEY)" -c "CREATE TABLE rr.orgs (id bigint PRIMARY KEY)" \
    -c "CREATE TABLE rr.admins (org_id bigint, user_id bigint)" \
    -c "CREATE TABLE rr.folders (id bigint PRIMARY KEY, org_id bigint, owner_id bigint)" \
    -c "INSERT INTO rr.users VALUES (1), (2), (3)" -c "INSERT INTO rr.orgs VALUES (1)" -c "INSERT INTO rr.admins VALUES (1, 1)" \
    -c "INSERT INTO rr.folders VALUES (1, 1, 1), (2, 1, NULL)" -f "$T/roles.sql" >/dev/null &&
  ROLE=$(psql -X -q -At -v ON_ERROR_STOP=1 -d "$X" -c "$AS_ALICE SELECT authz.create_role('org', 1, 'folder', 'r', ARRAY['edit'])") &&
  psql -X -q -v ON_ERROR_STOP=1 -d "$X" \
    -c "INSERT INTO authz.shares (object_type, object_id, relation, subject_type, subject_id) VALUES ('folder', '2', 'editor', 'user', '2')" \
    -c "$AS_ALICE SELECT authz.share('folder', 1, 'role:$ROLE', 'user', 3)" >/dev/null || { echo "setup failed (roles)"; exit 1; }
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "$AS_ALICE SELECT authz.set_role_permissions($ROLE, ARRAY['edit', 'archive'])" \
  -c "$HOLD" -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
PGAPPNAME=authz_conc_b psql -X -q -d "$X" -c "$AS_BOB SELECT authz.share('folder', 2, 'role:$ROLE', 'user', 3)" > "$out.b" 2>&1 &
RACE_DB=$X blocked authz_conc_b
RACE_DB=$X go; wait
if grep -q "you cannot give role r on folder 2: you do not hold archive" "$out.b"; then
  echo "ok    a share of a role waits for a change to what it gives, then weighs what it gives then"
else echo "FAIL  a share of a role while it is changed: $(tr '\n' ' ' < "$out.b")"; fails=$((fails + 1)); fi
psql -X -q -v ON_ERROR_STOP=1 -d "$X" -c "DELETE FROM authz.shares WHERE object_id = '2' AND relation = 'role:$ROLE'" \
  -c "$AS_ALICE SELECT authz.set_role_permissions($ROLE, ARRAY['edit'])" >/dev/null
RACE_DB=$X race
PGAPPNAME=authz_conc_a psql -X -q -d "$X" -c "BEGIN" -c "$AS_BOB SELECT authz.share('folder', 2, 'role:$ROLE', 'user', 3)" \
  -c "$HOLD" -c "COMMIT" > "$out" 2>&1 &
RACE_DB=$X held authz_conc_a
PGAPPNAME=authz_conc_b psql -X -q -d "$X" -c "$AS_ALICE SELECT authz.set_role_permissions($ROLE, ARRAY['edit', 'archive'])" > "$out.b" 2>&1 &
RACE_DB=$X blocked authz_conc_b
RACE_DB=$X go; wait
if grep -q "you cannot give role r on folder 2: you do not hold archive" "$out.b"; then
  echo "ok    a change to what a role gives waits for a share of it, then weighs where it is given then"
else echo "FAIL  a role changed while it is shared: $(tr '\n' ' ' < "$out.b")"; fails=$((fails + 1)); fi
[ "$(psql -X -Atq -d "$X" -c "SELECT string_agg(permission, ',') FROM authz.role_permissions WHERE role_id = $ROLE")" = edit ] &&
  [ "$(psql -X -Atq -d "$X" -c "SET ROLE app_user; SET authz.user_id = 3;" \
         -c "SELECT authz.can('folder', 1, 'edit'), authz.can('folder', 1, 'archive')")" = "t|f" ] &&
  echo "ok    ... and the role gives what it gave: user 3 edits folder 1 through it, and doesn't archive it" ||
  { echo "FAIL  the role after the race"; fails=$((fails + 1)); }
dropdb "$X"; rm -f "$T/roles.authz" "$T/roles.sql"

rm -f "$out" "$out.b"
dropdb "$DB"
if [ $fails -eq 0 ]; then echo "concurrency: all passed"; else echo "concurrency: $fails failed"; exit 1; fi
