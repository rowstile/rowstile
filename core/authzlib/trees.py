"""Inheritance: closure tables kept current by triggers.

One type (folder inherits from folder): a typed closure table (descendant,
ancestor). Several types in one recursion (folder -> project -> folder): a
closure over (type, id) nodes, with ids stored as text.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from typing import NamedTuple

from .compiler import Core, Edge, Edges, NextTree, SccKey, TreeReach
from .parse import Cols, Loc, Relation, Source, Type, cols, fail
from .sqlutil import (
    below_too,
    check_stable_condition,
    dep_trigger,
    lit,
    on_row,
    q,
    qt,
    reads_tables,
    union,
)

DEFINER = "SECURITY DEFINER SET search_path FROM CURRENT"
# A whole tree is computed and checked this many rows at a time: the recursion that walks up keeps every row it
# has found in memory (a recursive UNION's hash table never goes to disk), so over all rows at once it would take
# memory in proportion to the tree, whatever work_mem says.
BATCH = 10000
# A tree's row triggers and its refresh plan their statements once a session. They take arrays, and a plan made for
# the arrays at hand looks cheaper to Postgres than one it can keep: it would plan each statement again on every
# write (a fifth of a write's time, measured on the scale benchmark). A write of more rows than PLAN_FOR goes back
# to plans made for it, as the shift always does: a plan made for a few rows would be ruinous for a big move
# (three times slower, measured). Set inside a function that sets the same setting, it is undone when the function
# ends: Postgres's rule for SET LOCAL.
PLAN_ONCE = "SET plan_cache_mode = force_generic_plan"
PLAN_FOR = 1000
PLAN_AGAIN = (
    "-- (a write this big gets plans of its own; the setting is as it was when this function ends)\n"
    "    PERFORM pg_catalog.set_config('plan_cache_mode', 'force_custom_plan', true);"
)
# The lock rows of a type whose tree writes lock only what they touch: its objects fall into STRIPES stripes by the
# hash of their id, and a stripe has BORN + 1 lock rows (slots), one after the other: its own, then BORN that say a
# row was hung under one of its objects (which of them: the hung row's hash). A slot's number is where it stands in
# the one order every write takes its slots in. The table's name carries both numbers: a function of a build with
# others, still running when this one is applied, fails on a table that isn't there instead of locking other rows.
STRIPES = 1024
BORN = 4
SLOTS = STRIPES * (BORN + 1)
TREE_LOCKS = f"authz_int.tree_locks_{STRIPES}_{BORN}"
# Before any lock row, a tree write takes its type's place in a queue: an advisory lock (this number, and the hash of
# the type's name), shared for a write that locks only what it touches, its own for a write to the whole type. Postgres
# gives a row shared to a session that asks while another waits to update it, so writes sharing a stripe one after
# another, each before the last ends, kept a write to the whole type waiting on the stripes for minutes (the stress
# suite's nightly, 2026-12-02). Its lock manager queues each lock asked for behind those asked for before that it
# conflicts with: a write that comes after a write to the whole type waits for it
TREE_QUEUE = 1919907700


def tree_queue_sql(type_sql: str, whole: bool) -> str:
    """The statement that takes a type's place in the tree writes' queue (TREE_QUEUE): `whole`, the type's own."""
    how = "" if whole else "_shared"
    return f"PERFORM pg_catalog.pg_advisory_xact_lock{how}({TREE_QUEUE}, pg_catalog.hashtext({type_sql}));"


# A tree's refresh takes its type's place in the queue, shared, before any lock row (and outside the block that lets
# go of the lock rows). It changes nothing a tree holds, so the hash that decides whether a tree is kept leaves it out
# (remember_tree, TREE_QUEUE_LINES): a tree applied before it was written is kept
TREE_QUEUE_NOTE = (
    "\n  -- (the type's place in the queue of its tree writes, before any lock row: one that comes after a write to"
    "\n  -- the whole type waits for it)"
)


def tree_queue(type_sql: str) -> str:
    """The lines of a tree's refresh that take its type's place in the queue, shared."""
    return f"{TREE_QUEUE_NOTE}\n  {tree_queue_sql(type_sql, False)}"


TREE_QUEUE_LINES = re.compile(
    re.escape(TREE_QUEUE_NOTE)
    + r"\n  "
    + re.escape(f"PERFORM pg_catalog.pg_advisory_xact_lock_shared({TREE_QUEUE}, pg_catalog.hashtext(")
    + r"'(?:[^']|'')*'\)\);"
)

# A write that would lock more objects than this takes its whole type at once, unless the setting tree_lock_limit
# says another number (a row of authz.settings, the owner's to write; 0: every tree write takes its whole type).
# The number is of the write's first guess: its rows and what is stored below them
TREE_LOCK_LIMIT = 1000
# ...as a write reads it. A value that isn't a whole number isn't read (one bad row would fail every tree write),
# and authz.lint() reports it. At SERIALIZABLE it is 0: every tree write takes its whole type. There Postgres keeps
# the predicate locks of what each transaction read until every transaction that overlapped it ends, and a tree
# write reads many pages (the trees, the sync index); writers that don't wait for each other overlap, so a slow one
# kept the locks of all that committed beside it, and 16 writers ran the server out of room for them (`out of shared
# memory`, which no app retries; the stress suite, 2026-11-17). Taking the whole type there writes as fast in that
# suite and keeps a fifteenth of the locks; REPEATABLE READ takes none of them
TREE_LOCK_MOST = (
    "CASE WHEN pg_catalog.current_setting('transaction_isolation') = 'serializable' THEN 0 ELSE "
    "coalesce((SELECT s.value::int FROM authz.settings s WHERE s.key = 'tree_lock_limit' AND s.value ~ '^[0-9]{1,9}$'), "
    f"{TREE_LOCK_LIMIT}) END"
)
# where a lookup of one source's links is given the value it looks for (ensure_tree's lock_lookup)
OUTER = "\x00outer\x00"
# a name inside the tree's names: f('_refresh') is authz_int."<tree>_refresh"
Namer = Callable[[str], str]
# a condition to check where it is written: (table, SQL, loc)
Where = tuple[str, str, Loc]


def recheck_own_sql(f: Namer) -> str:
    """After a statement on a tree's own table that wrote a row: if a condition reads that table through a query
    (deps_sql noted it), every row is checked again. An UPDATE says whether it wrote one in `wrote`; for an
    INSERT or a DELETE, `ids` holds every row it wrote."""
    return f"""
  -- a condition that reads this table through a query may hold differently on other rows now
  IF coalesce(wrote, cardinality(ids) > 0) AND EXISTS (SELECT 1 FROM {f("_reads")} WHERE rel = TG_RELID::regclass) THEN
    PERFORM {f("_recheck")}();
  END IF;"""


WROTE = "\n    wrote := EXISTS (SELECT 1 FROM new_rows);"


class Together(NamedTuple):
    """What the trees of one type read together to say which lock rows a write takes, for a tree that reads less
    by itself (TreeMixin.one_lock_set)."""

    lookup: Callable[[str, str], str]  # the links with a value in a column, from every source of the type's trees


class TreeMixin(Core):
    # --- shared pieces ----------------------------------------------------
    def lock_sql(self, types: list[str]) -> str:
        # Every change to a tree takes its types' lock rows. In READ COMMITTED this
        # queues writers; in REPEATABLE READ or SERIALIZABLE, a transaction whose
        # snapshot predates another writer's commit fails with a serialization
        # error instead of writing a closure from stale data.
        self.locked_types.update(types)
        return " ".join(f"PERFORM authz_int.tree_lock_all({lit(x)});" for x in sorted(types))

    def tree_lock_ctes(self, type_sql: str, write: str, hangs: str, wanted: str, skip: bool) -> str:
        """The part of a statement that takes a tree write's locks, as three WITH queries. `write` gives the objects
        whose stored rows the write writes, `hangs` the objects those it changed hang under beside which hangs there
        (both as text), `wanted` says which of the slots are asked for (y._slot, y._upd).
        need: each slot asked for, once, with whether it is updated. An object written: its stripe's own row, updated.
        An object hung under: its stripe's own row, shared, and one of the stripe's other rows updated (which: the
        hung object's hash). At REPEATABLE READ or SERIALIZABLE also the type's row (slot -1) and the other rows of
        each stripe written, shared: such a write fails if one of its rows was updated since its snapshot, by a
        write to the whole type, to an object it touches, or one that hung a row under an object it writes.
        got: the rows taken, by a sub-select for each slot, in the slots' order whatever they are taken for (so two
        statements never wait for each other); with skip, only those nobody holds. bumped: those taken to update,
        updated. One statement, where a function ran one for each run of slots: a statement in a trigger costs
        a tenth of a millisecond."""
        stripe = lambda x: f"(pg_catalog.hashtext({x}) & {STRIPES - 1}) * {BORN + 1}"
        strict = "pg_catalog.current_setting('transaction_isolation') <> 'read committed'"
        how = " SKIP LOCKED" if skip else ""
        return f"""need AS MATERIALIZED (
      SELECT y._slot, bool_or(y._upd) AS _upd
      FROM (SELECT -1 AS _slot, false AS _upd WHERE {strict}
            UNION ALL
            SELECT {stripe("w._id")}, true FROM {write} w(_id) WHERE w._id IS NOT NULL
            UNION ALL
            SELECT {stripe("w._id")} + g._sub, false FROM {write} w(_id), generate_series(1, {BORN}) g(_sub)
            WHERE {strict} AND w._id IS NOT NULL
            UNION ALL
            SELECT {stripe("u._above")}, false FROM {hangs} u(_above, _hung) WHERE u._above IS NOT NULL
            UNION ALL
            SELECT {stripe("u._above")} + 1 + ((pg_catalog.hashtext(u._hung) >> 12) & {BORN - 1}), true
            FROM {hangs} u(_above, _hung) WHERE u._above IS NOT NULL) y
      WHERE {wanted}
      GROUP BY y._slot),
    got AS MATERIALIZED (
      SELECT o._slot, o._upd,
             CASE WHEN o._slot = -1 THEN (SELECT 1 FROM authz_int.locks l WHERE l.type = {type_sql} FOR SHARE{how})
                  WHEN o._upd THEN (SELECT 1 FROM {TREE_LOCKS} t
                                    WHERE t.type = {type_sql} AND t.slot = o._slot FOR UPDATE{how})
                  ELSE (SELECT 1 FROM {TREE_LOCKS} t
                        WHERE t.type = {type_sql} AND t.slot = o._slot FOR SHARE{how}) END AS _held
      FROM (SELECT n._slot, n._upd FROM need n ORDER BY n._slot OFFSET 0) o),
    bumped AS (
      UPDATE {TREE_LOCKS} t SET n = t.n + 1 FROM got g
      WHERE g._upd AND g._held = 1 AND t.type = {type_sql} AND t.slot = g._slot RETURNING 1)"""

    def tree_locks_sql(self) -> list[str]:
        """The lock rows of the narrow tree locks, and the two functions that take them."""
        gone = "PERFORM authz_int.tree_locks_gone();"
        stripe = lambda x: f"(pg_catalog.hashtext({x}) & {STRIPES - 1}) * {BORN + 1}"
        # (the slots asked for and not held: one held shared may still be asked for to update)
        lacking = "NOT (y._slot * 2 + 1 = ANY (p_held)) AND NOT (NOT y._upd AND y._slot * 2 = ANY (p_held))"
        return [
            f"""-- the lock rows of the types whose tree writes lock only what they touch: for each type, a row for each slot.
-- Each page is left mostly empty, so that a row's next version fits beside it (no new index entry for each write);
-- and vacuum never gives the table's end back, which would stop every tree write while it does
CREATE TABLE {TREE_LOCKS} (type text NOT NULL, slot int NOT NULL, n bigint NOT NULL, PRIMARY KEY (type, slot))
  WITH (fillfactor = 25, vacuum_truncate = false);""",
            """-- A write that didn't get every lock row it asked for stops: the rows were there when the policy was applied,
-- so it was applied again, or a migration of it ran, since the write began. To try again, at any isolation level
CREATE FUNCTION authz_int.tree_locks_gone() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  RAISE EXCEPTION 'the policy was applied while this write ran'
    USING ERRCODE = 'serialization_failure', HINT = 'rowstile help AZ723';
END $f$;""",
            f"""-- A write to a type's whole tree (a rebuild, a write of more objects than the limit), and every tree write to
-- a type that has no stripes: the type's row is updated, so that the writes queue behind each other and one whose
-- snapshot is older than another's commit fails; with stripes, every stripe's own row is then locked, in order,
-- which waits for the writes that hold some and holds the others
CREATE FUNCTION authz_int.tree_lock_all(p_type text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE v_narrow boolean; v_n bigint;
BEGIN
  {tree_queue_sql("p_type", True)}
  UPDATE authz_int.locks l SET n = l.n + 1 WHERE l.type = p_type RETURNING l.narrow INTO v_narrow;
  IF NOT FOUND THEN
    {gone}
  END IF;
  IF v_narrow THEN
    SELECT count(*) INTO v_n FROM (SELECT 1 FROM {TREE_LOCKS} t WHERE t.type = p_type AND t.slot % {BORN + 1} = 0
                                   ORDER BY t.slot FOR UPDATE) s;
    IF v_n <> {STRIPES} THEN
      {gone}
    END IF;
  END IF;
END $f$;""",
            f"""-- More of a tree write's locks, once its walk found more than it had locked (authz_int."<tree>_refresh" takes
-- the first ones itself, in the statement that reads what to lock). p_write: the objects whose stored rows it writes;
-- p_under and p_hung, side by side: the objects those it changed hang under, and which hangs there; p_held: the
-- slots it holds (a slot twice, plus one when updated). The slots it lacks are taken in their order; with p_wait
-- false only those nobody holds (SKIP LOCKED), and o_short says how many it didn't get: taking a slot below one it
-- holds, a write must not wait, or two writes could wait for each other
CREATE FUNCTION authz_int.tree_lock(p_type text, p_write text[], p_under text[], p_hung text[], p_held int[],
                                    p_wait boolean, OUT o_held int[], OUT o_short int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE v_asked bigint; v_got bigint; v_slots int[];
BEGIN
  IF p_wait THEN
    WITH {self.tree_lock_ctes("p_type", "unnest(p_write)", "unnest(p_under, p_hung)", lacking, False)}
    SELECT (SELECT count(*) FROM need), (SELECT count(*) FROM got g WHERE g._held = 1),
           ARRAY(SELECT g._slot * 2 + g._upd::int FROM got g WHERE g._held = 1)
    INTO v_asked, v_got, v_slots;
    IF v_got <> v_asked THEN
      {gone}
    END IF;
  ELSE
    WITH {self.tree_lock_ctes("p_type", "unnest(p_write)", "unnest(p_under, p_hung)", lacking, True)}
    SELECT (SELECT count(*) FROM need), (SELECT count(*) FROM got g WHERE g._held = 1),
           ARRAY(SELECT g._slot * 2 + g._upd::int FROM got g WHERE g._held = 1)
    INTO v_asked, v_got, v_slots;
  END IF;
  o_held := p_held || v_slots;
  o_short := v_asked - v_got;
END $f$;""",
            f"""-- The locks of a write of one row with nothing hanging under it (most rows made, most deleted), taken the short
-- way: the same lock rows, in the same order, as authz_int."<tree>_refresh" takes for any write (its row's stripe
-- updated; for each row it hangs under, that one's stripe shared and one of the stripe's other rows updated; at a
-- stricter level the type's row and the other rows of its own stripe, shared), each by a small statement. A lock
-- row costs a few microseconds; the one statement that takes any number of them costs a hundred times that to
-- start. For a type that has stripes (the caller has read that). p_under and p_hung, side by side: the rows it
-- hangs under, and itself beside each. Answers what it holds, as authz_int.tree_lock does
CREATE FUNCTION authz_int.tree_lock_one(p_type text, p_id text, p_under text[], p_hung text[]) RETURNS int[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  v_strict boolean := pg_catalog.current_setting('transaction_isolation') <> 'read committed';
  v_own int := {stripe("p_id")};
  v_above int; v_born int; v_keys int[]; v_key int;
BEGIN
  -- each lock row as its slot twice, plus one when it is updated (the type's row: -2), in the slots' order
  IF NOT v_strict AND cardinality(p_under) = 1 AND p_under[1] IS NOT NULL THEN
    -- (the usual write, under one row: three lock rows, put in order here, without a statement to sort them. A
    -- stripe's other rows come right after its own, and before the next stripe's)
    v_above := {stripe("p_under[1]")};
    v_born := v_above + 1 + ((pg_catalog.hashtext(p_hung[1]) >> 12) & {BORN - 1});
    v_keys := CASE WHEN v_own < v_above THEN ARRAY[v_own * 2 + 1, v_above * 2, v_born * 2 + 1]
                   WHEN v_own > v_above THEN ARRAY[v_above * 2, v_born * 2 + 1, v_own * 2 + 1]
                   ELSE ARRAY[v_own * 2 + 1, v_born * 2 + 1] END;
  ELSE
    v_keys := ARRAY[v_own * 2 + 1];
    FOR i IN 1..coalesce(cardinality(p_under), 0) LOOP
      IF p_under[i] IS NOT NULL THEN
        v_keys := v_keys || ARRAY[{stripe("p_under[i]")} * 2,
                                  ({stripe("p_under[i]")} + 1 + ((pg_catalog.hashtext(p_hung[i]) >> 12) & {BORN - 1})) * 2 + 1];
      END IF;
    END LOOP;
    IF v_strict THEN
      v_keys := v_keys || -2 || ARRAY(SELECT (v_own + g.sub) * 2 FROM generate_series(1, {BORN}) g(sub));
    END IF;
    IF cardinality(v_keys) > 1 THEN
      v_keys := ARRAY(SELECT DISTINCT k.key FROM unnest(v_keys) k(key) ORDER BY k.key);
    END IF;
  END IF;
  FOREACH v_key IN ARRAY v_keys LOOP
    IF v_key = -2 THEN
      PERFORM 1 FROM authz_int.locks l WHERE l.type = p_type FOR SHARE;
    ELSIF v_key % 2 = 1 THEN
      UPDATE {TREE_LOCKS} t SET n = t.n + 1 WHERE t.type = p_type AND t.slot = v_key / 2;
    ELSIF v_key + 1 = ANY (v_keys) THEN
      CONTINUE;  -- (shared and updated: updated, next)
    ELSE
      PERFORM 1 FROM {TREE_LOCKS} t WHERE t.type = p_type AND t.slot = v_key / 2 FOR SHARE;
    END IF;
    IF NOT FOUND THEN
      {gone}
    END IF;
  END LOOP;
  RETURN v_keys;
END $f$;""",
        ]

    def narrow_sql(self) -> str:
        """Which types' tree writes lock stripes: those whose trees are each of one type, with no condition that
        reads other rows (a write to what such a condition reads checks every row again). Said in the type's row,
        which is updated: a write that holds it the other way ends first, and one that asks for it afterwards finds
        it changed."""
        if not self.locked_types:
            return ""
        narrow = sorted(self.narrow_types - self.wide_types)
        among = f"l.type IN ({', '.join(lit(x) for x in narrow)})" if narrow else "false"
        rows = (
            f"\nINSERT INTO {TREE_LOCKS} SELECT x.type, g.slot, 0 FROM unnest(ARRAY[{', '.join(lit(x) for x in narrow)}]) "
            f"x(type), generate_series(0, {SLOTS - 1}) g(slot) ON CONFLICT DO NOTHING;"
            if narrow
            else ""
        )
        return (
            "-- the types whose tree writes lock only the stripes of what they touch; the others' take their type's row\n"
            f"UPDATE authz_int.locks l SET narrow = ({among}), n = l.n + 1 WHERE l.narrow IS DISTINCT FROM ({among});\n"
            f"DELETE FROM {TREE_LOCKS} l WHERE NOT ({among});{rows}"
        )

    def one_lock_set(self) -> None:
        """Once every tree is known: the trees of a type whose writes lock only what they touch are written to
        ask for the same lock rows, where they differ in what they link through or in which changes to a row are a
        write to them (ensure_tree's refresh_sql says why). A tree's kept hash is of its text for the tree alone:
        what it stores is the same, and a tree made beside it later changes its functions, not its rows."""
        for type_name, trees in sorted(self.tree_reach.items()):
            if type_name in self.wide_types or len(trees) < 2:
                continue
            for tree in trees:
                at = self.tree_names.index(tree.name)
                for own, text in zip(tree.own, tree.texts(trees), strict=True):
                    if text != own:
                        assert self.tree_sql[at].count(own) == 1, tree.name
                        self.tree_sql[at] = self.tree_sql[at].replace(own, text)
        self.tree_reach.clear()  # (written once, whatever asks for the SQL again)

    def valid_sql(self, t: Type, alias: str) -> str:
        """The type's own `where`, for a row: rows that fail it pass nothing on."""
        return f" AND coalesce(({on_row(t.where, alias)}), false)" if t.where else ""

    def tree_checks(self, conds: list[Where], link_wheres: list[Where], views: list[str], first_line: Loc) -> str:
        """What decides inheritance must be IMMUTABLE. Postgres says whether an
        expression is IMMUTABLE when asked to index it (on an empty copy);
        conditions that read tables can't be indexed, so for those, check the
        app's functions they call: Postgres records which functions a view calls
        only for those, not for its built-ins. A built-in there is kept out by
        the list check_stable_condition reads (UNSTABLE_CALLS), when compiling."""
        probes = "\n".join(
            f"""  CREATE TEMP TABLE authz_probe (LIKE {qt(tb)});
  BEGIN
    CREATE INDEX ON authz_probe ((coalesce(({on_row(c, "authz_probe")}), false)));
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION '%: a condition that limits inheritance must give the same answer for every user at any time (%) [AZ603]',
      {lit(loc)}, SQLERRM;
  END;
  DROP TABLE authz_probe;"""
            for tb, c, loc in conds + link_wheres
            if not reads_tables(c)
        )
        return f"""-- what decides inheritance must be IMMUTABLE
DO $imm$
DECLARE d record;
BEGIN
{probes}
  FOR d IN SELECT DISTINCT p.oid::regprocedure AS fn
           FROM pg_depend dep
           JOIN pg_rewrite w ON w.oid = dep.objid AND dep.classid = 'pg_rewrite'::regclass
           JOIN pg_proc p ON p.oid = dep.refobjid AND dep.refclassid = 'pg_proc'::regclass
           WHERE w.ev_class IN ({", ".join(f"{lit(v)}::regclass" for v in views)}) AND p.provolatile <> 'i' LOOP
    RAISE EXCEPTION '%: a condition used for inheritance calls %, which is not IMMUTABLE; read tables with a subquery instead, so changes to them are tracked [AZ603]',
      {lit(first_line)}, d.fn;
  END LOOP;
END $imm$;"""

    def deps_sql(
        self,
        name: str,
        tracked: list[tuple[str, list[str]]],
        tables: list[str],
        first_line: Loc,
        on_deps: str,
        own: str,
    ) -> str:
        """Watch the tables the conditions read (tracked: a table of the tree with its conditions). The tree's own
        tables have triggers already: those a condition reads through a query (another row's columns) are only
        noted in `own`, and a write there re-checks every row."""
        probes = [(f"authz_reads{i + 1}", tb, cs) for i, (tb, cs) in enumerate(tracked)]
        on_probes = "\n    UNION ALL ".join(
            f"SELECT coalesce(({on_row(c, 'r')}), false) AS v FROM pg_temp.{p} r"
            for p, _, cs in probes
            for c in dict.fromkeys(cs)
        )
        return f"""-- find the tables the conditions read and watch them; for the tree's own tables, only note those read
-- @locks SHARE ROW EXCLUSIVE: the tables the inheritance conditions read ({first_line})
DO $dep$
DECLARE d record;
BEGIN
  -- the conditions over an empty copy of each table, so that the row itself isn't among what they read
  {chr(10).join(f"CREATE TEMP TABLE {p} (LIKE {qt(tb)});" for p, tb, _ in probes).replace(chr(10), chr(10) + "  ")}
  CREATE TEMP VIEW authz_reads AS
    {on_probes};
  FOR d IN SELECT DISTINCT c.oid::regclass AS rel, c.relkind
           FROM pg_depend dep
           JOIN pg_rewrite w ON w.oid = dep.objid AND dep.classid = 'pg_rewrite'::regclass
           JOIN pg_class c ON c.oid = dep.refobjid AND dep.refclassid = 'pg_class'::regclass
           WHERE w.ev_class = 'pg_temp.authz_reads'::regclass
             AND c.oid NOT IN (w.ev_class, {", ".join(f"'pg_temp.{p}'::regclass" for p, _, _ in probes)}) LOOP
    IF d.relkind NOT IN ('r', 'p') THEN
      RAISE EXCEPTION '%: a condition used for inheritance reads %, which is not a table; read its tables directly [AZ604]',
        {lit(first_line)}, d.rel;
    ELSIF d.rel IN ({", ".join(f"{lit(qt(tb))}::regclass" for tb in tables)}) THEN
      INSERT INTO {own} VALUES (d.rel);
    ELSE
      EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON %s '
                     'FOR EACH STATEMENT EXECUTE FUNCTION {on_deps}()', {lit(dep_trigger(name))}, d.rel);
    END IF;
  END LOOP;
  DROP VIEW pg_temp.authz_reads;
  DROP TABLE {", ".join(f"pg_temp.{p}" for p, _, _ in probes)};
END $dep$;"""

    def collect_edges(self, edge_list: list[Edge]) -> tuple[list[Where], list[tuple[str, str, str]]]:
        """Per edge: its sources, plus link tables, shares, and conditions to check."""
        link_wheres: list[Where] = []
        share_keys: list[tuple[str, str, str]] = []
        for ct, rel, _cond, pt in edge_list:
            t = self.T(ct)
            r = t.relations[rel]
            for src in r.sources:
                if (pt, None) not in src.subjects:
                    continue
                if src.kind == "table" and src.where:
                    check_stable_condition(src.where, src.loc)
                    if reads_tables(src.where):
                        fail(
                            src.loc,
                            f"{t.name}.{rel} is used for inheritance, so its where {{...}} can only "
                            f"use the columns of {src.table}",
                            "AZ305",
                        )
                    assert src.table is not None
                    link_wheres.append((src.table, src.where, src.loc))
                if src.kind == "shared":
                    share_keys.append((ct, rel, pt))
        return link_wheres, share_keys

    def shares_guard_sql(
        self,
        name: str,
        f: Namer,
        trig: Namer,
        share_keys: list[tuple[str, str, str]],
        refresh_call: Callable[[str], str],
    ) -> str:
        """Shares that are inheritance links: refresh on change; they can't expire,
        start later or carry a caveat, since the closure is stored."""
        match = " OR ".join(
            f"(x.object_type = {lit(c)} AND x.relation = {lit(r)} AND x.subject_type = {lit(p)} "
            f"AND x.subject_relation = '')"
            for c, r, p in sorted(set(share_keys))
        )
        when = match.replace("x.", "NEW.")
        described = ", ".join(sorted({f"{c}.{r}" for c, r, _ in share_keys}))
        return f"""-- links people make with authz.share(); they can't expire, since the closure is stored
CREATE FUNCTION {f("_on_shares")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  -- one refresh for old and new links together: each refresh expects the rest to be current
  IF TG_OP = 'INSERT' THEN
    {refresh_call("SELECT x.object_type, x.object_id FROM new_rows x WHERE " + match)}
  ELSIF TG_OP = 'DELETE' THEN
    {refresh_call("SELECT x.object_type, x.object_id FROM old_rows x WHERE " + match)}
  ELSE
    {
            refresh_call(
                "SELECT x.object_type, x.object_id FROM new_rows x WHERE "
                + match
                + " UNION SELECT x.object_type, x.object_id FROM old_rows x WHERE "
                + match
            )
        }
  END IF;
  RETURN NULL;
END $f$;
DO $ex$
DECLARE n bigint;
BEGIN
  SELECT count(*) INTO n FROM authz.shares x
  WHERE (x.expires_at IS NOT NULL OR x.starts_at IS NOT NULL OR x.caveat IS NOT NULL) AND ({match});
  IF n > 0 THEN
    RAISE EXCEPTION '% existing shares of {
            described
        } have an expiry, a start time or a caveat, but links used for inheritance cannot; remove those (or the shares) first [AZ605]', n;
  END IF;
END $ex$;
CREATE FUNCTION {f("_no_expiry")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN
  RAISE EXCEPTION '%.% links are used for inheritance, so they cannot expire, start later or have a caveat',
    NEW.object_type, NEW.relation USING ERRCODE = 'check_violation', HINT = 'rowstile help AZ605';
END $f$;
CREATE TRIGGER {trig("_shares_ins")} AFTER INSERT ON authz.shares
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_shares")}();
CREATE TRIGGER {trig("_shares_upd")} AFTER UPDATE ON authz.shares
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_shares")}();
CREATE TRIGGER {trig("_shares_del")} AFTER DELETE ON authz.shares
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_shares")}();
CREATE TRIGGER {trig("_shares_trunc")} AFTER TRUNCATE ON authz.shares
  FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_truncate")}();
CREATE TRIGGER {trig("_shares_expiry")} BEFORE INSERT OR UPDATE ON authz.shares FOR EACH ROW
  WHEN ((NEW.expires_at IS NOT NULL OR NEW.starts_at IS NOT NULL OR NEW.caveat IS NOT NULL) AND ({when}))
  EXECUTE FUNCTION {f("_no_expiry")}();"""

    # --- keeping unchanged trees across applies ------------------------------
    # applying recreates everything, but an inheritance table whose definition didn't change (and whose
    # tables weren't recreated) is still current: its triggers kept it so. Apply moves those aside before
    # dropping the schema (output.compile, keep_sql) and each one replaces its new, empty table here, so a
    # policy change that doesn't touch inheritance doesn't rebuild millions of rows under lock.
    def swap_in_kept(self, table: str) -> str:
        return f"""-- kept from the last apply if its definition is the same: its rows are current
DO $k$ BEGIN
  IF to_regclass({lit("authz_keep." + q(table))}) IS NOT NULL THEN
    DROP TABLE authz_int.{q(table)};
    ALTER TABLE authz_keep.{q(table)} SET SCHEMA authz_int;
    INSERT INTO pg_temp.authz_kept VALUES ({lit(table)}) ON CONFLICT DO NOTHING;
  END IF;
END $k$;"""

    def backfill_sql(self, name: str, f: Namer) -> str:
        return (
            f"-- backfill from the rows already there (unless the tree was kept)\n"
            f"DO $b$ BEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_temp.authz_kept WHERE name = {lit(name)}) THEN\n"
            f"    PERFORM {f('_rebuild')}();\n  END IF;\nEND $b$;"
        )

    def remember_tree(self, name: str, sql: list[str], tables: list[str], reads: bool) -> None:
        """What decides a tree's rows: its generated SQL (locations and error codes aside) and the tables it reads.
        Trees whose conditions read other tables are always rebuilt: those tables are found at apply time."""
        if reads:
            return
        text = re.sub(
            r" \[AZ\d{3}\]|, HINT = 'rowstile help AZ\d{3}'",
            "",
            re.sub(r"\bline \d+", "line", TREE_QUEUE_LINES.sub("", "\n\n".join(sql))),
        )
        self.tree_keep[name] = (hashlib.sha256(text.encode()).hexdigest()[:32], sorted(set(tables)))

    def tree_name(self, types: list[str], edges: Edges) -> str:
        """A closure table's name: its types and links, then `tree`, or `tree2` and on where that is taken. What is
        made beside it takes the name and a suffix (`_links`, `__next`), and the view of an arrow to a name the policy
        declares is `<type>__<link>__<name>`: a word that is such a name, or begins one before a `_`, is skipped."""
        rels = sorted({rel for _, rel, _, _ in edges})
        stem = f"{'_'.join(sorted(types))}__{'_'.join(rels)}__"
        declared = {x for t in self.types.values() for x in (*t.relations, *t.perms)}
        taken = set(self.trees.values())
        word = lambda n: "tree" + (str(n) if n > 1 else "")
        n = 1
        while stem + word(n) in taken or any(x == word(n) or x.startswith(word(n) + "_") for x in declared):
            n += 1
        self.view_is(stem + word(n), ("tree", *types, *rels))
        return stem + word(n)

    # --- one type ---------------------------------------------------------
    def ensure_tree(self, t: Type, edges: Edges) -> str:
        tree_key = (t.name, edges)
        if tree_key in self.trees:
            return self.trees[tree_key]
        name = self.tree_name([t.name], edges)
        self.trees[tree_key] = name
        edge_list = sorted(edges, key=lambda e: (e[1], e[2] or ""))
        tbl, pkt = qt(t.table), t.pktype
        key = lambda a: self.key(t, a)
        all_keys = key(tbl) if t.composite else q(self.pk(t))
        # every key, BATCH to an array
        batches = (
            f"SELECT array_agg(k.k) FROM (SELECT {all_keys} AS k, row_number() OVER () AS n FROM {tbl}) k "
            f"GROUP BY (k.n - 1) / {BATCH}"
        )
        lock = self.lock_sql([t.name])
        f: Namer = lambda suffix: f"authz_int.{q(name + suffix)}"
        trig: Namer = lambda suffix: q("authz_" + name + suffix)
        if t.where:
            check_stable_condition(t.where, t.loc, "decide who inherits (the type's where)")

        links: list[str] = []
        parents: list[str] = []
        allow: list[str] = []
        col_changes: list[str] = []
        cond_changes: list[str] = []
        conds: list[str] = []
        # the same sources, for lookups of one id (each_source): links with their number, parents
        link_args: list[tuple[Relation, Source, int]] = []
        parent_args: list[tuple[Relation, Source]] = []
        link_tables: dict[str, set[Cols]] = {}

        def link_sql(r: Relation, src: Source, i: int, match: tuple[str, str] | None = None) -> str:
            return self.pair_sql(
                t, r, src, t.name, "", "_child", "_parent", extra=f"{i} AS _link, ", tree=True, match=match
            )

        def parent_sql(r: Relation, src: Source, match: tuple[str, str] | None = None) -> str:
            return self.pair_sql(t, r, src, t.name, "", "_child", "_parent", match=match)

        def lock_lookup(r: Relation, src: Source) -> Callable[[str, str], str]:
            """One source's links with a value in a column, as each_source looks them up, but the child and the
            parent alone (not the link's number in this tree): what a write's locks are worked out from, which
            another tree of the type reads too (one_lock_set)."""

            def text(key: str) -> str:
                if t.composite:
                    side = "obj" if key == "_child" else "subj"
                    pairs = self.pair_sql(t, r, src, t.name, "", "_child", "_parent", tree=True, match=(side, OUTER))
                    return f"(SELECT x.* FROM ({pairs}) x OFFSET 0)"
                pairs = self.pair_sql(t, r, src, t.name, "", "_child", "_parent", tree=True)
                return f"(SELECT x.* FROM ({pairs}) x WHERE x.{key} = {OUTER} OFFSET 0)"

            by = {key: text(key) for key in ("_child", "_parent")}
            return lambda key, outer: by[key].replace(OUTER, outer)

        lookups: dict[tuple[str, int], Callable[[str, str], str]] = {}
        link_wheres, share_keys = self.collect_edges(edge_list)
        for i, (_, rel, cond, _) in enumerate(edge_list):
            r = t.relations[rel]
            for n, src in enumerate(r.sources):
                if (t.name, None) not in src.subjects:
                    continue
                lookups[(rel, n)] = lock_lookup(r, src)
                link_args.append((r, src, i))
                links.append(link_sql(r, src, i))
                if src.kind == "column":
                    parent_args.append((r, src))
                    parents.append(parent_sql(r, src))
                    for c in cols(self.source_columns(src)) + ((src.type_col,) if src.type_col else ()):
                        col_changes.append(f"n.{q(c)} IS DISTINCT FROM o.{q(c)}")
                elif src.kind == "table":
                    assert src.table is not None and src.obj_col is not None
                    link_tables.setdefault(src.table, set()).add(src.obj_col)
            if cond:
                allow.append(f"(e._link = {i} AND coalesce(({on_row(cond, 'c')}), false))")
                conds.append(cond)
            else:
                allow.append(f"e._link = {i}")

        def each_source(sources: list[str], key: str, outer: str) -> str:
            """The rows of every source whose `key` is `outer`, as one lookup per source. Walks use this
            instead of joining the sources' UNION ALL view: through the view the planner can't use each
            source's index and scans every row at every step (measured with bench/). OFFSET 0 keeps each
            lookup a lookup: pulled up into the walk's join, a small table gets a full scan at every step.
            A composite key's lookup is written inside each source, column by column."""
            if t.composite:
                side = "obj" if key == "_child" else "subj"
                lookups = (
                    [link_sql(r, src, i, (side, outer)) for r, src, i in link_args]
                    if sources is links
                    else [parent_sql(r, src, (side, outer)) for r, src in parent_args]
                )
                return "\n      UNION ALL ".join(f"(SELECT x.* FROM ({s}) x OFFSET 0)" for s in lookups)
            return "\n      UNION ALL ".join(
                f"(SELECT x.* FROM ({s}) x WHERE x.{key} = {outer} OFFSET 0)" for s in sources
            )

        tracked = conds + ([t.where] if t.where else [])
        for c in tracked:
            cond_changes.append(
                f"(SELECT coalesce(({on_row(c, 'r')}), false) FROM (SELECT n.*) r) IS DISTINCT FROM "
                f"(SELECT coalesce(({on_row(c, 'r')}), false) FROM (SELECT o.*) r)"
            )
        changed = "\n         OR ".join(dict.fromkeys(col_changes + cond_changes)) or "false"
        described = ", ".join(f"{rel}" + (f" while {{{cond}}}" if cond else "") for _, rel, cond, _ in edge_list)
        reads = [c for c in tracked if reads_tables(c)]
        # (a condition that reads other rows is checked again on every row when those change: such a tree's writes
        # take the whole type, as do those of a tree of several types)
        (self.wide_types if reads else self.narrow_types).add(t.name)
        locs = [self.cond_lines.get((t.name, c), t.loc) for c in conds] + ([t.loc] if t.where else [])
        first_line = min(locs + [ln for _, _, ln in link_wheres]) if (locs or link_wheres) else t.loc

        # (its indexes are named as Postgres would name them, and shortened as every generated name: the one built
        # beside, stem + "__next", has its indexes renamed when it is swapped in, migrate.swap_sql)
        def table_sql(stem: str) -> str:
            return f"""CREATE TABLE authz_int.{q(stem)} (descendant {pkt} NOT NULL, ancestor {pkt} NOT NULL,
  CONSTRAINT {q(stem + "_pkey")} PRIMARY KEY (descendant, ancestor));
CREATE INDEX {q(stem + "_ancestor_idx")} ON authz_int.{q(stem)} (ancestor);"""

        def compute_sql(g: Namer) -> str:
            return f"""CREATE FUNCTION {g("_compute")}(p_ids {pkt}[]) RETURNS TABLE (o_descendant {pkt}, o_ancestor {pkt})
LANGUAGE sql STABLE {DEFINER} AS $f$
  WITH RECURSIVE up(_d, _a) AS (
    SELECT {key("x")}, {key("x")} FROM {tbl} x WHERE {self.key_any(t, "x", "$1")}
    UNION
    SELECT up._d, e._parent
    FROM up
    -- one index lookup per step: joined plainly, a small table gets a full scan at every step
    -- (OFFSET 0 keeps the planner from turning this into a hash join)
    CROSS JOIN LATERAL (SELECT c.* FROM {tbl} c WHERE {self.key_is(t, "c", "up._a")} OFFSET 0) c
    CROSS JOIN LATERAL (
      {each_source(links, "_child", "up._a")}) e
    WHERE ({" OR ".join(allow)})
      AND EXISTS (SELECT 1 FROM {tbl} p WHERE {self.key_is(t, "p", "e._parent")}{self.valid_sql(t, "p")}))
  SELECT _d, _a FROM up
$f$;"""

        sql = [
            f"""-- {t.name}: each row with every ancestor it inherits from, through {described}
{table_sql(name)}
INSERT INTO authz_int.locks VALUES ({lit(t.name)}, 0) ON CONFLICT DO NOTHING;
{self.swap_in_kept(name)}

-- every parent link, from every source
CREATE VIEW {f("_links")} AS
  {union(links)};

-- walk up from the given rows; a link is followed only if its condition holds on
-- the child, and the parent exists and passes its type's where
{compute_sql(f)}"""
        ]

        views = [f("_links")]
        if tracked:
            on_r = ", ".join(f"coalesce(({on_row(c, 'r')}), false)" for c in tracked)
            sql.append(f"""-- the conditions on each row (and the type's where)
CREATE VIEW {f("_conds")} AS
  SELECT {key("r")} AS id, ARRAY[{on_r}] AS v FROM {tbl} r;""")
            views.append(f("_conds"))
        sql.append(
            self.tree_checks(
                [(t.table, c, loc) for c, loc in zip(tracked, locs, strict=True)], link_wheres, views, first_line
            )
        )
        if reads:
            sql.append(f"""-- ...as last applied (they read other rows or tables, so changes there are re-checked)
CREATE TABLE {f("_cond_cache")} (id {pkt} PRIMARY KEY, v boolean[] NOT NULL);
-- the tree's own table, if a condition reads it through a query (found when applied)
CREATE TABLE {f("_reads")} (rel regclass PRIMARY KEY);""")
        cache_refresh = (
            f"""
  DELETE FROM {f("_cond_cache")} WHERE id = ANY (affected);
  INSERT INTO {f("_cond_cache")} SELECT id, v FROM {f("_conds")} WHERE id = ANY (affected);"""
            if reads
            else ""
        )
        cache_rebuild = (
            f"""
  DELETE FROM {f("_cond_cache")};
  INSERT INTO {f("_cond_cache")} SELECT id, v FROM {f("_conds")};"""
            if reads
            else ""
        )
        cache_verify = (
            f"""
     AND NOT EXISTS ((SELECT id, v FROM {f("_conds")} EXCEPT SELECT id, v FROM {f("_cond_cache")})
                     UNION ALL
                     (SELECT id, v FROM {f("_cond_cache")} EXCEPT SELECT id, v FROM {f("_conds")}))"""
            if reads
            else ""
        )

        # A change that only alters the given rows' own links (a move, a link added or removed) can shift
        # stored rows instead of recomputing everything below: see _shift. Rows appearing, disappearing or
        # changing whether they pass the type's where alter links into them too, and conditions that read
        # other rows change links the trigger doesn't list, so those always recompute.
        shifts = not t.where and not reads
        recompute = f"""DELETE FROM {f("")} WHERE descendant = ANY (affected);
    INSERT INTO {f("")} (descendant, ancestor)
    SELECT o_descendant, o_ancestor FROM {f("_compute")}(affected);"""
        if shifts:
            sql.append(f"""-- after a change to the links of p_ids alone (nothing inserted, deleted or renumbered), everything
-- below them (p_below, which includes them) keeps its stored rows among itself, and only rows to the
-- ancestors of p_ids, before or after, can change: to those, each row below now reaches whatever the
-- stored rows of the links leaving the part below lead to. A move of a folder with thousands below it
-- then rewrites (below it) x (its old and new ancestors) rows instead of recomputing every one. That
-- holds only if no link of p_ids, before or after, leads back into the part below them (checked here;
-- false means nothing was done and the caller recomputes). Plans are made for each call's arrays:
-- one made for a few rows would be ruinous for a big move
CREATE FUNCTION {f("_shift")}(p_ids {pkt}[], p_below {pkt}[]) RETURNS boolean
LANGUAGE plpgsql {DEFINER} SET plan_cache_mode = force_custom_plan AS $f$
<<authz__>>
DECLARE touched {pkt}[];
BEGIN
  IF EXISTS (SELECT 1 FROM {f("")} t JOIN unnest($2) b(id) ON b.id = t.ancestor
             WHERE t.descendant = ANY ($1) AND t.ancestor <> t.descendant) THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM unnest($1) b(_y) JOIN {tbl} c ON {self.key_is(t, "c", "b._y")}
             CROSS JOIN LATERAL (
               {each_source(links, "_child", "b._y")}) e
             WHERE ({" OR ".join(allow)}) AND e._parent = ANY ($2)) THEN
    RETURN false;
  END IF;
  -- the ancestors of p_ids before (stored) and after (through their links now): no others change
  touched := ARRAY(
    SELECT t.ancestor FROM {f("")} t WHERE t.descendant = ANY ($1) AND t.ancestor <> t.descendant
    UNION
    SELECT u.ancestor FROM unnest($1) b(_y) JOIN {tbl} c ON {self.key_is(t, "c", "b._y")}
    CROSS JOIN LATERAL (
      {each_source(links, "_child", "b._y")}) e
    JOIN {f("")} u ON u.descendant = e._parent
    WHERE ({" OR ".join(allow)}));
  WITH below AS MATERIALIZED (SELECT x AS _y FROM unnest($2) x),
  -- links from the part below to outside it, as they are now
  exits AS MATERIALIZED (
    SELECT e._child AS y, e._parent AS p
    FROM below JOIN {tbl} c ON {self.key_is(t, "c", "below._y")}
    CROSS JOIN LATERAL (
      {each_source(links, "_child", "below._y")}) e
    WHERE ({" OR ".join(allow)})),
  -- each row below: the touched ancestors it now reaches, through the exits it reaches
  fresh AS MATERIALIZED (
    SELECT DISTINCT d.descendant AS d, u.ancestor AS a
    FROM exits
    JOIN {f("")} u ON u.descendant = exits.p AND u.ancestor = ANY (authz__.touched)
    JOIN {f("")} d ON d.ancestor = exits.y
    WHERE NOT EXISTS (SELECT 1 FROM below b WHERE b._y = exits.p)),
  stale AS (
    DELETE FROM {f("")} t
    WHERE t.ancestor = ANY (authz__.touched) AND t.descendant IN (SELECT _y FROM below)
      AND NOT EXISTS (SELECT 1 FROM fresh o WHERE o.d = t.descendant AND o.a = t.ancestor))
  INSERT INTO {f("")} (descendant, ancestor) SELECT d, a FROM fresh ON CONFLICT DO NOTHING;
  RETURN true;
END $f$;""")
        body = (
            f"""IF NOT (p_shift AND {f("_shift")}(p_ids, affected)) THEN
    {recompute}
  END IF;"""
            if shifts
            else recompute.replace("\n    ", "\n  ")
        )
        own_lookup: Callable[[str, str], str] = lambda key, outer: each_source(links, key, outer)

        def down_sql(walked: str, roots: str, lookup: Callable[[str, str], str], when: str = "") -> str:
            """The rows given and everything linked below them, as a recursive query called `walked` (none unless
            `when` holds, where it is given)."""
            return f"""{walked}(id) AS (
    SELECT x FROM unnest({roots}) AS x WHERE x IS NOT NULL{when}
    UNION
    SELECT e._child FROM {walked} CROSS JOIN LATERAL (
      {lookup("_parent", walked + ".id")}) e)"""

        def hangs_sql(roots: str, lookup: Callable[[str, str], str]) -> str:
            """What the rows given hang under, and which hangs there, side by side (in one order, to compare two
            readings)."""
            return f"""(SELECT array_agg(e._parent::text ORDER BY e._child::text, e._parent::text) AS _under,
                 array_agg(e._child::text ORDER BY e._child::text, e._parent::text) AS _hung
          FROM unnest({roots}) AS b(_y) CROSS JOIN LATERAL (
            {lookup("_child", "b._y")}) e
          WHERE e._parent IS NOT NULL) h"""

        down = "WITH RECURSIVE " + down_sql("down", "$1", own_lookup)
        walk = f"{down}\n  SELECT array_agg(id) INTO affected FROM down;"
        # The locks are those of what the write touches: the rows it writes, which are p_ids and everything
        # below them, and the rows p_ids hang under (tree_lock_ctes says which lock rows, and how they are
        # taken). What is below is only known for sure once it can't change. So one statement reads what the
        # stored rows say is below (an index scan, no walk; one row past the limit at most: a write that big
        # takes the whole type, whatever else is below) and what p_ids hang under, and takes those locks;
        # then the tree is walked, under them. Nearly always the walk finds what was locked and the write goes
        # on: two statements, as under the type's lock. When it finds more (a row was hung below since), that
        # is asked for without waiting, and the tree is walked again. If a row isn't free, the write would have
        # to wait for a lock row below one it holds, and two writes could then wait for each other: it lets go
        # of all it took (it took them in a block that is rolled back) and starts again, in order. p_plain:
        # nothing is stored below p_ids (a row just made, a row with nothing in it), so there is no such block,
        # which would be a subtransaction for each write: such a write waits.
        # p_loops: a row may have been moved inside itself, which is looked for once the locks are held.
        # A type with trees that differ (`both`, one_lock_set): a statement on the type's table runs each tree's
        # trigger, one after the other, and the second must not ask for lock rows the first didn't take (out of
        # order, again). So each asks for the lock rows of the type's trees together: of the rows the statement
        # changed for any of them (p_reach, when that is more than p_ids), what hangs below those through any
        # tree's links, and what they hang under through any. The second trigger then asks for what the
        # statement holds. Its own rows (affected) it walks in the same statement, as before
        loops = f"\n  IF p_loops THEN PERFORM {f('_check_loops')}($1); END IF;" if parents else ""
        ctes = self.tree_lock_ctes(
            lit(t.name),
            "(SELECT x::text FROM hint i, unnest(i._ids) x)",
            "(SELECT z.a, z.b FROM hangs p, unnest(p._under, p._hung) z(a, b))",
            "(SELECT n._is FROM narrow n) AND (SELECT cardinality(i._ids) FROM hint i) <= (SELECT n._most FROM narrow n)",
            False,
        )

        def refresh_sql(both: Together | None, held: bool = False) -> str:
            # the rows whose locks are asked for and the variable that holds what is below them: the tree's
            # own, or the type's. `held`: a tree of a type whose first tree's refresh takes the type's lock rows
            # (the type's trigger, one_lock_set), and tells the others so
            roots, given, reach = ("authz__.roots", "authz__.roots", "reach") if both else ("$1", "p_ids", "affected")
            lookup = both.lookup if both else own_lookup
            hangs = hangs_sql(roots, lookup)
            # (with the whole type held, what is below through the type's other trees' links needs no lock: the
            # tree walks its own links alone)
            whole = " AND authz__.held IS DISTINCT FROM ARRAY[-1]" if both else ""
            walks = "WITH RECURSIVE " + down_sql("down", roots, lookup, whole)
            found = "(SELECT array_agg(d.id) FROM down d)"
            if both:
                walks += ",\n  " + down_sql("mine", "$1", own_lookup)
                found += ", (SELECT array_agg(m.id) FROM mine m)"
            # (the first guess of what is below: the tree's own stored rows, whatever the type's other trees
            # hold. A function of one tree reads no other tree's tables: a migration may run it while those
            # are being made again. What the others' links add, the walk finds)
            stored = (
                f"UNION (SELECT s.descendant FROM {f('')} s WHERE s.ancestor = ANY ({roots}) "
                "LIMIT (SELECT n._most + 1 FROM narrow n))"
            )
            more = (
                f"authz_int.tree_lock({lit(t.name)}, authz__.{reach}::text[], authz__.under, authz__.hung, "
                f"authz__.held, {{wait}}) l"
            )

            def rounds(short: str, one: bool = False) -> str:
                first = f"""WITH narrow AS MATERIALIZED (
      SELECT coalesce((SELECT l.narrow FROM authz_int.locks l WHERE l.type = {lit(t.name)}), false) AS _is,
             {TREE_LOCK_MOST} AS _most),
    hint AS MATERIALIZED (
      SELECT ARRAY(SELECT x FROM unnest({roots}) AS x WHERE x IS NOT NULL
                   {stored}
                   UNION SELECT x FROM unnest(authz__.seen) AS x) AS _ids),
    hangs AS MATERIALIZED (
      SELECT h._under, h._hung
      FROM {hangs}),
    {ctes}
    SELECT i._ids, p._under, p._hung, (SELECT n._is FROM narrow n), (SELECT n._most FROM narrow n),
           (SELECT count(*) FROM need), (SELECT count(*) FROM got g WHERE g._held = 1),
           ARRAY(SELECT g._slot * 2 + g._upd::int FROM got g WHERE g._held = 1)
    INTO {reach}, under, hung, stripes, most, asked, taken, held
    FROM hint i, hangs p;"""
                if one:
                    first = f"""IF cardinality({given}) = 1 AND {given}[1] IS NOT NULL THEN
      -- (one row, nothing hanging under it: the short way to the same lock rows)
      SELECT h._under, h._hung, coalesce((SELECT l.narrow FROM authz_int.locks l WHERE l.type = {lit(t.name)}), false),
             {TREE_LOCK_MOST}
      INTO under, hung, stripes, most
      FROM {hangs};
      {reach} := {given};
      IF authz__.stripes AND authz__.most > 0 THEN
        held := authz_int.tree_lock_one({lit(t.name)}, authz__.{reach}[1]::text, authz__.under, authz__.hung);
      END IF;
      asked := 0;
      taken := 0;
    ELSE
      {first.replace(chr(10), chr(10) + "  ")}
    END IF;"""
                return f"""{first}
    IF NOT authz__.stripes OR cardinality(authz__.{reach}) > authz__.most THEN
      -- (a type whose every tree write takes its row; a write of more objects than the setting says)
      PERFORM authz_int.tree_lock_all({lit(t.name)});
      held := ARRAY[-1];
    ELSIF authz__.taken <> authz__.asked THEN
      PERFORM authz_int.tree_locks_gone();
    END IF;
    LOOP
      locked := {reach};
      locked_under := under;
      locked_hung := hung;
      {walks.replace(chr(10), chr(10) + "  ")}
      SELECT {found}, h._under, h._hung INTO {"reach, " if both else ""}affected, under, hung
      FROM {hangs.replace(chr(10), chr(10) + "  ")};
      -- the walk, under the locks, found nothing that wasn't locked: nearly always
      EXIT WHEN authz__.held = ARRAY[-1]
                OR (authz__.{reach} <@ authz__.locked AND authz__.under IS NOT DISTINCT FROM authz__.locked_under
                    AND authz__.hung IS NOT DISTINCT FROM authz__.locked_hung);
      SELECT l.o_held, l.o_short INTO held, short
      FROM {more.format(wait="false")};
      IF authz__.short > 0 THEN
        {short}
      END IF;
    END LOOP;"""

            wait = f"SELECT l.o_held INTO held\n        FROM {more.format(wait='true')};"
            again = f"seen := {reach};\n        RAISE EXCEPTION USING ERRCODE = 'AZL01';"
            together = (
                "\n-- (its type has trees that differ: the lock rows are those of the type's trees together, so that the"
                "\n-- triggers of two trees, run by one statement, ask for the same ones)"
                if both
                else ""
            )
            start = (
                "IF coalesce(cardinality(p_ids), 0) = 0 AND coalesce(cardinality(p_reach), 0) = 0 THEN RETURN; END IF;\n"
                "  roots := coalesce(p_reach, p_ids);"
                if both
                else "IF coalesce(cardinality(p_ids), 0) = 0 THEN RETURN; END IF;"
            )
            opening = (
                "IF p_held THEN\n"
                "    -- (the type's trigger took the lock rows of the type's trees together, in its first tree's refresh:\n"
                "    -- this tree walks its own links alone)\n"
                f"    WITH RECURSIVE {down_sql('mine', '$1', own_lookup)}\n"
                "    SELECT array_agg(m.id) INTO affected FROM mine m;\n"
                "  ELSIF p_plain THEN"
                if held
                else "IF p_plain THEN"
            )
            # (the first tree's refresh takes the type's lock rows whether or not the statement wrote any row of
            # its own)
            none = "\n  IF coalesce(cardinality(p_ids), 0) = 0 THEN RETURN; END IF;" if both else ""
            return f"""-- recompute the given rows and everything linked below them; p_shift: only their own links changed;
-- p_reach: the rows the statement changed for any tree of the type, when they are more than p_ids; p_held: the
-- type's trigger took the lock rows already{together}
CREATE FUNCTION {f("_refresh")}(p_ids {pkt}[], p_shift boolean DEFAULT false, p_loops boolean DEFAULT false,
                               p_plain boolean DEFAULT false, p_reach {pkt}[] DEFAULT NULL,
                               p_held boolean DEFAULT false) RETURNS void
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
<<authz__>>
DECLARE
  affected {pkt}[]; under text[]; hung text[]; held int[]; stripes boolean; asked bigint; taken bigint; short int;
  locked {pkt}[]; locked_under text[]; locked_hung text[]; seen {pkt}[]; most int;{" reach " + pkt + "[]; roots " + pkt + "[];" if both else ""}
BEGIN
  {start}{tree_queue(lit(t.name))}
  {opening}
    {rounds(wait, True)}
  ELSE
    LOOP
      BEGIN
    {rounds(again).replace(chr(10), chr(10) + "    ")}
        EXIT;
      EXCEPTION WHEN SQLSTATE 'AZL01' THEN
        -- what this try took is let go. Again, in order: what is stored now and what the walk had found (seen keeps
        -- its value: a block that is rolled back doesn't take its variables back). Without it a row that hangs
        -- below without inheriting, which the stored rows never show, would be asked for without waiting each time
        NULL;
      END;
    END LOOP;
  END IF;{none}
  IF cardinality(affected) > {PLAN_FOR} THEN
    {PLAN_AGAIN}
  END IF;{loops}
  {body}
  PERFORM authz_int.changed({lit(t.name)}, affected::text[], 'inheritance');
END $f$;"""

        if reads:
            sql.append(f"""-- recompute the given rows and everything linked below them; p_shift: only their own links changed
CREATE FUNCTION {f("_refresh")}(p_ids {pkt}[], p_shift boolean DEFAULT false) RETURNS void
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
DECLARE affected {pkt}[];
BEGIN
  IF coalesce(cardinality(p_ids), 0) = 0 THEN RETURN; END IF;
  {lock}
  {walk}
  IF cardinality(affected) > {PLAN_FOR} THEN
    {PLAN_AGAIN}
  END IF;
  {body}{cache_refresh}
  PERFORM authz_int.changed({lit(t.name)}, affected::text[], 'inheritance');
END $f$;""")
        else:
            sql.append(refresh_sql(None))
        sql.append(f"""-- recompute everything (backfill, TRUNCATE), {BATCH} rows at a time
CREATE FUNCTION {f("_rebuild")}() RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE batch {pkt}[];
BEGIN
  {lock}
  DELETE FROM {f("")};
  FOR batch IN {batches} LOOP
    INSERT INTO {f("")} (descendant, ancestor)
    SELECT o_descendant, o_ancestor FROM {f("_compute")}(batch);
  END LOOP;{cache_rebuild}
END $f$;
CREATE FUNCTION {f("_on_truncate")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN PERFORM {f("_rebuild")}(); RETURN NULL; END $f$;

-- what a rebuild would give against what is stored, {BATCH} rows at a time; then nothing stored for a row
-- that is gone
CREATE FUNCTION {f("_verify")}() RETURNS boolean
LANGUAGE plpgsql STABLE {DEFINER} AS $f$
DECLARE batch {pkt}[];
BEGIN
  FOR batch IN {batches} LOOP
    IF EXISTS (WITH fresh AS MATERIALIZED (SELECT o_descendant AS d, o_ancestor AS a FROM {f("_compute")}(batch)),
                    stored AS MATERIALIZED (SELECT descendant AS d, ancestor AS a FROM {f("")}
                                            WHERE descendant = ANY (batch))
               (SELECT d, a FROM fresh EXCEPT SELECT d, a FROM stored)
               UNION ALL
               (SELECT d, a FROM stored EXCEPT SELECT d, a FROM fresh)) THEN
      RETURN false;
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM {f("")} s
             WHERE NOT EXISTS (SELECT 1 FROM {tbl} x WHERE {self.key_is(t, "x", "s.descendant")})) THEN
    RETURN false;
  END IF;
  RETURN true{cache_verify};
END $f$;""")

        if reads:
            sql.append(f"""-- re-evaluate the conditions after a change to what they read
CREATE FUNCTION {f("_recheck")}() RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN
  {lock}
  PERFORM {f("_refresh")}(ARRAY(
    SELECT coalesce(c.id, k.id) FROM {f("_conds")} c FULL JOIN {f("_cond_cache")} k ON k.id = c.id
    WHERE c.v IS DISTINCT FROM k.v));
END $f$;
CREATE FUNCTION {f("_on_deps")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN PERFORM {f("_recheck")}(); RETURN NULL; END $f$;""")
            sql.append(self.deps_sql(name, [(t.table, tracked)], [t.table], first_line, f("_on_deps"), f("_reads")))

        cycle_check = ""
        if parents:
            sql.append(f"""-- the tree's own columns may not loop (links through tables may: they add nothing)
CREATE VIEW {f("_parents")} AS
  {union(parents)};
CREATE FUNCTION {f("_check_loops")}(p_ids {pkt}[]) RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE bad text;
BEGIN
  WITH RECURSIVE up(start, id) AS (
    SELECT e._child, e._parent FROM {f("_parents")} e WHERE e._child = ANY ($1)
    UNION
    SELECT up.start, e._parent FROM up CROSS JOIN LATERAL (
      {each_source(parents, "_child", "up.id")}) e)
  SELECT start::text INTO bad FROM up WHERE id = start LIMIT 1;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION '{t.name} % cannot be moved inside itself', bad USING ERRCODE = 'check_violation', HINT = 'rowstile help AZ713';
  END IF;
END $f$;""")
            cycle_check = f"\n  IF TG_OP <> 'DELETE' THEN PERFORM {f('_check_loops')}(ids); END IF;"

        # (with narrow locks the refresh looks for loops itself, once it holds its locks)
        may_loop = "TG_OP <> 'DELETE'" if parents else "false"

        def plain_sql(roots: str, lookup: Callable[[str, str], str]) -> str:
            """Whether nothing hangs under the rows given, in a trigger function (refresh_sql's p_plain)."""
            return (
                "-- (nothing hangs under a row just made; under another, its links say: the stored rows don't hold\n"
                "    -- what hangs under a row without inheriting from it)\n"
                "    IF TG_OP = 'INSERT' THEN\n      plain := true;\n    ELSE\n"
                f"      plain := NOT EXISTS (SELECT 1 FROM unnest({roots}) AS b(_y) CROSS JOIN LATERAL (\n"
                f"        {lookup('_parent', 'b._y')}) e);\n"
                "    END IF;"
            )

        def on_rows_sql() -> str:
            """The trigger function of the type's table and its triggers, for the tree alone (one_lock_set gives a
            type with several trees one trigger function for all of them: type_rows_sql)."""
            on_rows_refresh = (
                f"{lock}{cycle_check}\n    PERFORM {f('_refresh')}(ids, shift);"
                if reads
                else f"{plain_sql('authz__.ids', own_lookup)}\n    PERFORM {f('_refresh')}(ids, shift, {may_loop}, plain);"
            )
            return f"""-- rows inserted, deleted, moved, or whose id or conditions change
CREATE FUNCTION {f("_on_rows")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
<<authz__>>
DECLARE ids {pkt}[]; shift boolean := false;{" wrote boolean;" if reads else " plain boolean;"}
BEGIN
  IF TG_OP = 'INSERT' THEN
    ids := ARRAY(SELECT {key("n")} FROM new_rows n);
  ELSIF TG_OP = 'UPDATE' THEN{WROTE if reads else ""}
    -- rows whose id changed: the old id disappears and the new one appears
    ids := ARRAY(
      SELECT {key("o")} FROM old_rows o WHERE NOT EXISTS (SELECT 1 FROM new_rows n WHERE {key("n")} = {key("o")})
      UNION SELECT {key("n")} FROM new_rows n WHERE NOT EXISTS (SELECT 1 FROM old_rows o WHERE {key("o")} = {key("n")}));
    shift := {"cardinality(ids) = 0" if shifts else "false"};
    ids := ARRAY(
      SELECT {key("n")} FROM new_rows n JOIN old_rows o ON {key("o")} = {key("n")}
      WHERE {changed}
      UNION SELECT unnest(authz__.ids));
  ELSE
    ids := ARRAY(SELECT {key("o")} FROM old_rows o);
  END IF;
  IF cardinality(ids) > 0 THEN
    {on_rows_refresh}
  END IF;{recheck_own_sql(f) if reads else ""}
  RETURN NULL;
END $f$;
CREATE TRIGGER {trig("_ins")} AFTER INSERT ON {tbl}
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_rows")}();
CREATE TRIGGER {trig("_upd")} AFTER UPDATE ON {tbl}
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_rows")}();
CREATE TRIGGER {trig("_del")} AFTER DELETE ON {tbl}
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_rows")}();
{trunc}"""

        trunc = f"""CREATE TRIGGER {trig("_trunc")} AFTER TRUNCATE ON {tbl}
  FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_truncate")}();
{below_too(trig("_trunc"), tbl)}"""
        own_rows = on_rows_sql()
        sql.append(own_rows)
        if not reads:
            mine = dict.fromkeys(col_changes + cond_changes)
            own_refresh = refresh_sql(None)

            def type_rows_sql(trees: Sequence[TreeReach], lookup: Callable[[str, str], str]) -> str:
                """One trigger function of the type's table for its trees (by their names): the rows each one
                writes, and those the statement changed for any (reach); the first tree's refresh takes the lock
                rows of them all (refresh_sql), and the others are told that they are held."""
                sets = list(dict.fromkeys(x.changed for x in trees))  # (trees that take the same changes: one array)
                var = lambda x: f"ids{sets.index(x.changed) + 1}"
                each = " ".join(f"ids{i + 1} {pkt}[];" for i in range(len(sets)))
                anyof = lambda cs: "\n         OR ".join(cs) or "false"
                rows = lambda cs: (
                    f"""ARRAY(
      SELECT {key("n")} FROM new_rows n JOIN old_rows o ON {key("o")} = {key("n")}
      WHERE {anyof(cs)}
      UNION SELECT unnest(authz__.moved))"""
                )
                on_update = "".join(f"\n    ids{i + 1} := {rows(c)};" for i, c in enumerate(sets))
                reach = "ids1" if len(sets) == 1 else rows(dict.fromkeys(c for x in trees for c in x.changed))
                calls = [
                    f"PERFORM {trees[0].refresh}({var(trees[0])}, {'shift' if trees[0].shifts else 'false'}, "
                    f"{trees[0].loops}, plain, reach);"
                ] + [
                    f"IF cardinality(authz__.{var(x)}) > 0 THEN\n"
                    f"      PERFORM {x.refresh}({var(x)}, {'shift' if x.shifts else 'false'}, {x.loops}, plain, reach, true);\n"
                    "    END IF;"
                    for x in trees[1:]
                ]
                ins = " ".join(f"ids{i + 1} := reach;" for i in range(len(sets)))
                return f"""-- rows inserted, deleted, moved, or whose id or conditions change, for each tree of the type: the first
-- tree's refresh takes the lock rows of the type's trees together, once for the statement, and tells the others
CREATE FUNCTION authz_int.{q(t.name + "__trees_on_rows")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
<<authz__>>
DECLARE moved {pkt}[]; reach {pkt}[]; {each} shift boolean := false; plain boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    reach := ARRAY(SELECT {key("n")} FROM new_rows n);
    {ins}
  ELSIF TG_OP = 'UPDATE' THEN
    -- rows whose id changed: the old id disappears and the new one appears
    moved := ARRAY(
      SELECT {key("o")} FROM old_rows o WHERE NOT EXISTS (SELECT 1 FROM new_rows n WHERE {key("n")} = {key("o")})
      UNION SELECT {key("n")} FROM new_rows n WHERE NOT EXISTS (SELECT 1 FROM old_rows o WHERE {key("o")} = {key("n")}));
    shift := cardinality(moved) = 0;{on_update}
    reach := {reach};
  ELSE
    reach := ARRAY(SELECT {key("o")} FROM old_rows o);
    {ins}
  END IF;
  IF cardinality(reach) > 0 THEN
    {plain_sql("authz__.reach", lookup)}
    {chr(10).join("    " + c if i else c for i, c in enumerate(calls))}
  END IF;
  RETURN NULL;
END $f$;
CREATE TRIGGER {q("authz_" + t.name + "__trees_ins")} AFTER INSERT ON {tbl}
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION authz_int.{q(t.name + "__trees_on_rows")}();
CREATE TRIGGER {q("authz_" + t.name + "__trees_upd")} AFTER UPDATE ON {tbl}
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION authz_int.{q(t.name + "__trees_on_rows")}();
CREATE TRIGGER {q("authz_" + t.name + "__trees_del")} AFTER DELETE ON {tbl}
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION authz_int.{q(t.name + "__trees_on_rows")}();"""

            def texts(trees: Sequence[TreeReach]) -> tuple[str, str]:
                """This tree's refresh and its row triggers, for a type with these trees. The first takes the
                type's lock rows for them all: its refresh is written for the type's trees together unless it
                links through all they do and takes every change to a row they take, and its row triggers are the
                type's (type_rows_sql). The others are told that the lock rows are held, and have no row triggers
                of their own; their refresh, which other writes (links, shares) still call to take their own, is
                written for the type's trees together where they link through more. Which is first: by its name,
                which says what it links through, but never by the number the name may end in, which is the order
                the compiler met the trees (a policy written in another order is the same policy); of two trees
                through the same links, one that reads all the others do (its refresh then walks nothing more),
                then by its links themselves."""
                linked = sorted(trees, key=lambda x: x.edges)
                every = dict(sorted(((k, v) for x in linked for k, v in x.lookups.items()), key=lambda kv: kv[0]))
                changes = dict.fromkeys(c for x in linked for c in x.changed)
                reads = lambda x: set(every) == set(x.lookups) and set(changes) == set(x.changed)
                by_name = sorted(trees, key=lambda x: (x.name.rstrip("0123456789"), not reads(x), x.edges))
                together = Together(lambda key, outer: "\n      UNION ALL ".join(v(key, outer) for v in every.values()))
                if by_name[0].name != name:
                    return refresh_sql(None if set(every) == set(lookups) else together, held=True), trunc
                reads_all = set(every) == set(lookups) and set(changes) == set(mine)
                refresh = own_refresh if reads_all else refresh_sql(together)
                return refresh, type_rows_sql(by_name, together.lookup) + "\n" + trunc

            self.tree_reach.setdefault(t.name, []).append(
                TreeReach(
                    name,
                    tuple(sorted((a, b, c or "", d) for a, b, c, d in edges)),
                    lookups,
                    tuple(mine),
                    f("_refresh"),
                    shifts,
                    may_loop,
                    (own_refresh, own_rows),
                    texts,
                )
            )

        shift_lit = "true" if shifts else "false"
        for i, (ltable, obj_cols) in enumerate(sorted(link_tables.items())):
            new_ids = " UNION ".join(
                f"SELECT {self.ref(t, 'n', c)} FROM new_rows n" for c in sorted(obj_cols, key=cols)
            )
            old_ids = " UNION ".join(
                f"SELECT {self.ref(t, 'o', c)} FROM old_rows o" for c in sorted(obj_cols, key=cols)
            )
            sfx = f"_on_links{i + 1}"
            sql.append(f"""-- links stored in {ltable}
CREATE FUNCTION {f(sfx)}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
BEGIN
  -- one refresh for old and new links together: each refresh expects the rest to be current
  IF TG_OP = 'INSERT' THEN PERFORM {f("_refresh")}(ARRAY({new_ids}), {shift_lit});
  ELSIF TG_OP = 'DELETE' THEN PERFORM {f("_refresh")}(ARRAY({old_ids}), {shift_lit});
  ELSE PERFORM {f("_refresh")}(ARRAY({new_ids} UNION {old_ids}), {shift_lit});
  END IF;
  RETURN NULL;
END $f$;
CREATE TRIGGER {trig(sfx + "_ins")} AFTER INSERT ON {qt(ltable)}
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_upd")} AFTER UPDATE ON {qt(ltable)}
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_del")} AFTER DELETE ON {qt(ltable)}
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_trunc")} AFTER TRUNCATE ON {qt(ltable)}
  FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_truncate")}();
{below_too(trig(sfx + "_trunc"), qt(ltable))}""")

        if share_keys:
            refresh = lambda rows: (
                f"PERFORM {f('_refresh')}(ARRAY(SELECT y.object_id::{pkt} FROM ({rows}) y), {shift_lit});"
            )
            sql.append(self.shares_guard_sql(name, f, trig, share_keys, refresh))

        self.remember_tree(name, sql, [t.table, *link_tables] + (["authz.shares"] if share_keys else []), bool(reads))
        if not reads and not share_keys:
            self.tree_next[name] = self.next_tree(t, name, f, table_sql, compute_sql, sorted(link_tables), batches)
        sql.append(self.backfill_sql(name, f))
        self.tree_sql.append("\n\n".join(sql))
        self.tree_names.append(name)
        return name

    def next_tree(
        self,
        t: Type,
        name: str,
        f: Namer,
        table_sql: Callable[[str], str],
        compute_sql: Callable[[Namer], str],
        link_tables: list[str],
        batches: str,
    ) -> NextTree:
        """Building a tree beside the one in use, while the app runs (migrate.py): the first
        migration fills authz_int."<tree>__next" reading only the app's tables; the second swaps it in
        (it is kept, trees.swap_in_kept) and does again what changed since the first one's snapshot: rows
        of the type written since (their xmin), links changed since (the feed the relationship triggers
        write: not what it announces because something it reads changed, its dependents), and rows deleted since
        (no longer there). Unless the feed was trimmed of what it needs: a trim removes the feed's entries up to one
        (in the feed's order, by transaction), so where that transaction is not older than the snapshot's oldest open
        one, the tree is computed again whole (and after a trim an older rowstile made, which records only the greatest
        position it removed, where that is past the build's last one)."""
        g: Namer = lambda suffix: f"authz_int.{q(name + '__next' + suffix)}"
        tbl, pkt = qt(t.table), t.pktype
        # a row's xmin as a full transaction id (xmin has no epoch: take the current one, or the one before)
        xid8 = (
            "((((pg_catalog.pg_current_xact_id()::text::bigint >> 32) - CASE WHEN x.xmin::text::bigint > "
            "(pg_catalog.pg_current_xact_id()::text::bigint & 4294967295) THEN 1 ELSE 0 END) << 32) "
            "| x.xmin::text::bigint)::text::xid8"
        )
        ids = (
            f"SELECT {self.key(t, 'x')} FROM {tbl} x WHERE NOT pg_catalog.pg_visible_in_snapshot({xid8}, v.snap)\n"
            f"      UNION SELECT y::{pkt} FROM authz.changes c, unnest(c.object_ids) y\n"
            f"      WHERE c.object_type = {lit(t.name)} AND c.cause <> 'dependent'\n"
            f"        AND c.txid >= pg_catalog.pg_snapshot_xmin(v.snap)::text::bigint\n"
            f"        AND NOT pg_catalog.pg_visible_in_snapshot(c.txid::text::xid8, v.snap) AND y <> '*'"
        )
        full = (
            f"coalesce((SELECT s.value::bigint FROM authz.settings s WHERE s.key = 'changes_trimmed_to'), 0) > v.feed\n"
            f"     OR (SELECT s.value::bigint FROM authz.settings s WHERE s.key = 'changes_trimmed_txid')\n"
            f"        >= pg_catalog.pg_snapshot_xmin(v.snap)::text::bigint\n"
            f"     OR EXISTS (SELECT 1 FROM authz.changes c WHERE c.object_type = {lit(t.name)} AND '*' = ANY (c.object_ids)\n"
            f"                AND c.cause <> 'dependent'\n"
            f"                AND NOT pg_catalog.pg_visible_in_snapshot(c.txid::text::xid8, v.snap))"
        )
        return {
            "types": [t.name],
            "tables": [t.table] + link_tables,
            "link_tables": link_tables,
            "next": g(""),
            "next_name": q(name + "__next"),
            "table": q(name),
            "indexes": [(q(name + "__next" + i), q(name + i)) for i in ("_pkey", "_ancestor_idx")],
            "objects": [("table", g("")), ("function", f"{g('_compute')}(p_ids {pkt}[])")],
            "build": f"""{table_sql(name + "__next")}
{compute_sql(g)}
DO $authz_build$
DECLARE batch {pkt}[];
BEGIN
  FOR batch IN {batches} LOOP
    INSERT INTO {g("")} (descendant, ancestor)
    SELECT o_descendant, o_ancestor FROM {g("_compute")}(batch);
  END LOOP;
END $authz_build$;""",
            "catch_up": f"""-- {name} was built beside the one in use, from a snapshot: what changed since is done again
DO $authz_catch_up$
DECLARE v authz_int.next_trees;
BEGIN
  SELECT * INTO v FROM authz_int.next_trees WHERE name = {lit(name)};
  IF v.name IS NULL OR NOT EXISTS (SELECT 1 FROM pg_temp.authz_kept WHERE name = {lit(name)}) THEN
    RAISE EXCEPTION 'rowstile: {name} was not built beside the one in use (the migration before this one does that) [AZ608]';
  END IF;
  IF {full} THEN
    PERFORM {f("_rebuild")}();          -- the feed doesn't say everything that changed since: all of it
  ELSE
    PERFORM {f("_refresh")}(ARRAY({ids}));
    -- rows deleted since
    DELETE FROM {f("")} d WHERE NOT EXISTS (SELECT 1 FROM {tbl} x WHERE {self.key_is(t, "x", "d.descendant")})
                             OR NOT EXISTS (SELECT 1 FROM {tbl} x WHERE {self.key_is(t, "x", "d.ancestor")});
  END IF;
  DELETE FROM authz_int.next_trees WHERE name = {lit(name)};
END $authz_catch_up$;""",
        }

    # --- several types in one recursion -------------------------------------
    def ensure_multi_tree(self, key: SccKey, edges: Edges) -> str:
        if key in self.trees:
            return self.trees[key]
        members = sorted({tn for tn, _ in self.scc_members[key]})
        name = self.tree_name(members, edges)
        self.trees[key] = name
        edge_list = sorted(edges, key=lambda e: (e[0], e[1], e[2] or "", e[3]))
        types = [self.T(m) for m in members]
        lock = self.lock_sql(members)
        # (a tree of several types takes its types whole, so every tree write to one of them does: a tree of that
        # type alone that locked what it touches first would take the two in an order of its own)
        self.wide_types.update(members)
        f: Namer = lambda suffix: f"authz_int.{q(name + suffix)}"
        trig: Namer = lambda suffix: q("authz_" + name + suffix)
        for t in types:
            if t.where:
                check_stable_condition(t.where, t.loc, "decide who inherits (the type's where)")
        link_wheres, share_keys = self.collect_edges(edge_list)

        def typed(expr_text: tuple[str, str], t: Type) -> str:
            """The text id in expr_text as t's key; NULL unless it is a t node."""
            return f"(CASE WHEN {expr_text[0]} = {lit(t.name)} THEN {expr_text[1]} END)::{t.pktype}"

        up_steps: list[str] = []
        down_steps: list[str] = []
        loop_steps: list[str] = []
        conds_by_type: dict[str, list[str]] = {t.name: [] for t in types}
        col_changes: dict[str, list[str]] = {t.name: [] for t in types}
        link_tables: dict[str, set[tuple[Cols, str]]] = {}
        for ct, rel, cond, pt in edge_list:
            c, p = self.T(ct), self.T(pt)
            r = c.relations[rel]
            okc = f"coalesce(({on_row(cond, 'r')}), false)" if cond else "true"
            if cond:
                conds_by_type[ct].append(cond)
            parent_ok: Callable[[str], str] = lambda pid, p=p: (
                f"EXISTS (SELECT 1 FROM {qt(p.table)} pp WHERE {self.key_is(p, 'pp', pid)}{self.valid_sql(p, 'pp')})"
            )
            for src in r.sources:
                if (pt, None) not in src.subjects:
                    continue
                if src.kind == "column":
                    pid = self.subject_id(src, "r", pt)
                    for col in cols(self.source_columns(src)) + ((src.type_col,) if src.type_col else ()):
                        col_changes[ct].append(f"n.{q(col)} IS DISTINCT FROM o.{q(col)}")
                    base = (
                        f"FROM {qt(c.table)} r WHERE {self.key_is(c, 'r', typed(('up._at', 'up._a'), c))} "
                        f"AND {pid} IS NOT NULL"
                    )
                    up_steps.append(
                        f"SELECT {lit(pt)}::text AS pt, ({pid})::text AS p {base} AND {okc} AND {parent_ok(pid)}"
                    )
                    loop_steps.append(f"SELECT {lit(pt)}::text AS pt, ({pid})::text AS p {base}")
                    down_steps.append(
                        f"SELECT {lit(ct)}::text AS ct, {self.key_text(c, 'r')} AS c FROM {qt(c.table)} r "
                        f"WHERE {self.subject_is(src, 'r', pt, typed(('down._t', 'down._i'), p))}"
                    )
                elif src.kind == "table":
                    assert src.table is not None and src.obj_col is not None
                    link_tables.setdefault(src.table, set()).add((src.obj_col, ct))
                    pid = self.subject_id(src, "s", pt)
                    where = f" AND coalesce(({on_row(src.where, 's')}), false)" if src.where else ""
                    ok = (
                        f"(SELECT {okc} FROM {qt(c.table)} r WHERE {self.key_is(c, 'r', self.ref(c, 's', src.obj_col))})"
                        if cond
                        else "true"
                    )
                    up_steps.append(
                        f"SELECT {lit(pt)}::text AS pt, ({pid})::text AS p FROM {qt(src.table)} s "
                        f"WHERE {self.key_is(c, 's', typed(('up._at', 'up._a'), c), src.obj_col)} "
                        f"AND {pid} IS NOT NULL{where} AND {ok} AND {parent_ok(pid)}"
                    )
                    down_steps.append(
                        f"SELECT {lit(ct)}::text AS ct, {self.ref_text(c, 's', src.obj_col)} AS c "
                        f"FROM {qt(src.table)} s WHERE {self.subject_is(src, 's', pt, typed(('down._t', 'down._i'), p))}{where}"
                    )
                else:
                    ok = (
                        f"(SELECT {okc} FROM {qt(c.table)} r WHERE {self.key_is(c, 'r', 'g.object_id::' + c.pktype)})"
                        if cond
                        else "true"
                    )
                    gm = (
                        f"g.object_type = {lit(ct)} AND g.relation = {lit(rel)} AND g.subject_type = {lit(pt)} "
                        f"AND g.subject_relation = ''"
                    )
                    up_steps.append(
                        f"SELECT {lit(pt)}::text AS pt, g.subject_id AS p FROM authz.shares g "
                        f"WHERE up._at = {lit(ct)} AND g.object_id = up._a AND {gm} AND {ok} "
                        f"AND {parent_ok('g.subject_id::' + p.pktype)}"
                    )
                    down_steps.append(
                        f"SELECT {lit(ct)}::text AS ct, g.object_id AS c FROM authz.shares g "
                        f"WHERE down._t = {lit(pt)} AND g.subject_id = down._i AND {gm}"
                    )
        tracked = {t.name: conds_by_type[t.name] + ([t.where] if t.where else []) for t in types}
        reads = any(reads_tables(c) for cs in tracked.values() for c in cs)
        all_locs = [self.cond_lines.get((tn, c), self.T(tn).loc) for tn, cs in conds_by_type.items() for c in cs]
        first_line = min(
            all_locs + [t.loc for t in types if t.where] + [ln for _, _, ln in link_wheres] or [types[0].loc]
        )
        exists_case = " ".join(
            f"WHEN {lit(t.name)} THEN EXISTS (SELECT 1 FROM {qt(t.table)} x "
            f"WHERE {self.key_is(t, 'x', typed(('n.t', 'n.i'), t))})"
            for t in types
        )
        all_nodes = " UNION ALL ".join(
            f"SELECT {lit(t.name)}::text AS t, {self.key_text(t, 'x')} AS i FROM {qt(t.table)} x" for t in types
        )
        # every node, BATCH to a pair of arrays
        batches = (
            f"SELECT array_agg(k.t), array_agg(k.i) FROM (SELECT x.t, x.i, row_number() OVER () AS n "
            f"FROM ({all_nodes}) x) k GROUP BY (k.n - 1) / {BATCH}"
        )
        described = ", ".join(
            f"{ct}.{rel} -> {pt}" + (f" while {{{cond}}}" if cond else "") for ct, rel, cond, pt in edge_list
        )

        sql = [
            f"""-- {", ".join(members)}: each node with every ancestor it inherits from, through {described}
CREATE TABLE {f("")} (dtype text NOT NULL, did text NOT NULL, atype text NOT NULL, aid text NOT NULL,
  PRIMARY KEY (dtype, did, atype, aid));
CREATE INDEX ON {f("")} (atype, aid);
{chr(10).join(f"CREATE INDEX ON {f('')} ((did::{t.pktype})) WHERE dtype = {lit(t.name)};" for t in types if t.pktype != "text")}
INSERT INTO authz_int.locks SELECT x, 0 FROM unnest(ARRAY[{", ".join(lit(m) for m in members)}]) x ON CONFLICT DO NOTHING;
{self.swap_in_kept(name)}

-- walk up from the given nodes; a link is followed only if its condition holds on
-- the child, and the parent exists and passes its type's where
CREATE FUNCTION {f("_compute")}(p_types text[], p_ids text[])
RETURNS TABLE (o_dtype text, o_did text, o_atype text, o_aid text)
LANGUAGE sql STABLE {DEFINER} AS $f$
  WITH RECURSIVE up(_dt, _d, _at, _a) AS (
    SELECT n.t, n.i, n.t, n.i FROM unnest($1, $2) AS n(t, i)
    WHERE CASE n.t {exists_case} ELSE false END
    UNION
    SELECT up._dt, up._d, e.pt, e.p
    FROM up CROSS JOIN LATERAL (
      {chr(10) + "      UNION ALL ".join(up_steps)}) e)
  SELECT _dt, _d, _at, _a FROM up
$f$;"""
        ]

        views: list[str] = []
        cond_rows: list[str] = []
        for t in types:
            if tracked[t.name]:
                on_r = ", ".join(f"coalesce(({on_row(c, 'r')}), false)" for c in tracked[t.name])
                cond_rows.append(
                    f"SELECT {lit(t.name)}::text AS t, {self.key_text(t, 'r')} AS id, "
                    f"ARRAY[{on_r}] AS v FROM {qt(t.table)} r"
                )
        if cond_rows:
            sql.append(f"""-- the conditions on each node (and its type's where)
CREATE VIEW {f("_conds")} AS
  {chr(10) + "  UNION ALL ".join(cond_rows)};""")
            views.append(f("_conds"))
        if views or link_wheres:
            if not views:
                sql.append(
                    f"CREATE VIEW {f('_conds')} AS SELECT NULL::text AS t, NULL::text AS id, NULL::boolean[] AS v WHERE false;"
                )
                views.append(f("_conds"))
            conds_list = [
                (self.T(tn).table, c, self.cond_lines.get((tn, c), self.T(tn).loc))
                for tn, cs in tracked.items()
                for c in cs
            ]
            sql.append(self.tree_checks(conds_list, link_wheres, views, first_line))
        if reads:
            sql.append(f"""CREATE TABLE {f("_cond_cache")} (t text, id text, v boolean[] NOT NULL, PRIMARY KEY (t, id));
-- the tree's own tables a condition reads through a query (found when applied)
CREATE TABLE {f("_reads")} (rel regclass PRIMARY KEY);""")
        cache_refresh = (
            f"""
  DELETE FROM {f("_cond_cache")} k WHERE (k.t, k.id) IN (SELECT * FROM unnest(a_t, a_i));
  INSERT INTO {f("_cond_cache")} SELECT c.t, c.id, c.v FROM {f("_conds")} c
  WHERE (c.t, c.id) IN (SELECT * FROM unnest(a_t, a_i));"""
            if reads
            else ""
        )
        cache_rebuild = (
            f"""
  DELETE FROM {f("_cond_cache")};
  INSERT INTO {f("_cond_cache")} SELECT t, id, v FROM {f("_conds")};"""
            if reads
            else ""
        )
        cache_verify = (
            f"""
     AND NOT EXISTS ((SELECT t, id, v FROM {f("_conds")} EXCEPT SELECT t, id, v FROM {f("_cond_cache")})
                     UNION ALL
                     (SELECT t, id, v FROM {f("_cond_cache")} EXCEPT SELECT t, id, v FROM {f("_conds")}))"""
            if reads
            else ""
        )

        sql.append(f"""-- recompute the given nodes and everything linked below them
CREATE FUNCTION {f("_refresh")}(p_types text[], p_ids text[]) RETURNS void
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  IF coalesce(cardinality(p_ids), 0) = 0 THEN RETURN; END IF;
  {lock}
  WITH RECURSIVE down(_t, _i) AS (
    SELECT x.t, x.i FROM unnest($1, $2) AS x(t, i) WHERE x.i IS NOT NULL
    UNION
    SELECT e.ct, e.c FROM down CROSS JOIN LATERAL (
      {chr(10) + "      UNION ALL ".join(down_steps) if down_steps else "SELECT NULL::text AS ct, NULL::text AS c WHERE false"}) e)
  SELECT array_agg(_t), array_agg(_i) INTO a_t, a_i FROM down;
  IF cardinality(a_i) > {PLAN_FOR} THEN
    {PLAN_AGAIN}
  END IF;
  DELETE FROM {f("")} WHERE (dtype, did) IN (SELECT * FROM unnest(a_t, a_i));
  INSERT INTO {f("")} SELECT * FROM {f("_compute")}(a_t, a_i);{cache_refresh}
  PERFORM authz_int.changed(x.t, array_agg(x.i), 'inheritance') FROM unnest(a_t, a_i) x(t, i) GROUP BY x.t;
END $f$;

-- recompute everything (backfill, TRUNCATE), {BATCH} nodes at a time
CREATE FUNCTION {f("_rebuild")}() RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  {lock}
  DELETE FROM {f("")};
  FOR a_t, a_i IN {batches} LOOP
    INSERT INTO {f("")} SELECT * FROM {f("_compute")}(a_t, a_i);
  END LOOP;{cache_rebuild}
END $f$;
-- (what every type of the tree inherits may have changed: the table's own TRUNCATE trigger names only its own type)
CREATE FUNCTION {f("_on_truncate")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN
  PERFORM {f("_rebuild")}();
  {(chr(10) + "  ").join(f"PERFORM authz_int.changed({lit(m)}, ARRAY['*'], 'inheritance');" for m in members)}
  RETURN NULL;
END $f$;

-- what a rebuild would give against what is stored, {BATCH} nodes at a time; then nothing stored for a node
-- that is gone
CREATE FUNCTION {f("_verify")}() RETURNS boolean
LANGUAGE plpgsql STABLE {DEFINER} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  FOR a_t, a_i IN {batches} LOOP
    IF EXISTS (WITH fresh AS MATERIALIZED (SELECT * FROM {f("_compute")}(a_t, a_i)),
                    stored AS MATERIALIZED (SELECT * FROM {f("")}
                                            WHERE (dtype, did) IN (SELECT * FROM unnest(a_t, a_i)))
               (SELECT * FROM fresh EXCEPT SELECT * FROM stored)
               UNION ALL
               (SELECT * FROM stored EXCEPT SELECT * FROM fresh)) THEN
      RETURN false;
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM (SELECT DISTINCT dtype AS t, did AS i FROM {f("")}) n
             WHERE NOT CASE n.t {exists_case} ELSE false END) THEN
    RETURN false;
  END IF;
  RETURN true{cache_verify};
END $f$;""")

        if reads:
            sql.append(f"""CREATE FUNCTION {f("_recheck")}() RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  {lock}
  SELECT array_agg(coalesce(c.t, k.t)), array_agg(coalesce(c.id, k.id)) INTO a_t, a_i
  FROM {f("_conds")} c FULL JOIN {f("_cond_cache")} k ON k.t = c.t AND k.id = c.id
  WHERE c.v IS DISTINCT FROM k.v;
  PERFORM {f("_refresh")}(a_t, a_i);
END $f$;
CREATE FUNCTION {f("_on_deps")}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} AS $f$
BEGIN PERFORM {f("_recheck")}(); RETURN NULL; END $f$;""")
            sql.append(
                self.deps_sql(
                    name,
                    [(t.table, tracked[t.name]) for t in types if tracked[t.name]],
                    [t.table for t in types],
                    first_line,
                    f("_on_deps"),
                    f("_reads"),
                )
            )

        if loop_steps:
            sql.append(f"""-- the types' own columns may not loop (links through tables may: they add nothing)
CREATE FUNCTION {f("_check_loops")}(p_types text[], p_ids text[]) RETURNS void
LANGUAGE plpgsql {DEFINER} AS $f$
DECLARE bad text;
BEGIN
  -- a loop means some node reaches itself through at least one link
  WITH RECURSIVE up(_st, _s, _at, _a, _n) AS (
    SELECT x.t, x.i, x.t, x.i, 0 FROM unnest($1, $2) AS x(t, i)
    UNION
    SELECT up._st, up._s, e.pt, e.p, 1 FROM up CROSS JOIN LATERAL (
      {chr(10) + "      UNION ALL ".join(loop_steps)}) e)
  SELECT _st || ' ' || _s INTO bad FROM up WHERE _n = 1 AND (_at, _a) = (_st, _s) LIMIT 1;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION '% cannot be moved inside itself', bad USING ERRCODE = 'check_violation', HINT = 'rowstile help AZ713';
  END IF;
END $f$;""")

        for t in types:
            kt: Callable[[str], str] = lambda a, t=t: self.key_text(t, a)
            key: Callable[[str], str] = lambda a, t=t: self.key(t, a)
            changes = col_changes[t.name] + [
                f"(SELECT coalesce(({on_row(c, 'r')}), false) FROM (SELECT n.*) r) IS DISTINCT FROM "
                f"(SELECT coalesce(({on_row(c, 'r')}), false) FROM (SELECT o.*) r)"
                for c in tracked[t.name]
            ]
            changed = "\n         OR ".join(dict.fromkeys(changes)) or "false"
            loops = (
                (
                    f"\n    IF TG_OP <> 'DELETE' THEN PERFORM {f('_check_loops')}"
                    f"(array_fill({lit(t.name)}::text, ARRAY[cardinality(ids)]), ids); END IF;"
                )
                if loop_steps
                else ""
            )
            sfx = f"_rows_{t.name}"
            sql.append(f"""-- {t.name} rows inserted, deleted, moved, or whose id or conditions change
CREATE FUNCTION {f(sfx)}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
DECLARE ids text[];{" wrote boolean;" if reads else ""}
BEGIN
  IF TG_OP = 'INSERT' THEN
    ids := ARRAY(SELECT {kt("n")} FROM new_rows n);
  ELSIF TG_OP = 'UPDATE' THEN{WROTE if reads else ""}
    ids := ARRAY(
      SELECT {kt("n")} FROM new_rows n JOIN old_rows o ON {key("o")} = {key("n")}
      WHERE {changed}
      UNION SELECT {kt("o")} FROM old_rows o WHERE NOT EXISTS (SELECT 1 FROM new_rows n WHERE {key("n")} = {key("o")})
      UNION SELECT {kt("n")} FROM new_rows n WHERE NOT EXISTS (SELECT 1 FROM old_rows o WHERE {key("o")} = {key("n")}));
  ELSE
    ids := ARRAY(SELECT {kt("o")} FROM old_rows o);
  END IF;
  IF cardinality(ids) > 0 THEN
    {lock}{loops}
    PERFORM {f("_refresh")}(array_fill({lit(t.name)}::text, ARRAY[cardinality(ids)]), ids);
  END IF;{recheck_own_sql(f) if reads else ""}
  RETURN NULL;
END $f$;
CREATE TRIGGER {trig(sfx + "_ins")} AFTER INSERT ON {qt(t.table)}
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_upd")} AFTER UPDATE ON {qt(t.table)}
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_del")} AFTER DELETE ON {qt(t.table)}
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_trunc")} AFTER TRUNCATE ON {qt(t.table)}
  FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_truncate")}();
{below_too(trig(sfx + "_trunc"), qt(t.table))}""")

        for i, (ltable, pairs) in enumerate(sorted(link_tables.items())):
            sel: Callable[[str], str] = lambda rows, pairs=pairs: " UNION ".join(
                f"SELECT {lit(ct)}::text AS t, {self.ref_text(self.T(ct), 'x', c)} AS i FROM {rows} x"
                for c, ct in sorted(pairs, key=lambda p: (cols(p[0]), p[1]))
            )
            sfx = f"_on_links{i + 1}"
            sql.append(f"""-- links stored in {ltable}
CREATE FUNCTION {f(sfx)}() RETURNS trigger
LANGUAGE plpgsql {DEFINER} {PLAN_ONCE} AS $f$
DECLARE a_t text[]; a_i text[];
BEGIN
  -- one refresh for old and new links together: each refresh expects the rest to be current
  IF TG_OP = 'INSERT' THEN
    SELECT array_agg(t), array_agg(i) INTO a_t, a_i FROM ({sel("new_rows")}) y;
  ELSIF TG_OP = 'DELETE' THEN
    SELECT array_agg(t), array_agg(i) INTO a_t, a_i FROM ({sel("old_rows")}) y;
  ELSE
    SELECT array_agg(t), array_agg(i) INTO a_t, a_i FROM ({sel("new_rows")} UNION {sel("old_rows")}) y;
  END IF;
  PERFORM {f("_refresh")}(a_t, a_i);
  RETURN NULL;
END $f$;
CREATE TRIGGER {trig(sfx + "_ins")} AFTER INSERT ON {qt(ltable)}
  REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_upd")} AFTER UPDATE ON {qt(ltable)}
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_del")} AFTER DELETE ON {qt(ltable)}
  REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION {f(sfx)}();
CREATE TRIGGER {trig(sfx + "_trunc")} AFTER TRUNCATE ON {qt(ltable)}
  FOR EACH STATEMENT EXECUTE FUNCTION {f("_on_truncate")}();
{below_too(trig(sfx + "_trunc"), qt(ltable))}""")

        if share_keys:
            refresh = lambda rows: (
                f"SELECT array_agg(y.object_type), array_agg(y.object_id) INTO a_t, a_i "
                f"FROM ({rows}) y;\n    PERFORM {f('_refresh')}(a_t, a_i);"
            )
            sql.append(self.shares_guard_sql(name, f, trig, share_keys, refresh))

        self.remember_tree(
            name, sql, [t.table for t in types] + list(link_tables) + (["authz.shares"] if share_keys else []), reads
        )
        sql.append(self.backfill_sql(name, f))
        self.tree_sql.append("\n\n".join(sql))
        self.tree_names.append(name)
        return name
