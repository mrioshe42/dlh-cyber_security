#!/usr/bin/env python3

import argparse, json, sqlite3, sys
from contextlib import closing
from datetime import datetime, timezone

DB_PATH = "cases.db"
STATUSES = ("open", "investigating", "escalated", "closed")
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id     TEXT PRIMARY KEY,
    alert_id    TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT,
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    resolution  TEXT
);
CREATE TABLE IF NOT EXISTS case_notes (
    note_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT NOT NULL,
    note        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
CREATE TABLE IF NOT EXISTS case_iocs (
    ioc_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT NOT NULL,
    ioc_value   TEXT NOT NULL,
    ioc_type    TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    score       INTEGER NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);
"""


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _db():
    """Connection with dict-like rows. Use as: with closing(_db()) as db, db: ..."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path="cases.db"):
    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript(SCHEMA)


def _next_case_id(db):
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    n = db.execute("SELECT COUNT(*) FROM cases WHERE case_id LIKE ?",
                   (f"CASE-{today}-%",)).fetchone()[0]
    return f"CASE-{today}-{n + 1:03d}"


def generate_case_id():
    with closing(_db()) as db:
        return _next_case_id(db)


def create_case(alert_id, severity, title, description, iocs):
    now = _now()
    with closing(_db()) as db, db:
        case_id = _next_case_id(db)
        db.execute("INSERT INTO cases (case_id, alert_id, severity, title, description, "
                   "status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                   (case_id, alert_id, severity, title, description, "open", now, now))
        db.executemany("INSERT INTO case_iocs (case_id, ioc_value, ioc_type, verdict, score) "
                       "VALUES (?,?,?,?,?)",
                       [(case_id, i["ioc_value"], i["ioc_type"], i["verdict"], i["score"])
                        for i in iocs])
    return case_id


def _update(case_id, **fields):
    """Set columns plus updated_at. Returns True if the case exists. Column names are internal."""
    sets = ", ".join(f"{col}=?" for col in fields)
    with closing(_db()) as db, db:
        return db.execute(f"UPDATE cases SET {sets}, updated_at=? WHERE case_id=?",
                          (*fields.values(), _now(), case_id)).rowcount == 1


def add_case_note(case_id, note):
    now = _now()
    with closing(_db()) as db, db:
        # Insert only if the case exists; rowcount tells us whether it did.
        ok = db.execute("INSERT INTO case_notes (case_id, note, created_at) "
                        "SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM cases WHERE case_id=?)",
                        (case_id, note, now, case_id)).rowcount == 1
        if ok:
            db.execute("UPDATE cases SET updated_at=? WHERE case_id=?", (now, case_id))
    return ok


def update_case_status(case_id, status):
    return status in STATUSES and _update(case_id, status=status)


def close_case(case_id, resolution):
    return _update(case_id, status="closed", resolution=resolution)


def get_case(case_id):
    with closing(_db()) as db:
        row = db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if row is None:
            return None
        case = dict(row)
        case["notes"] = [dict(r) for r in db.execute(
            "SELECT note, created_at FROM case_notes WHERE case_id=? ORDER BY note_id",
            (case_id,))]
        case["iocs"] = [dict(r) for r in db.execute(
            "SELECT ioc_value, ioc_type, verdict, score FROM case_iocs "
            "WHERE case_id=? ORDER BY ioc_id", (case_id,))]
        return case


def list_cases(status=None):
    sql = ("SELECT case_id, alert_id, severity, title, status, created_at FROM cases"
           + (" WHERE status=?" if status else "") + " ORDER BY created_at, case_id")
    with closing(_db()) as db:
        return [dict(r) for r in db.execute(sql, (status,) if status else ())]


def _print_table(rows):
    cols = [("Case ID", "case_id"), ("Alert ID", "alert_id"), ("Severity", "severity"),
            ("Title", "title"), ("Status", "status")]
    widths = [max([len(h)] + [len(str(r[k])) for r in rows]) for h, k in cols]
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    fmt = lambda vals: "| " + " | ".join(str(v).ljust(w) for v, w in zip(vals, widths)) + " |"
    print("\n".join([line, fmt([h for h, _ in cols]), line]
                    + [fmt([r[k] for _, k in cols]) for r in rows] + [line]))


def main(argv=None):
    p = argparse.ArgumentParser(description="Security case manager.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").add_argument("--status", choices=STATUSES)
    sub.add_parser("get").add_argument("case_id")
    c = sub.add_parser("close")
    c.add_argument("case_id")
    c.add_argument("resolution")
    a = p.parse_args(argv)

    if a.cmd == "list":
        active = (a.status,) if a.status else tuple(s for s in STATUSES if s != "closed")
        rows = [r for r in list_cases() if r["status"] in active]
        _print_table(rows)
        print(f"{len(rows)} cases (filter: {' + '.join(active)})")
        return 0

    if a.cmd == "get":
        case = get_case(a.case_id)
        if case is None:
            print(f"Case not found: {a.case_id}", file=sys.stderr)
            return 1
        print(json.dumps(case, indent=2))
        return 0
    if not close_case(a.case_id, a.resolution):
        print(f"Case not found: {a.case_id}", file=sys.stderr)
        return 1
    print(f"{a.case_id} closed")
    return 0


init_db(DB_PATH)

if __name__ == "__main__":
    sys.exit(main())
