from contextlib import closing
import sqlite3
import time


def now_ms():
    return time.time_ns() // 1_000_000


class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY,
                    interface TEXT NOT NULL,
                    label TEXT NOT NULL,
                    started_ms INTEGER NOT NULL,
                    finished_ms INTEGER,
                    status TEXT NOT NULL,
                    error TEXT
                );
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY,
                    session_id INTEGER NOT NULL REFERENCES sessions(id),
                    timestamp_us INTEGER NOT NULL,
                    source_ip TEXT,
                    source_port INTEGER,
                    destination_ip TEXT,
                    destination_port INTEGER,
                    protocol TEXT NOT NULL,
                    length INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS packets_by_session ON packets (session_id, id);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA synchronous = NORMAL")
        return db

    def create_session(self, interface, label):
        with closing(self.connect()) as db:
            cursor = db.execute(
                "INSERT INTO sessions (interface, label, started_ms, status) VALUES (?, ?, ?, ?)",
                (interface, label, now_ms(), "starting"),
            )
            return cursor.lastrowid

    def set_running(self, session_id):
        with closing(self.connect()) as db:
            db.execute("UPDATE sessions SET status = 'running' WHERE id = ?", (session_id,))

    def finish(self, session_id, status, error):
        with closing(self.connect()) as db:
            db.execute(
                "UPDATE sessions SET finished_ms = ?, status = ?, error = ? WHERE id = ?",
                (now_ms(), status, error, session_id),
            )

    def insert_packet(self, db, session_id, packet):
        db.execute(
            """INSERT INTO packets (
                session_id, timestamp_us, source_ip, source_port, destination_ip,
                destination_port, protocol, length
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, packet["timestamp_us"], packet["source_ip"], packet["source_port"],
             packet["destination_ip"], packet["destination_port"], packet["protocol"],
             packet["length"]),
        )

    def sessions(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute(
                """SELECT id, label, started_ms, status
                   FROM sessions ORDER BY id DESC LIMIT 100"""
            )]

    def session(self, session_id):
        with closing(self.connect()) as db:
            row = db.execute(
                """SELECT sessions.*,
                          stats.packet_count, stats.total_bytes
                   FROM sessions CROSS JOIN (
                       SELECT COUNT(*) AS packet_count, COALESCE(SUM(length), 0) AS total_bytes
                       FROM packets WHERE session_id = ?
                   ) AS stats
                   WHERE sessions.id = ?""",
                (session_id, session_id),
            ).fetchone()
            return dict(row) if row else None

    def has_session(self, session_id):
        with closing(self.connect()) as db:
            return db.execute("SELECT 1 FROM sessions WHERE id = ?", (session_id,)).fetchone() is not None

    def packets(self, session_id, ip, protocol, before):
        conditions = ["session_id = ?"]
        values = [session_id]
        if ip:
            conditions.append("(instr(source_ip, ?) > 0 OR instr(destination_ip, ?) > 0)")
            values.extend((ip, ip))
        if protocol:
            conditions.append("protocol = ?")
            values.append(protocol)
        if before:
            conditions.append("id < ?")
            values.append(before)
        with closing(self.connect()) as db:
            rows = db.execute(
                "SELECT * FROM packets WHERE " + " AND ".join(conditions)
                + " ORDER BY id DESC LIMIT 101", values,
            ).fetchall()
        return [dict(row) for row in rows[:100]], rows[99]["id"] if len(rows) > 100 else None
