from contextlib import closing
import json
import sqlite3
import time

from .windows_events import UPDATE_PROVIDER, WINDOWS_UPDATE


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
                    error TEXT,
                    source TEXT NOT NULL DEFAULT 'network'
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
                    length INTEGER NOT NULL,
                    details TEXT
                );
                CREATE INDEX IF NOT EXISTS packets_by_session ON packets (session_id, id);
                CREATE TABLE IF NOT EXISTS system_events (
                    id INTEGER PRIMARY KEY,
                    session_id INTEGER NOT NULL REFERENCES sessions(id),
                    timestamp_us INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    event_code INTEGER NOT NULL,
                    level INTEGER NOT NULL,
                    computer TEXT NOT NULL,
                    record_id INTEGER,
                    details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS system_events_by_session ON system_events (session_id, id);
                CREATE INDEX IF NOT EXISTS packets_by_time ON packets (timestamp_us, id);
                CREATE INDEX IF NOT EXISTS packets_by_source_ip ON packets (source_ip COLLATE NOCASE, timestamp_us, id);
                CREATE INDEX IF NOT EXISTS packets_by_destination_ip ON packets (destination_ip COLLATE NOCASE, timestamp_us, id);
                CREATE INDEX IF NOT EXISTS system_events_by_time ON system_events (timestamp_us, id);
            """)
            db.execute("BEGIN IMMEDIATE")
            if "source" not in {row["name"] for row in db.execute("PRAGMA table_info(sessions)")}:
                db.execute("ALTER TABLE sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'network'")
            if "details" not in {row["name"] for row in db.execute("PRAGMA table_info(packets)")}:
                db.execute("ALTER TABLE packets ADD COLUMN details TEXT")
            db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA synchronous = NORMAL")
        return db

    def create_session(self, interface, label, source="network"):
        with closing(self.connect()) as db:
            cursor = db.execute(
                "INSERT INTO sessions (interface, label, started_ms, status, source) VALUES (?, ?, ?, ?, ?)",
                (interface, label, now_ms(), "starting", source),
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
                destination_port, protocol, length, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, packet["timestamp_us"], packet["source_ip"], packet["source_port"],
             packet["destination_ip"], packet["destination_port"], packet["protocol"],
             packet["length"], json.dumps(packet["details"]) if "details" in packet else None),
        )

    def insert_system_event(self, db, session_id, event):
        db.execute(
            """INSERT INTO system_events (
                session_id, timestamp_us, channel, provider, event_code, level,
                computer, record_id, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, event["timestamp_us"], event["channel"], event["provider"],
             event["event_code"], event["level"], event["computer"], event["record_id"],
             json.dumps(event["details"])),
        )

    def sessions(self, source="network"):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute(
                """SELECT id, label, started_ms, status
                   FROM sessions WHERE source = ? ORDER BY id DESC LIMIT 100""", (source,),
            )]

    def session(self, session_id, source="network"):
        if source == "system":
            with closing(self.connect()) as db:
                row = db.execute(
                    """SELECT sessions.*, (SELECT COUNT(*) FROM system_events WHERE session_id = ?) AS event_count
                       FROM sessions WHERE id = ? AND source = 'system'""", (session_id, session_id),
                ).fetchone()
                return dict(row) if row else None
        with closing(self.connect()) as db:
            row = db.execute(
                """SELECT sessions.*,
                          stats.packet_count, stats.total_bytes
                   FROM sessions CROSS JOIN (
                       SELECT COUNT(*) AS packet_count, COALESCE(SUM(length), 0) AS total_bytes
                       FROM packets WHERE session_id = ?
                   ) AS stats
                   WHERE sessions.id = ? AND source = 'network'""",
                (session_id, session_id),
            ).fetchone()
            return dict(row) if row else None

    def has_session(self, session_id, source):
        with closing(self.connect()) as db:
            return db.execute(
                "SELECT 1 FROM sessions WHERE id = ? AND source = ?", (session_id, source),
            ).fetchone() is not None

    def packets(self, session_id, ip, protocol, before):
        conditions = ["session_id = ?"]
        values = [session_id]
        if ip:
            conditions.append("(instr(source_ip, ?) > 0 OR instr(destination_ip, ?) > 0)")
            values.extend((ip, ip))
        if protocol:
            conditions.append("protocol = ?")
            values.append(protocol)
        return self.record_page(
            """SELECT id, session_id, timestamp_us, source_ip, source_port, destination_ip,
                      destination_port, protocol, length FROM packets""",
            conditions, values, before,
        )

    def system_events(self, session_id, search, channel, level, before):
        conditions = ["session_id = ?"]
        values = [session_id]
        if search:
            conditions.append("(instr(lower(provider), lower(?)) > 0 OR CAST(event_code AS TEXT) = ?)")
            values.extend((search, search))
        if channel == WINDOWS_UPDATE:
            conditions.append("(channel = ? OR (channel = 'System' AND provider = ?))")
            values.extend((WINDOWS_UPDATE, UPDATE_PROVIDER))
        elif channel:
            conditions.append("channel = ?")
            values.append(channel)
        if level != "":
            conditions.append("level = ?")
            values.append(int(level))
        return self.record_page(
            """SELECT id, timestamp_us, channel, provider, event_code, level
               FROM system_events""",
            conditions, values, before,
        )

    def record_page(self, select, conditions, values, before):
        if before:
            conditions.append("id < ?")
            values.append(before)
        with closing(self.connect()) as db:
            rows = db.execute(
                select + " WHERE " + " AND ".join(conditions)
                + " ORDER BY id DESC LIMIT 101", values,
            ).fetchall()
        return [dict(row) for row in rows[:100]], rows[99]["id"] if len(rows) > 100 else None

    def record_detail(self, source, session_id, record_id):
        table = "system_events" if source == "system" else "packets"
        with closing(self.connect()) as db:
            row = db.execute(
                f"SELECT * FROM {table} WHERE session_id = ? AND id = ?", (session_id, record_id),
            ).fetchone()
        if not row:
            return None
        record = dict(row)
        record["details"] = json.loads(record["details"]) if record["details"] is not None else None
        return record
