from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from src.collector.store import Store
from src.collector.windows_events import normalize_event
from src.collector.windows_processes import Process, process_changes


class CollectorTests(unittest.TestCase):
    def test_process_diff_reports_lifecycle_without_repeating_existing_processes(self):
        parent = Process(10, 2, "explorer.exe")
        code = Process(101, 10, "Code.exe")
        previous = {10: parent}
        current = {10: parent, 101: code}
        self.assertEqual(process_changes(previous, previous, 100, "test"), [])
        started, = process_changes(previous, current, 101, "test")
        self.assertEqual((started["provider"], started["event_code"]), ("Code.exe", 1))
        self.assertEqual(started["details"]["execution"], {"ProcessID": 101, "ParentProcessID": 10})
        self.assertEqual(started["details"]["fields"], [["Processo pai", "explorer.exe"]])
        exited, = process_changes(current, previous, 102, "test")
        self.assertEqual((exited["provider"], exited["event_code"]), ("Code.exe", 2))

    def test_process_diff_distinguishes_reused_pid_for_different_executable(self):
        previous = {101: Process(101, 10, "Code.exe")}
        current = {101: Process(101, 10, "notepad.exe")}
        records = process_changes(previous, current, 100, "test")
        self.assertEqual([(event["provider"], event["event_code"]) for event in records],
                         [("Code.exe", 2), ("notepad.exe", 1)])

    def test_normalizes_event_data_and_keeps_repeated_fields(self):
        event = normalize_event("""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                <System>
                    <Provider Name="Test Provider"/>
                    <EventID>123</EventID><Level>4</Level>
                    <TimeCreated SystemTime="2026-12-05T12:00:00.1234567Z"/>
                    <EventRecordID>321</EventRecordID><Channel>Application</Channel>
                    <Computer>test.local</Computer><Execution ProcessID="42" ThreadID="12"/>
                </System>
                <EventData>
                    <Data Name="Label">First</Data><Data Name="Label">Second</Data><Data>Third</Data>
                </EventData>
                <UserData><Sample xmlns="urn:test"><Entry Mode="test">Nested</Entry></Sample></UserData>
            </Event>
        """)
        self.assertEqual(event["timestamp_us"] % 1_000_000, 123456)
        self.assertEqual((event["channel"], event["event_code"], event["level"]), ("Application", 123, 4))
        self.assertEqual(event["details"]["execution"]["ProcessID"], "42")
        self.assertEqual(event["details"]["fields"], [
            ["Label", "First"], ["Label", "Second"], ["Dado 3", "Third"],
            ["Sample/Entry", "Nested"], ["Sample/Entry/@Mode", "test"],
        ])

    def test_migration_keeps_legacy_packets_readable(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "legacy.sqlite"
            db = sqlite3.connect(path)
            try:
                db.executescript("""
                    CREATE TABLE sessions (
                        id INTEGER PRIMARY KEY, interface TEXT NOT NULL, label TEXT NOT NULL,
                        started_ms INTEGER NOT NULL, finished_ms INTEGER, status TEXT NOT NULL, error TEXT
                    );
                    CREATE TABLE packets (
                        id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL REFERENCES sessions(id),
                        timestamp_us INTEGER NOT NULL, source_ip TEXT, source_port INTEGER,
                        destination_ip TEXT, destination_port INTEGER, protocol TEXT NOT NULL,
                        length INTEGER NOT NULL
                    );
                    INSERT INTO sessions VALUES (1, 'loopback', 'Teste', 10, 20, 'stopped', NULL);
                    INSERT INTO packets VALUES (1, 1, 10001, '::1', 50, '::1', 51, 'UDP', 32);
                """)
            finally:
                db.close()
            store = Store(path)
            self.assertEqual(store.session(1)["packet_count"], 1)
            self.assertEqual(store.sessions("system"), [])
            packet = store.record_detail("network", 1, 1)
            self.assertEqual(packet["destination_port"], 51)
            self.assertIsNone(packet["details"])
            self.assertEqual(Store(path).sessions(), store.sessions())


if __name__ == "__main__":
    unittest.main()
