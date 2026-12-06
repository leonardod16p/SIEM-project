from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.collector.store import Store
from src.collector.timeline import parse_cursor, timeline_page
from src.collector.windows_events import UPDATE_PROVIDER


class TimelineTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(Path(folder.name) / "timeline.sqlite3")
        self.network = self.store.create_session("loopback", "Rede")
        self.system = self.store.create_session("System", "Sistema", source="system")

    def packet(self, db, timestamp):
        self.store.insert_packet(db, self.network, {
            "timestamp_us": timestamp, "source_ip": "127.0.0.1", "source_port": 50001,
            "destination_ip": "127.0.0.1", "destination_port": 50002, "protocol": "UDP", "length": 128,
        })

    def event(self, db, timestamp, channel, provider, code):
        self.store.insert_system_event(db, self.system, {
            "timestamp_us": timestamp, "channel": channel, "provider": provider, "event_code": code,
            "level": 4, "computer": "teste", "record_id": 10, "details": {},
        })

    def test_normalizes_sources_preserving_timestamps_and_original_references(self):
        with closing(self.store.connect()) as db:
            self.packet(db, 300)
            self.event(db, 400, "Processos", "Code.exe", 1)
            self.event(db, 200, "System", UPDATE_PROVIDER, 19)

        rows = timeline_page(self.store, "", "", None, None, None)["events"]
        self.assertEqual([record["kind"] for record in rows], ["process", "packet", "windows"])
        self.assertEqual([record["time_basis"] for record in rows], ["observed", "captured", "reported"])
        self.assertEqual([record["session_id"] for record in rows], [self.system, self.network, self.system])
        self.assertEqual(len({row["key"] for row in rows}), 3)
        self.assertIsNone(rows[1]["host"])
        self.assertEqual(rows[1]["network"]["protocol"], "UDP")
        self.assertEqual(rows[2]["action"], "Atualização instalada")
        self.assertEqual(rows[2]["windows"]["channel"], "System")
        self.assertEqual(timeline_page(self.store, "process", "CODE.EXE", 300, 500, None)["events"], [rows[0]])
        self.assertEqual(timeline_page(self.store, "packet", "127.0.0.1", 300, 300, None)["events"], [rows[1]])
        self.assertEqual(timeline_page(self.store, "", "", 301, 399, None)["events"], [])

    def test_cursor_continues_across_sources_at_the_same_timestamp(self):
        with closing(self.store.connect()) as db:
            for _ in range(55):
                self.packet(db, 1000)
                self.event(db, 1000, "Processos", "Code.exe", 2)
        first = timeline_page(self.store, "", "", None, None, None)
        second = timeline_page(self.store, "", "", None, None, parse_cursor(first["before"]))
        self.assertEqual(len(first["events"]), 100)
        self.assertEqual(len(second["events"]), 10)
        self.assertEqual(len({row["key"] for row in first["events"] + second["events"]}), 110)
        self.assertIsNone(second["before"])


if __name__ == "__main__":
    unittest.main()
