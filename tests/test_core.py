import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import app


class _Handler(BaseHTTPRequestHandler):
    received_auth = None

    def do_GET(self):
        type(self).received_auth = self.headers.get("Authorization")
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class ServiceWatchCoreTests(unittest.TestCase):
    def test_comma_separated_telegram_values(self):
        self.assertEqual(
            app.split_csv_values("@davni2222, @kola2222"),
            ["@davni2222", "@kola2222"],
        )
        self.assertEqual(app.split_csv_values("123;456"), ["123", "456"])

    def test_api_key_is_sent_as_bearer(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        original = socket.create_connection

        def local_only_create_connection(address, *args, **kwargs):
            if address[0] in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
                raise OSError("isolated test environment")
            return original(address, *args, **kwargs)

        try:
            with patch("app.socket.create_connection", side_effect=local_only_create_connection):
                stages, code, elapsed, error = app.diagnose_url(
                    f"http://127.0.0.1:{server.server_port}/health", 2, "secret-test-key"
                )
            self.assertEqual(code, 200)
            self.assertIsNone(error)
            self.assertGreaterEqual(elapsed, 0)
            self.assertEqual(_Handler.received_auth, "Bearer secret-test-key")
            self.assertEqual(len(stages), 7)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_database_initialization_and_diagnostics_migration(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path = app.DB_PATH
        try:
            app.DB_PATH = path
            app.init_db()
            with app.connect() as db:
                columns = {row["name"] for row in db.execute("PRAGMA table_info(targets)")}
                self.assertIn("diagnostics_json", columns)
                self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        finally:
            app.DB_PATH = old_path
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)

    def test_same_target_checks_are_serialized_and_diagnostics_persist(self):
        import asyncio
        import time
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path = app.DB_PATH
        old_diagnostics = app.diagnose_url
        try:
            app.DB_PATH = path
            app.init_db()
            with app.connect() as db:
                cur = db.execute(
                    "INSERT INTO targets(name,url,created_at,check_type) VALUES(?,?,?,?)",
                    ("local test", "http://127.0.0.1/", "2026-01-01T00:00:00+00:00", "url"),
                )
                target_id = cur.lastrowid
                target = dict(db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone())
            active = 0
            maximum = 0
            def fake_diagnose(*_args):
                nonlocal active, maximum
                active += 1
                maximum = max(maximum, active)
                time.sleep(0.08)
                active -= 1
                return ([{"name": str(i), "ok": True, "detail": "ok"} for i in range(7)], 200, 10.0, None)
            app.diagnose_url = fake_diagnose
            app.TARGET_LOCKS.clear()
            async def run_two():
                await asyncio.gather(app.check(target), app.check(target))
            asyncio.run(run_two())
            self.assertEqual(maximum, 1)
            with app.connect() as db:
                row = db.execute("SELECT diagnostics_json FROM targets WHERE id=?", (target_id,)).fetchone()
                count = db.execute("SELECT COUNT(*) FROM checks WHERE target_id=?", (target_id,)).fetchone()[0]
            self.assertEqual(len(__import__("json").loads(row["diagnostics_json"])), 7)
            self.assertEqual(count, 2)
        finally:
            app.diagnose_url = old_diagnostics
            app.DB_PATH = old_path
            app.TARGET_LOCKS.clear()
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)

    def test_existing_database_is_migrated_without_losing_targets(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path = app.DB_PATH
        try:
            app.DB_PATH = path
            with app.connect() as db:
                db.execute("""CREATE TABLE targets(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL)""")
                db.execute("""CREATE TABLE checks(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL,
                    checked_at TEXT NOT NULL, status TEXT NOT NULL, status_code INTEGER,
                    response_ms REAL, error TEXT, ssl_days INTEGER)""")
                db.execute("INSERT INTO targets(name,url,created_at) VALUES(?,?,?)",
                           ("kept", "https://example.com", "2026-01-01T00:00:00+00:00"))
            app.init_db()
            with app.connect() as db:
                row = db.execute("SELECT name,diagnostics_json FROM targets WHERE id=1").fetchone()
                self.assertEqual(row["name"], "kept")
                self.assertEqual(row["diagnostics_json"], "[]")
        finally:
            app.DB_PATH = old_path
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)


    def test_dns_response_parser_checks_question_and_decodes_a_record(self):
        import struct
        tid = 0x1234
        question = b"\x07example\x03org\x00" + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x5d\xb8\xd8\x22"
        packet = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question + answer
        records = app.parse_dns_response(packet, tid, "example.org", 1)
        self.assertEqual(records[0]["data"], "93.184.216.34")
        with self.assertRaises(ValueError):
            app.parse_dns_response(packet, tid, "example.com", 1)

    def test_ui_preferences_are_persisted_and_validated(self):
        import asyncio
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path = app.DB_PATH
        try:
            app.DB_PATH = path
            app.init_db()
            saved = app.UIPreferencesIn(
                language="uk",
                dashboard_layout=[
                    {"id": "history", "span": 14, "height": 520},
                    {"id": "unsupported", "span": 6, "height": 200},
                ],
                service_order=[8, 3, 8, -1],
                service_sort="status",
                dashboard_background="#26364a",
            )
            result = asyncio.run(app.update_ui_preferences(saved))
            restored = asyncio.run(app.read_ui_preferences())
            self.assertTrue(result["ok"])
            self.assertEqual(restored["language"], "uk")
            self.assertEqual(restored["service_sort"], "status")
            self.assertEqual(restored["service_order"], [8, 3])
            self.assertEqual(restored["dashboard_layout"], [
                {"id": "history", "order": 0, "span": 12, "height": 520}
            ])
            self.assertEqual(restored["dashboard_background"], "#26364a")
        finally:
            app.DB_PATH = old_path
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)

    def test_outbox_table_and_dns_query_column_are_created(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path = app.DB_PATH
        try:
            app.DB_PATH = path
            app.init_db()
            with app.connect() as db:
                cols = {row["name"] for row in db.execute("PRAGMA table_info(targets)")}
                self.assertIn("dns_query", cols)
                self.assertIsNotNone(db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='notification_outbox'").fetchone())
        finally:
            app.DB_PATH = old_path
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix): os.remove(path + suffix)

    def test_outage_alert_is_persisted_to_outbox_before_delivery(self):
        import asyncio
        import json
        from datetime import datetime, timezone, timedelta
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_path, old_diag = app.DB_PATH, app.diagnose_url
        try:
            app.DB_PATH = path
            app.init_db()
            since = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()
            with app.connect() as db:
                cur = db.execute("""INSERT INTO targets(name,url,created_at,check_type,outage_since,alert_after_minutes)
                    VALUES(?,?,?,?,?,?)""", ("offline", "http://offline.invalid", datetime.now(timezone.utc).isoformat(), "url", since, 1))
                target_id = cur.lastrowid
                target = dict(db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone())
            app.diagnose_url = lambda *_: ([{"name": "HTTP", "ok": False, "detail": "down"}], None, None, "offline")
            asyncio.run(app.check(target))
            with app.connect() as db:
                row = db.execute("SELECT state,message FROM notification_outbox WHERE target_id=?", (target_id,)).fetchone()
                sent_flag = db.execute("SELECT alert_sent FROM targets WHERE id=?", (target_id,)).fetchone()[0]
            self.assertEqual(row["state"], "PENDING")
            self.assertIn("длительный сбой", row["message"])
            self.assertEqual(sent_flag, 1)
        finally:
            app.diagnose_url = old_diag
            app.DB_PATH = old_path
            app.TARGET_LOCKS.clear()
            os.remove(path)
            for suffix in ("-wal", "-shm"):
                if os.path.exists(path + suffix): os.remove(path + suffix)

if __name__ == "__main__":
    unittest.main()
