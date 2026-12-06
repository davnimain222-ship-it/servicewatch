import asyncio
import concurrent.futures
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch, AsyncMock

import app
import http_diagnostics
import notification_delivery
from dns_utils import build_dns_query, query_dns_server
from fastapi import HTTPException
from instance_lock import acquire_single_instance, AlreadyRunningError


class _StatusHandler(BaseHTTPRequestHandler):
    status_code = 404
    delay = 0

    def do_GET(self):
        if type(self).delay:
            time.sleep(type(self).delay)
        self.send_response(type(self).status_code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


class AuditFixTests(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.old_db_path = app.DB_PATH
        app.DB_PATH = self.db_path
        app.TARGET_LOCKS.clear()
        app.init_db()

    def tearDown(self):
        app.DB_PATH = self.old_db_path
        app.TARGET_LOCKS.clear()
        for path in (self.db_path, self.db_path + "-wal", self.db_path + "-shm"):
            if os.path.exists(path):
                os.remove(path)

    def _add_target_row(self, *, check_type="url", url="https://example.com", api_key=""):
        with app.connect() as db:
            cur = db.execute(
                "INSERT INTO targets(name,url,created_at,check_type,api_key) VALUES(?,?,?,?,?)",
                ("test", url, "2026-01-01T00:00:00+00:00", check_type, api_key),
            )
            return cur.lastrowid

    def test_dns_query_uses_one_real_root_terminator_byte(self):
        tid, packet = build_dns_query("example.com", transaction_id=0x1234)
        self.assertEqual(tid, 0x1234)
        self.assertEqual(packet[12:], b"\x07example\x03com\x00\x00\x01\x00\x01")
        self.assertNotIn(b"\\0", packet[12:])

    def test_dns_query_and_response_match_idna_names(self):
        tid, packet = build_dns_query("пример.рф", transaction_id=0x4321)
        question = packet[12:]
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("203.0.113.7")
        response = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question + answer
        from dns_utils import parse_dns_response
        self.assertEqual(parse_dns_response(response, tid, "пример.рф")[0]["data"], "203.0.113.7")

    def test_truncated_udp_dns_response_retries_over_tcp(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind(("127.0.0.1", port))
        tcp.listen(2)
        udp.settimeout(2)
        tcp.settimeout(2)
        errors = []

        def udp_server():
            try:
                request, peer = udp.recvfrom(4096)
                tid = struct.unpack("!H", request[:2])[0]
                question = request[12:]
                truncated = struct.pack("!HHHHHH", tid, 0x8380, 1, 0, 0, 0) + question
                udp.sendto(truncated, peer)
            except Exception as exc:
                errors.append(exc)

        def tcp_server():
            try:
                conn, _ = tcp.accept()
                with conn:
                    conn.settimeout(2)
                    length = struct.unpack("!H", conn.recv(2))[0]
                    request = bytearray()
                    while len(request) < length:
                        request.extend(conn.recv(length - len(request)))
                    tid = struct.unpack("!H", request[:2])[0]
                    question = bytes(request[12:])
                    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("1.2.3.4")
                    response = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + question + answer
                    conn.sendall(struct.pack("!H", len(response)) + response)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=udp_server, daemon=True), threading.Thread(target=tcp_server, daemon=True)]
        for thread in threads:
            thread.start()
        try:
            answers = query_dns_server("127.0.0.1", "example.com", timeout=2, port=port)
            self.assertEqual(answers[0]["data"], "1.2.3.4")
            self.assertFalse(errors)
        finally:
            udp.close()
            tcp.close()
            for thread in threads:
                thread.join(timeout=2)

    def test_invalid_urls_and_out_of_range_ports_are_rejected(self):
        for value in ("http://", "http://example.com:99999/", "http://[:::]/"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    http_diagnostics.validate_http_url(value)
                with self.assertRaises(HTTPException) as raised:
                    asyncio.run(app.add_target(app.TargetIn(name="invalid", url=value)))
                self.assertEqual(raised.exception.status_code, 400)

    def test_individual_alert_threshold_is_validated_on_server(self):
        with self.assertRaises(HTTPException) as raised:
            asyncio.run(app.add_target(app.TargetIn(
                name="negative alert", url="https://example.com", alert_after_minutes=-5
            )))
        self.assertEqual(raised.exception.status_code, 400)
        with self.assertRaises(HTTPException) as raised:
            asyncio.run(app.add_target(app.TargetIn(
                name="too high", url="https://example.com", alert_after_minutes=1441
            )))
        self.assertEqual(raised.exception.status_code, 400)

    def test_deleting_target_cancels_pending_and_failed_notifications(self):
        target_id = self._add_target_row()
        with app.connect() as db:
            for state in ("PENDING", "FAILED"):
                db.execute(
                    "INSERT INTO notification_outbox(target_id,event_key,message,state,next_attempt_at,created_at) VALUES(?,?,?,?,?,?)",
                    (target_id, state, "test", state, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
                )
        asyncio.run(app.delete_target(target_id))
        with app.connect() as db:
            states = [row[0] for row in db.execute("SELECT state FROM notification_outbox WHERE target_id=? ORDER BY id", (target_id,))]
            exists = db.execute("SELECT 1 FROM targets WHERE id=?", (target_id,)).fetchone()
        self.assertEqual(states, ["CANCELLED", "CANCELLED"])
        self.assertIsNone(exists)

    def test_dpapi_failure_does_not_break_settings_read(self):
        with app.connect() as db:
            db.execute("UPDATE settings SET value=? WHERE key='telegram_bot_token'", ("dpapi:v1:bad",))
        with patch.object(app, "reveal_secret", side_effect=OSError("DPAPI unavailable")):
            settings = app.get_settings()
        self.assertEqual(settings["telegram_bot_token"], "")
        self.assertEqual(settings["interval"], app.DEFAULTS["interval"])

    def test_changing_telegram_bot_resets_offset_and_user_chat_links(self):
        with app.connect() as db:
            db.execute("UPDATE settings SET value='old-token' WHERE key='telegram_bot_token'")
            db.execute("UPDATE settings SET value='98765' WHERE key='telegram_update_offset'")
            db.execute("UPDATE settings SET value=? WHERE key='telegram_user_chats'", (json.dumps({"alice": "123"}),))
            db.execute("UPDATE settings SET value='alice' WHERE key='telegram_usernames'")
        settings = app.SettingsIn(
            interval=15, timeout=5, slow_threshold_ms=1500, concurrency=20,
            telegram_enabled=True, telegram_bot_token="new-token", telegram_usernames="alice",
            telegram_chat_ids="", alert_after_minutes=5, notify_recovery=True,
        )
        asyncio.run(app.update_settings(settings))
        with app.connect() as db:
            offset = db.execute("SELECT value FROM settings WHERE key='telegram_update_offset'").fetchone()[0]
            links = db.execute("SELECT value FROM settings WHERE key='telegram_user_chats'").fetchone()[0]
        self.assertEqual(offset, "0")
        self.assertEqual(json.loads(links), {})
        self.assertEqual(app.get_settings()["telegram_bot_token"], "new-token")

    def test_disabling_telegram_cancels_existing_outbox(self):
        target_id = self._add_target_row()
        with app.connect() as db:
            db.execute(
                "INSERT INTO notification_outbox(target_id,event_key,message,state,next_attempt_at,created_at) VALUES(?,?,?,?,?,?)",
                (target_id, "outage", "old outage", "PENDING", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
            )
        settings = app.SettingsIn(
            interval=15, timeout=5, slow_threshold_ms=1500, concurrency=20,
            telegram_enabled=False, telegram_bot_token="", telegram_usernames="",
            telegram_chat_ids="", alert_after_minutes=5, notify_recovery=True,
        )
        asyncio.run(app.update_settings(settings))
        with app.connect() as db:
            state = db.execute("SELECT state FROM notification_outbox WHERE target_id=?", (target_id,)).fetchone()[0]
        self.assertEqual(state, "CANCELLED")

    def test_http_client_errors_are_not_reported_as_available(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _StatusHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old_status, old_delay = _StatusHandler.status_code, _StatusHandler.delay
        _StatusHandler.delay = 0
        try:
            for status in (400, 401, 403, 404, 429):
                _StatusHandler.status_code = status
                original_create_connection = socket.create_connection
                def block_external(address, *args, **kwargs):
                    if address[0] in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
                        raise OSError("external probe blocked")
                    return original_create_connection(address, *args, **kwargs)
                with patch("http_diagnostics.socket.create_connection", side_effect=block_external):
                    stages, code, elapsed, error = http_diagnostics.diagnose_url(
                        f"http://127.0.0.1:{server.server_port}/", 2
                    )
                self.assertEqual(code, status)
                self.assertEqual(error, f"HTTP {status}")
                self.assertGreaterEqual(elapsed, 0)
        finally:
            _StatusHandler.status_code, _StatusHandler.delay = old_status, old_delay
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


    def test_check_treats_http_client_and_rate_limit_errors_as_down(self):
        for status_code in (404, 429):
            target_id = self._add_target_row(url=f"http://local.invalid/{status_code}")
            with app.connect() as db:
                target = dict(db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone())
            with patch.object(app, "diagnose_url", return_value=([], status_code, 1.0, None)):
                result = asyncio.run(app.check(target))
            self.assertEqual(result, "DOWN")

    def test_http_timeout_is_bounded_by_overall_deadline(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _StatusHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old_status, old_delay = _StatusHandler.status_code, _StatusHandler.delay
        _StatusHandler.status_code, _StatusHandler.delay = 200, 1.0
        try:
            started = time.monotonic()
            original_create_connection = socket.create_connection
            def block_external(address, *args, **kwargs):
                if address[0] in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
                    raise OSError("external probe blocked")
                return original_create_connection(address, *args, **kwargs)
            with patch("http_diagnostics.socket.create_connection", side_effect=block_external):
                stages, code, elapsed, error = http_diagnostics.diagnose_url(
                    f"http://127.0.0.1:{server.server_port}/", 0.25
                )
            duration = time.monotonic() - started
            self.assertIsNone(code)
            self.assertIsNotNone(error)
            self.assertLess(duration, 0.9)
        finally:
            _StatusHandler.status_code, _StatusHandler.delay = old_status, old_delay
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


    def test_existing_outbox_table_is_migrated_for_recipient_delivery_state(self):
        with app.connect() as db:
            db.execute("DROP TABLE notification_outbox")
            db.execute("""CREATE TABLE notification_outbox(
                id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, event_key TEXT NOT NULL,
                message TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL,
                last_error TEXT, created_at TEXT NOT NULL, sent_at TEXT,
                UNIQUE(target_id,event_key))""")
        app.init_db()
        with app.connect() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(notification_outbox)")}
        self.assertIn("delivered_recipients", columns)

    def test_desktop_instance_guard_rejects_second_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            first = acquire_single_instance(directory)
            try:
                with self.assertRaises(AlreadyRunningError):
                    acquire_single_instance(directory)
            finally:
                first.release()
            second = acquire_single_instance(directory)
            second.release()

    def test_api_key_dpapi_failure_marks_only_target_down(self):
        target_id = self._add_target_row(check_type="api", url="https://example.com", api_key="dpapi:v1:broken")
        with app.connect() as db:
            target = dict(db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone())
        original_reveal = app.reveal_secret

        def fail_encrypted_secret(value):
            if str(value).startswith("dpapi:v1:"):
                raise OSError("DPAPI unavailable")
            return original_reveal(value)

        with patch.object(app, "reveal_secret", side_effect=fail_encrypted_secret):
            status = asyncio.run(app.check(target))
        self.assertEqual(status, "DOWN")
        with app.connect() as db:
            row = db.execute("SELECT error FROM checks WHERE target_id=? ORDER BY id DESC LIMIT 1", (target_id,)).fetchone()
        self.assertIn("cannot be decrypted", row[0])


    def test_slow_http_headers_use_remaining_overall_timeout(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _StatusHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old_status, old_delay = _StatusHandler.status_code, _StatusHandler.delay
        _StatusHandler.status_code, _StatusHandler.delay = 200, 1.35
        original_create_connection = socket.create_connection
        def local_only(address, *args, **kwargs):
            if address[0] in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
                raise OSError("external probe blocked")
            return original_create_connection(address, *args, **kwargs)
        try:
            started = time.monotonic()
            with patch("http_diagnostics.socket.create_connection", side_effect=local_only):
                _, code, _, error = http_diagnostics.diagnose_url(
                    f"http://127.0.0.1:{server.server_port}/", 4
                )
            self.assertEqual(code, 200)
            self.assertIsNone(error)
            self.assertGreaterEqual(time.monotonic() - started, 1.3)
        finally:
            _StatusHandler.status_code, _StatusHandler.delay = old_status, old_delay
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_100_concurrent_checks_match_executor_capacity(self):
        async def run_load():
            await app.CHECK_LIMITER.set_limit(100)
            active = 0
            maximum = 0
            guard = asyncio.Lock()
            async def one_check():
                nonlocal active, maximum
                async with app.CHECK_LIMITER:
                    async with guard:
                        active += 1
                        maximum = max(maximum, active)
                    await app.run_blocking(time.sleep, 0.04)
                    async with guard:
                        active -= 1
            await asyncio.wait_for(asyncio.gather(*(one_check() for _ in range(100))), timeout=5)
            return maximum
        maximum = asyncio.run(run_load())
        self.assertEqual(maximum, 100)
        self.assertGreaterEqual(app.CHECK_EXECUTOR._max_workers, 100)

    def test_slow_target_does_not_block_another_target_schedule(self):
        slow_id = self._add_target_row(url="https://slow.example")
        fast_id = self._add_target_row(url="https://fast.example")
        slow_started = asyncio.Event()
        fast_finished = asyncio.Event()
        async def fake_check(target):
            if target["id"] == slow_id:
                slow_started.set()
                await asyncio.sleep(0.5)
            else:
                fast_finished.set()
            return "UP"
        async def run_workers():
            with patch.object(app, "check", side_effect=fake_check):
                slow = asyncio.create_task(app._target_monitor_worker(slow_id))
                fast = asyncio.create_task(app._target_monitor_worker(fast_id))
                try:
                    await asyncio.wait_for(slow_started.wait(), timeout=1)
                    await asyncio.wait_for(fast_finished.wait(), timeout=0.2)
                finally:
                    slow.cancel(); fast.cancel()
                    await asyncio.gather(slow, fast, return_exceptions=True)
        asyncio.run(run_workers())

    def test_notification_url_redacts_credentials_and_query_secrets(self):
        safe = app.safe_url_for_notification(
            "https://user:password@example.com/health?token=abc&region=eu&api_key=xyz"
        )
        self.assertNotIn("user", safe)
        self.assertNotIn("password", safe)
        self.assertNotIn("abc", safe)
        self.assertNotIn("xyz", safe)
        self.assertIn("region=eu", safe)
        self.assertIn("[REDACTED]", safe)

    def test_dns_resolution_timeout_uses_bounded_pool(self):
        original = socket.getaddrinfo
        def blocked(*_args, **_kwargs):
            time.sleep(0.2)
            return []
        def one_resolve(_):
            with self.assertRaises(TimeoutError):
                http_diagnostics._getaddrinfo_before_deadline("blocked.invalid", 80, time.monotonic() + 0.02)
        with patch("http_diagnostics.socket.getaddrinfo", side_effect=blocked):
            with concurrent.futures.ThreadPoolExecutor(max_workers=40) as callers:
                list(callers.map(one_resolve, range(40)))
        self.assertLessEqual(http_diagnostics._DNS_EXECUTOR._max_workers, 300)
        self.assertLessEqual(len(http_diagnostics._DNS_EXECUTOR._threads), 300)
        time.sleep(0.25)



    def test_dns_rejects_response_from_wrong_source_port(self):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        port = receiver.getsockname()[1]
        rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.settimeout(2)
        def spoof():
            request, peer = receiver.recvfrom(4096)
            tid = struct.unpack("!H", request[:2])[0]
            question = request[12:]
            answer = struct.pack("!HHHHHH", tid, 0x8180, 1, 0, 0, 0) + question
            rogue.sendto(answer, peer)
        worker = threading.Thread(target=spoof, daemon=True)
        worker.start()
        try:
            with self.assertRaisesRegex(ValueError, "не от выбранного сервера"):
                query_dns_server("127.0.0.1", "example.com", timeout=1, port=port)
        finally:
            receiver.close(); rogue.close(); worker.join(timeout=2)

    def test_retention_removes_old_history_and_completed_outbox(self):
        target_id = self._add_target_row()
        with app.connect() as db:
            db.execute(
                "INSERT INTO checks(target_id,checked_at,status) VALUES(?,?,?)",
                (target_id, "2020-01-01T00:00:00+00:00", "UP"),
            )
            db.execute(
                "INSERT INTO notification_outbox(target_id,event_key,message,state,next_attempt_at,created_at,sent_at) VALUES(?,?,?,?,?,?,?)",
                (target_id, "old", "old", "SENT", "2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00"),
            )
        app.init_db()
        with app.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM checks WHERE target_id=?", (target_id,)).fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notification_outbox WHERE event_key='old'").fetchone()[0], 0)

    def test_target_lock_registry_is_cleaned_after_last_user(self):
        target_id = 987654
        async def use_lock():
            async with app.target_lock(target_id):
                self.assertIn(target_id, app.TARGET_LOCKS)
        asyncio.run(use_lock())
        self.assertNotIn(target_id, app.TARGET_LOCKS)
        self.assertNotIn(target_id, app.TARGET_LOCK_USERS)



class TelegramDeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_successful_recipient_is_not_resent_when_another_recipient_fails(self):
        cfg = {
            "telegram_enabled": 1,
            "telegram_bot_token": "test-token",
            "telegram_chat_ids": "111,222",
            "telegram_chat_id": "",
            "telegram_user_chats": "{}",
            "telegram_usernames": "",
        }
        calls = []

        class Response:
            def __init__(self, ok):
                self.ok = ok
            def raise_for_status(self):
                return None
            def json(self):
                return {"ok": self.ok}

        class FakeClient:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return False
            async def post(self, url, json):
                calls.append(str(json["chat_id"]))
                return Response(json["chat_id"] != "222" or calls.count("222") > 3)

        with patch.object(notification_delivery.httpx, "AsyncClient", return_value=FakeClient()), \
             patch.object(notification_delivery.asyncio, "sleep", new=AsyncMock()):
            first = await notification_delivery.telegram_send("hello", lambda: cfg, app.split_csv_values)
        self.assertEqual(first["delivered"], ["111"])
        self.assertEqual(first["failed"], ["222"])
        self.assertEqual(calls.count("111"), 1)
        self.assertEqual(calls.count("222"), 3)

        calls.clear()
        class RetryClient(FakeClient):
            async def post(self, url, json):
                calls.append(str(json["chat_id"]))
                return Response(True)

        with patch.object(notification_delivery.httpx, "AsyncClient", return_value=RetryClient()), \
             patch.object(notification_delivery.asyncio, "sleep", new=AsyncMock()):
            second = await notification_delivery.telegram_send(
                "hello", lambda: cfg, app.split_csv_values, already_delivered=first["delivered"]
            )
        self.assertEqual(second["delivered"], ["222"])
        self.assertEqual(calls, ["222"])


    async def test_poll_does_not_advance_offset_when_send_message_fails(self):
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        old_db_path = app.DB_PATH
        app.DB_PATH = db_path
        app.init_db()
        with app.connect() as db:
            db.execute("UPDATE settings SET value='1' WHERE key='telegram_enabled'")
            db.execute("UPDATE settings SET value='test-token' WHERE key='telegram_bot_token'")
            db.execute("UPDATE settings SET value='alice' WHERE key='telegram_usernames'")
            db.execute("UPDATE settings SET value='0' WHERE key='telegram_update_offset'")

        class Response:
            def __init__(self, payload):
                self.payload = payload
            def raise_for_status(self):
                return None
            def json(self):
                return self.payload

        class FakeClient:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return False
            async def get(self, *_args, **_kwargs):
                return Response({"ok": True, "result": [{
                    "update_id": 55,
                    "message": {
                        "from": {"username": "alice"},
                        "chat": {"id": 123},
                        "text": "/start",
                    },
                }]})
            async def post(self, *_args, **_kwargs):
                return Response({"ok": False, "description": "send failed"})

        with patch.object(app.httpx, "AsyncClient", return_value=FakeClient()), \
             patch.object(app.asyncio, "sleep", side_effect=asyncio.CancelledError):
            with self.assertRaises(asyncio.CancelledError):
                await app.telegram_poll()
        with app.connect() as db:
            offset = db.execute("SELECT value FROM settings WHERE key='telegram_update_offset'").fetchone()[0]
        self.assertEqual(offset, "0")
        app.DB_PATH = old_db_path
        for path in (db_path, db_path + "-wal", db_path + "-shm"):
            if os.path.exists(path):
                os.remove(path)

    async def test_telegram_api_ok_false_is_an_error(self):
        class BadClient:
            async def post(self, *_args, **_kwargs):
                class Response:
                    def raise_for_status(self):
                        return None
                    def json(self):
                        return {"ok": False}
                return Response()
        with self.assertRaises(RuntimeError):
            await app._telegram_send_message(BadClient(), "token", 123, "hello")


if __name__ == "__main__":
    unittest.main()
