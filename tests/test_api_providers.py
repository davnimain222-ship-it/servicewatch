import unittest
import os
import sqlite3
import tempfile
from unittest.mock import patch

import http_diagnostics
import app


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {"data": [{"id": "test-model"}]}

    def json(self):
        return self._payload


class FakeClient:
    last_call = None
    response = FakeResponse()

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, headers=None):
        FakeClient.last_call = (url, headers or {})
        return FakeClient.response


class APIProviderTests(unittest.TestCase):
    def run_probe(self, provider, key="secret"):
        FakeClient.response = FakeResponse()
        with patch.object(http_diagnostics.httpx, "Client", FakeClient):
            return http_diagnostics.diagnose_api(
                http_diagnostics.API_PROVIDERS[provider]["url"] or "https://api.example.test/v1/models",
                2, key, provider,
            )

    def test_all_presets_have_a_valid_probe_url_and_auth_mode(self):
        for provider, config in http_diagnostics.API_PROVIDERS.items():
            if provider != "custom":
                self.assertTrue(config["url"], provider)
                self.assertIn(config["auth"], {"bearer", "anthropic", "google", "hf", "none"})

    def test_grok_uses_bearer_and_models_endpoint(self):
        _, code, _, error = self.run_probe("grok", "xai-test-key")
        self.assertEqual(code, 200)
        self.assertIsNone(error)
        url, headers = FakeClient.last_call
        self.assertEqual(url, "https://api.x.ai/v1/models")
        self.assertEqual(headers["Authorization"], "Bearer xai-test-key")

    def test_anthropic_uses_provider_specific_headers(self):
        self.run_probe("anthropic", "claude-key")
        _, headers = FakeClient.last_call
        self.assertEqual(headers["x-api-key"], "claude-key")
        self.assertIn("anthropic-version", headers)
        self.assertNotIn("Authorization", headers)

    def test_gemini_uses_google_api_key_header(self):
        self.run_probe("gemini", "google-key")
        _, headers = FakeClient.last_call
        self.assertEqual(headers["x-goog-api-key"], "google-key")

    def test_invalid_key_is_reported_as_auth_failure(self):
        FakeClient.response = FakeResponse(401)
        with patch.object(http_diagnostics.httpx, "Client", FakeClient):
            _, code, _, error = http_diagnostics.diagnose_api(
                http_diagnostics.API_PROVIDERS["grok"]["url"], 2, "bad", "grok")
        self.assertEqual(code, 401)
        self.assertIn("авторизации", error.lower())

    def test_ollama_does_not_send_an_authorization_header(self):
        self.run_probe("ollama", "")
        _, headers = FakeClient.last_call
        self.assertNotIn("Authorization", headers)

    def test_existing_database_migrates_provider_column_without_losing_targets(self):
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
                           ("legacy", "https://example.org", "2026-01-01T00:00:00+00:00"))
            app.init_db()
            with app.connect() as db:
                row = db.execute("SELECT name,api_provider FROM targets WHERE id=1").fetchone()
                self.assertEqual(row["name"], "legacy")
                self.assertEqual(row["api_provider"], "custom")
        finally:
            app.DB_PATH = old_path
            try:
                os.remove(path)
            except OSError:
                pass
            for suffix in ("-wal", "-shm"):
                try:
                    os.remove(path + suffix)
                except OSError:
                    pass
