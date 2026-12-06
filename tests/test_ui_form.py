import unittest
from pathlib import Path


class ServiceFormUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")

    def test_service_name_is_required_but_not_automatically_set_from_provider(self):
        self.assertIn('<input id="name" required', self.html)
        self.assertNotIn("$('name').value = config[0]", self.html)

    def test_dns_query_is_not_prefilled(self):
        self.assertIn('<input id="dnsQuery" maxlength="253"', self.html)
        self.assertNotIn('<input id="dnsQuery" value="example.com"', self.html)

    def test_switching_check_type_clears_type_specific_values(self):
        handler_start = self.html.index("$('checkType').addEventListener('change', () => {")
        handler_end = self.html.index("$('apiProvider').addEventListener", handler_start)
        handler = self.html[handler_start:handler_end]
        for statement in (
            "$('url').value = '';",
            "$('apiKey').value = '';",
            "$('dnsQuery').value = '';",
            "$('dnsHttps').value = '0';",
        ):
            with self.subTest(statement=statement):
                self.assertIn(statement, handler)
        self.assertNotIn("$('name').value = ''", handler)
        self.assertNotIn("$('targetCheckInterval').value = ''", handler)
        self.assertNotIn("$('targetAlertMinutes').value = ''", handler)


if __name__ == "__main__":
    unittest.main()
