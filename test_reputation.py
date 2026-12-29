import unittest
from unittest.mock import patch

import reputation


class ReputationTests(unittest.TestCase):
    def test_invalid(self):
        for value in ("localhost", "10.0.0.4", "127.0.0.1", "https://example.com",
                      "user@example.com", "host.local", "192.168.0.1", "a/b.com"):
            with self.assertRaises(ValueError):
                reputation.classify(value)

    @patch("reputation.request")
    def test_no_keys(self, request):
        self.assertFalse(reputation.collect("example.com", {"VirusTotal": None})["sources"])
        request.assert_not_called()

    @patch("reputation.request")
    def test_partial_results(self, request):
        digest = "a" * 64
        request.side_effect = [TimeoutError(), {"query_status": "ok", "sha256_hash": digest}]
        result = reputation.collect(digest, {"VirusTotal": "stub", "URLhaus": "stub"})
        self.assertEqual([s["status"] for s in result["sources"]], ["unavailable", "flagged"])
        self.assertNotIn("stub", str(result))

    @patch("reputation.request")
    def test_disagreement(self, request):
        request.side_effect = [
            {"data": {"id": "example.com", "attributes": {"last_analysis_stats":
             {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 2}}}},
            {"query_status": "ok", "host": "example.com"}]
        result = reputation.collect("example.com", {"VirusTotal": "stub", "URLhaus": "stub"})
        self.assertEqual([s["status"] for s in result["sources"]], ["no flags", "flagged"])

    @patch("reputation.request")
    def test_ip(self, request):
        request.return_value = {"data": {"ipAddress": "8.8.8.8", "totalReports": 0,
                                         "countryCode": "US", "abuseConfidenceScore": 0}}
        result = reputation.collect("8.8.8.8", {"AbuseIPDB": "stub"})
        self.assertEqual(result["sources"][0]["status"], "unknown")
        self.assertEqual(result["sources"][0]["context"]["country"], "US")
