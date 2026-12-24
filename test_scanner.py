import unittest
from unittest.mock import patch

from Scanner import (
    validate_url,
    check_url_shortener,
    check_suspicious_keywords,
    detect_lookalike_domain,
    analyze_url,
)


class TestEazyShieldScanner(unittest.TestCase):
    def test_valid_https_url(self):
        self.assertTrue(validate_url("https://example.com")[0])

    def test_valid_http_url(self):
        self.assertTrue(validate_url("http://example.com")[0])

    def test_invalid_protocol(self):
        self.assertFalse(validate_url("ftp://example.com")[0])

    def test_localhost_blocked(self):
        self.assertFalse(validate_url("http://localhost")[0])

    def test_localhost_subdomain_blocked(self):
        self.assertFalse(validate_url("http://test.localhost")[0])

    def test_loopback_ip_blocked(self):
        self.assertFalse(validate_url("http://127.0.0.1")[0])

    def test_private_ip_blocked(self):
        self.assertFalse(validate_url("http://192.168.1.1")[0])

    def test_embedded_credentials_blocked(self):
        self.assertFalse(validate_url("https://user:password@example.com")[0])

    def test_url_shortener_detection(self):
        self.assertTrue(check_url_shortener("bit.ly"))

    def test_subdomain_of_shortener_detection(self):
        self.assertTrue(check_url_shortener("sub.bit.ly"))

    def test_normal_domain_not_shortener(self):
        self.assertFalse(check_url_shortener("example.com"))

    def test_suspicious_keywords_detection(self):
        result = check_suspicious_keywords("https://example.com/login/verify")
        self.assertIn("login", result)
        self.assertIn("verify", result)

    def test_no_suspicious_keywords(self):
        self.assertEqual(check_suspicious_keywords("https://example.com/about"), [])

    def test_missing_hostname_rejected(self):
        self.assertFalse(validate_url("https:///path")[0])

    def test_malformed_port_rejected(self):
        self.assertFalse(validate_url("https://example.com:99999")[0])

    def test_control_characters_rejected(self):
        self.assertFalse(validate_url("https://example.com/\npath")[0])

    def test_overlong_url_rejected(self):
        self.assertFalse(validate_url("https://example.com/" + "a" * 2100)[0])

    def test_single_label_hostname_rejected(self):
        self.assertFalse(validate_url("https://intranet")[0])

    def test_analyze_rejects_invalid_url(self):
        with self.assertRaises(ValueError):
            analyze_url("ftp://example.com")

    def test_pipe_lookalike_detected(self):
        self.assertTrue(validate_url("https://paypa|.com")[0])
        self.assertTrue(detect_lookalike_domain("paypa|.com"))

    def test_capital_i_lookalike_detected(self):
        self.assertTrue(detect_lookalike_domain("paypaI.com"))

    def test_typo_lookalike_detected(self):
        self.assertTrue(detect_lookalike_domain("gogle.com"))

    def test_legitimate_brand_domain_not_flagged(self):
        self.assertEqual(detect_lookalike_domain("paypal.com"), [])

    @patch("Scanner.check_domain_age", return_value=None)
    @patch("Scanner.check_virustotal", return_value={
        "status": "Not configured", "malicious": 0, "suspicious": 0
    })
    def test_lookalike_gets_high_risk(self, _vt, _age):
        result = analyze_url("https://paypa|.com")
        self.assertEqual(result["risk"], "High")
        self.assertGreaterEqual(result["score"], 5)


if __name__ == "__main__":
    unittest.main()
