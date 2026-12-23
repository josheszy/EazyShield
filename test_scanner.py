import unittest

from Scanner import (
    validate_url,
    check_url_shortener,
    check_suspicious_keywords,
    analyze_url,
)


class TestEazyShieldScanner(unittest.TestCase):

    def test_valid_https_url(self):
        is_valid, message = validate_url("https://example.com")
        self.assertTrue(is_valid)

    def test_valid_http_url(self):
        is_valid, message = validate_url("http://example.com")
        self.assertTrue(is_valid)

    def test_invalid_protocol(self):
        is_valid, message = validate_url("ftp://example.com")
        self.assertFalse(is_valid)

    def test_localhost_blocked(self):
        is_valid, message = validate_url("http://localhost")
        self.assertFalse(is_valid)

    def test_localhost_subdomain_blocked(self):
        is_valid, message = validate_url("http://test.localhost")
        self.assertFalse(is_valid)

    def test_loopback_ip_blocked(self):
        is_valid, message = validate_url("http://127.0.0.1")
        self.assertFalse(is_valid)

    def test_private_ip_blocked(self):
        is_valid, message = validate_url("http://192.168.1.1")
        self.assertFalse(is_valid)

    def test_embedded_credentials_blocked(self):
        is_valid, message = validate_url("https://user:password@example.com")
        self.assertFalse(is_valid)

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
        result = check_suspicious_keywords("https://example.com/about")
        self.assertEqual(result, [])

    def test_missing_hostname_rejected(self):
        is_valid, message = validate_url("https:///path")
        self.assertFalse(is_valid)

    def test_malformed_port_rejected(self):
        is_valid, message = validate_url("https://example.com:99999")
        self.assertFalse(is_valid)

    def test_control_characters_rejected(self):
        is_valid, message = validate_url("https://example.com/\npath")
        self.assertFalse(is_valid)

    def test_overlong_url_rejected(self):
        is_valid, message = validate_url("https://example.com/" + "a" * 2100)
        self.assertFalse(is_valid)

    def test_single_label_hostname_rejected(self):
        is_valid, message = validate_url("https://intranet")
        self.assertFalse(is_valid)

    def test_analyze_rejects_invalid_url(self):
        with self.assertRaises(ValueError):
            analyze_url("ftp://example.com")


if __name__ == "__main__":
    unittest.main()
