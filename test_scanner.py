
import unittest

from Scanner import (
    validate_url,
    check_url_shortener,
    check_suspicious_keywords
)


class TestEazyShieldScanner(unittest.TestCase):

    # Test valid HTTPS URL
    def test_valid_https_url(self):
        is_valid, message = validate_url("https://example.com")

        self.assertTrue(is_valid)

    # Test valid HTTP URL
    def test_valid_http_url(self):
        is_valid, message = validate_url("http://example.com")

        self.assertTrue(is_valid)

    # Test invalid protocol
    def test_invalid_protocol(self):
        is_valid, message = validate_url("ftp://example.com")

        self.assertFalse(is_valid)

    # Test localhost blocking
    def test_localhost_blocked(self):
        is_valid, message = validate_url("http://localhost")

        self.assertFalse(is_valid)

    # Test loopback IP blocking
    def test_loopback_ip_blocked(self):
        is_valid, message = validate_url("http://127.0.0.1")

        self.assertFalse(is_valid)

    # Test private IP blocking
    def test_private_ip_blocked(self):
        is_valid, message = validate_url("http://192.168.1.1")

        self.assertFalse(is_valid)

    # Test embedded credentials blocking
    def test_credentials_blocked(self):
        is_valid, message = validate_url(
            "https://user:password@example.com"
        )

        self.assertFalse(is_valid)

    # Test URL shortener detection
    def test_url_shortener_detection(self):
        result = check_url_shortener("bit.ly")

        self.assertTrue(result)

    # Test normal domain is not a shortener
    def test_normal_domain_not_shortener(self):
        result = check_url_shortener("example.com")

        self.assertFalse(result)

    # Test suspicious keyword detection
    def test_suspicious_keywords_detection(self):
        result = check_suspicious_keywords(
            "https://example.com/login/verify"
        )

        self.assertIn("login", result)
        self.assertIn("verify", result)

    # Test normal URL has no suspicious keywords
    def test_no_suspicious_keywords(self):
        result = check_suspicious_keywords(
            "https://example.com/about"
        )

        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
