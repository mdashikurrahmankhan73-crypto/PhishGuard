"""Unit tests for PhishGuard URL analyzer."""

import unittest

from analyzer import analyze_url


class TestPhishingAnalyzer(unittest.TestCase):
    def test_safe_official_domains(self):
        for url in [
            "https://web.whatsapp.com",
            "https://www.google.com/search?q=security",
            "https://github.com/login",
            "https://www.bkash.com/",
        ]:
            res = analyze_url(url)
            self.assertEqual(res["risk_level"], "safe", f"Expected safe for {url}, got {res}")
            self.assertLess(res["score"], 30)

    def test_subdomain_brand_spoofing(self):
        res = analyze_url("https://whatsapp.com.verify-account-now.tk/login")
        self.assertEqual(res["risk_level"], "critical")
        self.assertGreaterEqual(res["score"], 60)

    def test_typosquatting(self):
        res = analyze_url("https://paypa1.com/signin")
        self.assertEqual(res["risk_level"], "critical")
        self.assertTrue(any("typosquat" in s["id"] for s in res["signals"]))

    def test_userinfo_at_and_ip(self):
        res = analyze_url("http://google.com@192.168.1.50/login")
        self.assertEqual(res["risk_level"], "critical")
        ids = {s["id"] for s in res["signals"]}
        self.assertIn("userinfo_at", ids)
        self.assertIn("ip_host", ids)

    def test_punycode_detection(self):
        res = analyze_url("https://xn--80ak6aa92e.com/login")
        ids = {s["id"] for s in res["signals"]}
        self.assertIn("punycode_idn", ids)
        self.assertGreaterEqual(res["score"], 30)

    def test_dangerous_javascript_scheme(self):
        res = analyze_url("javascript:alert(1)")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["risk_level"], "critical")

    def test_url_shortener_warning(self):
        res = analyze_url("https://bit.ly/3demoLink")
        ids = {s["id"] for s in res["signals"]}
        self.assertIn("url_shortener", ids)

    def test_empty_url_raises(self):
        with self.assertRaises(ValueError):
            analyze_url("   ")


if __name__ == "__main__":
    unittest.main()
