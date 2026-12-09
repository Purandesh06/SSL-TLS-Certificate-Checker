import unittest
from datetime import datetime, timezone
from ssl_checker import analyze_certificate


class CertificateAnalysisTests(unittest.TestCase):
    def test_valid_certificate(self):
        cert = {
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        }
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        result = analyze_certificate(cert, now=now)
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["subject"]["commonName"], "example.com")
        self.assertEqual(len(result["subject_alternative_names"]), 2)
        self.assertGreater(result["days_until_expiry"], 300)

    def test_expired_certificate(self):
        cert = {"notAfter": "Jan  1 00:00:00 2025 GMT"}
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(analyze_certificate(cert, now=now)["status"], "EXPIRED")

    def test_expiring_soon(self):
        cert = {"notAfter": "Jan 15 00:00:00 2026 GMT"}
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(analyze_certificate(cert, now=now)["status"], "EXPIRING_SOON")

    def test_missing_expiry(self):
        self.assertEqual(analyze_certificate({}, now=datetime.now(timezone.utc))["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
