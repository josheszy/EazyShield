import base64
import os
import tempfile
import unittest

import app as app_module


class TestEazyShieldAnalytics(unittest.TestCase):
    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(delete=False)
        self.temp_db.close()
        app_module.DATABASE = self.temp_db.name
        app_module.init_db()
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()
        os.environ["EAZYSHIELD_ADMIN_PASSWORD"] = "test-admin-password"

    def tearDown(self):
        os.environ.pop("EAZYSHIELD_ADMIN_PASSWORD", None)
        try:
            os.unlink(self.temp_db.name)
        except OSError:
            pass

    def admin_headers(self):
        token = base64.b64encode(b"admin:test-admin-password").decode("ascii")
        return {"Authorization": "Basic " + token}

    def test_home_records_pseudonymous_active_visitor(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        stats = app_module.get_analytics_stats()
        self.assertEqual(stats["active_24h"], 1)

    def test_analytics_dashboard_requires_authentication(self):
        response = self.client.get("/admin/analytics")
        self.assertEqual(response.status_code, 401)

    def test_authenticated_analytics_dashboard_loads(self):
        self.client.get("/")
        response = self.client.get(
            "/admin/analytics", headers=self.admin_headers()
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Usage Analytics", response.data)

    def test_scan_history_is_owner_only(self):
        response = self.client.get("/history")
        self.assertEqual(response.status_code, 401)
        owner_response = self.client.get(
            "/history", headers=self.admin_headers()
        )
        self.assertEqual(owner_response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
