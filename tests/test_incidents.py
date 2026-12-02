"""
Tests for Sentinel Incident Management and Core Features (R2 - R8).
"""

import io
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch
from app import create_app
from tests.test_auth import reset_test_db


class IncidentTestCase(unittest.TestCase):
    """Test suite validating core incident workflows and features."""

    def setUp(self):
        reset_test_db()
        self.upload_dir = tempfile.mkdtemp()
        self.app = create_app({
            "TESTING": True,
            "DB_NAME": "sentinel_test",
            "BCRYPT_ROUNDS": 4,
            "UPLOAD_FOLDER": self.upload_dir,
            "SECRET_KEY": "test-key"
        })
        self.client = self.app.test_client()

        user = self.app.auth_service.register("lead_analyst", "analystpass", role="analyst")
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.id
            sess["username"] = "lead_analyst"
            sess["role"] = "analyst"

    def tearDown(self):
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def test_create_and_view_incident(self):
        """Verify incident creation and retrieval on detail page."""
        response = self.client.post("/incidents/new", data={
            "title": "DDoS Attack against DMZ Gateway",
            "description": "High volume SYN flood detected on edge router ingress interface.",
            "severity": "HIGH",
            "source_url": ""
        }, follow_redirects=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"DDoS Attack against DMZ Gateway", response.data)
        self.assertIn(b"HIGH", response.data)

    def test_search_incident_by_substring(self):
        """Verify incident search filtering by substring match."""
        service = self.app.incident_service
        service.create_incident("Phishing Campaign Wave 1", "Targeted executive team", "MEDIUM", "lead_analyst")
        service.create_incident("Ransomware Outbreak on Host-12", "Encrypted files found in accounting", "CRITICAL", "lead_analyst")
        service.create_incident("Port Scan Activity", "External reconnaissance observed", "LOW", "lead_analyst")

        res1 = self.client.get("/incidents?q=Ransomware")
        self.assertEqual(res1.status_code, 200)
        self.assertIn(b"Ransomware Outbreak", res1.data)
        self.assertNotIn(b"Phishing Campaign", res1.data)

        res2 = self.client.get("/incidents?q=accounting")
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b"Ransomware Outbreak", res2.data)

    def test_comments_rendered_raw_html(self):
        """Verify comments store and render on detail view."""
        service = self.app.incident_service
        incident = service.create_incident("SQL Injection Test Record", "Testing notes", "LOW", "lead_analyst")

        raw_html_payload = "<strong>Forensic Note:</strong> Host isolated successfully!"
        comment_res = self.client.post(f"/incidents/{incident.id}/comments", data={
            "content": raw_html_payload
        }, follow_redirects=True)

        self.assertEqual(comment_res.status_code, 200)
        self.assertIn(b"<strong>Forensic Note:</strong>", comment_res.data)

    def test_source_link_preview(self):
        """Verify external URL title extraction."""
        mock_html = b"<html><head><title>Threat Advisory CVE-2026-9999</title></head><body>Alert</body></html>"
        with patch("urllib.request.urlopen") as mock_urlopen:
            mock_resp = mock_urlopen.return_value.__enter__.return_value
            mock_resp.read.return_value = mock_html

            res = self.client.post("/incidents/new", data={
                "title": "Zero-Day Vulnerability Advisory",
                "description": "Critical flaw detected in edge appliance.",
                "severity": "CRITICAL",
                "source_url": "https://example-cert.org/advisory/2026-9999"
            }, follow_redirects=True)

            self.assertEqual(res.status_code, 200)
            self.assertIn(b"Threat Advisory CVE-2026-9999", res.data)

    def test_file_upload_attachment(self):
        """Verify file attachment upload stores UUID on disk and downloads with original name."""
        test_file_content = b"[SYSTEM LOG] Alert: Unauthorized access at 14:22:00"
        test_file = (io.BytesIO(test_file_content), "firewall_dump.log")

        res = self.client.post("/incidents/new", data={
            "title": "Firewall Breached",
            "description": "Log dump attached for review.",
            "severity": "HIGH",
            "source_url": "",
            "attachments": test_file
        }, content_type="multipart/form-data", follow_redirects=True)

        self.assertEqual(res.status_code, 200)
        self.assertIn(b"firewall_dump.log", res.data)

        stored_files = os.listdir(self.upload_dir)
        self.assertEqual(len(stored_files), 1)
        stored_name = stored_files[0]
        self.assertNotEqual(stored_name, "firewall_dump.log")

        download_res = self.client.get(f"/uploads/{stored_name}")
        self.assertEqual(download_res.status_code, 200)
        self.assertEqual(download_res.data, test_file_content)
        download_res.close()

    def test_preferences_cookie(self):
        """Verify default list filter stored in cookie and applied to incident list."""
        service = self.app.incident_service
        service.create_incident("Low event", "Just info", "LOW", "lead_analyst")
        service.create_incident("Critical alert", "Emergency", "CRITICAL", "lead_analyst")

        pref_res = self.client.post("/preferences", data={"default_severity": "CRITICAL"})
        self.assertEqual(pref_res.status_code, 302)

        self.client.set_cookie("sentinel_severity_pref", "CRITICAL")
        list_res = self.client.get("/incidents")
        self.assertEqual(list_res.status_code, 200)
        self.assertIn(b"Critical alert", list_res.data)
        self.assertNotIn(b"Low event", list_res.data)


if __name__ == "__main__":
    unittest.main()
