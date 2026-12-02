"""
Phase 3a Security & Feature Test Suite (R1 - R4, Attacks & Negative Controls).
"""

import io
import os
import shutil
import tempfile
import unittest
from app import create_app
from app.services.incident_service import is_safe_upload
from tests.test_auth import reset_test_db


class Phase3aSecurityTestCase(unittest.TestCase):
    """Automated tests for Phase 3a SQLi prevention, editing, multi-attachments, file info, and negative controls."""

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

        self.analyst = self.app.auth_service.register("analyst_1", "pass123", role="analyst")
        self.emp1 = self.app.auth_service.register("emp_1", "pass123", role="employee")
        self.emp2 = self.app.auth_service.register("emp_2", "pass123", role="employee")

    def tearDown(self):
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.id
            sess["username"] = user.username
            sess["role"] = user.role

    # --- R1: Advanced Search, Sorting & SQLi ---

    def test_r1_sorting_and_combined_filters(self):
        """Verify R1 combined search, filter, and allowlisted sorting."""
        self._login_as(self.analyst)
        svc = self.app.incident_service
        svc.create_incident("Bravo Incident", "Network scan", "LOW", "analyst_1")
        svc.create_incident("Alpha Incident", "Network breach", "CRITICAL", "analyst_1")
        svc.create_incident("Charlie Incident", "Other issue", "HIGH", "analyst_1")

        res = self.client.get("/incidents?q=Network&sort=title&dir=asc")
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        self.assertIn("Alpha Incident", body)
        self.assertIn("Bravo Incident", body)
        self.assertNotIn("Charlie Incident", body)
        self.assertLess(body.index("Alpha Incident"), body.index("Bravo Incident"))

        # Sort by severity ascending: LOW before CRITICAL
        res_sev = self.client.get("/incidents?sort=severity&dir=asc")
        body_sev = res_sev.data.decode()
        self.assertLess(body_sev.index("Bravo Incident"), body_sev.index("Alpha Incident"))

    def test_r1_sqli_in_search_and_sort_and_owner_filter(self):
        """Verify SQLi payloads in q, severity, status, sort, dir cannot bypass filters or employee isolation."""
        svc = self.app.incident_service
        svc.create_incident("Secret Admin Incident", "Confidential", "CRITICAL", "analyst_1")
        svc.create_incident("Emp1 Incident", "My issue", "LOW", "emp_1")

        self._login_as(self.emp1)
        payloads = [
            "/incidents?q=' OR '1'='1",
            "/incidents?q=a%' OR 1=1 -- &sort=title;DROP TABLE incidents--&dir=DESC;SELECT 1",
            "/incidents?severity=' OR '1'='1&status=' OR '1'='1&sort=invalid_col&dir=invalid_dir"
        ]
        for url in payloads:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200)
            self.assertNotIn(b"Secret Admin Incident", res.data)
            self.assertNotIn(b"MariaDB", res.data)

    # --- R2: Real-World Text & Incident Editing ---

    def test_r2_real_world_text_and_login_sqli_blocked(self):
        """Verify apostrophes, quotes, accents, emoji store unchanged and SQLi login fails."""
        # SQLi login bypass must fail
        res_sqli = self.client.post("/login", data={
            "username": "' OR '1'='1' -- ",
            "password": "anything"
        }, follow_redirects=True)
        self.assertIn(b"Invalid username or password", res_sqli.data)

        # Register & login with apostrophe / accents / emoji
        res_reg = self.client.post("/register", data={
            "username": "O'Brien_José",
            "password": "P@ss'word!🛡️",
            "role": "employee"
        }, follow_redirects=True)
        self.assertIn(b"Registration successful", res_reg.data)

        res_login = self.client.post("/login", data={
            "username": "O'Brien_José",
            "password": "P@ss'word!🛡️"
        }, follow_redirects=True)
        self.assertIn(b"Incident Management Dashboard", res_login.data)

        # Create incident with apostrophes, quotes, accents, emoji
        real_title = "O'Brien's \"Critical\" Alert — España 🚨"
        real_desc = "User O'Brien reported 'weird' SQL chars; accents áéíóú & emoji 🔥"
        res_inc = self.client.post("/incidents/new", data={
            "title": real_title,
            "description": real_desc,
            "severity": "HIGH"
        }, follow_redirects=True)
        self.assertEqual(res_inc.status_code, 200)
        self.assertIn("O&#39;Brien&#39;s".encode(), res_inc.data)

    def test_r2_incident_edit_authorization(self):
        """Verify owner and analysts can edit incident, while other employees are blocked (IDOR)."""
        inc = self.app.incident_service.create_incident("Original Title", "Original Desc", "LOW", "emp_1")

        # emp_2 (not owner) cannot edit
        self._login_as(self.emp2)
        res_denied = self.client.post(f"/incidents/{inc.id}/edit", data={
            "title": "Hacked Title",
            "description": "Hacked",
            "severity": "CRITICAL"
        }, follow_redirects=True)
        self.assertIn(b"Access Denied", res_denied.data)
        self.assertEqual(self.app.incident_service.get_incident_by_id(inc.id).title, "Original Title")

        # emp_1 (owner) CAN edit
        self._login_as(self.emp1)
        res_ok = self.client.post(f"/incidents/{inc.id}/edit", data={
            "title": "Updated by O'Brien",
            "description": "Updated desc",
            "severity": "HIGH"
        }, follow_redirects=True)
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn(b"Updated by O&#39;Brien", res_ok.data)

    # --- R3 & R4: Multiple Attachments, Limits, Disguised Files, Private Storage & File Info ---

    def test_r3_r4_multiple_attachments_metadata_and_file_info(self):
        """Verify multiple attachments upload, metadata display, server 'file' info, and download."""
        self._login_as(self.emp1)
        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
        log_bytes = b"[INFO] Forensic log line 1\n[WARN] Suspicious IP\n"

        res = self.client.post("/incidents/new", data={
            "title": "Multi-Attachment Incident",
            "description": "Two evidence files",
            "severity": "MEDIUM",
            "attachments": [
                (io.BytesIO(log_bytes), "evidence.log"),
                (io.BytesIO(png_bytes), "screenshot.png")
            ]
        }, content_type="multipart/form-data", follow_redirects=True)

        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        self.assertIn("evidence.log", body)
        self.assertIn("screenshot.png", body)
        self.assertIn("File info:", body)
        self.assertIn("PNG image data", body)

        # Verify files are NOT accessible via /static/uploads/
        stored_files = os.listdir(self.upload_dir)
        self.assertEqual(len(stored_files), 2)
        for sf in stored_files:
            static_res = self.client.get(f"/static/uploads/{sf}")
            self.assertEqual(static_res.status_code, 404)

            dl_res = self.client.get(f"/uploads/{sf}")
            self.assertEqual(dl_res.status_code, 200)
            self.assertEqual(dl_res.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("attachment", dl_res.headers.get("Content-Disposition", ""))
            dl_res.close()

        # Verify emp_2 cannot download emp_1's attachment
        self._login_as(self.emp2)
        idor_dl = self.client.get(f"/uploads/{stored_files[0]}", follow_redirects=True)
        self.assertIn(b"Access Denied", idor_dl.data)

    def test_r3_disguised_oversized_and_traversal_uploads_rejected(self):
        """Verify disguised .html->.png, .php, >5MB files, and traversal paths are rejected."""
        self._login_as(self.analyst)

        # Disguised HTML renamed to .png
        res_disguised = self.client.post("/incidents/new", data={
            "title": "Disguised HTML",
            "description": "Test",
            "severity": "HIGH",
            "attachments": (io.BytesIO(b"<html><body><script>alert(1)</script></body></html>"), "fake.png")
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertIn(b"Unsupported file type", res_disguised.data)
        self.assertEqual(len(os.listdir(self.upload_dir)), 0)

        # Oversized file (> 5 MB)
        big_bytes = b"A" * (5 * 1024 * 1024 + 10)
        res_big = self.client.post("/incidents/new", data={
            "title": "Oversized File",
            "description": "Test",
            "severity": "LOW",
            "attachments": (io.BytesIO(big_bytes), "huge.log")
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertIn(b"5 MB", res_big.data)
        self.assertEqual(len(os.listdir(self.upload_dir)), 0)

        # Path traversal on upload & download
        res_trav_up = self.client.post("/incidents/new", data={
            "title": "Traversal Upload",
            "description": "Test",
            "severity": "HIGH",
            "attachments": (io.BytesIO(b"log"), "../../etc/passwd.log")
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertIn(b"Unsupported file type", res_trav_up.data)

        self.assertEqual(self.client.get("/uploads/..%2f..%2fetc/passwd").status_code, 404)

    def test_r4_shell_metacharacters_in_filename_cannot_execute(self):
        """Verify shell metacharacters in filename do not execute OS commands."""
        self._login_as(self.analyst)
        marker = "sentinel_r4_cmd_inj_test_marker"
        if os.path.exists(marker):
            os.remove(marker)

        malicious_name = f"report;touch {marker};$(id)`uname`.txt"
        res = self.client.post("/incidents/new", data={
            "title": "Command Injection Test",
            "description": "Testing R4 file tool",
            "severity": "HIGH",
            "attachments": (io.BytesIO(b"Normal forensic text content\n"), malicious_name)
        }, content_type="multipart/form-data", follow_redirects=True)

        self.assertEqual(res.status_code, 200)
        self.assertFalse(os.path.exists(marker), "Shell command executed from filename!")
        self.assertIn(b"File info:", res.data)

    # --- Negative Controls (Prove tests fail when defenses are removed) ---

    def test_negative_control_sqli_defense(self):
        """Negative control: demonstrate vulnerable f-string SQL query fails against ' OR '1'='1."""
        self.app.incident_service.create_incident("Admin Secret", "Hidden", "CRITICAL", "analyst_1")

        # Parameterized repository (defense ON) returns 0 rows for employee emp_1
        safe_rows = self.app.incident_service.list_incidents(
            search_term="' OR '1'='1",
            created_by="emp_1"
        )
        self.assertEqual(len(safe_rows), 0)

        # Simulated query WITHOUT parameterization (defense OFF) leaks Admin Secret
        conn = self.app.incident_service._incident_repo._db.get_connection()
        cur = conn.cursor()
        payload = "') OR 1=1 -- "
        unsafe_q = f"SELECT * FROM incidents WHERE created_by = 'emp_1' AND (title LIKE '%{payload}%')"
        cur.execute(unsafe_q)
        leaked_rows = cur.fetchall()
        conn.close()
        self.assertGreater(len(leaked_rows), 0, "Negative control failed to demonstrate SQLi leak when defense is removed")

    def test_negative_control_disguised_file_defense(self):
        """Negative control: extension-only check accepts disguised .html->.png, full defense rejects it."""
        # Extension-only check (without content validation) returns True
        self.assertTrue(is_safe_upload("evil_disguised.png"))

        # Full upload flow with content validation rejects disguised HTML bytes
        self._login_as(self.analyst)
        res = self.client.post("/incidents/new", data={
            "title": "Negative Control Disguised File",
            "description": "Test",
            "severity": "HIGH",
            "attachments": (io.BytesIO(b"<!DOCTYPE html><html><script>alert(1)</script></html>"), "evil_disguised.png")
        }, content_type="multipart/form-data", follow_redirects=True)
        self.assertIn(b"Unsupported file type", res.data)
        self.assertEqual(len(os.listdir(self.upload_dir)), 0)


if __name__ == "__main__":
    unittest.main()
