"""
Tests for Sentinel authentication system (R1, Phase 2 bcrypt & Employee role).
"""

import os
import shutil
import tempfile
import unittest
import pymysql
from app import create_app
from app.models.user import Analyst, Admin, Employee


def reset_test_db():
    conn = pymysql.connect(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", 3306)),
        user=os.environ.get("DB_USER", "root"),
        password=os.environ.get("DB_PASSWORD", "1234"),
        autocommit=True
    )
    cur = conn.cursor()
    cur.execute("DROP DATABASE IF EXISTS sentinel_test")
    cur.execute("CREATE DATABASE sentinel_test CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    conn.close()


class AuthTestCase(unittest.TestCase):
    """Test cases verifying authentication flows, bcrypt hashing, and domain hierarchy."""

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

    def tearDown(self):
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def test_production_bcrypt_rounds_is_strong(self):
        """Verify default production config uses strong bcrypt cost (>= 12)."""
        prod_app = create_app({"TESTING": True, "DB_NAME": "sentinel_test", "UPLOAD_FOLDER": self.upload_dir})
        self.assertGreaterEqual(prod_app.config["BCRYPT_ROUNDS"], 12)

    def test_domain_model_hierarchy(self):
        """Verify OOP inheritance and polymorphism between User, Employee, Analyst, and Admin."""
        employee = Employee(username="emp_user", password="hash")
        analyst = Analyst(username="analyst_user", password="hash")
        admin = Admin(username="admin_user", password="hash")

        self.assertTrue(employee.is_employee())
        self.assertFalse(employee.can_view_all_incidents())
        self.assertFalse(employee.can_delete_incidents())

        self.assertFalse(analyst.is_admin())
        self.assertTrue(analyst.can_view_all_incidents())
        self.assertFalse(analyst.can_delete_incidents())

        self.assertTrue(admin.is_admin())
        self.assertTrue(admin.can_delete_incidents())

    def test_registration_success_and_bcrypt(self):
        """Verify successful user registration stores bcrypt hash, not plain text."""
        response = self.client.post("/register", data={
            "username": "sarah_connor",
            "password": "terminator_password",
            "role": "analyst"
        }, follow_redirects=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Registration successful", response.data)

        user = self.app.auth_service.login("sarah_connor", "terminator_password")
        self.assertIsNotNone(user)
        self.assertEqual(user.username, "sarah_connor")
        self.assertTrue(user.password.startswith("$2b$"))
        self.assertNotEqual(user.password, "terminator_password")

    def test_registration_duplicate_username(self):
        """Verify system rejects duplicate username registration."""
        self.app.auth_service.register("duplicate_user", "pass123")

        response = self.client.post("/register", data={
            "username": "duplicate_user",
            "password": "new_password",
            "role": "analyst"
        }, follow_redirects=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Username already exists", response.data)

    def test_login_and_logout_flow(self):
        """Verify user login creates session and logout destroys it."""
        self.app.auth_service.register("soc_analyst", "hunter2", role="analyst")

        login_res = self.client.post("/login", data={
            "username": "soc_analyst",
            "password": "hunter2"
        }, follow_redirects=True)

        self.assertEqual(login_res.status_code, 200)
        self.assertIn(b"Incident Management Dashboard", login_res.data)

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("username"), "soc_analyst")

        logout_res = self.client.get("/logout", follow_redirects=True)
        self.assertEqual(logout_res.status_code, 200)
        self.assertIn(b"SOC Portal Login", logout_res.data)

        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)

    def test_login_invalid_credentials(self):
        """Verify rejection of invalid login credentials."""
        self.app.auth_service.register("valid_user", "correct_password")

        res = self.client.post("/login", data={
            "username": "valid_user",
            "password": "wrong_password"
        }, follow_redirects=True)

        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Invalid username or password", res.data)


if __name__ == "__main__":
    unittest.main()
