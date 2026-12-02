"""
Database configuration and connection manager for Sentinel.
Handles MariaDB database connections and initial schema provisioning.
"""

import os
from typing import Optional
import pymysql
import pymysql.cursors


class QMarkDictCursor(pymysql.cursors.DictCursor):
    """
    Cursor that supports standard DB-API '?' parameter placeholders
    by translating them to '%s' for PyMySQL execution.
    """
    def execute(self, query, args=None):
        if query and "?" in query:
            query = query.replace("?", "%s")
        return super().execute(query, args)

    def executemany(self, query, args):
        if query and "?" in query:
            query = query.replace("?", "%s")
        return super().executemany(query, args)


class DatabaseConnection:
    """
    Manages database connections (MariaDB) and table lifecycle.
    Encapsulates connection creation and schema initialization.
    """

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        database: Optional[str] = None,
        **kwargs
    ):
        """
        Initialize database connection manager.
        
        :param host: MariaDB host (defaults to DB_HOST env or '127.0.0.1').
        :param port: MariaDB port (defaults to DB_PORT env or 3306).
        :param user: MariaDB user (defaults to DB_USER env or 'root').
        :param password: MariaDB password (defaults to DB_PASSWORD env or '1234').
        :param database: MariaDB database name (defaults to DB_NAME env or 'sentinel').
        """
        self._host = host or os.environ.get("DB_HOST", "127.0.0.1")
        self._port = int(port or os.environ.get("DB_PORT", 3306))
        self._user = user or os.environ.get("DB_USER", "root")
        self._password = password or os.environ.get("DB_PASSWORD", "1234")
        self._database = database or os.environ.get("DB_NAME", "sentinel")

    def get_connection(self) -> pymysql.Connection:
        """
        Create and return an active database connection.
        Returns pymysql.Connection with QMarkDictCursor for '?' parameterized queries.
        
        :return: Connection object (PyMySQL)
        """
        return pymysql.connect(
            host=self._host,
            port=self._port,
            user=self._user,
            password=self._password,
            database=self._database,
            cursorclass=QMarkDictCursor,
            autocommit=False
        )

    def init_db(self) -> None:
        """
        Initialize database schema by creating necessary tables if they do not exist.
        Sets up users, incidents, and comments tables.
        """
        conn = self.get_connection()
        try:
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(100) UNIQUE NOT NULL,
                    password VARCHAR(255) NOT NULL,
                    role VARCHAR(50) NOT NULL DEFAULT 'analyst',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    title VARCHAR(255) NOT NULL,
                    description TEXT NOT NULL,
                    severity VARCHAR(50) NOT NULL,
                    source_url TEXT,
                    source_title VARCHAR(255),
                    attachment_filename VARCHAR(255),
                    created_by VARCHAR(100) NOT NULL,
                    status VARCHAR(50) NOT NULL DEFAULT 'New',
                    assigned_to VARCHAR(100) NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
            """)

            # Ensure columns exist if table was already created
            try:
                cursor.execute("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS status VARCHAR(50) NOT NULL DEFAULT 'New'")
                cursor.execute("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assigned_to VARCHAR(100) NULL")
            except Exception:
                pass

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS comments (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    incident_id INT NOT NULL,
                    user_id INT NOT NULL,
                    username VARCHAR(100) NOT NULL,
                    content TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT fk_comments_incident FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS attachments (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    incident_id INT NOT NULL,
                    stored_name VARCHAR(255) NOT NULL,
                    original_name VARCHAR(255) NOT NULL,
                    file_size INT NOT NULL,
                    mime_type VARCHAR(255) NOT NULL,
                    file_info TEXT,
                    uploader VARCHAR(100) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT fk_attachments_incident FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
            """)

            conn.commit()
        finally:
            conn.close()
