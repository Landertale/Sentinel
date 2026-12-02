"""
Application factory for Sentinel Security Incident Management Platform.
Assembles the layered architecture: Database -> Repositories -> Services -> Blueprints.
"""

import os
import time
from datetime import timedelta
from flask import Flask, session, request, redirect, url_for, flash
from app.repositories import (
    DatabaseConnection,
    MariaDBUserRepository,
    MariaDBIncidentRepository,
    MariaDBCommentRepository,
    MariaDBAttachmentRepository
)
from app.services import (
    AuthService,
    IncidentService,
    PreviewService
)
from app.routes import auth_bp, incident_bp, main_bp


def create_app(test_config: dict = None) -> Flask:
    """
    Application factory pattern to configure and bootstrap the Flask application.
    
    :param test_config: Optional dictionary with configuration overrides (useful for testing)
    :return: Configured Flask application instance
    """
    app = Flask(__name__, instance_relative_config=True)

    # Base workspace directory
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    default_upload_dir = os.path.join(base_dir, "instance", "uploads")

    # Default application configuration
    # NOTE (R19 Shortcut): Hardcoded weak SECRET_KEY, no secure session cookie flags
    app.config.from_mapping(
        SECRET_KEY="sentinel-insecure-prototype-secret-key",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),
        BCRYPT_ROUNDS=12,
        DB_HOST=os.environ.get("DB_HOST", "127.0.0.1"),
        DB_PORT=int(os.environ.get("DB_PORT", 3306)),
        DB_USER=os.environ.get("DB_USER", "root"),
        DB_PASSWORD=os.environ.get("DB_PASSWORD", "1234"),
        DB_NAME=os.environ.get("DB_NAME", "sentinel"),
        UPLOAD_FOLDER=default_upload_dir,
        MAX_CONTENT_LENGTH=32 * 1024 * 1024  # 32MB max total request size
    )

    if test_config:
        app.config.update(test_config)

    # Ensure uploads directory exists
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # 1. Initialize Database connection and tables
    db_conn = DatabaseConnection(
        host=app.config.get("DB_HOST", "127.0.0.1"),
        port=app.config.get("DB_PORT", 3306),
        user=app.config.get("DB_USER", "root"),
        password=app.config.get("DB_PASSWORD", "1234"),
        database=app.config.get("DB_NAME", "sentinel")
    )
    db_conn.init_db()

    # 2. Instantiate Repositories (Data Access Layer)
    user_repository = MariaDBUserRepository(db_conn)
    incident_repository = MariaDBIncidentRepository(db_conn)
    comment_repository = MariaDBCommentRepository(db_conn)
    attachment_repository = MariaDBAttachmentRepository(db_conn)

    # 3. Instantiate Services (Business Logic Layer)
    preview_service = PreviewService()
    auth_service = AuthService(
        user_repo=user_repository,
        bcrypt_rounds=app.config.get("BCRYPT_ROUNDS", 12)
    )
    incident_service = IncidentService(
        incident_repo=incident_repository,
        comment_repo=comment_repository,
        attachment_repo=attachment_repository,
        preview_service=preview_service
    )

    # Attach service layer instances to app context for thin controller access
    app.auth_service = auth_service
    app.incident_service = incident_service

    # 4. Register Route Blueprints (Presentation / Web Layer)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(incident_bp)

    @app.before_request
    def enforce_session_timeout():
        """
        Enforce 10-minute session expiration.
        If inactive for more than 600 seconds, invalidate session and redirect to login.
        """
        if "user_id" in session:
            now = time.time()
            last_activity = session.get("last_activity")
            # 10 minutes = 600 seconds
            if last_activity and (now - last_activity > 600):
                session.clear()
                flash("Your session has expired due to 10 minutes of inactivity. Please log in again.", "warning")
                return redirect(url_for("auth.login"))

            # Refresh last activity timestamp for standard web requests (except extending endpoint)
            if request.endpoint != "auth.extend_session" and not request.path.startswith("/static"):
                session["last_activity"] = now

    return app
