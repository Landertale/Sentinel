"""
Incident management business logic service for Sentinel.
Coordinates incident lifecycle, comments, searches, link previews, and file attachments.
"""

import os
import uuid
import subprocess
from typing import List, Optional, Tuple
from app.repositories.base import (
    IIncidentRepository,
    ICommentRepository,
    IAttachmentRepository
)
from app.models.incident import Incident
from app.models.comment import Comment
from app.models.attachment import Attachment
from app.services.preview_service import PreviewService


ALLOWED_EXTENSIONS = {
    ".txt", ".log", ".pcap", ".pcapng", ".json", ".csv",
    ".pdf", ".png", ".jpg", ".jpeg", ".gif"
}

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB per file

MAGIC_SIGNATURES = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".pdf": (b"%PDF-",),
    ".pcap": (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"),
    ".pcapng": (b"\x0a\x0d\x0d\x0a",)
}

DISALLOWED_MIME_PREFIXES = (
    "text/html",
    "application/xhtml",
    "application/x-php",
    "text/x-php",
    "application/x-executable",
    "application/x-sharedlib",
    "application/x-dosexec",
    "application/x-shellscript",
    "text/x-shellscript",
    "application/javascript",
    "text/javascript",
    "image/svg+xml"
)


def is_path_traversal(val: Optional[str]) -> bool:
    """Check whether a string contains path traversal characters or attempts."""
    if not val or not isinstance(val, str):
        return False
    lower = val.lower()
    return (
        ".." in val
        or "/" in val
        or "\\" in val
        or "\x00" in val
        or "%2e" in lower
        or "%2f" in lower
        or "%5c" in lower
    )


def is_safe_upload(filename: Optional[str]) -> bool:
    """
    Validate that an uploaded filename does not attempt path traversal,
    and its extension is strictly within the allowed whitelist.
    Everything else falls into an else and is prohibited.
    """
    if not filename or not isinstance(filename, str):
        return False
    if is_path_traversal(filename):
        return False
    base = os.path.basename(filename).strip()
    if not base or base.startswith("."):
        return False
    _, ext = os.path.splitext(base)
    if ext.lower() in ALLOWED_EXTENSIONS:
        return True
    else:
        return False


def inspect_file_info(file_path: str) -> str:
    """
    Inspect a stored file using the system 'file' utility without invoking a shell.
    Uses '--' so filenames cannot be parsed as command options.
    """
    try:
        res = subprocess.run(
            ["/usr/bin/file", "-b", "--", file_path],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()[:255]
    except Exception:
        pass
    return "Unknown file type"


def inspect_file_mime(file_path: str) -> str:
    """Detect MIME type using '/usr/bin/file -b --mime-type' safely without shell."""
    try:
        res = subprocess.run(
            ["/usr/bin/file", "-b", "--mime-type", "--", file_path],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip().lower()
    except Exception:
        pass
    return "application/octet-stream"


def validate_file_content(file_path: str, ext: str) -> Tuple[bool, str]:
    """
    Verify file content matches its allowed extension and is not disguised HTML/executable.
    Returns (is_valid, detected_mime_type).
    """
    detected_mime = inspect_file_mime(file_path)
    for prefix in DISALLOWED_MIME_PREFIXES:
        if detected_mime.startswith(prefix):
            return False, detected_mime

    ext_lower = ext.lower()
    if ext_lower in MAGIC_SIGNATURES:
        try:
            with open(file_path, "rb") as f:
                header = f.read(16)
            if not any(header.startswith(sig) for sig in MAGIC_SIGNATURES[ext_lower]):
                return False, detected_mime
        except Exception:
            return False, detected_mime
    elif ext_lower in {".txt", ".log", ".json", ".csv"}:
        # Reject HTML or binary/script payloads disguised as plain text/logs
        try:
            with open(file_path, "rb") as f:
                sample = f.read(2048).lstrip().lower()
            if sample.startswith((b"<!doctype html", b"<html", b"<script", b"<?php", b"\x7felf", b"mz")):
                return False, detected_mime
        except Exception:
            return False, detected_mime

    return True, detected_mime


class IncidentService:
    """
    Service coordinating incident creation, retrieval, search, comments, and attachments.
    """

    def __init__(
        self,
        incident_repo: IIncidentRepository,
        comment_repo: ICommentRepository,
        attachment_repo: Optional[IAttachmentRepository] = None,
        preview_service: Optional[PreviewService] = None
    ):
        self._incident_repo = incident_repo
        self._comment_repo = comment_repo
        self._attachment_repo = attachment_repo
        self._preview_service = preview_service or PreviewService()

    def _save_validated_attachment(
        self,
        incident_id: int,
        attachment_file,
        upload_folder: str,
        uploader: str
    ) -> Attachment:
        raw_filename = attachment_file.filename
        if not is_safe_upload(raw_filename):
            raise ValueError("Unsupported file type.")

        # Measure file size safely before saving to disk
        stream = attachment_file.stream
        pos = stream.tell()
        stream.seek(0, os.SEEK_END)
        file_size = stream.tell()
        stream.seek(pos)
        if file_size > MAX_FILE_SIZE_BYTES:
            raise ValueError("File exceeds 5 MB limit.")

        os.makedirs(upload_folder, exist_ok=True)
        original_name = os.path.basename(raw_filename).strip()
        _, ext = os.path.splitext(original_name)
        stored_name = f"{uuid.uuid4().hex}{ext.lower()}"
        destination = os.path.join(upload_folder, stored_name)
        attachment_file.save(destination)

        valid_content, detected_mime = validate_file_content(destination, ext)
        if not valid_content:
            if os.path.exists(destination):
                os.remove(destination)
            raise ValueError("Unsupported or disguised file content.")

        file_info = inspect_file_info(destination)
        attachment = Attachment(
            incident_id=incident_id,
            stored_name=stored_name,
            original_name=original_name,
            file_size=file_size,
            mime_type=detected_mime,
            file_info=file_info,
            uploader=uploader
        )
        if self._attachment_repo is not None:
            return self._attachment_repo.save(attachment)
        return attachment

    def create_incident(
        self,
        title: str,
        description: str,
        severity: str,
        created_by: str,
        source_url: Optional[str] = None,
        attachment_file=None,
        attachment_files: Optional[List] = None,
        upload_folder: str = "instance/uploads",
        status: str = "New",
        assigned_to: Optional[str] = None
    ) -> Incident:
        """Create and persist a new security incident with optional multiple attachments."""
        files_to_process = []
        if attachment_files:
            files_to_process.extend(
                f for f in attachment_files if f and hasattr(f, "filename") and f.filename
            )
        if attachment_file and hasattr(attachment_file, "filename") and attachment_file.filename:
            files_to_process.append(attachment_file)

        # Pre-validate extensions and sizes before creating the incident row
        for f in files_to_process:
            if not is_safe_upload(f.filename):
                raise ValueError("Unsupported file type.")
            stream = f.stream
            pos = stream.tell()
            stream.seek(0, os.SEEK_END)
            sz = stream.tell()
            stream.seek(pos)
            if sz > MAX_FILE_SIZE_BYTES:
                raise ValueError("File exceeds 5 MB limit.")

        source_title = None
        if source_url and source_url.strip():
            source_title = self._preview_service.fetch_source_title(source_url)

        incident = Incident(
            title=title,
            description=description,
            severity=severity,
            created_by=created_by,
            source_url=source_url,
            source_title=source_title,
            attachment_filename=None,
            status=status,
            assigned_to=assigned_to
        )
        incident = self._incident_repo.save(incident)

        saved_attachments: List[Attachment] = []
        try:
            for f in files_to_process:
                saved_attachments.append(
                    self._save_validated_attachment(
                        incident_id=incident.id,
                        attachment_file=f,
                        upload_folder=upload_folder,
                        uploader=created_by
                    )
                )
        except Exception:
            # Roll back incident and any already-saved files if content validation fails
            for att in saved_attachments:
                path = os.path.join(upload_folder, att.stored_name)
                if os.path.exists(path):
                    os.remove(path)
            self._incident_repo.delete(incident.id)
            raise

        if saved_attachments:
            incident.attachment_filename = saved_attachments[0].stored_name
            self._incident_repo.save(incident)

        return incident

    def list_incidents(
        self,
        search_term: Optional[str] = None,
        severity_filter: Optional[str] = None,
        status_filter: Optional[str] = None,
        created_by: Optional[str] = None,
        sort_by: str = "date",
        sort_dir: str = "desc"
    ) -> List[Incident]:
        """List incidents matching filters and allowlisted sort parameters."""
        return self._incident_repo.search_and_filter(
            search_term=search_term,
            severity=severity_filter,
            status=status_filter,
            created_by=created_by,
            sort_by=sort_by,
            sort_dir=sort_dir
        )

    def update_incident_details(
        self,
        incident_id: int,
        title: str,
        description: str,
        severity: str
    ) -> Optional[Incident]:
        """Update incident title, description, and severity (R2)."""
        incident = self._incident_repo.get_by_id(incident_id)
        if not incident:
            return None
        norm_sev = (severity or "MEDIUM").upper().strip()
        if norm_sev not in Incident.SEVERITY_LEVELS:
            norm_sev = incident.severity
        incident.title = title
        incident.description = description
        incident.severity = norm_sev
        return self._incident_repo.save(incident)

    def update_incident_status_and_assignee(
        self,
        incident_id: int,
        status: str,
        assigned_to: Optional[str] = None
    ) -> Optional[Incident]:
        incident = self._incident_repo.get_by_id(incident_id)
        if not incident:
            return None
        incident.status = status
        incident.assigned_to = assigned_to if status == "Assigned to" else (assigned_to or None)
        return self._incident_repo.save(incident)

    def delete_incident(self, incident_id: int) -> bool:
        return self._incident_repo.delete(incident_id)

    def get_incident_by_id(self, incident_id: int) -> Optional[Incident]:
        return self._incident_repo.get_by_id(incident_id)

    def get_incident_details(self, incident_id: int) -> Tuple[Optional[Incident], List[Comment]]:
        incident = self._incident_repo.get_by_id(incident_id)
        if not incident:
            return None, []
        comments = self._comment_repo.get_by_incident_id(incident_id)
        return incident, comments

    def get_incident_attachments(self, incident_id: int) -> List[Attachment]:
        if self._attachment_repo is None:
            return []
        return self._attachment_repo.get_by_incident_id(incident_id)

    def get_attachment_by_stored_name(self, stored_name: str) -> Optional[Attachment]:
        if self._attachment_repo is None:
            return None
        return self._attachment_repo.get_by_stored_name(stored_name)

    def add_comment(
        self,
        incident_id: int,
        user_id: int,
        username: str,
        content: str
    ) -> Comment:
        comment = Comment(
            incident_id=incident_id,
            user_id=user_id,
            username=username,
            content=content
        )
        return self._comment_repo.save(comment)
