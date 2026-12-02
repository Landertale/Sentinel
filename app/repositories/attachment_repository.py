"""
Concrete MariaDB implementation of IAttachmentRepository.
Handles persistence and retrieval of incident attachment metadata using ? parameterization.
"""

from typing import List, Optional
from app.repositories.base import IAttachmentRepository
from app.repositories.database import DatabaseConnection
from app.models.attachment import Attachment


class MariaDBAttachmentRepository(IAttachmentRepository):
    """MariaDB implementation of the Attachment repository."""

    def __init__(self, db: DatabaseConnection):
        self._db = db

    def _row_to_attachment(self, row) -> Attachment:
        return Attachment(
            attachment_id=row["id"],
            incident_id=row["incident_id"],
            stored_name=row["stored_name"],
            original_name=row["original_name"],
            file_size=row["file_size"],
            mime_type=row["mime_type"],
            file_info=row.get("file_info"),
            uploader=row["uploader"],
            created_at=str(row["created_at"]) if row["created_at"] is not None else None
        )

    def get_by_id(self, entity_id: int) -> Optional[Attachment]:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attachments WHERE id = ?", (entity_id,))
        row = cursor.fetchone()
        conn.close()
        return self._row_to_attachment(row) if row else None

    def get_all(self) -> List[Attachment]:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attachments ORDER BY created_at ASC")
        rows = cursor.fetchall()
        conn.close()
        return [self._row_to_attachment(r) for r in rows]

    def get_by_incident_id(self, incident_id: int) -> List[Attachment]:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM attachments WHERE incident_id = ? ORDER BY created_at ASC, id ASC",
            (incident_id,)
        )
        rows = cursor.fetchall()
        conn.close()
        return [self._row_to_attachment(r) for r in rows]

    def get_by_stored_name(self, stored_name: str) -> Optional[Attachment]:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attachments WHERE stored_name = ?", (stored_name,))
        row = cursor.fetchone()
        conn.close()
        return self._row_to_attachment(row) if row else None

    def save(self, entity: Attachment) -> Attachment:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        if entity.id is None:
            cursor.execute(
                "INSERT INTO attachments (incident_id, stored_name, original_name, file_size, mime_type, file_info, uploader) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entity.incident_id,
                    entity.stored_name,
                    entity.original_name,
                    entity.file_size,
                    entity.mime_type,
                    entity.file_info,
                    entity.uploader
                )
            )
            conn.commit()
            entity.id = cursor.lastrowid
        else:
            cursor.execute(
                "UPDATE attachments SET original_name = ?, file_size = ?, mime_type = ?, file_info = ? WHERE id = ?",
                (entity.original_name, entity.file_size, entity.mime_type, entity.file_info, entity.id)
            )
            conn.commit()
        conn.close()
        return entity

    def delete(self, entity_id: int) -> bool:
        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM attachments WHERE id = ?", (entity_id,))
        conn.commit()
        deleted = cursor.rowcount > 0
        conn.close()
        return deleted
