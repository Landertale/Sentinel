"""
Concrete MariaDB implementation of IIncidentRepository.
Handles persistence, search, and retrieval of security incident records.
"""

from typing import List, Optional
from app.repositories.base import IIncidentRepository
from app.repositories.database import DatabaseConnection
from app.models.incident import Incident


class MariaDBIncidentRepository(IIncidentRepository):
    """
    MariaDB implementation of the Incident repository.
    NOTE (R19 Shortcut): Search and filtering operations use string interpolation
    in raw SQL statements with zero input validation or escaping.
    """

    def __init__(self, db: DatabaseConnection):
        """
        Initialize the MariaDBIncidentRepository.
        
        :param db: DatabaseConnection instance providing active database access.
        """
        self._db = db

    def _row_to_incident(self, row) -> Incident:
        """
        Helper method to map a database row into an Incident domain object.
        
        :param row: Row dictionary instance
        :return: Incident domain instance
        """
        return Incident(
            incident_id=row["id"],
            title=row["title"],
            description=row["description"],
            severity=row["severity"],
            created_by=row["created_by"],
            source_url=row["source_url"],
            source_title=row["source_title"],
            attachment_filename=row["attachment_filename"],
            created_at=str(row["created_at"]) if row["created_at"] is not None else None,
            status=row.get("status", "New") if isinstance(row, dict) and "status" in row else "New",
            assigned_to=row.get("assigned_to") if isinstance(row, dict) and "assigned_to" in row else None
        )

    def get_by_id(self, entity_id: int) -> Optional[Incident]:
        """
        Retrieve an incident by primary key ID.
        
        :param entity_id: Incident identifier
        :return: Incident domain instance or None
        """
        conn = self._db.get_connection()
        cursor = conn.cursor()
        query = "SELECT * FROM incidents WHERE id = ?"
        cursor.execute(query, (entity_id,))
        row = cursor.fetchone()
        conn.close()

        if row:
            return self._row_to_incident(row)
        return None

    def get_all(self) -> List[Incident]:
        """
        Retrieve all incidents, ordered most recent first.
        
        :return: List of Incident instances
        """
        conn = self._db.get_connection()
        cursor = conn.cursor()
        query = "SELECT * FROM incidents ORDER BY created_at DESC, id DESC"
        cursor.execute(query)
        rows = cursor.fetchall()
        conn.close()

        return [self._row_to_incident(row) for row in rows]

    SORT_COLUMNS = {
        "date": "created_at",
        "severity": "CASE severity WHEN 'LOW' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'HIGH' THEN 3 WHEN 'CRITICAL' THEN 4 ELSE 5 END",
        "title": "title"
    }
    SORT_DIRECTIONS = {
        "asc": "ASC",
        "desc": "DESC"
    }

    def search_and_filter(
        self,
        search_term: Optional[str] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        created_by: Optional[str] = None,
        sort_by: str = "date",
        sort_dir: str = "desc"
    ) -> List[Incident]:
        """
        Search and filter incidents by substring match, severity, status, and creator,
        with allowlisted sorting. Uses ? parameterized queries to prevent SQL injection.
        """
        conditions = []
        params = []
        
        if search_term and search_term.strip():
            escaped = (
                search_term.strip()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            conditions.append("(title LIKE ? ESCAPE '\\\\' OR description LIKE ? ESCAPE '\\\\')")
            term = f"%{escaped}%"
            params.extend([term, term])

        if severity and severity.strip() and severity.upper() != "ALL":
            conditions.append("severity = ?")
            params.append(severity.upper().strip())

        if status and status.strip() and status.upper() != "ALL":
            conditions.append("status = ?")
            params.append(status.strip())

        if created_by and created_by.strip():
            conditions.append("created_by = ?")
            params.append(created_by.strip())

        sort_key = (sort_by or "date").lower().strip()
        dir_key = (sort_dir or "desc").lower().strip()
        order_expr = self.SORT_COLUMNS.get(sort_key, self.SORT_COLUMNS["date"])
        order_dir = self.SORT_DIRECTIONS.get(dir_key, "DESC")

        query = "SELECT * FROM incidents"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += f" ORDER BY {order_expr} {order_dir}, id DESC"

        conn = self._db.get_connection()
        cursor = conn.cursor()
        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        conn.close()

        return [self._row_to_incident(row) for row in rows]

    def save(self, entity: Incident) -> Incident:
        """
        Save a new or existing Incident entity to the database using ? parameterization.
        
        :param entity: Incident entity
        :return: Incident entity with ID assigned
        """
        conn = self._db.get_connection()
        cursor = conn.cursor()

        status_val = entity.status or "New"

        if entity.id is None:
            query = (
                "INSERT INTO incidents (title, description, severity, created_by, "
                "source_url, source_title, attachment_filename, status, assigned_to) VALUES ("
                "?, ?, ?, ?, ?, ?, ?, ?, ?)"
            )
            cursor.execute(query, (
                entity.title,
                entity.description,
                entity.severity,
                entity.created_by,
                entity.source_url,
                entity.source_title,
                entity.attachment_filename,
                status_val,
                entity.assigned_to
            ))
            conn.commit()
            entity.id = cursor.lastrowid
        else:
            query = (
                "UPDATE incidents SET title = ?, description = ?, "
                "severity = ?, source_url = ?, "
                "source_title = ?, attachment_filename = ?, "
                "status = ?, assigned_to = ? "
                "WHERE id = ?"
            )
            cursor.execute(query, (
                entity.title,
                entity.description,
                entity.severity,
                entity.source_url,
                entity.source_title,
                entity.attachment_filename,
                status_val,
                entity.assigned_to,
                entity.id
            ))
            conn.commit()

        conn.close()
        return entity

    def delete(self, entity_id: int) -> bool:
        """
        Delete an incident by ID using ? parameterization.
        
        :param entity_id: Incident primary key
        :return: True if deleted, False otherwise
        """
        conn = self._db.get_connection()
        cursor = conn.cursor()
        query = "DELETE FROM incidents WHERE id = ?"
        cursor.execute(query, (entity_id,))
        conn.commit()
        deleted = cursor.rowcount > 0
        conn.close()
        return deleted


# Aliases for compatibility
IncidentRepository = MariaDBIncidentRepository
SQLiteIncidentRepository = MariaDBIncidentRepository
