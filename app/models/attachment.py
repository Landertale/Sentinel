"""
Domain model representing file attachments linked to incidents.
"""

from typing import Optional


class Attachment:
    """
    Domain entity representing an uploaded artifact, pcap, PDF, image, or log file.
    """

    def __init__(
        self,
        incident_id: int,
        stored_name: str,
        original_name: str,
        file_size: int,
        mime_type: str,
        uploader: str,
        file_info: Optional[str] = None,
        created_at: Optional[str] = None,
        attachment_id: Optional[int] = None
    ):
        """
        Initialize an Attachment entity.
        """
        self._id = attachment_id
        self._incident_id = incident_id
        self._stored_name = stored_name
        self._original_name = original_name
        self._file_size = file_size
        self._mime_type = mime_type
        self._file_info = file_info
        self._uploader = uploader
        self._created_at = created_at

    @property
    def id(self) -> Optional[int]:
        return self._id

    @id.setter
    def id(self, value: int) -> None:
        self._id = value

    @property
    def incident_id(self) -> int:
        return self._incident_id

    @property
    def stored_name(self) -> str:
        return self._stored_name

    @property
    def original_name(self) -> str:
        return self._original_name

    @property
    def file_size(self) -> int:
        return self._file_size

    @property
    def mime_type(self) -> str:
        return self._mime_type

    @property
    def file_info(self) -> Optional[str]:
        return self._file_info

    @property
    def uploader(self) -> str:
        return self._uploader

    @property
    def created_at(self) -> Optional[str]:
        return self._created_at

    @property
    def formatted_size(self) -> str:
        if self._file_size < 1024:
            return f"{self._file_size} B"
        elif self._file_size < 1024 * 1024:
            return f"{self._file_size / 1024:.1f} KB"
        return f"{self._file_size / (1024 * 1024):.2f} MB"

    def to_dict(self) -> dict:
        return {
            "id": self._id,
            "incident_id": self._incident_id,
            "stored_name": self._stored_name,
            "original_name": self._original_name,
            "file_size": self._file_size,
            "mime_type": self._mime_type,
            "file_info": self._file_info,
            "uploader": self._uploader,
            "created_at": self._created_at
        }
