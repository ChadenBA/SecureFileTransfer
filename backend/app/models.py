import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


class FileMeta(Base):
    __tablename__ = "files"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)          # sanitized original name
    stored_name = Column(String(255), nullable=False, unique=True)  # random name on disk
    sha256 = Column(String(64), nullable=False, index=True)
    content_type = Column(String(255), nullable=True)
    size = Column(Integer, nullable=False)
    uploaded_at = Column(DateTime(timezone=True), default=_utcnow)
    uploader_ip = Column(String(64), nullable=True)

    # Threat detection results
    scan_status = Column(String(32), nullable=False, default="pending")  # clean | infected | error
    scan_engine = Column(String(64), nullable=True)   # which engine flagged it (hash/yara/clamav)
    scan_details = Column(Text, nullable=True)
    quarantined = Column(Boolean, default=False, nullable=False)

    download_count = Column(Integer, default=0, nullable=False)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "filename": self.filename,
            "size": self.size,
            "sha256": self.sha256,
            "content_type": self.content_type,
            "uploaded_at": self.uploaded_at.isoformat() if self.uploaded_at else None,
            "scan_status": self.scan_status,
            "scan_engine": self.scan_engine,
            "scan_details": self.scan_details,
            "quarantined": self.quarantined,
            "download_count": self.download_count,
            "last_verified_at": self.last_verified_at.isoformat() if self.last_verified_at else None,
        }
