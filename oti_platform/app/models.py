from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.mysql import LONGTEXT
from sqlalchemy.orm import relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    histories = relationship(
        "QueryHistory",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    logs = relationship(
        "AuditLog",
        back_populates="user",
    )


class ThreatIntel(Base):
    __tablename__ = "threat_intel"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(255), nullable=False, index=True)
    indicator_type = Column(String(50), nullable=False, index=True)
    source_name = Column(String(100), nullable=False, index=True)

    severity = Column(String(20), default="unknown", nullable=False)
    summary = Column(Text, nullable=True)
    raw_json = Column(LONGTEXT, nullable=True)

    fetched_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("idx_threat_intel_indicator_exp", "indicator", "expires_at"),
        Index("idx_threat_intel_indicator_source", "indicator", "source_name"),
    )


class SourceConfig(Base):
    __tablename__ = "source_configs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    source_type = Column(String(100), nullable=False, index=True)

    enabled = Column(Boolean, default=True, nullable=False)
    base_url = Column(String(255), nullable=True)
    api_key = Column(Text, nullable=True)
    extra_config = Column(LONGTEXT, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class QueryHistory(Base):
    __tablename__ = "query_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)

    query_text = Column(String(255), nullable=False)
    query_type = Column(String(50), nullable=False, index=True)
    result_count = Column(Integer, default=0, nullable=False)

    queried_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship(
        "User",
        back_populates="histories",
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)

    action = Column(String(100), nullable=False, index=True)
    detail = Column(Text, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    user = relationship(
        "User",
        back_populates="logs",
    )