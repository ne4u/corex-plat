from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint

from .base import Base, utcnow


class AiCredential(Base):
    """Bring-your-own-key AI provider credential (org-wide or per-user)."""

    __tablename__ = "ai_credentials"
    __table_args__ = (UniqueConstraint("scope", "user_id", "provider", name="uq_ai_credentials_scope_user_provider"),)

    id = Column(Integer, primary_key=True, index=True)
    scope = Column(String, nullable=False, default="org")  # org | user
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    provider = Column(String, nullable=False)  # openai | anthropic | google | xai | openrouter | mistral | deepseek | groq | oneminai | openai_compatible
    label = Column(String, nullable=True)
    api_key_enc = Column(String, nullable=False)  # enc:<fernet>
    key_last4 = Column(String, nullable=True)
    base_url = Column(String, nullable=True)  # org-scoped openai_compatible / Azure only
    default_model = Column(String, nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    last_used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


__all__ = ["AiCredential"]
