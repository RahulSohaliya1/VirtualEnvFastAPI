# from sqlalchemy import Column, Integer, String, Boolean, DateTime
# from database import Base
# from sqlalchemy.orm import Mapped, mapped_column
# from datetime import datetime
# from typing import Optional

# class User(Base):
#     __tablename__ = "users"

#     id: Mapped[int] = mapped_column(primary_key=True, index=True)
#     username: Mapped[str] = mapped_column(unique=True, index=True)
#     email: Mapped[str] = mapped_column(unique=True, index=True)
#     emailverified: Mapped[bool] = mapped_column(default=False)
#     verification_token: Mapped[str] = mapped_column(unique=True, index=True)
#     full_name: Mapped[str] = mapped_column()
#     hashed_password: Mapped[str] = mapped_column()
#     disabled: Mapped[bool] = mapped_column(default=False)
#     profile_pic: Mapped[Optional[str]] = mapped_column(nullable=True)
#     otp: Mapped[Optional[str]] = mapped_column(nullable=True)
#     otp_created_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
#     new_email: Mapped[Optional[str]] = mapped_column(nullable=True)

# class TokenBlacklist(Base):
#     __tablename__ = "token_blacklist"
#     id = Column(Integer, primary_key=True, index=True)
#     token = Column(String, unique=True, index=True)
#     created_at = Column(DateTime, default=datetime.utcnow)

from sqlalchemy import String, Boolean, DateTime
from sqlalchemy.orm import Mapped, mapped_column
from datetime import datetime
from typing import Optional
from database import Base

class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    emailverified: Mapped[bool] = mapped_column(default=False)
    verification_token: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=True)
    full_name: Mapped[str] = mapped_column(String(255))
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=True)
    disabled: Mapped[bool] = mapped_column(default=False)
    profile_pic: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    otp: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    otp_created_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    new_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_social_account: Mapped[bool] = mapped_column(default=False)

class TokenBlacklist(Base):
    __tablename__ = "token_blacklist"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    token: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(default=datetime.utcnow)