# File: otp_validator.py

import random
from datetime import datetime
from sqlalchemy.orm import Session
from models import User

def generate_otp():
    return str(random.randint(100000, 999999))

def create_and_store_otp(db: Session, user: User) -> str:
    otp = generate_otp()
    user.otp = otp
    user.otp_created_at = datetime.utcnow()
    db.commit()
    db.refresh(user)
    return otp
