from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from dotenv import load_dotenv
import os
from pathlib import Path

# Load environment variables from .env file
# load_dotenv()
env = os.getenv("ENVIRONMENT", "development")
env_file = ".env.production" if env == "production" else ".env.development"
load_dotenv(dotenv_path=Path(env_file))

# DATABASE_URL = "sqlite:///./users.db"
# DATABASE_URL = "mysql+pymysql://root@localhost/authdb"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./users.db")

if not DATABASE_URL:
    raise ValueError("DATABASE_URL is not set in environment variables.")

# engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

