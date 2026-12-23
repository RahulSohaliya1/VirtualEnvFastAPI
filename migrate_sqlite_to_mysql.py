from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from database import Base
import models

# Old SQLite DB
SQLITE_DB_URL = "sqlite:///./users.db"
sqlite_engine = create_engine(SQLITE_DB_URL, connect_args={"check_same_thread": False})
SQLiteSession = sessionmaker(bind=sqlite_engine)
sqlite_db = SQLiteSession()

# New MySQL DB
MYSQL_DB_URL = "mysql+pymysql://root:Rahul%401234@localhost/authdb"
mysql_engine = create_engine(MYSQL_DB_URL)
MySQLSession = sessionmaker(bind=mysql_engine)
mysql_db = MySQLSession()

# Create tables in MySQL if not already there
Base.metadata.create_all(bind=mysql_engine)

# ✅ Migrate Users
for user in sqlite_db.query(models.User).all():
    mysql_db.merge(user)

# ✅ Migrate Token Blacklist
for token in sqlite_db.query(models.TokenBlacklist).all():
    mysql_db.merge(token)

# ✅ Commit
mysql_db.commit()
print("✅ Data migration completed successfully.")
