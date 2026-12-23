from typing import Union, Optional
from fastapi import FastAPI, HTTPException, Depends, status, Body, UploadFile, File, Form, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from fastapi.responses import JSONResponse, RedirectResponse
# from social_oauth import oauth, google, github
from social_oauth import oauth, oauth_google
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request

from schemas import UpdatePasswordRequest
from fastapi.staticfiles import StaticFiles
from models import User
from authlib.integrations.starlette_client import OAuth, OAuthError, StarletteOAuth2App

import models, schemas, auth
from database import SessionLocal, engine
from emailer import send_verification_email, send_otp_email
from datetime import datetime, timedelta
import uuid
from uuid import uuid4
import shutil
import os
from otp_validator import create_and_store_otp

# Create the database tables    
models.Base.metadata.create_all(bind=engine)

app = FastAPI(title = "Auth API's", description = "Authentication flow API's", version = "1.0.0")

app.add_middleware(SessionMiddleware, secret_key=os.getenv("SECRET_KEY", "0Q2QgTOPWRGYkVt2x19sLJHEnyTaM6l6veYsPROKoes"), session_cookie="session")

app.mount("/static", StaticFiles(directory="profile_pics"), name="profile_pics")

# Dependency to get DB session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.post("/signup")
async def signup(
    username: str = Form(...),
    email: str = Form(...),
    full_name: str = Form(...),
    password: str = Form(...),
    profile_pic: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db)
):
    # Check for existing user
    if db.query(models.User).filter(models.User.username == username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    # Save profile picture locally
    profile_pic_path = None
    if profile_pic and profile_pic.filename:
        file_ext = os.path.splitext(profile_pic.filename)[1]
        filename = f"{uuid.uuid4()}{file_ext}"
        save_path = f"profile_pics/{filename}"

        os.makedirs("profile_pics", exist_ok=True)
        with open(save_path, "wb") as buffer:
            shutil.copyfileobj(profile_pic.file, buffer)

        profile_pic_path = filename

    # Hash password and generate tokens
    hashed_pwd = auth.get_password_hash(password)
    token = auth.create_email_verification_token(data={"sub": email})
    new_user = models.User(
        username=username,
        email=email,
        full_name=full_name,
        hashed_password=hashed_pwd,
        verification_token=token,
        profile_pic=profile_pic_path
    )

    # ✅ Step 1: Add to session and flush (this assigns ID)
    db.add(new_user)
    db.flush()  # Required before calling refresh or modifying with relationship

    # ✅ Step 2: Now it's safe to use in create_and_store_otp
    otp = create_and_store_otp(db, new_user)

    # ✅ Step 3: Send emails
    send_verification_email(to_email=email, username=username, token=token)
    send_otp_email(to_email=email, username=username, otp=otp)

    # Step 4: Add access token to blacklist
    access_token = auth.create_access_token(data={"sub": new_user.username})
    refresh_token = auth.create_refresh_token(data={"sub": new_user.username})
    db.add(models.TokenBlacklist(token=access_token))

    # Step 5: Commit the transaction
    db.commit()
    db.refresh(new_user)

    # Step 6: Prepare response
    user_response = schemas.UserResponse.from_orm(new_user)
    if new_user.profile_pic:
        user_response.profile_pic = f"/static/{new_user.profile_pic}"

    return {
        "message": "User created successfully",
        "user": user_response,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "verification_token": token,
        "token_type": "bearer"
    }

@app.post("/login")
def login(
    username: str = Form(...),
    password: str = Form(...),
    otp: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.username == username).first()

    if not user or not auth.verify_password(password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Invalid username or password")

    if not user.emailverified:
        raise HTTPException(status_code=403, detail="Email not verified.")

    # === OTP Step ===
    if otp:
        if not user.otp or not user.otp_created_at:
            raise HTTPException(status_code=400, detail="OTP not generated. Please login without OTP first.")

        if user.otp != otp:
            raise HTTPException(status_code=400, detail="Invalid OTP")

        if datetime.utcnow() - user.otp_created_at > timedelta(minutes=5):
            raise HTTPException(status_code=400, detail="OTP expired")

        # ✅ Final login, clear OTP
        user.otp = None
        user.otp_created_at = None
        db.commit()

        access_token = auth.create_access_token(data={"sub": user.username})
        refresh_token = auth.create_refresh_token(data={"sub": user.username})
        db.add(models.TokenBlacklist(token=access_token))
        db.commit()

        user_response = schemas.UserResponse.from_orm(user)
        if user.profile_pic:
            user_response.profile_pic = f"/static/{user.profile_pic}"

        return {
            "message": "✅ Login successful",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "user": user_response
        }

    # === First step: send OTP ===
    otp_generated = create_and_store_otp(db, user)
    send_otp_email(to_email=user.email, username=user.username, otp=otp_generated)

    return {
        "message": "🔐 OTP sent to your email. Please submit it to complete login.",
        "2fa_required": True
    }
print("🧪 oauth.google:", oauth.google)

@app.get("/login/google")
async def login_google(request: Request):
    print("SESSION BEFORE REDIRECT:", request.session)
    redirect_uri = "http://127.0.0.1:8000/auth/callback/google"
    return await oauth_google.authorize_redirect(request, redirect_uri)

@app.get("/auth/callback/google")
async def auth_google(request: Request, db: Session = Depends(get_db)):
    print("SESSION IN CALLBACK:", request.session)

    token = await oauth_google.authorize_access_token(request)
    print("🔑 Token received:", token)

    userinfo = token.get("userinfo")  # ✅ Use userinfo directly
    if not userinfo:
        raise HTTPException(status_code=400, detail="User info not found in token")

    email = userinfo["email"]
    name = userinfo.get("name", "")
    picture = userinfo.get("picture", "")
    username = email.split("@")[0]

    user = db.query(models.User).filter(models.User.email == email).first()
    if not user:
        user = models.User(
        username=username,
        email=email,
        full_name=name,
        emailverified=True,
        is_social_account=True,
        profile_pic=picture
    )
        db.add(user)
        db.commit()
        db.refresh(user)
    else:
    # ✅ Update profile_pic if missing
        if not user.profile_pic and picture:
            user.profile_pic = picture
            db.commit()
            db.refresh(user)

    access_token = auth.create_access_token(data={"sub": user.username})
    refresh_token = auth.create_refresh_token(data={"sub": user.username})

    return {
        "message": "✅ Google Login successful",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": schemas.UserResponse.from_orm(user)
    }

# @app.get("/login/github")
# async def login_github(request: Request):
#     redirect_uri = "http://127.0.0.1:8000/auth/callback/github"
#     return await oauth.github.authorize_redirect(request, redirect_uri)

# @app.get("/auth/callback/github")
# async def auth_github(request: Request, db: Session = Depends(get_db)):
#     token = await oauth.github.authorize_access_token(request)
#     resp = await oauth.github.get("user", token=token)
#     profile = resp.json()

#     email_resp = await oauth.github.get("user/emails", token=token)
#     email_data = email_resp.json()
#     email = next((item["email"] for item in email_data if item["primary"]), None)

#     if not email:
#         raise HTTPException(status_code=400, detail="Email not found from GitHub.")

#     username = profile.get("login", email.split("@")[0])
#     name = profile.get("name", "")
#     picture = profile.get("avatar_url", "")

#     user = db.query(models.User).filter(models.User.email == email).first()
#     if not user:
#         user = models.User(
#             username=username,
#             email=email,
#             full_name=name or username,
#             emailverified=True,
#             is_social_account=True,
#             profile_pic=None
#         )
#         db.add(user)
#         db.commit()
#         db.refresh(user)

#     access_token = auth.create_access_token(data={"sub": user.username})
#     refresh_token = auth.create_refresh_token(data={"sub": user.username})

#     return {
#         "message": "✅ GitHub Login successful",
#         "access_token": access_token,
#         "refresh_token": refresh_token,
#         "user": schemas.UserResponse.from_orm(user)
#     }

@app.post("/verify-otp")
def verify_otp(
    email: str = Body(..., embed=True),
    otp: str = Body(..., embed=True),
    db: Session = Depends(get_db),
    # token: str = Depends(auth.oauth2_scheme)
):
    # credentials_exception = HTTPException(
    #     status_code=status.HTTP_401_UNAUTHORIZED,
    #     detail="Could not validate credentials",
    #     headers={"WWW-Authenticate": "Bearer"},
    # )

    # try:
    #     payload = auth.decode_access_token(token, db)
    #     username = str(payload.get("sub"))
    #     if not username:
    #         raise credentials_exception   
    # except auth.JWTError:
    #     raise credentials_exception

    user = db.query(models.User).filter(models.User.email == email).first()
    if not user or not user.otp:
        raise HTTPException(status_code=404, detail="User not found or OTP not set")

    if user.otp != otp:
        raise HTTPException(status_code=400, detail="Invalid OTP")

    if not user.otp_created_at:
        raise HTTPException(status_code=400, detail="OTP timestamp missing")

    if datetime.utcnow() - user.otp_created_at > timedelta(minutes=5):
        raise HTTPException(status_code=400, detail="OTP expired")

    user.emailverified = True
    user.otp = None
    user.otp_created_at = None
    db.commit()

    return {"message": "✅ Email verified successfully"}

@app.post("/resend-otp")
def resend_otp(email: str = Body(..., embed=True), db: Session = Depends(get_db),
                # token: str = Depends(auth.oauth2_scheme)
            ):

    # credentials_exception = HTTPException(
    #     status_code=status.HTTP_401_UNAUTHORIZED,
    #     detail="Could not validate credentials",
    #     headers={"WWW-Authenticate": "Bearer"},
    # )

    # try:
    #     payload = auth.decode_access_token(token, db)
    #     username = str(payload.get("sub"))
    #     if not username:
    #         raise credentials_exception
    # except auth.JWTError:
    #     raise credentials_exception

    user = db.query(models.User).filter(models.User.email == email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    otp = create_and_store_otp(db, user)
    send_otp_email(to_email=user.email, username=user.username, otp=otp)

    return {"message": "📧 OTP resent successfully"}

@app.get("/verify-email")
def verify_email(token: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.verification_token == token).first()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid verification token")

    user.emailverified = True
    
    db.commit()
    return {"message": "Email verified successfully!"}

@app.put("/user/updateemail/{user_id}")
def update_or_verify_email(
    user_id: int,
    new_email: str = Form(...),
    otp: str = Form(None),
    db: Session = Depends(get_db),
    token: str = Depends(auth.oauth2_scheme)
):
    
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = auth.decode_access_token(token, db)
        username = str(payload.get("sub"))
        if not username:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception
    
    user = db.query(models.User).filter(models.User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    if user.username != username:
        raise HTTPException(status_code=403, detail="Unauthorized to update this user")

    # === STEP 1: OTP Submission ===
    if otp:
        if not user.new_email:
            raise HTTPException(status_code=400, detail="No email change requested")

        if user.new_email != new_email:
            raise HTTPException(status_code=400, detail="New email mismatch")

        if user.otp != otp:
            raise HTTPException(status_code=400, detail="Invalid OTP")

        if user.otp_created_at and (datetime.utcnow() - user.otp_created_at).total_seconds() > 600:
            raise HTTPException(status_code=400, detail="OTP expired")

        # ✅ Update email
        user.email = user.new_email
        user.new_email = None
        user.otp = None
        user.otp_created_at = None

        db.commit()
        db.refresh(user)

        return {"message": "Email updated successfully."}

    # === STEP 0: Start email update and send OTP ===
    if db.query(models.User).filter(models.User.email == new_email).first():
        raise HTTPException(status_code=400, detail="Email already in use")

    user.new_email = new_email
    otp_generated = create_and_store_otp(db, user)

    send_otp_email(to_email=new_email, username=user.username, otp=otp_generated)

    return {"message": "OTP sent to new email address"}

@app.post("/refresh-token", response_model=schemas.Token)
def refresh_token_endpoint(request: schemas.RefreshTokenRequest, db: Session = Depends(get_db)):
    try:
        payload = auth.decode_access_token(request.refresh_token, db)
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid refresh token")

        # You can verify the user exists here too if needed
        user = db.query(models.User).filter(models.User.username == username).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        new_access_token = auth.create_access_token(data={"sub": username})
        new_refresh_token = auth.create_refresh_token(data={"sub": username})

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "user": schemas.UserResponse.from_orm(user)
        }

    except auth.JWTError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

@app.get("/users/me", response_model=schemas.UserResponse)
def read_users_me(db: Session = Depends(get_db), token: str = Depends(auth.oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = auth.decode_access_token(token, db)
        username = str(payload.get("sub"))
        if username is None:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.username == username).first()
    if user is None:
        raise credentials_exception
    
    user_response = schemas.UserResponse.from_orm(user)
    if user.profile_pic:
            user_response.profile_pic = f"/static/{user.profile_pic}"

    return user_response

@app.get("/users/{user_id}", response_model=schemas.UserResponse)
def read_user(user_id: int, db: Session = Depends(get_db), token: str = Depends(auth.oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = auth.decode_access_token(token, db)
        username = str(payload.get("sub"))  # not recommended unless you're sure
        if username is None:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    
    user_response = schemas.UserResponse.from_orm(user)
    if user.profile_pic:
        user_response.profile_pic = f"/static/{user.profile_pic}"

    return user_response

@app.delete("/user/delete/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, db: Session = Depends(get_db), token: str = Depends(auth.oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = auth.decode_access_token(token, db)
        username = str(payload.get("sub"))
        if username is None:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    
    if user.profile_pic:
         pic_path = os.path.join("profile_pics", user.profile_pic)
         if os.path.exists(pic_path) and os.path.isfile(pic_path):
            os.remove(pic_path)

    db.delete(user)
    db.commit()
    return JSONResponse(status_code=status.HTTP_204_NO_CONTENT, content={"message": "User deleted successfully"})

# @app.put("/user/update/{user_id}", response_model=schemas.UserResponse)
# def update_user(user_id: int, user: schemas.UserCreate, db: Session = Depends(get_db), token: str = Depends(auth.oauth2_scheme)):
#     credentials_exception = HTTPException(
#         status_code=status.HTTP_401_UNAUTHORIZED,
#         detail="Could not validate credentials",
#         headers={"WWW-Authenticate": "Bearer"},
#     )
    
#     try:
#         payload = auth.decode_access_token(token, db)
#         username = str(payload.get("sub"))
#         if username is None:
#             raise credentials_exception
#     except auth.JWTError:
#         raise credentials_exception

#     existing_user = db.query(models.User).filter(models.User.id == user_id).first()
#     if not existing_user:
#         raise HTTPException(status_code=404, detail="User not found")

#     if db.query(models.User).filter(models.User.username == user.username, models.User.id != user_id).first():
#         raise HTTPException(status_code=400, detail="Username already exists")

#     if db.query(models.User).filter(models.User.email == user.email, models.User.id != user_id).first():
#         raise HTTPException(status_code=400, detail="Email already exists")

#     existing_user.username = user.username
#     existing_user.email = user.email
#     existing_user.full_name = user.full_name
#     existing_user.hashed_password = auth.get_password_hash(user.password)

#     db.commit()
#     db.refresh(existing_user)
    
#     return schemas.UserResponse.from_orm(existing_user)

@app.put("/user/update/{user_id}", response_model=schemas.UserResponse)
def update_user(
    user_id: int,
    username: Optional[str] = Form(None),
    full_name: Optional[str] = Form(None),
    profile_pic: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db),
    token: str = Depends(auth.oauth2_scheme)
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = auth.decode_access_token(token, db)
        username_token = str(payload.get("sub"))
        if username_token is None:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception

    existing_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not existing_user:
        raise HTTPException(status_code=404, detail="User not found")

    # Update username if provided
    if username:
        if db.query(models.User).filter(models.User.username == username, models.User.id != user_id).first():
            raise HTTPException(status_code=400, detail="Username already exists")
        existing_user.username = username

    # Update full name if provided
    if full_name:
        existing_user.full_name = full_name

    # Update profile picture if provided
    if profile_pic and profile_pic.filename:
        # Delete old profile picture
        old_pic = existing_user.profile_pic
        if old_pic:
            old_path = os.path.join("profile_pics", old_pic)
            if os.path.exists(old_path) and os.path.isfile(old_path):
                os.remove(old_path)

        # Save new picture
        file_ext = os.path.splitext(profile_pic.filename)[1]
        filename = f"{uuid.uuid4()}{file_ext}"
        save_path = os.path.join("profile_pics", filename)

        os.makedirs("profile_pics", exist_ok=True)
        with open(save_path, "wb") as buffer:
            shutil.copyfileobj(profile_pic.file, buffer)

        existing_user.profile_pic = filename

    db.commit()
    db.refresh(existing_user)

    # Construct full profile_pic URL in response
    user_response = schemas.UserResponse.from_orm(existing_user)
    if existing_user.profile_pic:
        user_response.profile_pic = f"/static/{existing_user.profile_pic}"

    return user_response

@app.put("/user/updatepassword/{user_id}")
def update_password(
    user_id: int,
    password_data: UpdatePasswordRequest,
    db: Session = Depends(get_db),
    token: str = Depends(auth.oauth2_scheme)
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = auth.decode_access_token(token, db)
        username = str(payload.get("sub"))
        if username is None:
            raise credentials_exception
    except auth.JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.hashed_password = auth.get_password_hash(password_data.password)
    db.commit()
    db.refresh(user)

    return {"message": "Password updated successfully"}

@app.get("/user/logout", status_code=status.HTTP_200_OK)
def logout(token: str = Depends(auth.oauth2_scheme), db: Session = Depends(get_db)):
    db_token = db.query(models.TokenBlacklist).filter(models.TokenBlacklist.token == token).first()
    if db_token:
        db.delete(db_token)
        db.commit()
        return {"message": "Logged out successfully"}
    raise HTTPException(status_code=401, detail="Invalid or already logged out token")

# @app.post("/login", response_model=schemas.Token)
# def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
#     user = db.query(models.User).filter(models.User.username == form_data.username).first()
#     if not user or not auth.verify_password(form_data.password, user.hashed_password):
#         raise HTTPException(status_code=400, detail="Invalid username or password")
    
#     if not user.emailverified:
#         raise HTTPException(status_code=403, detail="Email not verified.")

#     # if not user or not auth.verify_password(form_data.password, user.hashed_password):
#     #     raise HTTPException(status_code=401, detail="Invalid credentials")

#     access_token = auth.create_access_token(data={"sub": user.username})
#     refresh_token = auth.create_refresh_token(data={"sub": user.username})
#     token_entry = models.TokenBlacklist(token=access_token)
#     token = auth.create_email_verification_token(data={"sub": user.email})

#     db.add(token_entry)
#     db.commit()

#     user_response = schemas.UserResponse.from_orm(user)

#     if user.profile_pic:
#         user_response.profile_pic = f"/static/{user.profile_pic}"

#     return {"access_token": access_token, "refresh_token": refresh_token, "verification_token": token, "token_type": "bearer", "user": user_response}


# @app.put("/user/updateemail/{user_id}")
# def update_email_request(user_id: int, new_email: str = Form(...), db: Session = Depends(get_db)):
#     user = db.query(models.User).filter(models.User.id == user_id).first()

#     if not user:
#         raise HTTPException(status_code=404, detail="User not found")

#     if db.query(models.User).filter(models.User.email == new_email).first():
#         raise HTTPException(status_code=400, detail="Email already in use")

#     # Save new_email temporarily
#     user.new_email = new_email
#     otp = create_and_store_otp(db, user)

#     send_otp_email(to_email=new_email, username=user.username, otp=otp)

#     return {"message": "OTP sent to new email address"}

# @app.post("/verify-new-email")
# def verify_new_email(username: str = Form(...), otp: str = Form(...), db: Session = Depends(get_db)):
#     user = db.query(models.User).filter(models.User.username == username).first()

#     if not user:
#         raise HTTPException(status_code=404, detail="User not found")

#     if not user.new_email:
#         raise HTTPException(status_code=400, detail="No email change requested")

#     if user.otp != otp:
#         raise HTTPException(status_code=400, detail="Invalid OTP")

#     # Optional: Check OTP expiry (e.g., valid for 10 min)
#     if user.otp_created_at and (datetime.utcnow() - user.otp_created_at).total_seconds() > 600:
#         raise HTTPException(status_code=400, detail="OTP expired")

#     # Update email and cleanup
#     user.email = user.new_email
#     user.new_email = None
#     user.otp = None
#     user.otp_created_at = None
#     # user.emailverified = False  # Mark unverified again if required

#     # # Send new verification email
#     # token = auth.create_email_verification_token(data={"sub": user.email})
#     # user.verification_token = token
#     # send_verification_email(to_email=user.email, username=user.username, token=token)

#     db.commit()
#     db.refresh(user)

#     return {"message": "Email updated successfully."}