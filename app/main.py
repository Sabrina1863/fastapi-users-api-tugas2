from fastapi import FastAPI
app = FastAPI()

@app.get("/")
def read_root():
     return {"message": "Hello FastAPI 👋"}
from datetime import datetime, timezone
from typing import Optional, Literal, List, Dict
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, EmailStr, field_validator
from passlib.hash import bcrypt
import re

app = FastAPI(title="Users CRUD API")

# -----------------------------
# In-memory "database"
# -----------------------------
class UserRecord(BaseModel):
    id: int
    username: str
    email: EmailStr
    hashed_password: str
    role: Literal["admin", "staff"]
    created_at: datetime
    updated_at: datetime

DB: Dict[int, UserRecord] = {}
USERNAME_INDEX: Dict[str, int] = {}   # username -> id
EMAIL_INDEX: Dict[str, int] = {}      # email -> id
AUTO_ID = 0

def _now():
    return datetime.now(timezone.utc)

def _next_id():
    global AUTO_ID
    AUTO_ID += 1
    return AUTO_ID

# -----------------------------
# Schemas & Validators
# -----------------------------
USERNAME_RE = re.compile(r"^[a-z0-9]{6,15}$")
ALLOWED_PW_CHARS_RE = re.compile(r"^[A-Za-z0-9!@]+$")

def validate_password_rules(pw: str):
    if not (8 <= len(pw) <= 20):
        raise ValueError("Password length must be 8-20.")
    if not ALLOWED_PW_CHARS_RE.fullmatch(pw):
        raise ValueError("Password allowed chars: letters, digits, ! and @ only.")
    if not re.search(r"[A-Z]", pw):
        raise ValueError("Password must contain at least 1 uppercase.")
    if not re.search(r"[a-z]", pw):
        raise ValueError("Password must contain at least 1 lowercase.")
    if not re.search(r"[0-9]", pw):
        raise ValueError("Password must contain at least 1 digit.")
    if not re.search(r"[!@]", pw):
        raise ValueError("Password must contain at least 1 special (! or @).")

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: Literal["admin", "staff"]

    @field_validator("username")
    @classmethod
    def username_rules(cls, v: str):
        if not USERNAME_RE.fullmatch(v):
            raise ValueError("username must be lowercase alphanumeric, length 6-15.")
        return v

    @field_validator("password")
    @classmethod
    def password_rules(cls, v: str):
        validate_password_rules(v)
        return v

class UserUpdate(BaseModel):
    username: Optional[str] = None
    email: Optional[EmailStr] = None
    password: Optional[str] = None
    role: Optional[Literal["admin","staff"]] = None

    @field_validator("username")
    @classmethod
    def username_rules(cls, v: Optional[str]):
        if v is None: return v
        if not USERNAME_RE.fullmatch(v):
            raise ValueError("username must be lowercase alphanumeric, length 6-15.")
        return v

    @field_validator("password")
    @classmethod
    def password_rules(cls, v: Optional[str]):
        if v is None: return v
        validate_password_rules(v)
        return v

class UserOut(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: Literal["admin","staff"]
    created_at: datetime
    updated_at: datetime

# -----------------------------
# Auth (HTTP Basic)
# -----------------------------
security = HTTPBasic()

def get_current_user(credentials: HTTPBasicCredentials = Depends(security)) -> UserRecord:
    # lookup by username
    uid = USERNAME_INDEX.get(credentials.username)
    if not uid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    user = DB.get(uid)
    if not user or not bcrypt.verify(credentials.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    return user

def require_admin(user: UserRecord = Depends(get_current_user)) -> UserRecord:
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin only.")
    return user

# -----------------------------
# Endpoints
# -----------------------------
@app.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate):
    uid = _next_id()
    record = UserRecord(
        id=uid,
        username=payload.username,
        email=payload.email,
        hashed_password=bcrypt.hash(payload.password),
        role=payload.role,
        created_at=_now(),
        updated_at=_now(),
    )
    DB[uid] = record
    USERNAME_INDEX[record.username] = uid
    EMAIL_INDEX[record.email] = uid
    return UserOut.from_orm(record)
