from dotenv import load_dotenv
from pathlib import Path

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

import os
import logging
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path as FsPath
from typing import Any, Dict, Optional

import bcrypt
import jwt
from fastapi import APIRouter, Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, ConfigDict
from starlette.middleware.cors import CORSMiddleware

from default_content import DEFAULT_CONTENT

# ------------------------------------------------------------------
# CONFIG
# ------------------------------------------------------------------
mongo_url = os.environ["MONGO_URL"]
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ["DB_NAME"]]

JWT_SECRET = os.environ["JWT_SECRET"]
JWT_ALG = "HS256"
JWT_EXP_HOURS = 12

ADMIN_USERNAME = os.environ["ADMIN_USERNAME"]
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]

CONTENT_KEY = "main"

# Brute-force config
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_MINUTES = 15

# Upload config
UPLOAD_DIR = FsPath(__file__).parent / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg"}
MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB

# ------------------------------------------------------------------
# APP
# ------------------------------------------------------------------
app = FastAPI()
api_router = APIRouter(prefix="/api")
bearer_scheme = HTTPBearer(auto_error=False)


# ------------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------------
def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def create_token(username: str) -> str:
    payload = {
        "sub": username,
        "role": "admin",
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXP_HOURS),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


async def require_admin(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Forbidden")
    return payload


# ------------------------------------------------------------------
# MODELS
# ------------------------------------------------------------------
class LoginIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    username: str
    password: str


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = JWT_EXP_HOURS * 3600


class ContentIn(BaseModel):
    model_config = ConfigDict(extra="allow")
    discord_url: str
    hero: Dict[str, Any]
    stats: list
    categories: list
    testimonials: list
    faq: list


# ------------------------------------------------------------------
# ROUTES
# ------------------------------------------------------------------
@api_router.get("/")
async def root():
    return {"message": "DAYZ STORE PRO API", "status": "ok"}


@api_router.post("/auth/login", response_model=LoginOut)
async def login(payload: LoginIn, request: Request):
    ip = request.client.host if request.client else "unknown"
    key = f"{ip}:{payload.username}"
    now = datetime.now(timezone.utc)

    attempt = await db.login_attempts.find_one({"_id": key})
    if attempt:
        lock_until = attempt.get("lock_until")
        if lock_until is not None:
            if lock_until.tzinfo is None:
                lock_until = lock_until.replace(tzinfo=timezone.utc)
            if now < lock_until:
                remaining = int((lock_until - now).total_seconds())
                raise HTTPException(
                    status_code=429,
                    detail=f"Muitas tentativas. Tente novamente em {max(remaining // 60, 1)} min.",
                    headers={"Retry-After": str(remaining)},
                )

    user = await db.admin_users.find_one({"username": payload.username})
    if not user or not verify_password(payload.password, user["password_hash"]):
        count = (attempt or {}).get("count", 0) + 1
        update = {"count": count, "last_attempt": now}
        if count >= MAX_LOGIN_ATTEMPTS:
            update["lock_until"] = now + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)
            update["count"] = 0  # reset counter after lockout starts
        await db.login_attempts.update_one({"_id": key}, {"$set": update}, upsert=True)
        if count >= MAX_LOGIN_ATTEMPTS:
            raise HTTPException(
                status_code=429,
                detail=f"Muitas tentativas. Conta bloqueada por {LOGIN_LOCKOUT_MINUTES} min.",
            )
        raise HTTPException(status_code=401, detail="Usuário ou senha inválidos")

    # success — clear attempts
    await db.login_attempts.delete_one({"_id": key})
    token = create_token(payload.username)
    return LoginOut(access_token=token)


@api_router.get("/auth/me")
async def me(user=Depends(require_admin)):
    return {"username": user.get("sub"), "role": user.get("role")}


@api_router.get("/content")
async def get_content():
    doc = await db.site_content.find_one({"_key": CONTENT_KEY}, {"_id": 0, "_key": 0, "updated_at": 0})
    if not doc:
        return DEFAULT_CONTENT
    return doc


@api_router.put("/content")
async def update_content(content: ContentIn, user=Depends(require_admin)):
    data = content.model_dump()
    data["_key"] = CONTENT_KEY
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    await db.site_content.update_one(
        {"_key": CONTENT_KEY},
        {"$set": data},
        upsert=True,
    )
    out = {k: v for k, v in data.items() if k not in ("_key", "updated_at")}
    return {"ok": True, "content": out}


@api_router.post("/content/reset")
async def reset_content(user=Depends(require_admin)):
    doc = {**DEFAULT_CONTENT, "_key": CONTENT_KEY, "updated_at": datetime.now(timezone.utc).isoformat()}
    await db.site_content.update_one({"_key": CONTENT_KEY}, {"$set": doc}, upsert=True)
    return {"ok": True, "content": DEFAULT_CONTENT}


@api_router.post("/upload")
async def upload_image(request: Request, file: UploadFile = File(...), user=Depends(require_admin)):
    ext = FsPath(file.filename or "").suffix.lower()
    if ext not in ALLOWED_IMAGE_EXT:
        raise HTTPException(status_code=400, detail=f"Extensão não permitida. Use: {', '.join(sorted(ALLOWED_IMAGE_EXT))}")
    contents = await file.read()
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail=f"Arquivo muito grande (máx {MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")
    name = f"{uuid.uuid4().hex}{ext}"
    dest = UPLOAD_DIR / name
    with open(dest, "wb") as f:
        f.write(contents)
    base = str(request.base_url).rstrip("/")
    return {"ok": True, "url": f"{base}/api/uploads/{name}", "filename": name, "size": len(contents)}


# ------------------------------------------------------------------
# STARTUP / SHUTDOWN
# ------------------------------------------------------------------
@app.on_event("startup")
async def on_startup():
    # Seed admin (idempotent)
    existing = await db.admin_users.find_one({"username": ADMIN_USERNAME})
    if existing is None:
        await db.admin_users.insert_one(
            {
                "username": ADMIN_USERNAME,
                "password_hash": hash_password(ADMIN_PASSWORD),
                "role": "admin",
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        logger.info("Seeded admin user: %s", ADMIN_USERNAME)
    elif not verify_password(ADMIN_PASSWORD, existing["password_hash"]):
        await db.admin_users.update_one(
            {"username": ADMIN_USERNAME},
            {"$set": {"password_hash": hash_password(ADMIN_PASSWORD)}},
        )
        logger.info("Updated admin password from .env")

    # Seed site content if missing
    existing_content = await db.site_content.find_one({"_key": CONTENT_KEY})
    if existing_content is None:
        doc = {**DEFAULT_CONTENT, "_key": CONTENT_KEY, "updated_at": datetime.now(timezone.utc).isoformat()}
        await db.site_content.insert_one(doc)
        logger.info("Seeded default site content")

    await db.admin_users.create_index("username", unique=True)
    await db.site_content.create_index("_key", unique=True)


@app.on_event("shutdown")
async def on_shutdown():
    client.close()


# ------------------------------------------------------------------
# WIRING
# ------------------------------------------------------------------
app.include_router(api_router)

# Serve uploaded images at /api/uploads/<filename>
app.mount("/api/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get("CORS_ORIGINS", "*").split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)
