import os
import time
from pathlib import Path
import yaml
import requests
from fastapi import FastAPI, HTTPException, Depends, APIRouter
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from jose import jwt, JWTError
from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_requests

os.putenv("ENV", "dev")  # Set to "prod" in production environment

# --- Config ---
GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]  # secret stays ONLY here
APP_JWT_SECRET = os.environ["APP_JWT_SECRET"]

TOKEN_URI = "https://oauth2.googleapis.com/token"
APP_JWT_ALG = "HS256"
APP_JWT_TTL_MIN = int(os.environ.get("APP_JWT_TTL_MIN", "1"))

from fastapi import APIRouter

app = FastAPI()

# --- Dev-only login router ---
if os.getenv("ENV") != "prod":
    dev_router = APIRouter()

    @dev_router.post("/dev-login")
    def dev_login(email: str, role: str = "user"):
        """
        Instantly log in as any user/admin for demo/dev purposes.
        Returns a valid app JWT for the given email/role.
        """
        # Add to USERS if not present
        if email not in USERS:
            USERS[email] = {"role": role, "is_active": True}
        access_token = issue_app_jwt(email=email, role=role)
        return {"access_token": access_token, "token_type": "bearer", "email": email, "role": role}

    app.include_router(dev_router)


# --- Load allowed users from YAML ---
_USERS_PATH = Path(__file__).parent / "users.yaml"
with open(_USERS_PATH) as _f:
    USERS: dict = yaml.safe_load(_f)


class GoogleCodeExchangeIn(BaseModel):
    code: str
    redirect_uri: str


def issue_app_jwt(email: str, role: str) -> str:
    now = int(time.time())
    payload = {
        "sub": email,
        "role": role,
        "iat": now,
        "exp": now + APP_JWT_TTL_MIN * 60,
        "iss": "your-api",
        "aud": "your-frontend",
    }
    return jwt.encode(payload, APP_JWT_SECRET, algorithm=APP_JWT_ALG)


@app.post("/auth/google/code")
def auth_google_code(body: GoogleCodeExchangeIn):
    # 1) Exchange authorization code -> tokens (server-to-server)
    data = {
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "code": body.code,
        "grant_type": "authorization_code",
        "redirect_uri": body.redirect_uri,
    }

    tr = requests.post(TOKEN_URI, data=data, timeout=15)
    if tr.status_code != 200:
        # Do NOT log body.code, code_verifier, tokens
        raise HTTPException(status_code=401, detail="Code exchange failed")

    token_json = tr.json()
    id_token_jwt = token_json.get("id_token")
    if not id_token_jwt:
        raise HTTPException(status_code=401, detail="Missing id_token")

    # 2) Verify Google ID token cryptographically
    try:
        info = google_id_token.verify_oauth2_token(
            id_token_jwt,
            google_requests.Request(),
            GOOGLE_CLIENT_ID,
        )
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid Google ID token")

    if info.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise HTTPException(status_code=401, detail="Invalid issuer")

    email = info.get("email")
    if not email:
        raise HTTPException(status_code=401, detail="No email in token")

    # 3) Apply your app's authorization model (DB lookup)
    user = USERS.get(email)
    if not user or not user["is_active"]:
        raise HTTPException(status_code=403, detail="User not allowed (pending approval)")

    # 4) Mint your app JWT (your API becomes the authority)
    access_token = issue_app_jwt(email=email, role=user["role"])
    return {"access_token": access_token, "token_type": "bearer"}


# --- Protect API calls with your app JWT ---
security = HTTPBearer()

def require_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    token = creds.credentials
    try:
        payload = jwt.decode(
            token,
            APP_JWT_SECRET,
            algorithms=[APP_JWT_ALG],
            audience="your-frontend",
            issuer="your-api",
        )
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    # Optional (recommended): check DB again for is_active on each request
    email = payload.get("sub")
    user = USERS.get(email)
    if not user or not user["is_active"]:
        raise HTTPException(status_code=403, detail="User disabled")

    return payload


def require_role(role: str):
    def _checker(payload=Depends(require_user)):
        if payload.get("role") != role:
            raise HTTPException(status_code=403, detail="Forbidden")
        return payload
    return _checker


@app.get("/me")
def me(payload=Depends(require_user)):
    return {"email": payload["sub"], "role": payload["role"]}


@app.get("/admin")
def admin(payload=Depends(require_role("admin"))):
    return {"ok": True, "msg": "Hello, admin"}