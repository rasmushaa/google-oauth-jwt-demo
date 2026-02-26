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

# NOTE:
# This demo forces ENV=dev at runtime so /dev-login stays enabled.
# In real production code you would set ENV from deployment config instead.
os.putenv("ENV", "dev")  # Set to "prod" in production environment

# --- Config ---
# GOOGLE_CLIENT_ID:
# Public identifier for your OAuth client (safe for frontend and backend).
GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]
# GOOGLE_CLIENT_SECRET:
# Confidential secret used when backend exchanges authorization code for tokens.
# This must never be exposed in frontend code.
GOOGLE_CLIENT_SECRET = os.environ["GOOGLE_CLIENT_SECRET"]  # secret stays ONLY here
# APP_JWT_SECRET:
# Secret used by this API to sign/verify its own JWT access tokens.
APP_JWT_SECRET = os.environ["APP_JWT_SECRET"]

# Google OAuth2 Token Endpoint used in "authorization_code" grant exchange.
TOKEN_URI = "https://oauth2.googleapis.com/token"
# Algorithm for app JWT signing/verification.
APP_JWT_ALG = "HS256"
# App token lifetime in minutes.
# Configure this in `.env.api` with APP_JWT_TTL_MIN=15 (or any value you want).
APP_JWT_TTL_MIN = int(os.environ.get("APP_JWT_TTL_MIN", "1"))

from fastapi import APIRouter

app = FastAPI()

# --- Dev-only login router ---
# In this demo, ENV is set to dev above, so this route is active.
# Purpose: quickly mint app JWTs without doing Google OAuth each time.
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
# This is your "authorization data" (who is allowed and what role they get).
# OAuth2 confirms identity; this USERS table decides app access.
_USERS_PATH = Path(__file__).parent / "users.yaml"
with open(_USERS_PATH) as _f:
    USERS: dict = yaml.safe_load(_f)


class GoogleCodeExchangeIn(BaseModel):
    # Google OAuth authorization code returned to frontend after consent/login.
    code: str
    # Must match exactly the redirect URI used in the authorize request.
    # If this mismatches, code exchange fails.
    redirect_uri: str


def issue_app_jwt(email: str, role: str) -> str:
    # App issues its own JWT after Google identity is verified.
    # This token carries app-specific authorization claims (e.g. role).
    now = int(time.time())
    payload = {
        # "sub" = subject (the user identifier in your app).
        "sub": email,
        # App role used by protected endpoints.
        "role": role,
        # "iat" = issued-at timestamp.
        "iat": now,
        # "exp" = expiration timestamp.
        # `APP_JWT_TTL_MIN` controls how long users stay logged in per token.
        "exp": now + APP_JWT_TTL_MIN * 60,
        # Issuer and audience are validated later in require_user().
        # If you change these values, update decode validation values too.
        "iss": "your-api",
        "aud": "your-frontend",
    }
    return jwt.encode(payload, APP_JWT_SECRET, algorithm=APP_JWT_ALG)


@app.post("/auth/google/code")
def auth_google_code(body: GoogleCodeExchangeIn):
    # 1) Exchange authorization code -> tokens (server-to-server)
    # Why needed:
    # - OAuth2 authorization code is NOT yet an access token.
    # - Backend must exchange code with Google using client_secret.
    # - Keeps client_secret out of frontend.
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
    # Google returns id_token when scope includes "openid".
    # id_token is a signed JWT containing identity claims (email, name, etc.).
    id_token_jwt = token_json.get("id_token")
    if not id_token_jwt:
        raise HTTPException(status_code=401, detail="Missing id_token")

    # 2) Verify Google ID token cryptographically
    # Why needed:
    # - Prevent accepting forged tokens.
    # - Ensure token audience matches your GOOGLE_CLIENT_ID.
    try:
        info = google_id_token.verify_oauth2_token(
            id_token_jwt,
            google_requests.Request(),
            GOOGLE_CLIENT_ID,
        )
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid Google ID token")

    if info.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        # Extra issuer hardening (defense in depth).
        raise HTTPException(status_code=401, detail="Invalid issuer")

    # Use email as user key in this demo.
    email = info.get("email")
    if not email:
        raise HTTPException(status_code=401, detail="No email in token")

    # 3) Apply your app's authorization model (DB lookup)
    user = USERS.get(email)
    if not user or not user["is_active"]:
        raise HTTPException(status_code=403, detail="User not allowed (pending approval)")

    # 4) Mint your app JWT (your API becomes the authority)
    # From this point, frontend uses your app JWT for /me, /admin, etc.
    access_token = issue_app_jwt(email=email, role=user["role"])
    return {"access_token": access_token, "token_type": "bearer"}


# --- Protect API calls with your app JWT ---
# HTTPBearer extracts `Authorization: Bearer <token>`.
security = HTTPBearer()

def require_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    # Validate signature + standard claims on every protected request.
    token = creds.credentials
    try:
        payload = jwt.decode(
            token,
            APP_JWT_SECRET,
            algorithms=[APP_JWT_ALG],
            # Must match claims created in issue_app_jwt().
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
    # Small dependency factory for role-based access control.
    def _checker(payload=Depends(require_user)):
        if payload.get("role") != role:
            raise HTTPException(status_code=403, detail="Forbidden")
        return payload
    return _checker


@app.get("/me")
def me(payload=Depends(require_user)):
    # Example protected endpoint for "who am I?".
    return {"email": payload["sub"], "role": payload["role"]}


@app.get("/admin")
def admin(payload=Depends(require_role("admin"))):
    # Example endpoint requiring role="admin".
    return {"ok": True, "msg": "Hello, admin"}
